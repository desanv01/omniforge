"""One isolated, resource-limited, stdin-only PDF reader. No rendering or OCR."""
import ctypes as ct
from io import BytesIO
import json
import os
import sys

VERSION = "7.4.2"
MAX_BYTES = 8 << 20
MAX_PAGES = 100
MEMORY = 256 << 20
SECONDS = 4


def _windows():
    # Assign this one worker to a new job before importing a parser or reading
    # input. The process retains the job handle until exit.
    ptr, word, size, quad = ct.c_void_p, ct.c_uint32, ct.c_size_t, ct.c_int64

    class Limits(ct.Structure):
        _fields_ = [("cpu", quad), ("job_time", quad), ("flags", word), ("min_ws", size),
                    ("max_ws", size), ("active", word), ("affinity", size), ("priority", word),
                    ("scheduling", word), ("io", quad * 6), ("memory", size), ("job_memory", size),
                    ("peak", size), ("peak_job", size)]

    if ct.sizeof(Limits) != 144:
        return False
    api = ct.WinDLL("kernel32", use_last_error=True)
    for name, (result, *args) in {
        "CreateJobObjectW": (ptr, ptr, ptr), "SetInformationJobObject": (word, ptr, word, ptr, word),
        "GetCurrentProcess": (ptr,), "AssignProcessToJobObject": (word, ptr, ptr),
        "QueryInformationJobObject": (word, ptr, word, ptr, word, ptr),
    }.items():
        fn = getattr(api, name)
        fn.argtypes, fn.restype = args, result
    job = api.CreateJobObjectW(None, None)
    limits = Limits(cpu=SECONDS * 10_000_000, flags=0x100 | 0x08 | 0x02, active=1, memory=MEMORY)
    actual, used = Limits(), word()
    return bool(job and api.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits))
                and api.AssignProcessToJobObject(job, api.GetCurrentProcess())
                and api.QueryInformationJobObject(job, 9, ct.byref(actual), ct.sizeof(actual), ct.byref(used))
                and used.value == ct.sizeof(actual) and actual.flags == limits.flags
                and actual.cpu == limits.cpu and actual.active == 1 and actual.memory == MEMORY)


def _bounded():
    if os.name == "nt":
        return _windows()
    if not sys.platform.startswith("linux"):
        return False
    import resource
    for key, limit in ((resource.RLIMIT_CPU, SECONDS), (resource.RLIMIT_AS, MEMORY),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(key, (limit, limit))
        if resource.getrlimit(key) != (limit, limit):
            return False
    return True


def _parse(on_count=None):
    try:
        if not _bounded():
            return "extractor_unavailable", []
        # Windows communicate() writes stdin synchronously before checking
        # its timeout. Drain the bounded pipe before the costly parser import.
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or not data.startswith(b"%PDF-"):
            return "unreadable", []
        import pypdf
        if pypdf.__version__ != VERSION:
            return "extractor_unavailable", []
    except MemoryError:
        return "memory_limit", []
    except Exception:
        return "extractor_unavailable", []
    try:
        reader = pypdf.PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            return "encrypted", []
        # pypdf walks the unencrypted page tree. A raw /Count can be stale.
        count = len(reader.pages)
        if on_count is not None:
            on_count(count)
        if count > MAX_PAGES:
            return "page_limit", []
        pages, total = [], 0
        for page in reader.pages:
            try:
                text = page.extract_text()
                total += len(text.encode())
                if total > MAX_BYTES:
                    return "text_limit", []
                pages.append(text)
            except (MemoryError, RecursionError, InterruptedError):
                raise
            except Exception:
                pages.append(None)
        return ("ready", pages) if pages else ("unreadable", [])
    except MemoryError:
        return "memory_limit", []
    except RecursionError:
        return "recursion_limit", []
    except InterruptedError:
        return "reader_interrupted", []
    except Exception:
        return "unreadable", []


def _report_count(count):
    # A timeout may interrupt serialization or interpreter shutdown. Send the
    # verified count separately before extracting any content.
    sys.stdout.buffer.write(f"pages={count}\n".encode("ascii"))
    sys.stdout.buffer.flush()


def _decode(output, termination):
    count = None
    if output.startswith(b"pages="):
        end = output.find(b"\n", 6, 26)
        if end > 6 and output[6:end].isdigit():
            count = int(output[6:end])
            if count > MAX_PAGES:
                return "page_limit", [], count
            output = output[end + 1:]
    # Never accept page text from a worker that failed to exit cleanly.
    if termination:
        return termination, [], count
    try:
        code, pages = json.loads(output)
        if (code == "ready" and type(pages) is list and 0 < len(pages) == count
                and all(p is None or type(p) is str for p in pages)
                and sum(len((p or "").encode()) for p in pages) <= MAX_BYTES):
            return code, pages, count
        if code in ("extractor_unavailable", "encrypted", "unreadable", "text_limit",
                    "memory_limit", "recursion_limit", "reader_interrupted"):
            return code, [], count
    except (ValueError, TypeError, RecursionError):
        pass
    return "extractor_unavailable", [], count


def extract(raw, timeout):
    """A worker refusing its limits leaves every other selected document usable."""
    import logging
    from pathlib import Path
    import signal
    import subprocess
    from time import monotonic

    started = monotonic()
    budget = min(SECONDS + 1, timeout)
    output, termination = b"", None
    if not 0 < timeout:
        termination = "time_limit"
    elif len(raw) > MAX_BYTES:
        termination = "input_limit"
    else:
        try:
            # An absent PATH makes shutil.which search OS defaults for image
            # decoders during parser import. This worker needs no external tools.
            env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
            env["PATH"] = ""
            result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
                input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=budget,
                env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            output = result.stdout
            if result.returncode:
                termination = ("cpu_limit" if hasattr(signal, "SIGXCPU")
                               and result.returncode == -signal.SIGXCPU else "reader_interrupted")
        except subprocess.TimeoutExpired as exc:
            output, termination = exc.stdout or b"", "time_limit"
        except (OSError, ValueError, TypeError, RecursionError):
            termination = "extractor_unavailable"
    if len(output) > 6 * MAX_BYTES + 4096:
        termination = "output_limit"
    status, pages, count = _decode(output, termination)
    logging.getLogger(__name__).info(
        "pdf pages=%s budget_s=%.3f elapsed_s=%.3f termination=%s status=%s",
        count, max(0, budget), monotonic() - started, termination or "completed", status)
    return status, pages


if __name__ == "__main__":
    try:
        payload = json.dumps(_parse(_report_count), ensure_ascii=False).encode()
    except MemoryError:
        payload = b'["memory_limit",[]]'
    sys.stdout.buffer.write(payload)
