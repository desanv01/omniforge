"""One isolated, resource-limited, stdin-only PDF reader. No rendering or OCR."""
import ctypes as ct
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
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


def _parse():
    try:
        if not _bounded():
            return "extractor_unavailable", []
        import pypdf
        if pypdf.__version__ != VERSION:
            return "extractor_unavailable", []
    except Exception:
        return "extractor_unavailable", []
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or not data.startswith(b"%PDF-"):
            return "unreadable", []
        reader = pypdf.PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            return "encrypted", []
        if len(reader.pages) > MAX_PAGES:
            return "page_limit", []
        pages, total = [], 0
        for page in reader.pages:
            try:
                text = page.extract_text()
                total += len(text.encode())
                if total > MAX_BYTES:
                    return "text_limit", []
                pages.append(text)
            except (MemoryError, RecursionError):
                raise
            except Exception:
                pages.append(None)
        return ("ready", pages) if pages else ("unreadable", [])
    except Exception:
        return "unreadable", []


def extract(raw, timeout):
    """A worker refusing its limits leaves every other selected document usable."""
    if not 0 < timeout or len(raw) > MAX_BYTES:
        return "extraction_limit", []
    try:
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=min(SECONDS + 1, timeout),
            env={k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}},
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if result.returncode or len(result.stdout) > 6 * MAX_BYTES + 4096:
            return "extraction_limit", []
        code, pages = json.loads(result.stdout)
        if (type(pages) is list and 0 < len(pages) <= MAX_PAGES and code == "ready"
                and all(p is None or type(p) is str for p in pages)
                and sum(len((p or "").encode()) for p in pages) <= MAX_BYTES):
            return code, pages
        if code in ("extractor_unavailable", "encrypted", "unreadable", "page_limit", "text_limit"):
            return code, []
    except subprocess.TimeoutExpired:
        return "extraction_limit", []
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return "extractor_unavailable", []


if __name__ == "__main__":
    sys.stdout.buffer.write(json.dumps(_parse(), ensure_ascii=False).encode())
