"""One isolated, resource-limited, stdin-only PDF reader. No rendering or OCR."""
import time

if __name__ == "__main__":
    _entered = time.perf_counter_ns(), time.process_time_ns()

import ctypes as ct
from io import BytesIO
import json
import os
import re
import sys
from time import perf_counter_ns

VERSION = "7.4.2"
MAX_BYTES = 8 << 20
MAX_PAGES = 100
MEMORY = 256 << 20
SECONDS = 4
NS = 1_000_000_000
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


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


def _mark(stage, now=None, cpu=None):
    now = time.perf_counter_ns() if now is None else now
    cpu = time.process_time_ns() if cpu is None else cpu
    sys.stdout.buffer.write(f"{stage}={now},{cpu}\n".encode("ascii"))
    sys.stdout.buffer.flush()


def _start(stage, deadline):
    """Spend only what remains of the parent's deadline at every transition."""
    if deadline is None:
        return True
    now = perf_counter_ns()
    if now >= deadline:
        return False
    _mark(stage, now)
    return True


def _windows_runtime():
    """Use the same CPython as the active Windows venv, without its launcher.

    A watchdog killing a launcher can leave its parser running with inherited
    pipes. Keep the parser itself as our direct child. Like the release launcher,
    skip .pth hooks and expose just this venv's site-packages after containment.
    """
    from pathlib import Path
    runtime = Path(sys.executable)
    base = Path(getattr(sys, "_base_executable", ""))
    root = runtime.parent.parent
    site = root / "Lib" / "site-packages"
    if not (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11)
            and runtime.is_absolute() and runtime == root / "Scripts" / "python.exe"
            and base.is_absolute() and base == Path(sys.base_prefix) / "python.exe"
            and str(site) in sys.path and (root / "pyvenv.cfg").is_file()
            and all(path.resolve(strict=True) == path for path in (runtime, site))):
        raise ValueError("pdf_runtime")
    # uv may alias its version directory. Pin the resolved directory and
    # reject a redirected executable within it.
    resolved = base.resolve(strict=True)
    if resolved != base.parent.resolve(strict=True) / "python.exe":
        raise ValueError("pdf_runtime")
    return str(resolved), str(site)


def _parser_path(site):
    from importlib.util import find_spec
    from pathlib import Path
    base = Path(sys.base_prefix)
    if not (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 11)
            and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and "site" not in sys.modules and Path(sys.executable) == base / "python.exe"
            and all(Path(p).is_relative_to(base) for p in sys.path)):
        raise ValueError("pdf_runtime")
    sys.path.append(site)
    spec = find_spec("pypdf")
    expected = Path(site) / "pypdf" / "__init__.py"
    if not spec or Path(spec.origin).resolve(strict=True) != expected:
        raise ValueError("pdf_parser")


def _parse(on_count=None, deadline=None):
    try:
        if deadline is not None:
            _mark("job")
        if not _bounded():
            return "extractor_unavailable", []
        if deadline is not None:
            _mark("input")
        # Strict PdfReader requires a startxref token even for xref streams.
        # Reject its absence inside containment before paying for the reader.
        # Do not infer validity, offsets or EOF layout from a present token.
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if deadline is not None:
            _mark("admit")
        if len(data) > MAX_BYTES:
            return "input_limit", []
        if not data.startswith(b"%PDF-") or b"startxref" not in data:
            return "unreadable", []
        if __name__ == "__main__" and os.name == "nt":
            _mark("search")
            _parser_path(sys.argv[1])
        if not _start("import", deadline):
            return "time_limit", []
        import pypdf
        if pypdf.__version__ != VERSION:
            return "extractor_unavailable", []
    except MemoryError:
        return "memory_limit", []
    except Exception:
        return "extractor_unavailable", []
    if not _start("reader", deadline):
        return "time_limit", []
    try:
        reader = pypdf.PdfReader(BytesIO(data), strict=True)
        if reader.is_encrypted:
            return "encrypted", []
        if deadline is not None:
            _mark("count")
        # pypdf walks the unencrypted page tree. A raw /Count can be stale.
        count = len(reader.pages)
        if on_count is not None:
            on_count(count)
        if count > MAX_PAGES:
            return "page_limit", []
        if not _start("extract", deadline):
            return "time_limit", []
        pages, total = [], 0
        for page in reader.pages:
            # The parent watchdog is the last resort. Do not start another
            # page after a long extraction exhausts this worker's budget.
            if deadline is not None and perf_counter_ns() >= deadline:
                return "time_limit", []
            if len(pages) >= count:
                return "unreadable", []
            # A successfully read blank page is distinct from a parser failure.
            # Never allow a later page error to publish an earlier prefix.
            text = page.extract_text()
            total += len(text.encode())
            if total > MAX_BYTES:
                return "text_limit", []
            if _CONTROLS.search(text):
                return "unreadable", []
            pages.append(text)
        return ("ready", pages) if pages and len(pages) == count else ("unreadable", [])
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


_STAGES = ("init", "job", "input", "admit", "search", "import", "reader",
           "count", "pages", "extract", "serialize", "flush")


def _decode(output, termination, times):
    count = None
    offset = 0
    for key in _STAGES:
        prefix = key.encode("ascii") + b"="
        if not output.startswith(prefix, offset):
            continue
        start = offset + len(prefix)
        end = output.find(b"\n", start, start + 42)
        if end == -1:
            break
        value, sep, cpu = output[start:end].partition(b",")
        if (not value.isdigit() or len(value) > 20
                or sep and (key == "pages" or not cpu.isdigit() or len(cpu) > 20)):
            break
        offset = end + 1
        if key == "pages":
            count = int(value)
        else:
            times[key] = int(value)
            if sep:
                times[key + "_cpu"] = int(cpu)
    # The final marker follows the flushed JSON. An interrupted write cannot
    # manufacture it from page text (JSON escapes literal line breaks).
    payload, marker, ended = output[offset:].rpartition(b"\nexit=")
    complete = marker and 0 < len(ended) <= 20 and ended.isdigit()
    if complete:
        times["exit"] = int(ended)
    else:
        payload = output[offset:]
    # Never accept page text from a worker that failed to exit cleanly.
    if count is not None and count > MAX_PAGES:
        return "page_limit", [], count
    if termination:
        return termination, [], count
    try:
        code, pages = json.loads(payload)
        if (complete and code == "ready" and type(pages) is list and 0 < len(pages) == count
                and all(type(p) is str and not _CONTROLS.search(p) for p in pages)
                and sum(len(p.encode()) for p in pages) <= MAX_BYTES):
            return code, pages, count
        if code in ("extractor_unavailable", "encrypted", "unreadable", "text_limit", "input_limit",
                    "memory_limit", "recursion_limit", "reader_interrupted", "time_limit"):
            return code, [], count
    except (ValueError, TypeError, RecursionError):
        pass
    return "extractor_unavailable", [], count


def _run(raw, deadline, times):
    from pathlib import Path
    import subprocess

    # An absent PATH makes shutil.which search OS defaults for image
    # decoders during parser import. This worker needs no external tools.
    env = {k: v for k, v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR"}}
    env["PATH"] = ""
    script = str(Path(__file__).resolve())
    if os.name == "nt":
        base, site = _windows_runtime()
        command = [base, "-I", "-S", "-B", script, site, str(deadline)]
    else:
        command = [sys.executable, "-I", "-B", script, str(deadline)]
    times["spawn"] = time.perf_counter_ns()
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        with process as worker:
            return _communicate(worker, raw, deadline, times)
    finally:
        times["reap"] = time.perf_counter_ns()


def _communicate(worker, raw, deadline, times):
    import signal
    from threading import Timer

    created = perf_counter_ns()
    times["startup"] = created
    remaining = deadline - created
    if remaining <= 0:
        worker.kill()
        return b"", "time_limit"
    # Windows communicate(timeout=...) can block in a synchronous stdin
    # write. The watchdog covers the write, parsing and shutdown together.
    try:
        watchdog = Timer(remaining / NS, worker.kill)
        watchdog.start()
        try:
            output, _ = worker.communicate(input=raw)
        finally:
            watchdog.cancel()
            watchdog.join()
    except BaseException:
        worker.kill()
        raise
    if perf_counter_ns() >= deadline:
        return output, "time_limit"
    if worker.returncode:
        if hasattr(signal, "SIGXCPU") and worker.returncode == -signal.SIGXCPU:
            return output, "cpu_limit"
        return output, "reader_interrupted"
    return output, None


def _durations(times, finished, deadline):
    # Only report completed intervals. In particular, time between a last
    # import marker and a watchdog kill is not evidence of import duration.
    stages = ["admission", "spawn", "startup", *[s for s in _STAGES if s != "pages"], "exit"]
    seen = [s for s in stages if s in times]
    wall, cpu = [], []
    if "init_cpu" in times:
        cpu.append(f"startup_cpu_ms={times['init_cpu'] / 1e6:.3f}")
    for first, last in zip(seen, seen[1:]):
        # A refusal can jump straight to serialization. Do not attribute
        # an unfinished import or page walk to a later marker. Older worker
        # transcripts had no CPU clocks or separate reader phase.
        if ("init" in times and stages.index(last) != stages.index(first) + 1
                and (first, last) != ("admit", "import")):
            continue
        duration = times[last] - times[first]
        if duration >= 0:
            wall.append(f"{first}_ms={duration / 1e6:.3f}")
        if first + "_cpu" in times and last + "_cpu" in times:
            elapsed = times[last + "_cpu"] - times[first + "_cpu"]
            cpu.append(f"{first}_cpu_ms={elapsed / 1e6:.3f}")
    if "reap" in times:
        if "exit" in times:
            wall.append(f"exit_ms={(times['reap'] - times['exit']) / 1e6:.3f}")
        wall.append(f"reap_ms={max(0, finished - times['reap']) / 1e6:.3f}")
        wall.append(f"cleanup_overrun_ms={max(0, times['reap'] - deadline) / 1e6:.3f}")
    wall.append(f"overrun_ms={max(0, finished - deadline) / 1e6:.3f}")
    return seen[-1], " ".join(wall + cpu)


def extract(raw, timeout):
    """A worker refusing its limits leaves every other selected document usable."""
    import logging

    started = perf_counter_ns()
    times = {"admission": started}
    budget = min(SECONDS + 1, timeout)
    deadline = started + int(max(0, budget) * NS)
    output, termination = b"", None
    if not 0 < timeout:
        termination = "time_limit"
    elif len(raw) > MAX_BYTES:
        termination = "input_limit"
    else:
        try:
            output, termination = _run(raw, deadline, times)
        except MemoryError:
            termination = "memory_limit"
        except (OSError, ValueError, TypeError, RuntimeError):
            termination = "time_limit" if perf_counter_ns() >= deadline else "extractor_unavailable"
    if len(output) > 6 * MAX_BYTES + 4096:
        termination = "output_limit"
    try:
        status, pages, count = _decode(output, termination, times)
    except MemoryError:
        status, pages, count = "memory_limit", [], None
    finished = perf_counter_ns()
    if finished >= deadline and status == "ready":
        status, pages, termination = "time_limit", [], "time_limit"
    stage, durations = _durations(times, finished, deadline)
    logging.getLogger(__name__).info(
        "pdf pages=%s budget_s=%.3f elapsed_s=%.3f termination=%s status=%s stage=%s %s",
        count, max(0, budget), (finished - started) / NS, termination or "completed", status, stage, durations)
    return status, pages


if __name__ == "__main__":
    _mark("init", *_entered)
    deadline = int(sys.argv[-1])
    try:
        result = _parse(_report_count, deadline)
        if not _start("serialize", deadline):
            result = ("time_limit", [])
        payload = json.dumps(result, ensure_ascii=False).encode()
    except MemoryError:
        payload = b'["memory_limit",[]]'
    _mark("flush")
    sys.stdout.buffer.write(payload)
    sys.stdout.buffer.flush()
    sys.stdout.buffer.write(f"\nexit={perf_counter_ns()}".encode("ascii"))
