"""Run one locally pinned training document. Approval and publication belong to the caller."""
from collections.abc import Callable
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from uuid import UUID, uuid4

from services.api.errors import Problem
from .example_worker import EVENTS, PAGE, SHA256, URL, VERSION

IMAGE = "sha256:e7842d0531b98c203d9a77a30a5e95584b6b36f3ec6b5a2a649f9b9b31bbc044"
PROFILE = Path(__file__).with_name("example_seccomp.json")
WORKER = Path(__file__).with_name("example_worker.py")
PROFILE_HASH = "183b77bbb5a57891441805fd6c75e1768844bb674cf28fb55e90f1c75f3d1631"
WORKER_HASH = "896d2d7b61ad67c9c39e65f0062e5b7c0605788aa467c747843180b1113fc5f1"
LABEL = "org.omniforge.review.example"
LIMIT_SECONDS = 15
_guard = threading.Lock()
_probe = (0.0, False)
_unsettled = False
_personal_hold = threading.Event()


def hold_for_personal_release():
    """One-way release policy, installed before the local API starts."""
    _personal_hold.set()


def held():
    return _personal_hold.is_set()


def require_enabled():
    if held():
        raise Problem(503, "example_unavailable", "unsupported",
                      "The optional training browser is disabled for this release.")


def _unavailable():
    return Problem(503, "example_unavailable", "unsupported",
                   "The isolated training browser is unavailable.")


def _blocked():
    return Problem(503, "example_unsettled", "storage",
                   "Browser cleanup is unconfirmed. New observations are blocked.")


class _Docker:
    """Use only a local daemon and empty CLI configuration, with no proxy/registry context."""

    def __init__(self):
        if os.name == "nt":
            command = Path(os.environ["ProgramFiles"]) / "Docker/Docker/resources/bin/docker.exe"
            host = "npipe:////./pipe/docker_engine"
        else:
            command = Path("/usr/bin/docker")
            host = "unix:///var/run/docker.sock"
        # The CLI reads an absent configuration as empty. Nothing is written,
        # even if the parent disappears before the worker can finish.
        empty_config = Path(tempfile.gettempdir()) / f"review-config-{uuid4().hex}"
        self.argv = [str(command), "--config", str(empty_config), "--host", host]
        self.options = {
            "env": {k: os.environ[k] for k in ("SystemRoot", "TEMP", "TMP") if k in os.environ},
            "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
            "stderr": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
        }

    def query(self, *args, timeout=2):
        return subprocess.run([*self.argv, *args], **self.options, stdin=subprocess.DEVNULL,
                              check=True, timeout=timeout).stdout.decode("ascii").strip()

    def owned(self, name=None):
        filters = ["--filter", f"label={LABEL}"]
        if name:
            filters += ["--filter", f"name=^/{name}$", "--filter", f"label={LABEL}={name}"]
        return self.query("ps", "--all", "--quiet", "--no-trunc", *filters, timeout=1)

    def start(self, name):
        worker = _pins()
        return subprocess.Popen([
            *self.argv, "run", "--name", name, "--label", f"{LABEL}={name}",
            "--rm", "-i", "--pull", "never", "--network", "none", "--user", "65534:65534",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--security-opt", f"seccomp={PROFILE}", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
            "--pids-limit", "128", "--memory", "512m", "--memory-swap", "512m", "--cpus", "2",
            "--env", "HOME=/tmp", "--workdir", "/tmp", "--no-healthcheck", "--log-driver", "none",
            "--entrypoint", "/opt/app-venv/bin/python3", IMAGE, "-I", "-B", "-c",
            worker,
        ], stdin=subprocess.PIPE, **self.options)


def _pins():
    if hashlib.sha256(PROFILE.read_text(encoding="ascii").encode()).hexdigest() != PROFILE_HASH:
        raise _unavailable()
    worker = WORKER.read_text(encoding="utf-8")
    if hashlib.sha256(worker.encode()).hexdigest() != WORKER_HASH:
        raise _unavailable()
    return worker


def available() -> bool:
    global _probe
    if held() or _unsettled:
        return False
    if time.monotonic() < _probe[0]:
        return _probe[1]
    if not _guard.acquire(blocking=False):
        return False
    try:
        try:
            _pins()
            result = _Docker().query("image", "inspect", IMAGE, "--format",
                                     "{{.Id}} {{.Os}} {{.Architecture}}")
            ready = result == IMAGE + " linux amd64"
        except Exception:
            ready = False
        _probe = time.monotonic() + 30, ready
        return ready
    finally:
        _guard.release()


def _check(canceled, started):
    if canceled():
        raise Problem(409, "example_canceled", "conflict", "Training observation canceled.")
    if time.monotonic() - started >= LIMIT_SECONDS:
        raise Problem(503, "example_timeout", "unsupported", "The training browser timed out.")


def _settle(docker, name, proc):
    # Closing the lifetime pipe ends PID 1 even if the host dies. Independently
    # check daemon state after reaping the CLI. Never delete by a shared label.
    try:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            identity = docker.owned(name)
            if not re.fullmatch("[0-9a-f]{64}", identity):
                raise _blocked()
            docker.query("rm", "--force", identity, timeout=1)
            proc.wait(timeout=1)
        if docker.owned(name):
            raise _blocked()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=1)
        proc.stdout.close()


def _execute(docker, name, canceled, started):
    global _unsettled
    if docker.owned():
        raise _blocked()
    _check(canceled, started)
    proc = docker.start(name)
    try:
        proc.stdin.write(b"1")
        proc.stdin.flush()
        while proc.poll() is None:
            _check(canceled, started)
            try:
                proc.wait(timeout=0.15)
            except subprocess.TimeoutExpired:
                pass
        if proc.returncode:
            raise _unavailable()
        return proc.stdout.read(1025)
    finally:
        try:
            _settle(docker, name, proc)
        except Exception:
            _unsettled = True
            raise _blocked() from None


def _receipt(raw, started_at, elapsed):
    if len(raw) > 1024:
        raise _unavailable()
    observed = json.loads(raw)
    if (not isinstance(observed, dict) or
            set(observed) != {"version", "sha256", "events", "browser_time_us"} or
            observed["version"] != VERSION or observed["sha256"] != SHA256 or
            observed["events"] != list(EVENTS) or
            type(observed["browser_time_us"]) is not int or
            not 0 < observed["browser_time_us"] < 2**53):
        raise _unavailable()
    return {**observed, "started_at": started_at, "duration_ms": elapsed, "clean": True}


def run(operation_id: UUID, canceled: Callable[[], bool]) -> dict:
    """One approved observation, or a safe refusal. No URL, command or case bytes accepted."""
    require_enabled()
    if type(operation_id) is not UUID or not callable(canceled):
        raise _unavailable()
    if not _guard.acquire(blocking=False):
        raise _unavailable()
    try:
        if _unsettled:
            raise _blocked()
        started = time.monotonic()
        started_at = datetime.now(timezone.utc).isoformat()
        _check(canceled, started)
        name = f"review-example-{operation_id.hex}-{uuid4().hex}"
        raw = _execute(_Docker(), name, canceled, started)
        _check(canceled, started)
        return _receipt(raw, started_at, int(1000 * (time.monotonic() - started)))
    except Problem:
        raise
    except Exception:
        raise _unavailable() from None
    finally:
        _guard.release()


def confirm_idle():
    """Only an independent Docker query can settle an abandoned run after restart."""
    if not _guard.acquire(blocking=False):
        return False
    try:
        return not _Docker().owned()
    except Exception:
        return False
    finally:
        _guard.release()
