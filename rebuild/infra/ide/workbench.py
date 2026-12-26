"""Lifetime owner for a single disconnected OpenVSCode training guest."""
import atexit
import json
import re
import secrets
import socket
import socketserver
import subprocess
import threading
import time
from uuid import UUID, uuid4

from packages.contracts.ide.lease import MAX_LIFETIME_SECONDS
from services.api.review.example import _Docker
from . import workbench_guest as guest

ENGINE = "OpenVSCode Server 1.105.1"
IMAGE = "gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e"
LABEL = "org.omniforge.workbench.ide"
NODE = "/home/.openvscode-server/node"
SECONDS = MAX_LIFETIME_SECONDS
_LIVE = {}
_LOCK = threading.RLock()
_ID = re.compile("[0-9a-f]{64}")


def trusted(origin):
    return (type(origin) is str and re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", origin) is not None
            and 1024 <= int(origin.rsplit(":", 1)[1]) <= 65535)


def _name(identity):
    if type(identity) is not UUID or not identity.int:
        raise ValueError("Invalid lease")
    return "workbench-ide-" + identity.hex


def _image(docker):
    result = docker.query("image", "inspect", IMAGE, "--format", "{{.Id}} {{.Os}} {{.Architecture}}")
    if not re.fullmatch("sha256:[a-f0-9]{64} linux amd64", result):
        raise ValueError("Unsupported editor engine")
    return result.split()[0]


def _find(docker, name):
    token = docker.query("ps", "--all", "--quiet", "--no-trunc", "--filter", f"name=^/{name}$")
    if not token:
        return None
    if not _ID.fullmatch(token):
        raise ValueError("Ambiguous lease")
    metadata = docker.query("container", "inspect", "--format",
                            '{{.Name}} {{.Config.Image}} {{.Image}} {{index .Config.Labels "' + LABEL + '"}} '
                            '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}} '
                            '{{len .Mounts}} {{len .HostConfig.PortBindings}}', token)
    if metadata != f"/{name} {IMAGE} {_image(docker)} {name} none true 1000:1000 0 0":
        raise ValueError("Unrecognized guest")
    return token


class NotSubmitted(ValueError):
    """Preflight failed before submitting any resource creation."""


class CreationPending(ValueError):
    """The daemon may finish a submitted creation after the CLI returns."""


def _create(docker, name, submitted=lambda: None):
    _image(docker)
    if docker.query("ps", "--all", "--quiet", "--filter", f"label={LABEL}"):
        raise ValueError("Another guest requires cleanup")
    submitted()
    token = docker.query(
        "create", "--interactive", "--name", name, "--label", f"{LABEL}={name}",
        "--pull", "never", "--network", "none", "--ipc", "none", "--user", "1000:1000",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=96m,mode=1777",
        "--pids-limit", "96", "--memory", "768m", "--memory-swap", "768m", "--cpus", "1",
        "--env", "HOME=/tmp/state", "--workdir", "/home/.openvscode-server",
        "--no-healthcheck", "--log-driver", "none", "--entrypoint", NODE,
        IMAGE, "-e", guest.PROGRAM, timeout=8)
    if not _ID.fullmatch(token) or _find(docker, name) != token:
        raise ValueError("Guest did not match")
    return token


def _kill(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=2)


def _opening(sock, host):
    """Reject unrelated local connections before creating a guest pipe."""
    part = bytearray()
    while b"\r\n\r\n" not in part:
        chunk = sock.recv(4096)
        if not chunk or len(part) + len(chunk) > 16384:
            return None
        part.extend(chunk)
    first, *fields = bytes(part).split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    if first != b"POST /start HTTP/1.1" and not re.fullmatch(rb"GET /[!-~]{0,1024} HTTP/1\.1", first):
        return None
    hosts = [v.strip() for k, _, v in (f.partition(b":") for f in fields) if k.lower() == b"host"]
    return bytes(part) if hosts == [host.encode("ascii")] else None


class _Handler(socketserver.BaseRequestHandler):
    """A byte pipe to one hard-coded guest listener. No client selects a destination."""

    def handle(self):
        host, sock = self.server.host, self.request
        sock.settimeout(3)
        if not host.valid() or not host.slots.acquire(blocking=False):
            return
        proc = None
        try:
            opening = _opening(sock, host.address)
            if not opening:
                return
            sock.settimeout(30)
            with host.guard:
                if not host.valid() or host.connections >= 256:
                    return
                host.connections += 1
                proc = subprocess.Popen([*host.docker.argv, "exec", "-i", host.token, NODE, "-e", guest.PIPE],
                                        stdin=subprocess.PIPE, **host.docker.options)
                host.pipes[proc] = sock

            def upload():
                try:
                    proc.stdin.write(opening)
                    proc.stdin.flush()
                    sent = 0
                    while host.valid() and (chunk := sock.recv(65536)):
                        sent += len(chunk)
                        if sent > 8 << 20:
                            break
                        proc.stdin.write(chunk)
                        proc.stdin.flush()
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except (OSError, ValueError):
                        pass

            threading.Thread(target=upload, daemon=True).start()
            received = 0
            while host.valid() and (chunk := proc.stdout.read1(65536)):
                received += len(chunk)
                if received > 96 << 20:
                    break
                sock.sendall(chunk)
        except (OSError, ValueError):
            pass
        finally:
            host.slots.release()
            if proc:
                _kill(proc)
                with host.guard:
                    host.pipes.pop(proc, None)


class _Relay(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 12

    def handle_error(self, request, client_address):
        # No request bytes, URLs, headers or exceptions in access logs.
        pass


class _Host:
    def __init__(self, docker, deadline):
        self.docker, self.deadline = docker, deadline
        self.slots, self.guard = threading.BoundedSemaphore(12), threading.RLock()
        self.stopped, self.pipes, self.connections = threading.Event(), {}, 0
        self.proc = self.token = self.relay = self.thread = None
        self.submitted = False

    def valid(self):
        return not self.stopped.is_set() and time.monotonic() < self.deadline and self.proc.poll() is None

    def freeze(self):
        self.stopped.set()
        if self.thread and self.thread.is_alive():
            self.relay.shutdown()
        if self.relay:
            self.relay.server_close()
        with self.guard:
            for proc, sock in list(self.pipes.items()):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                _kill(proc)

    def begin(self, name, origin, allowed, interrupted):
        def submitted():
            self.submitted = True
        self.token = _create(self.docker, name, submitted)
        self.submitted = True
        self.relay = _Relay(("127.0.0.1", 0), _Handler)
        self.relay.host = self
        address = "ide-" + uuid4().hex + ".localhost:" + str(self.relay.server_address[1])
        self.address = address
        ticket = secrets.token_hex(32)
        self.proc = subprocess.Popen([*self.docker.argv, "start", "--attach", "--interactive", self.token],
                                     stdin=subprocess.PIPE, **self.docker.options)
        config = dict(origin=origin, host=address, ticket=ticket, seconds=int(self.deadline - time.monotonic()))
        self.proc.stdin.write(json.dumps(config).encode() + b"\n")
        self.proc.stdin.flush()
        ready = threading.Event()

        def listen():
            if self.proc.stdout.readline(32) == b"ready\n":
                ready.set()

        threading.Thread(target=listen, daemon=True).start()
        for _ in range(100):
            if not self.valid():
                raise ValueError("Guest ended")
            if ready.wait(.1):
                break
        if (not ready.is_set() or not self.valid()
                or self.docker.query("exec", self.token, NODE, "-e", guest.READ, timeout=3) != guest.TRAINING.hex()
                or not allowed()):
            raise ValueError("Unavailable lease")
        self.thread = threading.Thread(target=self.relay.serve_forever, args=(.1,), daemon=True)
        self.thread.start()

        def guard():
            while not self.stopped.wait(1):
                if not self.valid() or not allowed():
                    try:
                        self.freeze()
                    finally:
                        interrupted()
                    return

        threading.Thread(target=guard, daemon=True).start()
        return dict(url="http://" + address + "/start", ticket=ticket)


def start(identity, origin, seconds, allowed, interrupted):
    if not trusted(origin) or not 0 < seconds <= SECONDS:
        raise ValueError("Unsupported lease")
    with _LOCK:
        if _LIVE:
            raise ValueError("Active desktop lease")
        try:
            host = _Host(_Docker(), time.monotonic() + seconds)
        except Exception:
            raise NotSubmitted("Local engine unavailable") from None
        _LIVE[identity] = host
        try:
            return host.begin(_name(identity), origin, allowed, interrupted)
        except Exception:
            if not host.submitted:
                _LIVE.pop(identity, None)
                raise NotSubmitted("Editor preflight failed") from None
            stop(identity)
            if not host.token:
                raise CreationPending("Editor creation unconfirmed") from None
            raise


def read(identity, *, freeze=False):
    with _LOCK:
        host = _LIVE[identity]
        if not host.valid() or _find(host.docker, _name(identity)) != host.token:
            raise ValueError("Missing lease")
        if freeze:
            host.freeze()
        # Only the trusted reader emits stdout and only for a regular bounded file.
        result = host.docker.query("exec", host.token, NODE, "-e", guest.READ, timeout=3)
        if not re.fullmatch("[0-9a-f]{2,384}", result) or time.monotonic() >= host.deadline:
            raise ValueError("Unverified guest result")
        return bytes.fromhex(result)


def stop(identity):
    """After a crash, require the exact daemon identity or confirmed absence."""
    try:
        with _LOCK:
            name = _name(identity)
            host = _LIVE.get(identity)
            docker = host.docker if host else _Docker()
            if host:
                host.freeze()
                if host.proc:
                    try:
                        host.proc.stdin.close()
                        host.proc.wait(timeout=1)
                    except (OSError, subprocess.TimeoutExpired):
                        _kill(host.proc)
            token = _find(docker, name)
            if token:
                if host and host.token and host.token != token:
                    return False
                docker.query("rm", "--force", token, timeout=4)
            if _find(docker, name):
                return False
            _LIVE.pop(identity, None)
            return True
    except Exception:
        return False


@atexit.register
def shutdown():
    for identity in list(_LIVE):
        stop(identity)
