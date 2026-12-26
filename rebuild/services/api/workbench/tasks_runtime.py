"""One shipped input. No user-selected bytes, image, arguments or peer address."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import subprocess
import time
from uuid import UUID

from packages.contracts.capabilities.manifest import CapabilityManifest, FixtureLimits, IntegrityParameters
from services.api.review import example
from services.worker.integrity_fixture import evaluate_integrity

INPUT = b"OmniForge Workbench integrity exercise v1\n"
SHA = sha256(INPUT).hexdigest()
MANIFEST = CapabilityManifest(IntegrityParameters(SHA, len(INPUT)),
                              FixtureLimits(len(INPUT), 1024, 1000, 1000, 16 << 20))
PROFILES = {"local": "local_fixed", "lab": "isolated_lab", "simulated": "simulated_peer"}
IMAGE = "sha256:e7842d0531b98c203d9a77a30a5e95584b6b36f3ec6b5a2a649f9b9b31bbc044"
LABEL = "org.omniforge.workbench.integrity"
SECONDS = 60


def receipt(identity, profile):
    return dict(task_id=str(identity), profile=profile, capability=MANIFEST.tool_id,
                version=MANIFEST.tool_revision, proof=PROFILES[profile],
                manifest_sha256=MANIFEST.manifest_sha256, bytes=len(INPUT), sha256=SHA,
                verdict="match", settled=True)


@dataclass(frozen=True)
class Delivery:
    lease: UUID
    manifest: str
    output: bytes


class ScriptedPeer:
    """In-memory registration and idempotent delivery. No production worker authority."""

    def __init__(self):
        self.lease = self.delivery = None

    def register(self, lease, manifest):
        if (type(lease) is not UUID or not lease.int or manifest != MANIFEST.manifest_sha256
                or self.lease not in (None, lease)):
            raise ValueError("Invalid exercise registration")
        self.lease = lease

    def deliver(self, lease):
        if not self.lease or lease != self.lease:
            raise ValueError("Invalid exercise lease")
        if self.delivery is None:
            self.delivery = Delivery(lease, MANIFEST.manifest_sha256, evaluate_integrity(MANIFEST, INPUT))
        return self.delivery

    def close(self):
        self.lease = self.delivery = None


def _name(lease):
    if type(lease) is not UUID or not lease.int:
        raise ValueError("Invalid exercise lease")
    return "workbench-integrity-" + lease.hex


def _owned(docker, name):
    return docker.query("ps", "--all", "--quiet", "--no-trunc", "--filter", f"name=^/{name}$",
                        "--filter", f"label={LABEL}={name}")


def _identity(docker, name, identity):
    if not re.fullmatch("[0-9a-f]{64}", identity) or _owned(docker, name) != identity:
        return False
    return docker.query("container", "inspect", "--format",
                        "{{.Name}} {{.Image}} {{len .Mounts}}", identity) == f"/{name} {IMAGE} 0"


def _settle(docker, name):
    # Never remove by a shared name, broad label or a caller-supplied ID.
    identity = _owned(docker, name)
    if identity:
        if not _identity(docker, name, identity):
            return False
        docker.query("rm", "--force", identity)
    return not _owned(docker, name)


def reconcile(profile, lease):
    try:
        name = _name(lease)
        if profile == "lab":
            return _settle(example._Docker(), name)
        return profile in ("local", "simulated")
    except Exception:
        return False


def _ready(docker):
    if (sha256(example.PROFILE.read_text(encoding="ascii").encode()).hexdigest() != example.PROFILE_HASH
            or docker.query("image", "inspect", IMAGE, "--format",
                            "{{.Id}} {{.Os}} {{.Architecture}} {{if index .Config \"Volumes\"}}1{{else}}0{{end}}")
            != IMAGE + " linux amd64 0"):
        raise ValueError("Unavailable training runtime")
    if docker.query("ps", "--all", "--quiet", "--filter", f"label={LABEL}"):
        raise ValueError("Unsettled training runtime")


def _create(docker, name):
    # The image includes coreutils. Override its entrypoint and CMD. Do not
    # mount a host directory or start a shell, browser, database or daemon.
    identity = docker.query(
        "create", "--name", name, "--label", f"{LABEL}={name}", "--pull", "never",
        "--interactive", "--network", "none", "--ipc", "none", "--user", "65534:65534",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={example.PROFILE}", "--read-only", "--workdir", "/",
        "--memory", "16m", "--memory-swap", "16m", "--cpus", "1", "--pids-limit", "8",
        "--ulimit", "cpu=1:1", "--no-healthcheck", "--log-driver", "none",
        "--entrypoint", "/usr/bin/sha256sum", IMAGE, "-", timeout=8)
    if not _identity(docker, name, identity):
        raise ValueError("Unverified training runtime")
    return identity


def _digest(docker, identity, stopped):
    proc = subprocess.Popen([*docker.argv, "start", "--attach", "--interactive", identity],
                            stdin=subprocess.PIPE, **docker.options)
    try:
        proc.stdin.write(INPUT)
        proc.stdin.close()
        while proc.poll() is None:
            if reason := stopped():
                return reason
            try:
                proc.wait(timeout=0.15)
            except subprocess.TimeoutExpired:
                pass
        raw = proc.stdout.read(MANIFEST.limits.output_bytes + 1)
        return "completed" if proc.returncode == 0 and raw == SHA.encode() + b"  -\n" else "failed"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
        proc.stdout.close()
        proc.stdin.close()


def _lab(lease, stopped):
    name = _name(lease)
    try:
        docker = example._Docker()
        _ready(docker)
    except Exception:
        return "failed"
    try:
        identity = _create(docker, name)
    except Exception:
        # An interrupted create may still complete at the daemon. Never start
        # or remove an unconfirmed ID. Reconcile the exact lease after expiry.
        return "cleanup_pending"
    try:
        outcome = stopped() or _digest(docker, identity, stopped)
    except Exception:
        outcome = "failed"
    try:
        return outcome if _settle(docker, name) else "cleanup_pending"
    except Exception:
        return "cleanup_pending"


def _exercise(profile, lease, peer):
    expected = Delivery(lease, MANIFEST.manifest_sha256, evaluate_integrity(MANIFEST, INPUT))
    if json.loads(expected.output)["integrity_verdict"] != "match":
        return "failed"
    if profile == "local":
        return "completed"
    peer = peer if peer is not None else ScriptedPeer()
    try:
        peer.register(lease, MANIFEST.manifest_sha256)
        response = peer.deliver(lease)
        if type(response) is not Delivery or response != expected or type(response.output) is not bytes:
            return "failed"
        return "completed"
    finally:
        peer.close()


def run(profile, lease, canceled, *, peer=None, clock=time.monotonic):
    """The caller durably owns a single lease before dispatch and verifies it again on import."""
    _name(lease)
    if profile not in PROFILES or not callable(canceled) or peer is not None and profile != "simulated":
        raise ValueError("Unknown exercise")
    start = clock()

    def stopped():
        if canceled():
            return "canceled"
        elapsed = clock() - start
        if not 0 <= elapsed < SECONDS:
            return "expired"

    try:
        if reason := stopped():
            return reason
        if profile == "lab":
            outcome = _lab(lease, stopped)
        else:
            outcome = _exercise(profile, lease, peer)
        return outcome if outcome == "cleanup_pending" else stopped() or outcome
    except TimeoutError:
        return "expired"
    except Exception:
        return "interrupted"
