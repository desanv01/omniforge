"""Copy-only later controller; explicit external execution custody is mandatory.

No CLI/default paths and no subprocess fallback. Main must release and provide a
trusted executor that bounds output/time and observes every compiler descendant.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from typing import Protocol

from tests.integration.migration import paired_detection_fixture as fixture


class ControllerError(ValueError):
    def __init__(self):
        super().__init__("Paired offline controller refused; retain the owned disposable packet.")


@dataclass(frozen=True, slots=True)
class ExecutionReceipt:
    stdout: bytes
    stderr: bytes
    exit_code: int
    descendants_settled: bool
    boundary: str  # enforced_job, never leader_only or process_group_only


class ExecutionOwner(Protocol):
    def run(self, *, argv: tuple[str, ...], cwd: Path, environment: dict[str, str],
            stdin: bytes, timeout_seconds: int, output_limit: int) -> ExecutionReceipt: ...


def require(value):
    if not value:
        raise ControllerError()


def _file(path, expected=None, limit=1024 * 1024):
    require(type(path) in (type(Path()),) and path.is_absolute())
    require(not any(item.is_symlink() for item in (path, *path.parents)))
    require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size <= limit)
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    require(len(raw) <= limit)
    if expected is not None:
        require(hashlib.sha256(raw).hexdigest() == expected)
    return raw


def _run(owner, argv, destination, environment, data=b""):
    receipt = owner.run(argv=tuple(argv), cwd=destination, environment=dict(environment),
                        stdin=data, timeout_seconds=60, output_limit=fixture.MAX_RESULT)
    require(type(receipt) is ExecutionReceipt and type(receipt.stdout) is bytes and type(receipt.stderr) is bytes
            and len(receipt.stdout) + len(receipt.stderr) <= fixture.MAX_RESULT
            and type(receipt.exit_code) is int and receipt.exit_code == 0
            and receipt.descendants_settled is True and receipt.boundary == "enforced_job")
    return receipt.stdout


def prepare_and_run(*, legacy_source: Path, legacy_license: Path, rebuild_root: Path, destination: Path,
                    go_executable: Path, execution_owner: ExecutionOwner):
    """Only an explicit later release may invoke this I/O/controller operation.

    Caller owns the exact absent destination under a private scratch parent and
    isolated execution boundary. Refusal retains packet; no recursive cleanup.
    ExecutionOwner must retain unresolved handles even if run raises/interrupts.
    """
    failed = False
    try:
        require(execution_owner is not None and callable(getattr(execution_owner, "run", None)))
        for path in (rebuild_root, destination, go_executable):
            require(type(path) is type(Path()) and path.is_absolute())
        require(rebuild_root.resolve(strict=True) == rebuild_root and rebuild_root.is_dir())
        parent = destination.parent
        require(parent.resolve(strict=True) == parent and parent.is_dir()
                and not any(item.is_symlink() for item in (parent, *parent.parents))
                and not destination.exists() and not destination.is_symlink())
        require(os.name == "posix" and parent.stat().st_uid == os.geteuid() and not parent.stat().st_mode & 0o077)
        require(destination != rebuild_root and rebuild_root not in destination.parents
                and destination not in rebuild_root.parents and legacy_source not in destination.parents
                and destination not in legacy_source.parents)
        require(go_executable.resolve(strict=True) == go_executable and go_executable.is_file()
                and not any(item.is_symlink() for item in (go_executable, *go_executable.parents)))
        original = _file(legacy_source, fixture.LEGACY_SHA256)
        license_bytes = _file(legacy_license, "e0eedba615d5cd1b986afb6c5b3a4b1ae33713e7e9dc74d19daec5e3221f9d2e")
        _file(rebuild_root / "packages/contracts/detection/metrics.py", fixture.METRICS_SHA256)
        _file(rebuild_root / "packages/contracts/detection/comparison.py", fixture.COMPARISON_SHA256)
        # Ensure the imported contracts are those whose bytes were pinned.
        require(Path(fixture.metrics.__file__).resolve() == rebuild_root / "packages/contracts/detection/metrics.py"
                and Path(fixture.comparison.__file__).resolve() == rebuild_root / "packages/contracts/detection/comparison.py")
        harness = _file(rebuild_root / fixture.HARNESS_TEMPLATE, fixture.HARNESS_SHA256)
        request = fixture.request_bytes()
        require(len(request) <= fixture.MAX_REQUEST)
        destination.mkdir(mode=0o700, exist_ok=False)
        (destination / "legacy").mkdir(mode=0o700)
        (destination / fixture.SCRATCH_HARNESS).write_bytes(harness)
        (destination / "legacy/evaluate.go").write_bytes(original)
        (destination / "LICENSE-legacy").write_bytes(license_bytes)
        (destination / "go.mod").write_text("module pairedsmoke\n\ngo 1.27.4\n", encoding="ascii")
        # Explicit source copying/provenance; this packet is private and retained.
        (destination / "source-manifest.json").write_bytes(fixture.wire({
            "legacy_sha256": fixture.LEGACY_SHA256, "metrics_sha256": fixture.METRICS_SHA256,
            "comparison_sha256": fixture.COMPARISON_SHA256,
            "harness_sha256": hashlib.sha256(harness).hexdigest(),
            "fixture_sha256": hashlib.sha256(request).hexdigest(), "scope": "private_synthetic_copy_only"}))
        (destination / "cache").mkdir(mode=0o700)
        (destination / "tmp").mkdir(mode=0o700)
        environment = {"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOWORK": "off",
                       "GOENV": "off", "CGO_ENABLED": "0",
                       "GOCACHE": str(destination / "cache"), "GOTMPDIR": str(destination / "tmp"),
                       "GOPATH": str(destination / "modules"), "PATH": str(go_executable.parent)}
        version = _run(execution_owner, (str(go_executable), "version"), destination, environment)
        require(version.strip() in (b"go version go1.27.4 linux/amd64", b"go version go1.27.4 linux/arm64"))
        executable = destination / "paired-smoke"
        _run(execution_owner, (str(go_executable), "build", "-trimpath", "-o", str(executable), "."), destination, environment)
        raw = _run(execution_owner, (str(executable),), destination, environment, request)
        report = fixture.reconcile(raw)
        # Reverify read-only originals and copied legacy source after execution.
        require(_file(legacy_source, fixture.LEGACY_SHA256) == original
                and _file(destination / "legacy/evaluate.go", fixture.LEGACY_SHA256) == original)
        _file(rebuild_root / "packages/contracts/detection/metrics.py", fixture.METRICS_SHA256)
        _file(rebuild_root / "packages/contracts/detection/comparison.py", fixture.COMPARISON_SHA256)
        require(_file(legacy_license, "e0eedba615d5cd1b986afb6c5b3a4b1ae33713e7e9dc74d19daec5e3221f9d2e") == license_bytes)
        report["toolchain"] = version.strip().decode("ascii")
        report["execution_settlement"] = "trusted_enforced_job_receipts"
        return report
    except Exception:
        failed = True
    if failed:
        raise ControllerError()


# Deliberately no __main__, executable default or local subprocess fallback.
