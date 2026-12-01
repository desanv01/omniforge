"""Single-fixture controller; the trusted synchronous port owns deadline enforcement."""
from dataclasses import dataclass
import json
import math
import re
import time

from services.worker.integrity_fixture import _admit, evaluate_integrity, IntegrityFixtureError


ALLOCATION_SECONDS = 1.0
EXECUTION_SECONDS = 1.0
CLEANUP_SECONDS = 1.0
ENTRY = ("python", "-E", "-s", "-S", "-B", "-m", "services.worker.integrity_entry")


@dataclass(frozen=True, slots=True)
class IsolationPolicy:
    memory_bytes: int
    network: str = "none"
    binds: tuple = ()
    user: str = "65532:65532"
    read_only_root: bool = True
    dropped_capabilities: tuple = ("ALL",)
    no_new_privileges: bool = True
    pids_limit: int = 16
    cpu_quota_us: int = 100000
    cpu_period_us: int = 100000
    environment: tuple = ()


@dataclass(frozen=True, slots=True)
class IntegrityInvocation:
    image_id: str
    policy: IsolationPolicy
    entry: tuple = ENTRY
    working_directory: str = "/fixture"
    stdout_limit: int = 4096
    stderr_limit: int = 256


@dataclass(frozen=True, slots=True)
class RuntimeObservation:
    runtime_id: str
    image_id: str
    policy: IsolationPolicy
    entry: tuple
    working_directory: str
    cpu_total_ns: int
    memory_peak_bytes: int


@dataclass(frozen=True, slots=True)
class PipeResult:
    stdout: bytes
    stderr: bytes
    overflow: bool = False


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    code: str
    receipt: bytes | None
    cleanup_resolved: bool


class _Refused(Exception):
    def __init__(self, code):
        self.code = code


def _policy_equal(actual, expected):
    if type(actual) is not IsolationPolicy:
        return False
    return all(type(getattr(actual, key)) is type(getattr(expected, key))
               and getattr(actual, key) == getattr(expected, key)
               for key in IsolationPolicy.__dataclass_fields__)


def execute_integrity(image_id, manifest, supplied_bytes, port, *, clock=time.monotonic,
                      cancelled=lambda: False):
    """Port contract (every operation must honor its absolute monotonic deadline):

    allocate(invocation, deadline) creates only (never starts) and returns an
    owned 64-hex runtime ID; allocation errors
    must settle internally or raise with no leaked identity. inspect(id, deadline)
    -> RuntimeObservation; attach(id, stdout_limit, stderr_limit, deadline),
    start(id, deadline), send(id, immutable_wire, deadline) must return None;
    send closes stdin. wait(id, deadline) -> exact integer exit code;
    collect(id, stdout_limit, stderr_limit, deadline) -> PipeResult;
    settle(id, deadline) -> exact True only after this identity is stopped/removed.
    Observations must contain available actual cumulative CPU/peak-memory
    measurements for that identity; numeric placeholders are forbidden.

    The port is trusted, synchronous and nonconcurrent. Post-call checks reject
    late returns but cannot preempt a blocking port. No real adapter is supplied.
    """
    identity, receipt, code = None, None, "runtime_error"
    previous = None
    allocation_attempted = False
    cleanup_resolved = True

    def now():
        nonlocal previous
        try:
            value = clock()
        except Exception:
            raise _Refused("clock_refused") from None
        if type(value) not in (int, float) or not math.isfinite(value):
            raise _Refused("clock_refused")
        if previous is not None and value < previous:
            raise _Refused("clock_refused")
        previous = value
        return value

    def check(deadline):
        if now() >= deadline:
            raise _Refused("timeout")
        state = cancelled()
        if type(state) is not bool:
            raise _Refused("cancel_refused")
        if state:
            raise _Refused("cancelled")

    def call(method, *args, deadline):
        check(deadline)
        result = method(*args, deadline)
        check(deadline)
        return result

    def observed(value, invocation, baseline=None):
        if (type(value) is not RuntimeObservation or type(value.runtime_id) is not str
                or value.runtime_id != identity or type(value.image_id) is not str
                or value.image_id != image_id or not _policy_equal(value.policy, invocation.policy)
                or type(value.entry) is not tuple or value.entry != ENTRY
                or type(value.working_directory) is not str or value.working_directory != "/fixture"
                or type(value.cpu_total_ns) is not int or value.cpu_total_ns < 0
                or value.cpu_total_ns > admitted.limits.cpu_time_ms * 1000000
                or type(value.memory_peak_bytes) is not int or value.memory_peak_bytes < 0
                or value.memory_peak_bytes > admitted.limits.memory_bytes):
            raise _Refused("isolation_refused")
        counters = value.cpu_total_ns, value.memory_peak_bytes
        if baseline is not None and any(final < initial for final, initial in zip(counters, baseline)):
            raise _Refused("isolation_refused")
        return counters

    try:
        if type(image_id) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", image_id) is None:
            raise _Refused("invalid_input")
        try:
            admitted = _admit(manifest)
            expected = evaluate_integrity(admitted, supplied_bytes)
            invocation = IntegrityInvocation(image_id, IsolationPolicy(admitted.limits.memory_bytes),
                                             stdout_limit=admitted.limits.output_bytes)
            header = {"schema_version": 1, "manifest": admitted.metadata(), "supplied_bytes": len(supplied_bytes)}
            wire = json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n" + supplied_bytes
        except IntegrityFixtureError:
            raise _Refused("invalid_input") from None
        allocation_deadline = now() + ALLOCATION_SECONDS
        # Capture the owned identity before checking a late allocation return.
        check(allocation_deadline)
        allocation_attempted = True
        identity = port.allocate(invocation, allocation_deadline)
        if type(identity) is not str or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
            identity = None
            raise _Refused("identity_unresolved")
        check(allocation_deadline)
        deadline = now() + min(EXECUTION_SECONDS, admitted.limits.wall_time_ms / 1000)
        baseline = observed(call(port.inspect, identity, deadline=deadline), invocation)
        for method, args in ((port.attach, (identity, invocation.stdout_limit, invocation.stderr_limit)),
                             (port.start, (identity,)), (port.send, (identity, wire))):
            if call(method, *args, deadline=deadline) is not None:
                raise _Refused("runtime_refused")
        exit_code = call(port.wait, identity, deadline=deadline)
        if type(exit_code) is not int or exit_code != 0:
            raise _Refused("exit_refused")
        result = call(port.collect, identity, invocation.stdout_limit, invocation.stderr_limit, deadline=deadline)
        observed(call(port.inspect, identity, deadline=deadline), invocation, baseline)
        if (type(result) is not PipeResult or type(result.stdout) is not bytes
                or type(result.stderr) is not bytes or result.overflow is not False
                or len(result.stdout) > invocation.stdout_limit
                or len(result.stderr) > invocation.stderr_limit
                or result.stderr != b"" or result.stdout != expected):
            raise _Refused("output_refused")
        check(deadline)
        code, receipt = "ok", expected
    except _Refused as error:
        code = error.code
    except KeyboardInterrupt:
        code = "interrupted"
    except Exception:
        code = "runtime_error"
    finally:
        cleanup_resolved = not allocation_attempted
        if identity is not None:
            clock_valid = True
            cleanup_issue = None
            try:
                cleanup_deadline = now() + CLEANUP_SECONDS
            except KeyboardInterrupt:
                clock_valid = False
                cleanup_issue = "interrupted"
                cleanup_deadline = previous + CLEANUP_SECONDS
            except Exception:
                # Same monotonic domain, no deadline widening from an untrusted
                # clock value. This can already be expired; still attempt only
                # the owned identity under the trusted port's bounded contract.
                clock_valid = False
                cleanup_issue = "clock_refused"
                cleanup_deadline = previous + CLEANUP_SECONDS
            settled, timely = False, False
            try:
                settled = port.settle(identity, cleanup_deadline)
                if clock_valid:
                    timely = now() < cleanup_deadline
            except KeyboardInterrupt:
                cleanup_issue = "interrupted"
            except _Refused:
                clock_valid = False
                cleanup_issue = "clock_refused"
            except Exception:
                pass
            cleanup_resolved = clock_valid and settled is True and timely
            if code == "ok" and not cleanup_resolved:
                code, receipt = cleanup_issue or "cleanup_unresolved", None
    return ExecutionOutcome(code, receipt, cleanup_resolved)
