"""Source-only systemd ownership protocol; no D-Bus/WSL/process implementation.

A trusted later adapter must park a gate before target execution, observe actual
effective properties/netns/cgroup, enforce bounded streams and retain all handles.
No receipt can be produced merely from a leader exit or caller boolean.
"""
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Protocol
from uuid import uuid4

from tests.integration.operations.run_paired_detection import ExecutionReceipt
from tests.integration.migration import paired_detection_fixture as fixture

PROPERTIES = (
    ("Type", "exec"), ("ExitType", "cgroup"), ("KillMode", "control-group"),
    ("PrivateNetwork", True), ("RestrictAddressFamilies", ("AF_UNIX",)),
    ("NoNewPrivileges", True), ("ProtectControlGroups", True), ("Delegate", False),
    ("RuntimeMaxUSec", 60000000), ("TimeoutStopUSec", 3000000),
    ("MemoryMax", 536870912), ("TasksMax", 64), ("LimitFSIZE", 67108864),
)


class OwnerError(ValueError):
    def __init__(self):
        super().__init__("Paired systemd boundary unavailable or unsettled; retain exact owned handles.")


def require(value):
    if not value:
        raise OwnerError()


@dataclass(frozen=True, slots=True)
class UnitRequest:
    unit: str
    nonce: str
    uid: int
    cgroup_path: str
    argv: tuple[str, ...]
    cwd: str
    environment: tuple[tuple[str, str], ...]
    stdin: bytes
    properties: tuple
    timeout_seconds: int = 60
    output_limit: int = 131072


@dataclass(frozen=True, slots=True)
class UnitObservation:
    """Trusted adapter observations of manager, gate and recursive cgroup state.

    These are NOT constructor defaults asserting capabilities exist. A later
    adapter must derive every value from the selected actual unit/kernel state.
    """
    unit: str
    nonce: str
    manager_uid: int
    invocation_id: str
    cgroup_path: str
    cgroup_inode: int
    cgroup_version: int
    properties: tuple
    gate_netns_inode: int
    host_netns_inode: int
    gate_phase: str  # parked before target release, or completed after target
    active_state: str
    sub_state: str
    populated: int  # cgroup.events for the exact retained group
    recursive_pids: tuple[int, ...]
    recursive_groups: tuple[tuple[str, int], ...]  # every descendant group's populated value
    exec_code: str
    exec_status: int


@dataclass(frozen=True, slots=True)
class BoundedOutput:
    stdout: bytes
    stderr: bytes
    overflow: bool
    streams_closed: bool


class SystemdPort(Protocol):
    """No default adapter. Every method needs its own finite transport deadline.

    park creates ONLY an owned blocking gate, never runs request.argv yet.
    release enforces byte-bounded stdin and combined output while the target runs.
    settle waits boundedly for target+gate completion, not just leader exit.
    stop kills only the already positively admitted exact invocation's cgroup.
    The port must retain descendants and stream handles if any call raises.
    """
    def park(self, request: UnitRequest) -> None: ...
    def observe(self, request: UnitRequest) -> UnitObservation: ...
    def release(self, request: UnitRequest) -> None: ...
    def settle(self, request: UnitRequest, *, timeout_seconds: int) -> None: ...
    def output(self, request: UnitRequest, *, limit: int) -> BoundedOutput: ...
    def stop(self, request: UnitRequest, *, invocation_id: str, timeout_seconds: int) -> None: ...


@dataclass(slots=True)
class Operation:
    request: UnitRequest
    invocation_id: str | None = None
    cgroup_inode: int | None = None
    identity_admitted: bool = False
    stop_attempted: bool = False
    descendants_settled: bool = False
    streams_settled: bool = False

    @property
    def settled(self):
        return self.descendants_settled and self.streams_settled


def _path(value):
    require(type(value) is type(Path()) and value.is_absolute() and ".." not in value.parts)
    require(str(value) == str(Path(str(value))))
    return str(value)


def _typed_equal(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(expected) is tuple:
        return len(actual) == len(expected) and all(_typed_equal(a, b) for a, b in zip(actual, expected))
    return actual == expected


class SystemdExecutionOwner:
    """Exact three-command controller ABI or separately released true smoke.

    This implementation validates observations; it does not establish installed
    systemd privileges or implement the trusted gate/D-Bus/kernel observation port.
    """
    def __init__(self, *, port: SystemdPort, uid: int, packet: Path, go_executable: Path):
        require(port is not None and all(callable(getattr(port, name, None)) for name in
                ("park", "observe", "release", "settle", "output", "stop")))
        require(type(uid) is int and uid > 0)
        self.packet, self.go = _path(packet), _path(go_executable)
        self.uid, self.port = uid, port
        self.phase = 0
        self.failed = False
        self.operations: list[Operation] = []

    def _request(self, argv, cwd, environment, data, timeout, limit, smoke=False):
        require(not self.failed and type(argv) is tuple and all(type(v) is str for v in argv))
        require(_path(cwd) == self.packet and type(environment) is dict
                and all(type(k) is str and type(v) is str for k, v in environment.items()))
        require(type(data) is bytes and len(data) <= fixture.MAX_REQUEST
                and type(timeout) is int and timeout == 60 and type(limit) is int and limit == fixture.MAX_RESULT)
        if smoke:
            require(not self.operations and argv == ("/usr/bin/true",) and data == b"" and environment == {})
        else:
            require(self.phase < 3)
            expected = ((self.go, "version"),
                        (self.go, "build", "-trimpath", "-o", self.packet + "/paired-smoke", "."),
                        (self.packet + "/paired-smoke",))[self.phase]
            require(argv == expected and data == (fixture.request_bytes() if self.phase == 2 else b""))
            expected_env = {"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOWORK": "off",
                "GOENV": "off", "CGO_ENABLED": "0", "GOCACHE": self.packet + "/cache",
                "GOTMPDIR": self.packet + "/tmp", "GOPATH": self.packet + "/modules",
                "PATH": str(Path(self.go).parent)}
            require(environment == expected_env)
        nonce = uuid4().hex
        unit = "omniforge-j5-" + nonce + ".service"
        path = f"/user.slice/user-{self.uid}.slice/user@{self.uid}.service/app.slice/{unit}"
        return UnitRequest(unit, nonce, self.uid, path, argv, self.packet,
                           tuple(sorted(environment.items())), data, PROPERTIES)

    def _observe(self, operation):
        value = self.port.observe(operation.request)
        request = operation.request
        require(type(value) is UnitObservation and value.unit == request.unit and value.nonce == request.nonce
                and type(value.manager_uid) is int and value.manager_uid == self.uid
                and type(value.invocation_id) is str and re.fullmatch(r"[0-9a-f]{32}", value.invocation_id)
                and value.invocation_id != "0" * 32 and value.cgroup_path == request.cgroup_path
                and type(value.cgroup_inode) is int and value.cgroup_inode > 0
                and type(value.cgroup_version) is int and value.cgroup_version == 2)
        if operation.invocation_id is None:
            operation.invocation_id, operation.cgroup_inode = value.invocation_id, value.cgroup_inode
        require((value.invocation_id, value.cgroup_inode) == (operation.invocation_id, operation.cgroup_inode))
        # Identity alone authorizes cleanup, not target dispatch. Isolation still
        # has to pass independently before release is called.
        operation.identity_admitted = True
        require(_typed_equal(value.properties, PROPERTIES))
        require(type(value.host_netns_inode) is int and type(value.gate_netns_inode) is int
                and value.host_netns_inode > 0 and value.gate_netns_inode > 0
                and value.host_netns_inode != value.gate_netns_inode)
        require(type(value.recursive_pids) is tuple and len(value.recursive_pids) <= 64
                and all(type(pid) is int and pid > 0 for pid in value.recursive_pids))
        require(type(value.recursive_groups) is tuple and len(value.recursive_groups) <= 64)
        for group in value.recursive_groups:
            require(type(group) is tuple and len(group) == 2 and type(group[0]) is str
                    and group[0].startswith(request.cgroup_path + "/") and ".." not in group[0].split("/")
                    and type(group[1]) is int and group[1] in (0, 1))
        require(type(value.populated) is int and value.populated in (0, 1)
                and type(value.exec_status) is int)
        return value

    def _terminal(self, operation):
        value = self._observe(operation)
        require(value.gate_phase == "completed" and value.active_state in ("inactive", "failed", "active")
                and value.sub_state in ("dead", "failed", "exited") and value.populated == 0
                and not value.recursive_pids and not any(populated for _, populated in value.recursive_groups))
        operation.descendants_settled = True
        return value

    def _output(self, operation):
        output = self.port.output(operation.request, limit=operation.request.output_limit)
        require(type(output) is BoundedOutput and type(output.stdout) is bytes and type(output.stderr) is bytes)
        operation.streams_settled = output.streams_closed is True
        require(len(output.stdout) + len(output.stderr) <= operation.request.output_limit
                and output.overflow is False and operation.streams_settled)
        return output

    def _execute(self, request):
        operation = Operation(request)
        self.operations.append(operation)  # Own unknown startup before park can fail.
        failed = False
        try:
            self.port.park(request)
            before = self._observe(operation)
            require(before.gate_phase == "parked" and before.active_state == "active"
                    and before.sub_state == "running" and before.populated == 1 and len(before.recursive_pids) == 1)
            self.port.release(request)
            self.port.settle(request, timeout_seconds=60)
            final = self._terminal(operation)
            output = self._output(operation)
            require(final.exec_code == "exited" and final.exec_status == 0)
            return ExecutionReceipt(output.stdout, output.stderr, 0, True, "enforced_job")
        except BaseException as error:
            self.failed = failed = True
            # Stop only the exact positively admitted invocation, once. Unknown
            # startup/foreign identity remains retained; never guess a unit kill.
            if operation.identity_admitted and not operation.descendants_settled and not operation.stop_attempted:
                operation.stop_attempted = True
                try:
                    self.port.stop(request, invocation_id=operation.invocation_id, timeout_seconds=3)
                    self._terminal(operation)
                    self._output(operation)
                except BaseException:
                    pass
            if not isinstance(error, Exception):
                raise  # Control remains control after owned settlement attempt.
        if failed:
            raise OwnerError()

    def run(self, *, argv, cwd, environment, stdin, timeout_seconds, output_limit):
        request = self._request(argv, cwd, environment, stdin, timeout_seconds, output_limit)
        receipt = self._execute(request)
        self.phase += 1
        return receipt

    def capability_smoke(self):
        """Separate later release only: one isolated /usr/bin/true, no Go needed."""
        request = self._request(("/usr/bin/true",), Path(self.packet), {}, b"", 60, fixture.MAX_RESULT, smoke=True)
        result = self._execute(request)
        # A smoke owner is never reused for a paired run.
        self.failed = True
        return result

    @property
    def unresolved_units(self):
        return tuple(op.request.unit for op in self.operations if not op.settled)
