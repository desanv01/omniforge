"""Versioned inert capability declarations. No acquisition or execution surface."""
from dataclasses import dataclass
import hashlib
import json
import re
from uuid import NAMESPACE_URL, uuid5


SCHEMA_VERSION = 1
TOOL_ID = "omniforge.fixture.artifact-integrity"
TOOL_REVISION = "1"
OPERATION = "compare-supplied-sha256"
IDENTITY_DOMAIN = "omniforge-benign-capability-manifest-v1"
MAX_INPUT_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 4096
MAX_TIME_MS = 1000
MAX_MEMORY_BYTES = 16 * 1024 * 1024
MAX_METADATA_BYTES = 2048
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ERRORS = {
    "invalid_record": "Supply the closed inert capability record types.",
    "unsupported_tool": "Only the pinned artifact-integrity fixture is admitted.",
    "invalid_parameters": "Supply bounded declared bytes and a lowercase SHA-256 digest.",
    "invalid_media": "Supply the fixed fixture input and output media types.",
    "invalid_limits": "Supply finite fixture limits within the declared ceilings.",
    "privilege_refused": "The inert fixture admits no operational privileges.",
}


class CapabilityManifestError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_ERRORS[code])


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


@dataclass(frozen=True, slots=True)
class IntegrityParameters:
    expected_sha256: str
    expected_bytes: int

    def __post_init__(self):
        if (type(self.expected_sha256) is not str or
                _SHA256.fullmatch(self.expected_sha256) is None or
                not _integer(self.expected_bytes, 0, MAX_INPUT_BYTES)):
            raise CapabilityManifestError("invalid_parameters")


@dataclass(frozen=True, slots=True)
class FixtureLimits:
    input_bytes: int
    output_bytes: int
    wall_time_ms: int
    cpu_time_ms: int
    memory_bytes: int

    def __post_init__(self):
        if (not _integer(self.input_bytes, 0, MAX_INPUT_BYTES) or
                not _integer(self.output_bytes, 256, MAX_OUTPUT_BYTES) or
                not _integer(self.wall_time_ms, 1, MAX_TIME_MS) or
                not _integer(self.cpu_time_ms, 1, MAX_TIME_MS) or
                self.cpu_time_ms > self.wall_time_ms or
                not _integer(self.memory_bytes, 65536, MAX_MEMORY_BYTES)):
            raise CapabilityManifestError("invalid_limits")


@dataclass(frozen=True, slots=True)
class FixturePrivileges:
    network: bool = False
    hardware: bool = False
    host_filesystem: bool = False
    process_launch: bool = False
    shell: bool = False

    def __post_init__(self):
        if any(value is not False for value in (
                self.network, self.hardware, self.host_filesystem,
                self.process_launch, self.shell)):
            raise CapabilityManifestError("privilege_refused")


@dataclass(frozen=True, slots=True)
class CapabilityManifest:
    parameters: IntegrityParameters
    limits: FixtureLimits
    privileges: FixturePrivileges = FixturePrivileges()
    schema_version: int = SCHEMA_VERSION
    tool_id: str = TOOL_ID
    tool_revision: str = TOOL_REVISION
    operation: str = OPERATION
    input_media_type: str = "application/octet-stream"
    output_media_type: str = "application/json"

    def __post_init__(self):
        if (type(self.parameters) is not IntegrityParameters or
                type(self.limits) is not FixtureLimits or
                type(self.privileges) is not FixturePrivileges):
            raise CapabilityManifestError("invalid_record")
        if (type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION or
                type(self.tool_id) is not str or self.tool_id != TOOL_ID or
                type(self.tool_revision) is not str or self.tool_revision != TOOL_REVISION or
                type(self.operation) is not str or self.operation != OPERATION):
            raise CapabilityManifestError("unsupported_tool")
        if (type(self.input_media_type) is not str or self.input_media_type != "application/octet-stream" or
                type(self.output_media_type) is not str or self.output_media_type != "application/json"):
            raise CapabilityManifestError("invalid_media")
        if self.parameters.expected_bytes > self.limits.input_bytes:
            raise CapabilityManifestError("invalid_limits")

    def _identity_record(self):
        return {
            "schema_version": self.schema_version,
            "tool_id": self.tool_id, "tool_revision": self.tool_revision,
            "operation": self.operation,
            "parameters": {"expected_sha256": self.parameters.expected_sha256,
                           "expected_bytes": self.parameters.expected_bytes},
            "input": {"media_type": self.input_media_type, "max_bytes": self.limits.input_bytes},
            "output": {"media_type": self.output_media_type, "max_bytes": self.limits.output_bytes},
            "resources": {"wall_time_ms": self.limits.wall_time_ms,
                          "cpu_time_ms": self.limits.cpu_time_ms,
                          "memory_bytes": self.limits.memory_bytes},
            "privileges": {"network": False, "hardware": False, "host_filesystem": False,
                           "process_launch": False, "shell": False},
        }

    @property
    def manifest_sha256(self):
        encoded = json.dumps(self._identity_record(), sort_keys=True,
                             separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return hashlib.sha256(IDENTITY_DOMAIN.encode("ascii") + b"\x00" + encoded).hexdigest()

    @property
    def id(self):
        return uuid5(NAMESPACE_URL, IDENTITY_DOMAIN + ":" + self.manifest_sha256)

    def metadata(self):
        """Fresh portable declaration; contains no executable or supplied artifact bytes."""
        return {**self._identity_record(), "id": str(self.id),
                "manifest_sha256": self.manifest_sha256,
                "status": "inert_declaration", "integrity_verdict": "not_evaluated"}
