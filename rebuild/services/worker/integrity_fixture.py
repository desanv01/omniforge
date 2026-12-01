"""Pure reference calculation over caller-supplied bytes; no artifact acquisition."""
import hashlib
import json

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, CapabilityManifestError, FixtureLimits, FixturePrivileges,
    IntegrityParameters,
)


_ERRORS = {
    "invalid_manifest": "Supply an admitted fixed integrity manifest.",
    "invalid_input": "Supply exact immutable bytes.",
    "input_limit": "Supplied bytes exceed the declared input ceiling.",
    "output_limit": "Encoded receipt exceeds the declared output ceiling.",
}


class IntegrityFixtureError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_ERRORS[code])


def _admit(manifest):
    """Reconstruct exact nested records, including records forged past frozen init."""
    try:
        if type(manifest) is not CapabilityManifest:
            raise IntegrityFixtureError("invalid_manifest")
        parameters, limits, privileges = manifest.parameters, manifest.limits, manifest.privileges
        if (type(parameters) is not IntegrityParameters or type(limits) is not FixtureLimits
                or type(privileges) is not FixturePrivileges):
            raise IntegrityFixtureError("invalid_manifest")
        return CapabilityManifest(
            parameters=IntegrityParameters(parameters.expected_sha256, parameters.expected_bytes),
            limits=FixtureLimits(limits.input_bytes, limits.output_bytes, limits.wall_time_ms,
                                 limits.cpu_time_ms, limits.memory_bytes),
            privileges=FixturePrivileges(privileges.network, privileges.hardware,
                                         privileges.host_filesystem, privileges.process_launch,
                                         privileges.shell),
            schema_version=manifest.schema_version, tool_id=manifest.tool_id,
            tool_revision=manifest.tool_revision, operation=manifest.operation,
            input_media_type=manifest.input_media_type, output_media_type=manifest.output_media_type,
        )
    except (CapabilityManifestError, AttributeError):
        raise IntegrityFixtureError("invalid_manifest") from None


def evaluate_integrity(manifest, supplied_bytes):
    """Return canonical ASCII JSON bytes, or a fixed refusal with no supplied data.

    Only actual input and serialized output byte ceilings are enforced. Resource
    declarations do not establish isolation, timing, or memory guarantees.
    """
    admitted = _admit(manifest)
    if type(supplied_bytes) is not bytes:
        raise IntegrityFixtureError("invalid_input")
    actual_bytes = len(supplied_bytes)
    if actual_bytes > admitted.limits.input_bytes:
        raise IntegrityFixtureError("input_limit")
    actual_sha256 = hashlib.sha256(supplied_bytes).hexdigest()
    length_matches = actual_bytes == admitted.parameters.expected_bytes
    sha256_matches = actual_sha256 == admitted.parameters.expected_sha256
    receipt = {
        "schema_version": 1,
        "manifest_id": str(admitted.id),
        "manifest_sha256": admitted.manifest_sha256,
        "actual_bytes": actual_bytes,
        "actual_sha256": actual_sha256,
        "length_matches": length_matches,
        "sha256_matches": sha256_matches,
        "integrity_verdict": "match" if length_matches and sha256_matches else "mismatch",
        "resource_limits": "not_evaluated",
    }
    encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(encoded) > admitted.limits.output_bytes:
        raise IntegrityFixtureError("output_limit")
    return encoded
