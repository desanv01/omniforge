"""Compare two stdin-supplied verified source sets without acquiring any path."""
from dataclasses import asdict
from pathlib import Path
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from infra.source import verify_bundle as verify
    from infra.source.capture_bundle import RequestError, _ExecutableOutput, _failure, _write
finally:
    sys.path.pop(0)


MAX_RECORD_BYTES = verify.MAX_INPUT_BYTES
MAX_OUTPUT_BYTES = 128 * 1024
INVALID_INPUT = b"source_bundle_compare_invalid_input\n"
IO_FAILURE = b"source_bundle_compare_io_failure\n"
IDENTITY_FIELDS = ("source_system", "source_entity", "source_id", "migration_version", "source_schema_version")


def _side(snapshot):
    return {"snapshot_id": str(snapshot.id), "snapshot_sha256": snapshot.snapshot_sha256,
            "tree_sha256": snapshot.tree_sha256, "file_count": snapshot.file_count,
            "source_commit": snapshot.provenance.source_commit,
            "source_revision": snapshot.provenance.source_revision, "capture": asdict(snapshot.capture)}


def _member(member):
    if member is None:
        return None
    return {"sha256": member.sha256, "bytes": member.bytes, "executable": member.executable}


def compare_documents(left_raw, right_raw):
    """Verify both supplied bundles, then return deterministic metadata observations."""
    left = verify.verify_snapshot(left_raw)
    right = verify.verify_snapshot(right_raw)
    identity = {name: getattr(left.provenance, name) for name in IDENTITY_FIELDS}
    if (left.schema_version != right.schema_version
            or any(identity[name] != getattr(right.provenance, name) for name in IDENTITY_FIELDS)):
        raise RequestError()
    left_paths = {member.path: member for member in left.files}
    right_paths = {member.path: member for member in right.files}
    observations = []
    counts = {"both_present": 0, "left_only": 0, "right_only": 0}
    for path in sorted(left_paths.keys() | right_paths.keys()):
        before, after = left_paths.get(path), right_paths.get(path)
        presence = "both_present" if before is not None and after is not None else (
            "left_only" if before is not None else "right_only")
        counts[presence] += 1
        observations.append({
            "path": path, "presence": presence, "left": _member(before), "right": _member(after),
            "content_matches": None if presence != "both_present" else (
                before.sha256 == after.sha256 and before.bytes == after.bytes),
            "executable_matches": None if presence != "both_present" else before.executable == after.executable,
        })
    return {"schema_version": 1, "kind": "source_capture_bundle_comparison",
            "integrity": "verified_bundle_contents", "enumeration": "supplied_sets",
            "scope": "observed_path_content_and_executable_agreement",
            "tree_completeness": "unverified", "rename": "unverified", "deletion": "unverified",
            "remediation": "unverified", "provenance_authenticity": "unverified",
            "source": identity, "left": _side(left), "right": _side(right),
            "counts": counts, "observations": observations}


def _record(stream):
    framed = stream.readline(MAX_RECORD_BYTES + 2)
    if (type(framed) is not bytes or len(framed) > MAX_RECORD_BYTES + 1
            or not framed.endswith(b"\n")):
        raise RequestError()
    raw = framed[:-1]
    # A compact JSON record has no whitespace outside strings. Escaped LF within
    # a JSON string is data; an actual LF terminates the record.
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (9, 10, 13, 32):
            raise RequestError()
    return raw


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _failure(stderr, INVALID_INPUT, 2)
    try:
        left_raw, right_raw = _record(stdin), _record(stdin)
        if stdin.read(1) != b"":
            raise RequestError()
        encoded = verify._canonical(compare_documents(left_raw, right_raw)) + b"\n"
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise RequestError()
    except OSError:
        return _failure(stderr, IO_FAILURE, 74)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _failure(stderr, INVALID_INPUT, 2)
    try:
        _write(stdout, encoded)
    except (OSError, ValueError):
        return _failure(stderr, IO_FAILURE, 74)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(stdout=_ExecutableOutput(sys.stdout.fileno()),
                          stderr=_ExecutableOutput(sys.stderr.fileno())))
