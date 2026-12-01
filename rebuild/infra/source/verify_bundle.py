"""Verify a bounded source bundle from stdin without acquiring source paths."""
import base64
import hashlib
import json
from pathlib import Path
import re
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from infra.source.capture import PROFILE
    from infra.source.capture_bundle import (
        MAX_OUTPUT_BYTES as MAX_INPUT_BYTES, RequestError, _ExecutableOutput,
        _check_depth, _failure, _integer, _object, _unique_object, _unsupported_number, _write,
    )
    from packages.contracts.evidence.models import Provenance
    from packages.contracts.source.snapshot import (
        MAX_FILES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, MAX_METADATA_BYTES,
        SourceFileInput, SourceTreeRequest, build_source_snapshot,
    )
finally:
    sys.path.pop(0)


MAX_RESULT_BYTES = 4096
INVALID_INPUT = b"source_bundle_verify_invalid_input\n"
IO_FAILURE = b"source_bundle_verify_io_failure\n"
DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
SNAPSHOT_FIELDS = (
    "schema_version", "tree_sha256", "snapshot_sha256", "id", "enumeration", "integrity",
    "file_count", "total_member_bytes", "distinct_content_bytes", "provenance", "capture", "files", "blobs",
)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _array(value):
    if type(value) is not list or len(value) > MAX_FILES:
        raise RequestError()
    return value


def _digest(value):
    if type(value) is not str or not DIGEST.fullmatch(value):
        raise RequestError()
    return value


def _size(value):
    if type(value) is not int or not 0 <= value <= MAX_FILE_BYTES:
        raise RequestError()
    return value


def _contents(entries):
    contents = {}
    total = 0
    for entry in _array(entries):
        _object(entry, ("sha256", "bytes", "base64"))
        digest, size, encoded = _digest(entry["sha256"]), _size(entry["bytes"]), entry["base64"]
        if digest in contents or type(encoded) is not str or len(encoded) != 4 * ((size + 2) // 3):
            raise RequestError()
        total += size
        if total > MAX_TOTAL_BYTES:
            raise RequestError()
        payload = base64.b64decode(encoded.encode("ascii"), validate=True)
        if (len(payload) != size or base64.b64encode(payload).decode("ascii") != encoded
                or hashlib.sha256(payload).hexdigest() != digest):
            raise RequestError()
        contents[digest] = payload
    return contents


def verify_snapshot(raw):
    """Return the actual rebuilt snapshot only after all bundle checks pass."""
    if type(raw) is not bytes or len(raw) > MAX_INPUT_BYTES:
        raise RequestError()
    text = raw.decode("utf-8", errors="strict")
    _check_depth(text)
    wire = json.loads(text, object_pairs_hook=_unique_object, parse_int=_integer,
                      parse_float=_unsupported_number, parse_constant=_unsupported_number)
    _object(wire, ("schema_version", "kind", "profile", "snapshot", "content"))
    if (type(wire["schema_version"]) is not int or wire["schema_version"] != 1
            or wire["kind"] != "source_capture_bundle" or wire["profile"] != PROFILE):
        raise RequestError()
    metadata = _object(wire["snapshot"], SNAPSHOT_FIELDS)
    if len(_canonical(metadata)) > MAX_METADATA_BYTES or metadata["enumeration"] != "supplied_set":
        raise RequestError()
    provenance_fields = _object(metadata["provenance"], Provenance.model_fields)
    for value in provenance_fields.values():
        if value is not None:
            if type(value) is not str:
                raise RequestError()
            value.encode("utf-8", errors="strict")
    provenance = Provenance.model_validate(provenance_fields, strict=True)
    capture = _object(metadata["capture"], ("captured_at", "captured_at_original",
                                            "captured_at_offset", "captured_at_provenance"))
    for reference in _array(metadata["blobs"]):
        _object(reference, ("id", "sha256", "bytes", "path"))
    contents = _contents(wire["content"])
    members = []
    for member in _array(metadata["files"]):
        _object(member, ("id", "path", "kind", "executable", "sha256", "bytes"))
        digest = _digest(member["sha256"])
        size = _size(member["bytes"])
        if digest not in contents or type(member["path"]) is not str or len(member["path"].split("/")) > 16:
            raise RequestError()
        members.append(SourceFileInput(member["path"], contents[digest], digest, size,
                                       kind=member["kind"], executable=member["executable"]))
    snapshot = build_source_snapshot(SourceTreeRequest(
        provenance, tuple(members), captured_at_original=capture["captured_at_original"]))
    rebuilt = snapshot.metadata()
    if set(contents) != {blob.sha256 for blob in snapshot.blobs} or _canonical(metadata) != _canonical(rebuilt):
        raise RequestError()
    expected_content = [{"sha256": blob.sha256, "bytes": blob.bytes,
                         "base64": base64.b64encode(blob.content).decode("ascii")} for blob in snapshot.blobs]
    if _canonical(wire["content"]) != _canonical(expected_content):
        raise RequestError()
    return snapshot


def verify_document(raw):
    """Preserve the receiving command's metadata-only verification receipt."""
    snapshot = verify_snapshot(raw)
    return {
        "schema_version": 1, "kind": "source_capture_bundle_verification", "profile": PROFILE,
        "integrity": "verified_bundle_contents", "snapshot_id": str(snapshot.id),
        "tree_sha256": snapshot.tree_sha256, "snapshot_sha256": snapshot.snapshot_sha256,
        "file_count": snapshot.file_count, "blob_count": len(snapshot.blobs),
        "total_member_bytes": snapshot.total_member_bytes,
        "distinct_content_bytes": snapshot.distinct_content_bytes,
    }


def _read(stream):
    chunks, total = [], 0
    while total <= MAX_INPUT_BYTES:
        requested = min(65536, MAX_INPUT_BYTES + 1 - total)
        value = stream.read(requested)
        if type(value) is not bytes or len(value) > requested:
            raise RequestError()
        if not value:
            break
        chunks.append(value)
        total += len(value)
    if total > MAX_INPUT_BYTES:
        raise RequestError()
    return b"".join(chunks)


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _failure(stderr, INVALID_INPUT, 2)
    try:
        encoded = _canonical(verify_document(_read(stdin))) + b"\n"
        if len(encoded) > MAX_RESULT_BYTES:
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
