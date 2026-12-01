"""Read one bounded manifest line and its exact ordered binary members from stdin."""
import json
import os
from pathlib import Path
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from packages.contracts.backup import manifest as backup
    from packages.contracts.evidence.models import Provenance
finally:
    sys.path.pop(0)


MAX_HEADER_BYTES = backup.MAX_METADATA_BYTES + 1024
MAX_RESULT_BYTES = 1024
INVALID_INPUT = b"backup_bundle_verify_invalid_input\n"
IO_FAILURE = b"backup_bundle_verify_io_failure\n"


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _object(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError()
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError()
        result[key] = value
    return result


def _integer(token):
    if len(token) > 8:
        raise ValueError()
    return int(token)


def _unsupported(token):
    raise ValueError()


def _depth(text):
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > 8:
                raise ValueError()
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError()


def _manifest(stream):
    raw = stream.readline(MAX_HEADER_BYTES + 1)
    if (type(raw) is not bytes or len(raw) > MAX_HEADER_BYTES
            or not raw.endswith(b"\n") or b"\r" in raw):
        raise ValueError()
    text = raw[:-1].decode("utf-8", errors="strict")
    _depth(text)
    header = json.loads(text, object_pairs_hook=_unique, parse_int=_integer,
                        parse_float=_unsupported, parse_constant=_unsupported)
    _object(header, ("schema_version", "kind", "manifest"))
    if (type(header["schema_version"]) is not int or header["schema_version"] != 1
            or header["kind"] != "backup_integrity_bundle"):
        raise ValueError()
    metadata = _object(header["manifest"], (
        "domain", "schema_version", "backup_id", "snapshot_id", "provenance", "members",
        "manifest_sha256", "snapshot_consistency", "credentials", "restore"))
    fields = _object(metadata["provenance"], Provenance.model_fields)
    provenance = Provenance.model_validate(fields, strict=True)
    members = metadata["members"]
    if type(members) is not list or not 1 <= len(members) <= backup.MAX_MEMBERS:
        raise ValueError()
    admitted = backup.build_manifest(
        backup_id=metadata["backup_id"], snapshot_id=metadata["snapshot_id"], provenance=provenance,
        members=tuple(backup.BackupMember(**_object(member, (
            "member_id", "role", "source_id", "bytes", "sha256"))) for member in members))
    if _canonical(metadata) != _canonical(admitted.metadata()):
        raise ValueError()
    return admitted


class _Payload:
    def __init__(self, stream):
        self.stream = stream
        self.io_failed = False

    def chunks(self, size):
        while size:
            requested = min(size, backup.MAX_CHUNK_BYTES)
            try:
                chunk = self.stream.read(requested)
            except OSError:
                self.io_failed = True
                raise
            if type(chunk) is not bytes or not 0 < len(chunk) <= requested:
                raise ValueError()
            size -= len(chunk)
            yield chunk


def verify_bundle(stream):
    """Consume caller-owned bytes only; no path, extraction or persistence operations."""
    manifest = _manifest(stream)
    payload = _Payload(stream)
    streams = tuple(backup.SuppliedStream(member.member_id, payload.chunks(member.bytes))
                    for member in manifest.members)
    try:
        receipt = backup.verify_streams(manifest, streams)
    except backup.BackupIntegrityError:
        if payload.io_failed:
            raise OSError() from None
        raise
    if stream.read(1) != b"":
        raise ValueError()
    return receipt.metadata()


def _write(stream, value):
    pending = memoryview(value)
    while pending:
        written = stream.write(pending)
        if type(written) is not int or not 0 < written <= len(pending):
            raise OSError()
        pending = pending[written:]
    stream.flush()


def _failure(stderr, message, status):
    try:
        _write(stderr, message)
    except (OSError, ValueError):
        return 74
    return status


class _ExecutableOutput:
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, value):
        return os.write(self.descriptor, value)

    def flush(self):
        pass


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _failure(stderr, INVALID_INPUT, 2)
    try:
        encoded = _canonical(verify_bundle(stdin)) + b"\n"
        if len(encoded) > MAX_RESULT_BYTES:
            raise ValueError()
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
