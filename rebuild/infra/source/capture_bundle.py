"""One bounded JSON request to an explicit-member source capture bundle."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from infra.source.capture import SourceCaptureError, capture_source
    from packages.contracts.evidence.models import Provenance
    from packages.contracts.source.snapshot import (
        MAX_FILES, SourceFileInput, SourceSnapshotError, SourceTreeRequest, build_source_snapshot,
    )
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 12 * 1024 * 1024
MAX_JSON_DEPTH = 8
INVALID_REQUEST = b"source_bundle_invalid_request\n"
UNSUPPORTED_PROFILE = b"source_bundle_unsupported_profile\n"
CAPTURE_REFUSED = b"source_bundle_capture_refused\n"
IO_FAILURE = b"source_bundle_io_failure\n"


class RequestError(ValueError):
    pass


def _object(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise RequestError()
    return value


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RequestError()
        result[key] = value
    return result


def _integer(token):
    if len(token) > 8:
        raise RequestError()
    return int(token)


def _unsupported_number(token):
    raise RequestError()


def _check_depth(value):
    depth = 0
    quoted = escaped = False
    for character in value:
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise RequestError()
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise RequestError()


def _root(value):
    if type(value) is not str or not value.startswith("/") or "\x00" in value:
        raise RequestError()
    if len(value.encode("utf-8")) > 4096:
        raise RequestError()
    parts = [] if value == "/" else value[1:].split("/")
    if len(parts) > 32 or any(part in ("", ".", "..") for part in parts):
        raise RequestError()
    return value


def _request(raw):
    if type(raw) is not bytes or len(raw) > MAX_INPUT_BYTES:
        raise RequestError()
    text = raw.decode("utf-8", errors="strict")
    _check_depth(text)
    value = json.loads(text, object_pairs_hook=_unique_object, parse_int=_integer,
                       parse_float=_unsupported_number, parse_constant=_unsupported_number)
    _object(value, ("schema_version", "root", "paths", "provenance", "captured_at_original"))
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise RequestError()
    root = _root(value["root"])
    paths = value["paths"]
    if type(paths) is not list or len(paths) > MAX_FILES:
        raise RequestError()
    provenance_fields = _object(value["provenance"], Provenance.model_fields)
    for item in provenance_fields.values():
        if item is not None:
            if type(item) is not str:
                raise RequestError()
            item.encode("utf-8", errors="strict")
    provenance = Provenance.model_validate(provenance_fields, strict=True)
    empty_hash = hashlib.sha256(b"").hexdigest()
    admitted = build_source_snapshot(SourceTreeRequest(
        provenance, tuple(SourceFileInput(path, b"", empty_hash, 0) for path in paths),
        captured_at_original=value["captured_at_original"]))
    if any(len(member.path.split("/")) > 16 for member in admitted.files):
        raise RequestError()
    return root, tuple(member.path for member in admitted.files), provenance, value["captured_at_original"]


def document(raw):
    """Validate the entire request, then capture only its selected members."""
    root, paths, provenance, capture_time = _request(raw)
    result = capture_source(root, paths, provenance, captured_at_original=capture_time)
    return {
        "schema_version": 1, "kind": "source_capture_bundle", "profile": result.profile,
        "snapshot": result.snapshot.metadata(),
        "content": [{"sha256": blob.sha256, "bytes": blob.bytes,
                     "base64": base64.b64encode(blob.content).decode("ascii")}
                    for blob in result.snapshot.blobs],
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


def _write(stream, value):
    remaining = memoryview(value)
    while remaining:
        count = stream.write(remaining)
        if type(count) is not int or not 0 < count <= len(remaining):
            raise OSError("stream_write_failed")
        remaining = remaining[count:]
    stream.flush()


def _failure(stderr, message, status):
    try:
        _write(stderr, message)
    except (OSError, ValueError):
        return 74
    return status


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _failure(stderr, INVALID_REQUEST, 2)
    try:
        result = document(_read(stdin))
        encoded = (json.dumps(result, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
        if len(encoded) > MAX_OUTPUT_BYTES:
            raise RequestError()
    except SourceCaptureError as error:
        message = UNSUPPORTED_PROFILE if error.code == "unsupported_profile" else CAPTURE_REFUSED
        return _failure(stderr, message, 69)
    except OSError:
        return _failure(stderr, IO_FAILURE, 74)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _failure(stderr, INVALID_REQUEST, 2)
    try:
        _write(stdout, encoded)
    except (OSError, ValueError):
        return _failure(stderr, IO_FAILURE, 74)
    return 0


class _ExecutableOutput:
    """Keep failed pipe bytes out of the interpreter's standard-stream buffers."""
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, value):
        return os.write(self.descriptor, value)

    def flush(self):
        pass


if __name__ == "__main__":
    raise SystemExit(main(stdout=_ExecutableOutput(sys.stdout.fileno()),
                          stderr=_ExecutableOutput(sys.stderr.fileno())))
