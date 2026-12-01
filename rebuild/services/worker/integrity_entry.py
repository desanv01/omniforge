"""Fixed stdin framing for supplied integrity bytes; no acquisition or execution."""
import json
import os
import sys

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, CapabilityManifestError, FixtureLimits, FixturePrivileges,
    IntegrityParameters, MAX_INPUT_BYTES,
)
from services.worker.integrity_fixture import IntegrityFixtureError, evaluate_integrity


MAX_DECLARATION_BYTES = 4096
INVALID = b'{"error":"integrity_entry_invalid_input"}'
IO_FAILURE = b'{"error":"integrity_entry_io_failure"}'


class EntryError(ValueError):
    pass


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise EntryError()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EntryError()
        result[key] = value
    return result


def _constant(value):
    raise EntryError()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def admit_declaration(raw):
    """Closed JSON header: version, full inert manifest metadata, supplied length."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DECLARATION_BYTES:
        raise EntryError()
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
        _closed(value, ("schema_version", "manifest", "supplied_bytes"))
        if type(value["schema_version"]) is not int or value["schema_version"] != 1:
            raise EntryError()
        size = value["supplied_bytes"]
        if type(size) is not int or not 0 <= size <= MAX_INPUT_BYTES:
            raise EntryError()
        m = value["manifest"]
        _closed(m, ("schema_version", "tool_id", "tool_revision", "operation", "parameters",
                    "input", "output", "resources", "privileges", "id", "manifest_sha256",
                    "status", "integrity_verdict"))
        _closed(m["parameters"], ("expected_sha256", "expected_bytes"))
        _closed(m["input"], ("media_type", "max_bytes"))
        _closed(m["output"], ("media_type", "max_bytes"))
        _closed(m["resources"], ("wall_time_ms", "cpu_time_ms", "memory_bytes"))
        _closed(m["privileges"], ("network", "hardware", "host_filesystem", "process_launch", "shell"))
        manifest = CapabilityManifest(
            IntegrityParameters(**m["parameters"]),
            FixtureLimits(m["input"]["max_bytes"], m["output"]["max_bytes"],
                          m["resources"]["wall_time_ms"], m["resources"]["cpu_time_ms"],
                          m["resources"]["memory_bytes"]),
            FixturePrivileges(**m["privileges"]), schema_version=m["schema_version"],
            tool_id=m["tool_id"], tool_revision=m["tool_revision"], operation=m["operation"],
            input_media_type=m["input"]["media_type"], output_media_type=m["output"]["media_type"],
        )
        # Serialized comparison also rejects bool/int and float/int aliases in metadata.
        if _canonical(m) != _canonical(manifest.metadata()) or size > manifest.limits.input_bytes:
            raise EntryError()
        return manifest, size
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise EntryError() from None


def _read(stream, size):
    data = stream.read(size)
    if type(data) is not bytes or len(data) > size:
        raise OSError()
    return data


def evaluate_stream(stream):
    header = bytearray()
    while len(header) <= MAX_DECLARATION_BYTES:
        part = _read(stream, 1)
        if part == b"\n":
            break
        if not part:
            raise EntryError()
        header.extend(part)
    else:
        raise EntryError()
    manifest, size = admit_declaration(bytes(header))
    content, remaining = bytearray(), size
    while remaining:
        part = _read(stream, remaining)
        if not part:
            raise EntryError()
        content.extend(part)
        remaining -= len(part)
    if _read(stream, 1):
        raise EntryError()
    return evaluate_integrity(manifest, bytes(content))


def _write_all(stream, data):
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if type(written) is not int or not 0 < written <= len(data) - offset:
            raise OSError()
        offset += written
    stream.flush()


class _DescriptorWriter:
    """No buffered bytes remain for interpreter-shutdown flush retries."""
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, data):
        return os.write(self.descriptor, data)

    def flush(self):
        pass


def main(argv=None, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = _DescriptorWriter(1) if stdout is None else stdout
    stderr = _DescriptorWriter(2) if stderr is None else stderr
    error, code = None, 0
    try:
        if argv:
            raise EntryError()
        receipt = evaluate_stream(stdin)
        _write_all(stdout, receipt)
    except (EntryError, IntegrityFixtureError):
        error, code = INVALID, 2
    except (OSError, ValueError):
        error, code = IO_FAILURE, 3
    if error is not None:
        try:
            _write_all(stderr, error)
        except (OSError, ValueError):
            return 3
    return code


if __name__ == "__main__":
    raise SystemExit(main())
