"""Passive PE provenance from one bounded binary stdin stream; no input paths."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from packages.contracts.native import pe_sections
finally:
    sys.path.pop(0)

MAX_INPUT_BYTES = pe_sections.MAX_IMAGE_BYTES
MAX_OUTPUT_BYTES = 128 * 1024
INVALID = b'pe_inventory_invalid_input\n'
IO_FAILURE = b'pe_inventory_io_failure\n'


class InputError(ValueError):
    pass


def report(raw):
    inventory = pe_sections.inventory(raw)
    result = dict(schema_version=1, kind='supplied_pe_section_inventory',
                  inventory=asdict(inventory), scope='supplied_bytes_only',
                  loader_compatibility='unverified', authenticity='unverified',
                  safety_verdict='not_established', execution='not_performed')
    encoded = (json.dumps(result, ensure_ascii=True, sort_keys=True,
                          separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise InputError()
    return encoded


def _read(stream):
    chunks, total = [], 0
    while total <= MAX_INPUT_BYTES:
        requested = min(65536, MAX_INPUT_BYTES + 1 - total)
        chunk = stream.read(requested)
        if type(chunk) is not bytes or len(chunk) > requested:
            raise InputError()
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > MAX_INPUT_BYTES:
        raise InputError()
    return b''.join(chunks)


def _write(stream, data):
    pending = memoryview(data)
    while pending:
        count = stream.write(pending)
        if type(count) is not int or not 0 < count <= len(pending):
            raise OSError()
        pending = pending[count:]
    stream.flush()


def _diagnostic(stderr, data, status):
    try:
        _write(stderr, data)
    except (OSError, ValueError):
        return 74
    return status


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _diagnostic(stderr, INVALID, 2)
    try:
        raw = _read(stdin)
    except InputError:
        return _diagnostic(stderr, INVALID, 2)
    except (OSError, ValueError):
        return _diagnostic(stderr, IO_FAILURE, 74)
    try:
        encoded = report(raw)
    except (ValueError, TypeError, OverflowError, RecursionError):
        return _diagnostic(stderr, INVALID, 2)
    try:
        _write(stdout, encoded)
    except (OSError, ValueError):
        return _diagnostic(stderr, IO_FAILURE, 74)
    return 0


class _DescriptorOutput:
    """No buffered Python output remains to change the exit during shutdown."""
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, data):
        return os.write(self.descriptor, data)

    def flush(self):
        pass


if __name__ == '__main__':
    raise SystemExit(main(stdout=_DescriptorOutput(sys.stdout.fileno()),
                          stderr=_DescriptorOutput(sys.stderr.fileno())))
