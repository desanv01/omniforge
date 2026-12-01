"""Bounded supplied NDJSON event normalization; no filesystem acquisition."""
import base64
import binascii
import json
import os
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from packages.contracts.detection.event_provenance import EventProvenance, MAX_ORIGINAL_BYTES
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_RECORD_BYTES = 3 * 1024 * 1024
MAX_RECORDS = 1000
MAX_RESULT_BYTES = 12 * 1024 * 1024
INVALID_INPUT = b'offline_event_import_invalid_input\n'
IO_FAILURE = b'offline_event_import_io_failure\n'
_KEYS = {'schema_version', 'source_id', 'event_id', 'mapping_version',
         'event_timestamp', 'ingest_timestamp', 'original_base64'}


class InputError(ValueError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError()
        result[key] = value
    return result


def _constant(value):
    raise InputError()


def _depth(text):
    quoted = escaped = False
    depth = 0
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > 4:
                raise InputError()
        elif char in ']}':
            depth -= 1
            if depth < 0:
                raise InputError()


def _record(raw):
    text = raw.decode('utf-8', errors='strict')
    _depth(text)
    value = json.loads(text, object_pairs_hook=_unique, parse_constant=_constant)
    if type(value) is not dict or set(value) != _KEYS:
        raise InputError()
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        raise InputError()
    original = value['original_base64']
    if type(original) is not str or len(original) > 4 * ((MAX_ORIGINAL_BYTES + 2) // 3):
        raise InputError()
    data = base64.b64decode(original, validate=True)
    if base64.b64encode(data).decode('ascii') != original:
        raise InputError()  # Includes noncanonical pad bits and excess padding.
    return EventProvenance(value['source_id'], value['event_id'], value['mapping_version'],
                           data, value['event_timestamp'], value['ingest_timestamp'])


def _time(value):
    return {'original': value.original, 'offset': value.offset,
            'utc': value.utc.isoformat().replace('+00:00', 'Z') if value.utc is not None else None,
            'provenance': value.provenance}


def _receipt(value):
    return {'source_id': value.source_id, 'event_id': value.event_id,
            'mapping_version': value.mapping_version, 'identity': value.identity,
            'sha256': value.sha256, 'byte_count': value.byte_count,
            'original_base64': base64.b64encode(value.original_bytes).decode('ascii'),
            'event_time': _time(value.event_time), 'ingest_time': _time(value.ingest_time)}


def batch(raw):
    """Malformed records are explicit; conflicts select no winner, even earlier."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise InputError()
    record_count = raw.count(b'\n') + (not raw.endswith(b'\n'))
    if not 1 <= record_count <= MAX_RECORDS:
        raise InputError()  # Reject newline floods before allocating a split list.
    lines = raw.split(b'\n')
    if lines[-1] == b'':
        lines.pop()  # A single terminal newline terminates the preceding record.
    if not 1 <= len(lines) <= MAX_RECORDS:
        raise InputError()
    if any(len(line) > MAX_RECORD_BYTES for line in lines):
        raise InputError()
    dispositions = ['malformed'] * len(lines)
    groups = {}
    for index, line in enumerate(lines):
        try:
            value = _record(line[:-1] if line.endswith(b'\r') else line)
        except (ValueError, TypeError, RecursionError, OverflowError, binascii.Error):
            continue
        groups.setdefault((value.source_id, value.event_id), []).append((index, value))
    receipts = []
    for key in sorted(groups):
        group = groups[key]
        first = group[0][1]
        if any(value != first for _, value in group[1:]):
            for index, _ in group:
                dispositions[index] = 'conflict'
        else:
            dispositions[group[0][0]] = 'accepted'
            for index, _ in group[1:]:
                dispositions[index] = 'exact_duplicate'
            receipts.append(_receipt(first))
    counts = {name: dispositions.count(name) for name in ('accepted', 'exact_duplicate', 'conflict', 'malformed')}
    result = {'schema_version': 1, 'kind': 'offline_event_import_batch',
              'record_count': len(lines), 'counts': counts, 'receipts': receipts,
              'records': [{'line': index + 1, 'disposition': status}
                          for index, status in enumerate(dispositions)]}
    encoded = (json.dumps(result, ensure_ascii=True, sort_keys=True,
                         separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    if len(encoded) > MAX_RESULT_BYTES:
        raise InputError()
    return encoded


def _read(stream):
    chunks = []
    total = 0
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


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        stderr.write(INVALID_INPUT)
        return 2
    try:
        encoded = batch(_read(stdin))
    except OSError:
        stderr.write(IO_FAILURE)
        return 74
    except (ValueError, TypeError, RecursionError, OverflowError):
        stderr.write(INVALID_INPUT)
        return 2
    try:
        stdout.write(encoded)
        stdout.flush()
    except OSError:
        stderr.write(IO_FAILURE)
        return 74
    return 0


class _ExecutableOutput:
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, data):
        remaining = memoryview(data)
        while remaining:
            count = os.write(self.descriptor, remaining)
            if count == 0:
                raise OSError('output_write_failed')
            remaining = remaining[count:]
        return len(data)

    def flush(self):
        pass


if __name__ == '__main__':
    raise SystemExit(main(stdout=_ExecutableOutput(sys.stdout.fileno())))
