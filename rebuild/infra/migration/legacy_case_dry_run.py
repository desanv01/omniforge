"""Bounded stdin-only review metadata for supplied legacy case exports."""
import base64
import json
import os
from pathlib import Path
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from packages.contracts.migration import legacy_case
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_ORIGINAL_BYTES = 1024 * 1024
MAX_CASES = 16
MAX_OUTPUT_BYTES = 256 * 1024
MAX_JSON_DEPTH = 8
INVALID_INPUT = b'legacy_case_dry_run_invalid_input\n'
IO_FAILURE = b'legacy_case_dry_run_io_failure\n'


class InputError(ValueError):
    pass


def _object(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()


def _pairs(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise InputError()
        result[name] = value
    return result


def _invalid(_value):
    raise InputError()


def _integer(value):
    if len(value) > 20:
        raise InputError()
    return int(value)


def _depth(text):
    depth = 0
    quoted = escaped = False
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
            if depth > MAX_JSON_DEPTH:
                raise InputError()
        elif char in ']}':
            depth -= 1
            if depth < 0:
                raise InputError()


def _read(stream):
    parts, total = [], 0
    while total <= MAX_INPUT_BYTES:
        requested = min(65536, MAX_INPUT_BYTES + 1 - total)
        part = stream.read(requested)
        if type(part) is not bytes or len(part) > requested:
            raise InputError()
        if not part:
            break
        parts.append(part)
        total += len(part)
    if total > MAX_INPUT_BYTES:
        raise InputError()
    return b''.join(parts)


def _original(value):
    maximum = 4 * ((legacy_case.MAX_EXPORT_BYTES + 2) // 3)
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise InputError()
    encoded = value.encode('ascii')
    raw = base64.b64decode(encoded, validate=True)
    if len(raw) > legacy_case.MAX_EXPORT_BYTES or base64.b64encode(raw) != encoded:
        raise InputError()
    return raw


def document(raw):
    """Return the complete bounded summary bytes or a fixed-contract refusal."""
    if type(raw) is not bytes or len(raw) > MAX_INPUT_BYTES:
        raise InputError()
    text = raw.decode('utf-8')
    _depth(text)
    wire = json.loads(text, object_pairs_hook=_pairs, parse_int=_integer,
                      parse_float=_invalid, parse_constant=_invalid)
    _object(wire, ('schema_version', 'kind', 'cases'))
    if (type(wire['schema_version']) is not int or wire['schema_version'] != 1
            or wire['kind'] != 'legacy_defensive_case_projection_dry_run'
            or type(wire['cases']) is not list or not 1 <= len(wire['cases']) <= MAX_CASES):
        raise InputError()
    rows, sources, targets = [], set(), set()
    total = 0
    for envelope in wire['cases']:
        _object(envelope, ('source_system', 'source_id', 'created_at', 'original_base64'))
        original = _original(envelope['original_base64'])
        total += len(original)
        if total > MAX_ORIGINAL_BYTES:
            raise InputError()
        projected = legacy_case.project_legacy_case(
            original, source_system=envelope['source_system'],
            source_id=envelope['source_id'], created_at=envelope['created_at'])
        # Go defenseText and PostgreSQL text/JSON storage reject NUL. Surrogate
        # code points are already refused by the shipped supplied-byte contract.
        if any('\x00' in value for value in (
                projected.candidate.title, projected.candidate.objective, *projected.unmapped_fields)):
            raise InputError()
        source = projected.source
        key = (source.source_system, source.source_entity, source.source_id)
        if key in sources or projected.candidate.id in targets:
            raise InputError()
        sources.add(key)
        targets.add(projected.candidate.id)
        rows.append({
            'source': {'source_system': source.source_system, 'source_entity': source.source_entity,
                       'source_id': source.source_id},
            'candidate_id': str(projected.candidate.id),
            'original_sha256': projected.original_sha256, 'original_bytes': len(original),
            'disposition': projected.disposition, 'complete': projected.complete,
            'unmapped_fields': list(projected.unmapped_fields),
            'unassessed_state': list(projected.unassessed_state),
        })
    rows.sort(key=lambda row: tuple(row['source'][name]
                                   for name in ('source_system', 'source_entity', 'source_id')))
    result = {'schema_version': 1, 'kind': 'legacy_defensive_case_dry_run_summary',
              'mapping_version': legacy_case.MAPPING_VERSION, 'cases': rows,
              'disposition': 'review_metadata_only_archival_and_mapping_pending',
              'case_conversion': 'not_performed', 'archive': 'not_written',
              'authority': 'not_granted', 'relationships': 'not_converted', 'state': 'not_converted'}
    encoded = (json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
    if len(encoded) > MAX_OUTPUT_BYTES:
        raise InputError()
    return encoded


def _diagnostic(stderr, message, code):
    try:
        stderr.write(message)
        stderr.flush()
    except (OSError, ValueError):
        return 74
    return code


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        encoded = document(_read(stdin))
    except OSError:
        return _diagnostic(stderr, IO_FAILURE, 74)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        if stdout.write(encoded) != len(encoded):
            raise OSError('short_output')
        stdout.flush()
    except (OSError, ValueError):
        return _diagnostic(stderr, IO_FAILURE, 74)
    return 0


class _ExecutableOutput:
    """Direct writes leave no buffered result to reflush after a broken pipe."""
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, value):
        remaining = memoryview(value)
        while remaining:
            count = os.write(self.descriptor, remaining)
            if count == 0:
                raise OSError('short_output')
            remaining = remaining[count:]
        return len(value)

    def flush(self):
        pass


if __name__ == '__main__':
    raise SystemExit(main(stdout=_ExecutableOutput(sys.stdout.fileno()),
                          stderr=_ExecutableOutput(sys.stderr.fileno())))
