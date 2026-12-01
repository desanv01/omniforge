"""Offline cross-batch metadata report; supplied batches only, no storage."""
import json
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from infra.detection import import_events
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_RESULT_BYTES = 4 * 1024 * 1024
INVALID_INPUT = b'offline_event_replay_invalid_input\n'
IO_FAILURE = b'offline_event_replay_io_failure\n'


class InputError(ValueError):
    pass


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()
    return value


def _label(value):
    if type(value) is not str or not 1 <= len(value) <= 80 or value != value.strip():
        raise InputError()
    if any(ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise InputError()


def _admit(value):
    _closed(value, ('label', 'ndjson'))
    _label(value['label'])
    if type(value['ndjson']) is not str:
        raise InputError()
    failed = False
    try:
        admitted = json.loads(import_events.batch(value['ndjson'].encode('utf-8', errors='strict')))
    except (ValueError, TypeError, RecursionError, OverflowError):
        failed = True
    if failed:
        return {'label': value['label'], 'admission': 'refused', 'record_count': None,
                'counts': {key: None for key in ('accepted', 'exact_duplicate', 'conflict', 'malformed')},
                'unresolved_coverage': True}, {}
    summary = {'label': value['label'], 'admission': 'classified',
               'record_count': admitted['record_count'], 'counts': admitted['counts'],
               'unresolved_coverage': bool(admitted['counts']['conflict'] or admitted['counts']['malformed'])}
    # Never retain original_base64 from the import result beyond this admission.
    references = {(item['source_id'], item['event_id']): {
        name: item[name] for name in ('identity', 'sha256', 'byte_count', 'mapping_version', 'event_time', 'ingest_time')
    } for item in admitted['receipts']}
    return summary, references


def report(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise InputError()
    text = raw.decode('utf-8', errors='strict')
    import_events._depth(text)  # Closed request envelope, never another event parser.
    request = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    _closed(request, ('schema_version', 'baseline', 'candidate'))
    if type(request['schema_version']) is not int or request['schema_version'] != 1:
        raise InputError()
    baseline, left = _admit(request['baseline'])
    candidate, right = _admit(request['candidate'])
    if baseline['label'] == candidate['label']:
        raise InputError()
    entries = []
    for source_id, event_id in sorted(left.keys() | right.keys()):
        before = left.get((source_id, event_id))
        after = right.get((source_id, event_id))
        if before is not None and after is not None:
            disposition = 'exact_replay' if before['identity'] == after['identity'] else 'differing'
            reason = 'verified_receipt_pair'
        elif after is not None and not baseline['unresolved_coverage']:
            disposition, reason = 'new', 'absent_from_classified_baseline'
        else:
            disposition, reason = 'unresolved', 'missing_verified_counterpart'
        entries.append({'source_id': source_id, 'event_id': event_id, 'disposition': disposition,
                        'reason': reason, 'baseline_identity': before['identity'] if before else None,
                        'candidate_identity': after['identity'] if after else None,
                        'content_equal': (before['sha256'] == after['sha256'] and before['byte_count'] == after['byte_count']) if before and after else None,
                        'mapping_equal': before['mapping_version'] == after['mapping_version'] if before and after else None,
                        'event_time_equal': before['event_time'] == after['event_time'] if before and after else None,
                        'ingest_time_equal': before['ingest_time'] == after['ingest_time'] if before and after else None})
    counts = {key: sum(item['disposition'] == key for item in entries)
              for key in ('new', 'exact_replay', 'differing', 'unresolved')}
    result = {'schema_version': 1, 'kind': 'offline_event_replay_report',
              'baseline': baseline, 'candidate': candidate, 'counts': counts,
              'has_unresolved': baseline['unresolved_coverage'] or candidate['unresolved_coverage'] or bool(counts['unresolved']),
              'entries': entries, 'semantics': 'supplied_verified_receipts_only; no_durable_replay_or_winner_selection'}
    encoded = (json.dumps(result, ensure_ascii=True, sort_keys=True,
                         separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    if len(encoded) > MAX_RESULT_BYTES:
        raise InputError()
    return encoded


def _read(stream):
    total = 0
    chunks = []
    while total <= MAX_INPUT_BYTES:
        requested = min(65536, MAX_INPUT_BYTES + 1 - total)
        chunk = stream.read(requested)
        if type(chunk) is not bytes or len(chunk) > requested:
            raise InputError()
        if not chunk:
            break
        total += len(chunk)
        chunks.append(chunk)
    if total > MAX_INPUT_BYTES:
        raise InputError()
    return b''.join(chunks)


def _diagnostic(stderr, message, status):
    try:
        stderr.write(message)
        stderr.flush()
    except (OSError, ValueError):
        return 74
    return status


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        encoded = report(_read(stdin))
    except OSError:
        return _diagnostic(stderr, IO_FAILURE, 74)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        stdout.write(encoded)
        stdout.flush()
    except OSError:
        return _diagnostic(stderr, IO_FAILURE, 74)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(stdout=import_events._ExecutableOutput(sys.stdout.fileno()),
                          stderr=import_events._ExecutableOutput(sys.stderr.fileno())))
