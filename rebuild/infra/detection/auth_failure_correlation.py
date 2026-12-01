"""One passive fixed synthetic login rule; supplied NDJSON only, no actions."""
import base64
from datetime import timedelta
import json
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from infra.detection import import_events
    from packages.contracts.detection import event_provenance
finally:
    sys.path.pop(0)


SOURCE = 'synthetic-auth-fixture-v1'
MAPPING = 'synthetic-login-normalized-v1'
RULE = 'five-failed-logins-inclusive-60s-v1'
MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_RESULT_BYTES = 1024 * 1024
MAX_LOGIN_BYTES = 4096
INVALID_INPUT = b'auth_failure_correlation_invalid_input\n'
IO_FAILURE = b'auth_failure_correlation_io_failure\n'


class InputError(ValueError):
    pass


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()


def _time(value):
    return event_provenance._timestamp(value, role='fixture', optional=False).utc


def _utc(value):
    return value.isoformat().replace('+00:00', 'Z')


def _login(receipt):
    if receipt['byte_count'] > MAX_LOGIN_BYTES:
        return None, 'unsupported_event'
    failed = False
    try:
        text = base64.b64decode(receipt['original_base64'], validate=True).decode('utf-8', errors='strict')
        import_events._depth(text)
        value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    except (ValueError, TypeError, RecursionError, OverflowError):
        failed = True
    if failed or type(value) is not dict or set(value) not in (
            {'kind', 'outcome'}, {'kind', 'outcome', 'subject_key'}):
        return None, 'unsupported_event'
    if value['kind'] != 'login' or type(value['outcome']) is not str or value['outcome'] not in ('failure', 'success'):
        return None, 'unsupported_event'
    subject = value.get('subject_key')
    if subject is None:
        return None, 'subject_missing'
    if (type(subject) is not str or len(subject) != 72 or not subject.startswith('subject-')
            or any(c not in '0123456789abcdef' for c in subject[8:])):
        return None, 'unsupported_subject'
    return value, None


def report(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise InputError()
    text = raw.decode('utf-8', errors='strict')
    import_events._depth(text)
    value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    _closed(value, ('schema_version', 'source_id', 'mapping_version', 'window', 'batch_complete', 'batch_ndjson'))
    if (type(value['schema_version']) is not int or value['schema_version'] != 1
            or value['source_id'] != SOURCE or value['mapping_version'] != MAPPING
            or type(value['batch_complete']) is not bool or type(value['batch_ndjson']) is not str):
        raise InputError()
    _closed(value['window'], ('start', 'end'))
    start, end = _time(value['window']['start']), _time(value['window']['end'])
    if end < start or end - start > timedelta(days=1):
        raise InputError()
    unresolved = dict.fromkeys(('declared_incomplete', 'batch_refused', 'batch_malformed', 'batch_conflict',
                               'wrong_source', 'wrong_mapping', 'source_time_unknown', 'outside_window',
                               'subject_missing', 'unsupported_subject', 'unsupported_event'), 0)
    unresolved['declared_incomplete'] = int(not value['batch_complete'])
    refused = False
    try:
        admitted = json.loads(import_events.batch(value['batch_ndjson'].encode('utf-8', errors='strict')))
    except (ValueError, TypeError, RecursionError, OverflowError):
        refused = True
    if refused:
        summary = {'admission': 'refused', 'record_count': None,
                   'counts': {k: None for k in ('accepted', 'exact_duplicate', 'conflict', 'malformed')}}
        unresolved['batch_refused'] = 1
        receipts = []
    else:
        summary = {'admission': 'classified', 'record_count': admitted['record_count'], 'counts': admitted['counts']}
        unresolved['batch_malformed'] = admitted['counts']['malformed']
        unresolved['batch_conflict'] = admitted['counts']['conflict']
        receipts = admitted['receipts']
    subjects = {}
    supported = successes = 0
    for receipt in receipts:
        reason = None
        if receipt['source_id'] != SOURCE:
            reason = 'wrong_source'
        elif receipt['mapping_version'] != MAPPING:
            reason = 'wrong_mapping'
        elif receipt['event_time']['utc'] is None:
            reason = 'source_time_unknown'
        else:
            instant = _time(receipt['event_time']['utc'])
            if not start <= instant <= end:
                reason = 'outside_window'
        if reason:
            unresolved[reason] += 1
            continue
        login, reason = _login(receipt)
        if reason:
            unresolved[reason] += 1
            continue
        supported += 1
        if login['outcome'] == 'success':
            successes += 1
        else:
            subjects.setdefault(login['subject_key'], []).append((instant, receipt))
    correlations = []
    for subject in sorted(subjects):
        events = sorted(subjects[subject], key=lambda item: (item[0], item[1]['event_id'], item[1]['identity']))
        left = 0
        for right, (instant, _) in enumerate(events):
            while instant - events[left][0] > timedelta(seconds=60):
                left += 1
            if right - left + 1 >= 5:
                witness = events[left:right + 1]
                correlations.append({'subject_key': subject, 'interval_start_utc': _utc(witness[0][0]),
                    'interval_end_utc': _utc(witness[-1][0]), 'failure_count': len(witness),
                    'references': [{'receipt_identity': item['identity'],
                                    'sha256': item['sha256']} for _, item in witness]})
                break  # One earliest qualifying witness, not all possible windows.
    partial = any(unresolved.values())
    result = {'schema_version': 1, 'kind': 'offline_auth_failure_correlation', 'rule_version': RULE,
              'source_id': SOURCE, 'mapping_version': MAPPING,
              'window': {'start_utc': _utc(start), 'end_utc': _utc(end)}, 'batch': summary,
              'supported_login_count': supported, 'supported_success_count': successes,
              'admitted_failure_count': sum(len(items) for items in subjects.values()),
              'correlations': correlations, 'unresolved_counts': unresolved, 'has_unresolved': partial,
              'outcome': ('matched_with_unresolved' if partial else 'matched') if correlations else
                         ('unresolved' if partial else 'not_observed_in_supplied_batch'),
              'time_basis': 'source_event_time', 'ingest_time_used_for_rule': False,
              'source_completeness': 'unverified', 'actual_alert': 'not_established',
              'negative_verdict': 'not_established', 'actions': 'none'}
    encoded = (json.dumps(result, ensure_ascii=True, sort_keys=True,
                         separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
    if len(encoded) > MAX_RESULT_BYTES:
        raise InputError()
    return encoded


def _read(stream):
    chunks = []
    total = 0
    while total <= MAX_INPUT_BYTES:
        size = min(65536, MAX_INPUT_BYTES + 1 - total)
        chunk = stream.read(size)
        if type(chunk) is not bytes or len(chunk) > size:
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


def _diagnostic(stderr, message, status):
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
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        encoded = report(_read(stdin))
    except OSError:
        return _diagnostic(stderr, IO_FAILURE, 74)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _diagnostic(stderr, INVALID_INPUT, 2)
    try:
        _write(stdout, encoded)
    except (OSError, ValueError):
        return _diagnostic(stderr, IO_FAILURE, 74)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(stdout=import_events._ExecutableOutput(sys.stdout.fileno()),
                          stderr=import_events._ExecutableOutput(sys.stderr.fileno())))
