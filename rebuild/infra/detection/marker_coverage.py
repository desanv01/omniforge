"""Offline supplied synthetic marker coverage; no probing or source query."""
import json
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
try:
    from infra.detection import import_events
    from packages.contracts.detection import event_provenance
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 20 * 1024 * 1024
MAX_RESULT_BYTES = 1024 * 1024
MAX_EXPECTED = 1000
INVALID_INPUT = b'supplied_marker_coverage_invalid_input\n'
IO_FAILURE = b'supplied_marker_coverage_io_failure\n'


class InputError(ValueError):
    pass


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()


def _utc(value):
    return value.isoformat().replace('+00:00', 'Z')


def report(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise InputError()
    text = raw.decode('utf-8', errors='strict')
    import_events._depth(text)
    value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    _closed(value, ('schema_version', 'source_id', 'mapping_version', 'window', 'expected_marker_ids', 'batch_ndjson'))
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        raise InputError()
    for key in ('source_id', 'mapping_version'):
        event_provenance._identity(value[key])
    _closed(value['window'], ('start', 'end'))
    start = event_provenance._timestamp(value['window']['start'], role='window', optional=False).utc
    end = event_provenance._timestamp(value['window']['end'], role='window', optional=False).utc
    if start > end:
        raise InputError()
    expected = value['expected_marker_ids']
    if type(expected) is not list or len(expected) > MAX_EXPECTED:
        raise InputError()
    for marker_id in expected:
        event_provenance._identity(marker_id)
    if len(set(expected)) != len(expected) or type(value['batch_ndjson']) is not str:
        raise InputError()
    refused = False
    try:
        imported = json.loads(import_events.batch(value['batch_ndjson'].encode('utf-8', errors='strict')))
    except (ValueError, TypeError, RecursionError, OverflowError):
        refused = True
    if refused:
        summary = {'admission': 'refused', 'record_count': None,
                   'counts': {key: None for key in ('accepted', 'exact_duplicate', 'conflict', 'malformed')}}
        receipts = []
    else:
        summary = {'admission': 'classified', 'record_count': imported['record_count'], 'counts': imported['counts']}
        receipts = imported['receipts']
    ambiguous_batch = refused or bool(summary['counts']['conflict'] or summary['counts']['malformed'])
    by_marker = {}
    for receipt in receipts:
        by_marker.setdefault(receipt['event_id'], []).append(receipt)
    markers = []
    for marker_id in sorted(expected):
        candidates = by_marker.get(marker_id, ())
        scoped = [item for item in candidates if item['source_id'] == value['source_id']]
        receipt = scoped[0] if len(scoped) == 1 else None
        event_time = ingest_time = None
        observed = False
        delayed = None
        if refused:
            reason = 'batch_refused'
        elif len(scoped) > 1:
            reason = 'ambiguous_receipts'
        elif receipt is None:
            if ambiguous_batch:
                reason = 'batch_evidence_unresolved'
            elif candidates:
                reason = 'wrong_source'
            else:
                reason = 'missing_supplied_marker'
        elif receipt['mapping_version'] != value['mapping_version']:
            reason = 'wrong_mapping'
        else:
            # Times come from admitted normalized receipts, using the same policy.
            event_time = receipt['event_time']['utc']
            ingest_time = receipt['ingest_time']['utc']
            if event_time is None:
                reason = 'source_time_unknown'
            else:
                instant = event_provenance._timestamp(event_time, role='event', optional=False).utc
                if not start <= instant <= end:
                    reason = 'outside_window'
                else:
                    observed = True
                    ingested = event_provenance._timestamp(ingest_time, role='ingest', optional=False).utc
                    delayed = ingested > end
                    reason = 'observed_delayed_ingest' if delayed else 'observed_in_window'
        markers.append({'marker_id': marker_id, 'disposition': 'observed' if observed else 'unresolved',
                        'reason': reason, 'receipt_identity': receipt['identity'] if receipt else None,
                        'event_time_utc': event_time, 'ingest_time_utc': ingest_time,
                        'delayed_ingest': delayed})
    observed_count = sum(item['disposition'] == 'observed' for item in markers)
    result = {'schema_version': 1, 'kind': 'supplied_marker_coverage',
              'source_id': value['source_id'], 'mapping_version': value['mapping_version'],
              'window': {'start_utc': _utc(start), 'end_utc': _utc(end)}, 'batch': summary,
              'counts': {'expected': len(expected), 'observed': observed_count,
                         'unresolved': len(expected) - observed_count,
                         'delayed_ingest': sum(item['delayed_ingest'] is True for item in markers)},
              'selected_fixture_coverage': observed_count / len(expected) if expected else None,
              'selected_fixture_complete': bool(expected) and observed_count == len(expected) and not ambiguous_batch,
              'has_unresolved': ambiguous_batch or observed_count < len(expected) or not expected,
              'source_completeness': 'unverified', 'alert_verdict': 'not_evaluated',
              'negative_verdict': 'not_established', 'markers': markers}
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


def _write(stream, value):
    # Same strict write-all/flush policy as the shipped backup verifier, kept
    # local to avoid coupling detection admission to backup-manifest imports.
    pending = memoryview(value)
    while pending:
        written = stream.write(pending)
        if type(written) is not int or not 0 < written <= len(pending):
            raise OSError()
        pending = pending[written:]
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
