"""Pipe one bounded JSON document into an offline supplied-observation comparison."""
from dataclasses import asdict, fields
import json
import os
from pathlib import Path
import sys


# Direct script invocation works from any cwd; resolve code, never input paths.
_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from packages.contracts.detection import comparison, metrics
finally:
    sys.path.pop(0)


MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 24
INVALID_INPUT = b'offline_compare_invalid_input\n'
IO_FAILURE = b'offline_compare_io_failure\n'


class InputError(ValueError):
    pass


def _object(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise InputError()
    return value


def _array(value):
    if type(value) is not list or len(value) > metrics.MAX_EVENTS:
        raise InputError()
    return value


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise InputError()
        result[name] = value
    return result


def _constant(value):
    raise InputError()


def _bounded_depth(text):
    # Bound nesting before the recursive JSON parser; quoted brackets do not
    # count. Syntax and matching bracket types remain the parser's responsibility.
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


def _side(value, dataset, scope):
    _object(value, ('rule_version', 'observations'))
    observations = []
    for item in _array(value['observations']):
        _object(item, ('event_id', 'matched', 'supported', 'complete'))
        observations.append(metrics.Observation(**item))
    return comparison.ComparisonInput(dataset, tuple(observations), value['rule_version'], scope)


def _identity(value):
    return {'metrics': asdict(value.identity), 'metrics_digest': value.identity.digest,
            'scope': asdict(value.scope), 'observations_fingerprint': value.observations_fingerprint,
            'cache_key': value.cache_key}


def _differences(value):
    return {item.name: {'baseline': getattr(value, item.name).baseline,
                        'candidate': getattr(value, item.name).candidate,
                        'delta': getattr(value, item.name).delta}
            for item in fields(value)}


def document(raw):
    """Validate the entire wire input before constructing a result document."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_INPUT_BYTES:
        raise InputError()
    text = raw.decode('utf-8', errors='strict')
    _bounded_depth(text)
    wire = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_constant)
    _object(wire, ('schema_version', 'dataset', 'scope', 'baseline', 'candidate'))
    if type(wire['schema_version']) is not int or wire['schema_version'] != 1:
        raise InputError()
    data = _object(wire['dataset'], ('version', 'split', 'events', 'labels'))
    events = []
    for item in _array(data['events']):
        _object(item, ('event_id', 'fields'))
        events.append(metrics.Event.from_features(item['event_id'], item['fields']))
    labels = []
    for item in _array(data['labels']):
        _object(item, ('event_id', 'value'))
        labels.append(metrics.Label(**item))
    dataset = metrics.Dataset(data['version'], data['split'], tuple(events), tuple(labels))
    scope = comparison.Scope(**_object(wire['scope'], ('mapping_version', 'evaluator_version', 'backend_version')))
    result = comparison.compare(_side(wire['baseline'], dataset, scope),
                                _side(wire['candidate'], dataset, scope))
    return {'schema_version': 1, 'kind': 'offline_supplied_comparison',
            'baseline': _identity(result.baseline), 'candidate': _identity(result.candidate),
            'cache_key': result.cache_key, 'metrics': _differences(result.metrics),
            'coverage': _differences(result.coverage),
            'population': {'same_evaluable_population': result.same_evaluable_population,
                           'common_evaluable_count': result.common_evaluable_count},
            'semantics': 'candidate_minus_baseline; descriptive_only; different_populations_are_not_controlled_improvement'}


def main(argv=None, *, stdin=None, stdout=None, stderr=None):
    """0: result, 2: closed-contract refusal, 74: stream failure.

    Binary injected streams support focused tests; normal execution uses stdio.
    Input bytes/paths are never interpolated into errors or subprocess commands.
    """
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        stderr.write(INVALID_INPUT)
        return 2
    try:
        raw = _read(stdin)
        result = document(raw)
        encoded = (json.dumps(result, ensure_ascii=True, sort_keys=True,
                              separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')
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
    """Write all bytes directly; never queue failed pipe bytes for shutdown."""
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, value):
        remaining = memoryview(value)
        while remaining:
            count = os.write(self.descriptor, remaining)
            if count == 0:
                raise OSError("output_write_failed")
            remaining = remaining[count:]
        return len(value)

    def flush(self):
        pass


if __name__ == '__main__':
    # sys.stdout's buffer remains empty even on EPIPE, so interpreter shutdown
    # cannot reflush the failed result and replace main's fixed exit status.
    raise SystemExit(main(stdout=_ExecutableOutput(sys.stdout.fileno())))
