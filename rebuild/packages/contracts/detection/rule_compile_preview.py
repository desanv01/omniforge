"""Closed Sigma-style numeric equality preview, no backend query generation."""
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import re
from uuid import UUID
from infra.detection import import_events
from packages.contracts.detection import rule_revision as revisions
from packages.contracts.detection import result_observation as truth

FIELDS = {'EventID': 'event_id', 'ProcessId': 'process_id', 'ParentProcessId': 'parent_process_id'}
PROFILE = 'sysmon-process-create-numeric-row-v1'
MAX_ROWS = 256
MAX_ROW_BYTES = 128 * 1024
CODES = {'invalid_input', 'pin_mismatch', 'unsupported_rule_shape', 'unsupported_logsource',
         'unsupported_condition', 'unsupported_field', 'unsupported_literal'}


class CompileError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class _Refusal(Exception):
    """Internal fixed diagnostic carrier, distinct from supplied exceptions."""
    __slots__ = ('code',)

    def __init__(self, code):
        self.code = code


@dataclass(frozen=True, slots=True)
class Mapping:
    revision: str
    fields: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class Predicate:
    row_field: str
    equals: int


@dataclass(frozen=True, slots=True)
class Compiled:
    rule_identity: str
    source_sha256: str
    mapping_sha256: str
    predicates: tuple[Predicate, ...]
    digest: str
    rule: revisions.RuleRevision = field(repr=False)
    mapping: Mapping = field(repr=False)


@dataclass(frozen=True, slots=True)
class Evaluation:
    compiled_digest: str
    input_digest: str
    matches: tuple[str, ...]
    nonmatches: tuple[str, ...]
    unknown: tuple[str, ...]
    complete_claim: bool
    observation: truth.Observation


def _fail(code):
    raise _Refusal(code)


def _safe(operation):
    code = 'invalid_input'
    try:
        return operation()
    except _Refusal as error:
        if type(error) is _Refusal:
            candidate = error.code
            if type(candidate) is str and candidate in CODES:
                code = candidate
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError, OverflowError):
        pass
    raise CompileError(code)


def _hash(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                             ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def _token(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', value) is None:
        _fail('invalid_input')


def _mapping(value):
    if type(value) is not Mapping:
        _fail('invalid_input')
    revision, fields = value.revision, value.fields
    _token(revision)
    if type(fields) is not tuple or not 1 <= len(fields) <= 3:
        _fail('invalid_input')
    clean, names = [], set()
    for pair in fields:
        if type(pair) is not tuple or len(pair) != 2 or any(type(item) is not str for item in pair):
            _fail('invalid_input')
        source, target = pair
        if source not in FIELDS or target != FIELDS[source] or source in names:
            _fail('unsupported_field')
        names.add(source)
        clean.append(pair)
    admitted = Mapping(revision, tuple(sorted(clean)))
    return admitted, _hash(dict(schema='numeric-sysmon-mapping-v1', profile=PROFILE, mapping=asdict(admitted)))


def mapping_digest(mapping):
    return _safe(lambda: _mapping(mapping)[1])


def compile_preview(rule, *, mapping, expected_rule_identity, expected_mapping_sha256):
    return _safe(lambda: _compile(rule, mapping, expected_rule_identity, expected_mapping_sha256))


def _compile(rule, mapping, rule_pin, mapping_pin):
    if type(rule) is not revisions.RuleRevision:
        _fail('invalid_input')
    rule = revisions.RuleRevision(*(getattr(rule, key) for key in
        ('rule_id', 'version', 'declared_format', 'source_bytes', 'ownership', 'parent_version', 'parent_identity', 'parent')))
    mapping, digest = _mapping(mapping)
    if type(rule_pin) is not str or type(mapping_pin) is not str or rule.identity != rule_pin or digest != mapping_pin:
        _fail('pin_mismatch')
    text = rule.source_bytes.decode('utf-8', errors='strict')
    import_events._depth(text)
    value = json.loads(text, object_pairs_hook=import_events._unique, parse_constant=import_events._constant)
    if type(value) is not dict or set(value) != {'title', 'id', 'logsource', 'detection'}:
        _fail('unsupported_rule_shape')
    if type(value['title']) is not str or not 1 <= len(value['title']) <= 256 or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value['title']):
        _fail('unsupported_rule_shape')
    if type(value['id']) is not str or str(UUID(value['id'])) != value['id'] or UUID(value['id']).version != 4 or value['id'] != rule.rule_id:
        _fail('pin_mismatch')
    if value['logsource'] != {'product': 'windows', 'category': 'process_creation'}:
        _fail('unsupported_logsource')
    detection = value['detection']
    if type(detection) is not dict or set(detection) != {'selection', 'condition'} or detection['condition'] != 'selection':
        _fail('unsupported_condition')
    selection = detection['selection']
    if type(selection) is not dict or not 1 <= len(selection) <= 3:
        _fail('unsupported_rule_shape')
    fields = dict(mapping.fields)
    predicates = []
    for name, literal in selection.items():
        if name not in fields:
            _fail('unsupported_field')
        if type(literal) is not int or not 0 <= literal < 2 ** (16 if name == 'EventID' else 32):
            _fail('unsupported_literal')
        predicates.append(Predicate(fields[name], literal))
    predicates = tuple(sorted(predicates, key=lambda item: item.row_field))
    identity = _hash(dict(schema='omniforge.rule-compile-preview.v1', profile=PROFILE,
                         rule_identity=rule.identity, source_sha256=rule.source_sha256,
                         mapping_sha256=digest, predicates=[asdict(item) for item in predicates]))
    return Compiled(rule.identity, rule.source_sha256, digest, predicates, identity, rule, mapping)


def evaluate(compiled, *, rows, batch_complete, fixture_id, fixture_revision):
    return _safe(lambda: _evaluate(compiled, rows, batch_complete, fixture_id, fixture_revision))


def _compiled(value):
    if type(value) is not Compiled:
        _fail('invalid_input')
    rule_id, source, mapping_id, digest, predicates, rule, mapping = (
        value.rule_identity, value.source_sha256, value.mapping_sha256, value.digest,
        value.predicates, value.rule, value.mapping)
    for scalar in (rule_id, source, mapping_id, digest):
        if type(scalar) is not str or re.fullmatch('[0-9a-f]{64}', scalar) is None:
            _fail('invalid_input')
    if type(predicates) is not tuple or not 1 <= len(predicates) <= 3:
        _fail('invalid_input')
    clean, names = [], set()
    for predicate in predicates:
        if type(predicate) is not Predicate:
            _fail('invalid_input')
        name, literal = predicate.row_field, predicate.equals
        if type(name) is not str or name not in FIELDS.values() or name in names:
            _fail('invalid_input')
        if type(literal) is not int or not 0 <= literal < 2 ** (16 if name == 'event_id' else 32):
            _fail('invalid_input')
        names.add(name)
        clean.append(Predicate(name, literal))
    return Compiled(rule_id, source, mapping_id, tuple(clean), digest, rule, mapping)


def _evaluate(compiled, rows, complete, fixture, revision):
    if type(compiled) is not Compiled or type(rows) is not tuple or len(rows) > MAX_ROWS or type(complete) is not bool:
        _fail('invalid_input')
    compiled = _compiled(compiled)
    admitted = _compile(compiled.rule, compiled.mapping, compiled.rule_identity, compiled.mapping_sha256)
    if (admitted.digest != compiled.digest or admitted.predicates != compiled.predicates
            or admitted.source_sha256 != compiled.source_sha256):
        _fail('pin_mismatch')
    _token(fixture)
    _token(revision)
    matches, misses, unknown, seen, inputs = [], [], [], set(), []
    for row in rows:
        if (type(row) is not dict or len(row) != 2 or any(type(key) is not str for key in row)
                or set(row) != {'row_id', 'fields'}):
            _fail('invalid_input')
        row_id, fields = row['row_id'], row['fields']
        _token(row_id)
        if row_id in seen or type(fields) is not dict or len(fields) > 3:
            _fail('invalid_input')
        seen.add(row_id)
        for key, value in fields.items():
            if type(key) is not str or key not in FIELDS.values() or type(value) is not int or not 0 <= value < 2 ** (16 if key == 'event_id' else 32):
                _fail('invalid_input')
        fields = dict(fields)
        inputs.append([row_id, fields])
        row_hash = _hash(['supplied-test-row-v1', row_id, fields])
        # Fixed profile requires EventID=1, even when the rule omits that field.
        if fields.get('event_id') != 1 or any(item.row_field not in fields for item in admitted.predicates):
            unknown.append(row_hash)
        elif all(fields[item.row_field] == item.equals for item in admitted.predicates):
            matches.append(row_hash)
        else:
            misses.append(row_hash)
    if len(json.dumps(inputs, ensure_ascii=True).encode('ascii')) > MAX_ROW_BYTES:
        _fail('invalid_input')
    inputs.sort(key=lambda item: item[0])
    input_digest = _hash(inputs)
    summary = dict(compiled_digest=admitted.digest, input_digest=input_digest, complete_claim=complete,
                   matches=sorted(matches), nonmatches=sorted(misses), unknown=sorted(unknown))
    outcome = 'unknown' if unknown or not complete else 'observed' if matches else 'empty'
    evidence = truth.report(observation_id='numeric-rule-preview', level='offline_match', supplied_outcome=outcome,
        provenance=truth.SyntheticProvenance(fixture, revision, input_digest),
        references=(truth.Reference('offline_correlation_receipt', admitted.digest, _hash(summary)),))
    return Evaluation(admitted.digest, input_digest, tuple(sorted(matches)), tuple(sorted(misses)),
                      tuple(sorted(unknown)), complete, evidence)
