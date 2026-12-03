"""Pure supplied numeric observations; no encoder, artifact trust or authority."""
from dataclasses import dataclass, field
import hashlib
import json
import math
import struct

from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence

DIMENSIONS = 384
ENCODING = "ieee754-binary32-little-endian-positive-zero-v1"
MAX_MEMBERS = 8
MAX_INPUT_BYTES = 1024
NORM_TOLERANCE = 1e-5


class EmbeddingObservationError(ValueError):
    def __init__(self): super().__init__("Supplied embedding observation refused.")


class EmbeddingScopeError(ValueError):
    def __init__(self): super().__init__("Supplied embedding scope does not match.")


def _safe(action):
    failed = False
    try: result = action()
    except Exception: failed = True
    if failed: raise EmbeddingObservationError()
    return result


def _require(value):
    if value is not True: raise ValueError()


def _sha(value):
    _require(type(value) is str and len(value) == 64 and all(char in '0123456789abcdef' for char in value))
    return value


def _uuid(value):
    _require(type(value) is str and len(value) == 36)
    Snapshot(value, ())  # Public UUID admission; no supplied bytes or side effects.
    return value


def _integer(value, low, high):
    _require(type(value) is int and low <= value <= high)
    return value


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _hash(value):
    return hashlib.sha256(_json(value).encode('ascii')).hexdigest()


@dataclass(frozen=True, slots=True)
class Recipe:
    model_artifacts_sha256: str
    tokenizer_artifacts_sha256: str
    runtime_artifacts_sha256: str
    transform_sha256: str
    dimensions: int = DIMENSIONS
    encoding: str = ENCODING

    @property
    def identity(self): return _safe(lambda: _recipe_id(_recipe(self)))


def _recipe(value):
    _require(type(value) is Recipe)
    model, tokenizer, runtime, transform, dimension, encoding = (value.model_artifacts_sha256,
        value.tokenizer_artifacts_sha256, value.runtime_artifacts_sha256, value.transform_sha256,
        value.dimensions, value.encoding)
    _require(type(encoding) is str and len(encoding) <= 64 and encoding == ENCODING)
    _integer(dimension, DIMENSIONS, DIMENSIONS)
    return Recipe(_sha(model), _sha(tokenizer), _sha(runtime), _sha(transform), dimension, ENCODING)


def _recipe_id(value):
    return _hash(['supplied-embedding-recipe-v1', value.model_artifacts_sha256, value.tokenizer_artifacts_sha256,
        value.runtime_artifacts_sha256, value.transform_sha256, value.dimensions, value.encoding])


@dataclass(frozen=True, slots=True)
class Subject:
    kind: str
    case_id: str = field(repr=False)
    corpus_sha256: str
    association_id: str | None = field(repr=False)
    revision: int
    original_sha256: str
    original_bytes: int
    query_set_sha256: str | None
    query_identity: str | None

    @property
    def identity(self): return _safe(lambda: _subject_id(_subject(self)))


def _subject(value):
    _require(type(value) is Subject)
    kind, case, corpus, association, revision, digest, size, queries, query = (value.kind, value.case_id,
        value.corpus_sha256, value.association_id, value.revision, value.original_sha256,
        value.original_bytes, value.query_set_sha256, value.query_identity)
    _require(type(kind) is str and len(kind) <= 8 and kind in ('document', 'query'))
    _uuid(case); _sha(corpus); _sha(digest); _integer(size, 0, MAX_INPUT_BYTES)
    if kind == 'document':
        _uuid(association); _integer(revision, 1, 2**63-1)
        _require(queries is None and query is None)
    else:
        _require(association is None); _integer(revision, 0, 0)
        _sha(queries); _sha(query)
    return Subject(kind, case, corpus, association, revision, digest, size, queries, query)


def _subject_id(value):
    # New whole-original/query binding domain, not the FTS adapter's document ID
    # or a byte location. Later adapters must map exact original bindings explicitly.
    return _hash(['supplied-embedding-subject-v1', value.kind, value.case_id, value.corpus_sha256,
        value.association_id, value.revision, value.original_sha256, value.original_bytes,
        value.query_set_sha256, value.query_identity])


def _corpus(value):
    _require(type(value) is Snapshot)
    case, items = value.case_id, value.items
    _uuid(case)
    _require(type(items) is tuple and len(items) <= MAX_MEMBERS)
    detached = []
    for item in items:
        _require(type(item) is SuppliedEvidence)
        selected_case, association, revision, digest, size, raw = (item.case_id, item.association_id,
            item.revision, item.sha256, item.declared_bytes, item.original_bytes)
        _uuid(selected_case); _uuid(association); _integer(revision, 1, 2**63-1); _sha(digest)
        _integer(size, 0, MAX_INPUT_BYTES)
        _require(type(raw) is bytes and len(raw) == size)
        detached.append(SuppliedEvidence(selected_case, association, revision, digest, size, raw))
    return Snapshot(case, tuple(detached))


def document_subject(snapshot, association_id, *, expected_corpus_sha256):
    def build():
        expected = _sha(expected_corpus_sha256); association = _uuid(association_id)
        corpus = _corpus(snapshot)
        _require(corpus.identity == expected)
        selected = [item for item in corpus.items if item.association_id == association]
        _require(len(selected) == 1)
        item = selected[0]
        return Subject('document', corpus.case_id, expected, association, item.revision,
            item.sha256, item.declared_bytes, None, None)
    return _safe(build)


def query_subject(case_id, corpus_sha256, query_set_sha256, query_identity, literal):
    """Bind supplied query metadata/text; fixture must independently verify its ID."""
    def build():
        _uuid(case_id); _sha(corpus_sha256); _sha(query_set_sha256); _sha(query_identity)
        _require(type(literal) is str and len(literal) <= MAX_INPUT_BYTES)
        raw = literal.encode('utf-8')
        _require(len(raw) <= MAX_INPUT_BYTES)
        return Subject('query', case_id, corpus_sha256, None, 0, hashlib.sha256(raw).hexdigest(),
            len(raw), query_set_sha256, query_identity)
    return _safe(build)


def _vector(values):
    _require(type(values) is tuple and len(values) == DIMENSIONS)
    _require(all(type(value) is float and math.isfinite(value) and -1.0 <= value <= 1.0 for value in values))
    # Round once to binary32. Underflow can create negative zero, so normalize
    # zeros AFTER rounding, then pack again using an explicit portable byte order.
    rounded = struct.unpack('<384f', struct.pack('<384f', *values))
    rounded = tuple(0.0 if value == 0.0 else value for value in rounded)
    _require(abs(math.fsum(value*value for value in rounded)-1.0) <= NORM_TOLERANCE)
    raw = struct.pack('<384f', *rounded)
    return rounded, raw


def canonical_vector(values):
    """Exactly1536 bytes; all +/-0 and underflowed zeros become positive zero."""
    return _safe(lambda: _vector(values)[1])


@dataclass(frozen=True, slots=True)
class VectorObservation:
    subject: Subject
    recipe: Recipe
    vector_sha256: str
    components: tuple[float, ...] = field(repr=False)

    def metadata(self):
        def project():
            value = _observation(self)
            return dict(schema_version=1, subject_identity=_subject_id(value.subject),
                subject_kind=value.subject.kind, corpus_sha256=value.subject.corpus_sha256,
                original_sha256=value.subject.original_sha256, original_bytes=value.subject.original_bytes,
                revision=value.subject.revision, recipe_sha256=_recipe_id(value.recipe),
                vector_sha256=value.vector_sha256, dimensions=DIMENSIONS, vector_bytes=1536,
                encoding=ENCODING, authority='unverified_supplied_numeric_observation')
        return _safe(project)


def _observation(value):
    _require(type(value) is VectorObservation)
    subject, recipe, digest, components = value.subject, value.recipe, value.vector_sha256, value.components
    subject, recipe, digest = _subject(subject), _recipe(recipe), _sha(digest)
    rounded, raw = _vector(components)
    _require(hashlib.sha256(raw).hexdigest() == digest)
    return VectorObservation(subject, recipe, digest, rounded)


def admit_observation(value): return _safe(lambda: _observation(value))


def observe(subject, recipe, components, *, expected_recipe_sha256):
    """Construct an unverified supplied observation, never an inference receipt."""
    def build():
        admitted_subject, admitted_recipe = _subject(subject), _recipe(recipe)
        _require(_sha(expected_recipe_sha256) == _recipe_id(admitted_recipe))
        rounded, raw = _vector(components)
        return VectorObservation(admitted_subject, admitted_recipe, hashlib.sha256(raw).hexdigest(), rounded)
    return _safe(build)


def _cosine(left, right):
    denominator = math.sqrt(math.fsum(value*value for value in left)*math.fsum(value*value for value in right))
    similarity = math.fsum(a*b for a, b in zip(left, right))/denominator
    return max(0.0, min(2.0, 1.0-similarity))


@dataclass(frozen=True, slots=True)
class Candidate:
    subject_identity: str
    distance: float


@dataclass(frozen=True, slots=True)
class Ranking:
    status: str
    candidates: tuple[Candidate, ...]
    expected_members: int
    observed_members: int


def rank_supplied(query, documents, *, expected_subjects, expected_recipe_sha256):
    def admit():
        recipe = _sha(expected_recipe_sha256)
        _require(type(documents) is tuple and len(documents) <= MAX_MEMBERS
            and type(expected_subjects) is tuple and len(expected_subjects) <= MAX_MEMBERS)
        expected = tuple(_subject(value) for value in expected_subjects)
        _require(all(value.kind == 'document' for value in expected)
            and len({_subject_id(value) for value in expected}) == len(expected))
        return _observation(query), tuple(_observation(value) for value in documents), expected, recipe
    query, documents, expected, recipe = _safe(admit)
    identities = {_subject_id(value) for value in expected}
    # Scope checks only touch detached bounded primitives. Foreign/stale scope
    # refuses distinctly; absent observations remain an unresolved ranking.
    if (query.subject.kind != 'query' or _recipe_id(query.recipe) != recipe
            or any(value.case_id != query.subject.case_id or value.corpus_sha256 != query.subject.corpus_sha256 for value in expected)
            or any(value.subject.kind != 'document' or _recipe_id(value.recipe) != recipe
                or value.subject.case_id != query.subject.case_id or value.subject.corpus_sha256 != query.subject.corpus_sha256
                or _subject_id(value.subject) not in identities for value in documents)):
        raise EmbeddingScopeError()
    observed = tuple(_subject_id(value.subject) for value in documents)
    if len(set(observed)) != len(observed): raise EmbeddingObservationError()
    if set(observed) != identities:
        return Ranking('unresolved', (), len(expected), len(documents))
    candidates = tuple(sorted((Candidate(_subject_id(value.subject), _cosine(query.components, value.components))
        for value in documents), key=lambda value: (value.distance, value.subject_identity)))
    return Ranking('supported' if candidates else 'supported_empty', candidates, len(expected), len(documents))


def admit_ranking(value):
    def admit():
        _require(type(value) is Ranking)
        status, rows, expected, observed = value.status, value.candidates, value.expected_members, value.observed_members
        _require(type(status) is str and len(status) <= 32 and status in ('supported', 'supported_empty', 'unresolved'))
        _integer(expected, 0, MAX_MEMBERS); _integer(observed, 0, expected)
        _require(type(rows) is tuple and len(rows) <= MAX_MEMBERS)
        detached = []
        for row in rows:
            _require(type(row) is Candidate)
            identity, distance = row.subject_identity, row.distance
            _sha(identity)
            _require(type(distance) is float and math.isfinite(distance) and 0.0 <= distance <= 2.0)
            detached.append(Candidate(identity, distance))
        _require(len({row.subject_identity for row in detached}) == len(detached)
            and detached == sorted(detached, key=lambda row: (row.distance, row.subject_identity)))
        if status == 'unresolved': _require(not rows and observed < expected)
        else:
            _require(len(rows) == observed == expected and status == ('supported' if rows else 'supported_empty'))
        return Ranking(status, tuple(detached), expected, observed)
    return _safe(admit)
