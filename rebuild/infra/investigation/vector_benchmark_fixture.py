"""Fixed D/E gold before any supplied vectors; no encoder, DB or runtime port."""
from dataclasses import dataclass, field
import hashlib
import json
from uuid import UUID

from infra.investigation.exact_retrieval_baseline import QueryFixture, QueryFixtures, Rate, query_fixture_identity, query_set_identity
from packages.contracts.investigation import embedding_observation as numeric
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence

VERSION = 'synthetic-vector-retrieval-v1'
DOCUMENTS = (
    ('D1', 'The nightly backup job finished and its archive passed validation.'),
    ('D2', 'The nightly backup job stopped because its destination disk was full.'),
    ('D3', 'A maintenance guide describes how to investigate a failed backup.'),
    ('D4', 'The endpoint sensor reported that a scheduled maintenance tool was allowed.'),
    ('D5', 'The proxy denied a request to the synthetic documentation site.'),
    ('D6', 'The audit file is truncated; the backup outcome was not recorded.'),
    ('E1', 'The user account was locked after repeated incorrect passwords.'),
    ('E2', 'The user signed in successfully after the password was reset.'),
    ('E3', 'The help page quotes an account lockout message as an example.'),
    ('E4', 'The application service could not start because its configuration file was missing.'),
    ('E5', 'The application service started successfully after its configuration was restored.'),
    ('E6', 'The network monitor recorded a routine permitted health check.'),
)
# Text and independent labels are source declarations, not nearest-neighbor outputs.
QUERIES = (
    ('Dq1', 'Which backup completed successfully?', ('D1',)),
    ('Dq2', 'Which backup could not write its archive?', ('D2',)),
    ('Dq3', 'What did the maintenance guide discuss?', ('D3',)),
    ('Dq4', 'Did the truncated audit prove that the backup failed?', None),
    ('Eq1', 'Find the unsuccessful authentication event.', ('E1',)),
    ('Eq2', 'Which record describes access being restored?', ('E2',)),
    ('Eq3', 'Find the service startup failure caused by an absent settings file.', ('E4',)),
    ('Eq4', 'Which record describes recovery of the application service?', ('E5',)),
    ('Eq5', 'Find the confirmed malware quarantine event.', ()),
    ('Eq6', 'What happened after the audit sensor stopped reporting?', None),
)


@dataclass(frozen=True, slots=True)
class Gold:
    fixture_id: str
    query_identity: str
    subjects: tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Split:
    name: str
    corpus: Snapshot = field(repr=False)
    queries: QueryFixtures = field(repr=False)
    subjects: tuple[numeric.Subject, ...]
    query_subjects: tuple[numeric.Subject, ...]
    gold: tuple[Gold, ...]
    unexpanded_associations: tuple[str, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class BenchmarkFixture:
    development: Split
    evaluation: Split
    foreign_control: Snapshot = field(repr=False)
    identity: str


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)


def _hash(value): return hashlib.sha256(_json(value).encode('ascii')).hexdigest()


def build_fixture():
    splits = []
    for prefix, name, case_int in (('D', 'development', 18601), ('E', 'evaluation', 18602)):
        case = str(UUID(int=case_int))
        originals, associations = [], {}
        for ordinal, (key, text) in enumerate(DOCUMENTS, 1):
            if key[0] != prefix: continue
            raw = text.encode('utf-8')  # Exact literal, no newline/BOM or normalization.
            association = str(UUID(int=18700+ordinal)); associations[key] = association
            originals.append(SuppliedEvidence(case, association, 1, hashlib.sha256(raw).hexdigest(), len(raw), raw))
        corpus = Snapshot(case, tuple(originals))
        queries = QueryFixtures(case, corpus.identity, name, 'synthetic-vector-queries-v1',
            tuple(QueryFixture(key, literal) for key, literal, _ in QUERIES if key[0] == prefix))
        query_set = query_set_identity(queries)
        subjects = {key: numeric.document_subject(corpus, association, expected_corpus_sha256=corpus.identity)
            for key, association in associations.items()}
        query_subjects, labels = [], []
        for key, literal, expected in QUERIES:
            if key[0] != prefix: continue
            identity = query_fixture_identity(queries, key)
            query_subjects.append(numeric.query_subject(case, corpus.identity, query_set, identity, literal))
            labels.append(Gold(key, identity, None if expected is None else tuple(sorted(subjects[item].identity for item in expected))))
        unexpanded = () if prefix == 'D' else (str(UUID(int=18801)),)
        splits.append(Split(name, corpus, queries, tuple(sorted(subjects.values(), key=lambda value: value.identity)),
            tuple(query_subjects), tuple(labels), unexpanded))
    # Deliberate duplicate bytes, different case/association/corpus binding. It is
    # an unscored isolation control, never a train/evaluation member or grant.
    shared = next(item for item in splits[1].corpus.items if item.association_id == str(UUID(int=18707)))
    foreign_case = str(UUID(int=18603))
    foreign = Snapshot(foreign_case, (SuppliedEvidence(foreign_case, str(UUID(int=18802)), 1,
        shared.sha256, shared.declared_bytes, shared.original_bytes),))
    manifest = [VERSION, 'synthetic-vector-gold-v1', [[split.name, split.corpus.identity,
        query_set_identity(split.queries), [[label.query_identity, label.subjects] for label in split.gold],
        list(split.unexpanded_associations)] for split in splits], foreign.identity]
    return BenchmarkFixture(splits[0], splits[1], foreign, _hash(manifest))


@dataclass(frozen=True, slots=True)
class Top2Score:
    returned: int
    expected: int
    matched: int
    missing: int
    extra: int
    precision_at_2: Rate
    recall_at_2: Rate | None


def score_top2(ranking, gold):
    """P@2 denominator is ALWAYS2, including complete zero/one-result sets.

    Missing observation or unknown gold is unassessed, never padded into a score.
    Complete short results occupy the two-slot retrieval budget with empty slots.
    """
    ranking = numeric.admit_ranking(ranking)
    def admit_gold():
        if gold is None: return None
        numeric._require(type(gold) is tuple and len(gold) <= numeric.MAX_MEMBERS)
        result = tuple(numeric._sha(value) for value in gold)
        numeric._require(len(set(result)) == len(result))
        return result
    gold = numeric._safe(admit_gold)
    if gold is None or ranking.status == 'unresolved': return None
    if not set(gold) <= {row.subject_identity for row in ranking.candidates}: raise numeric.EmbeddingScopeError()
    top = tuple(row.subject_identity for row in ranking.candidates[:2])
    matched = len(set(top) & set(gold))
    return Top2Score(len(top), len(gold), matched, len(gold)-matched, len(top)-matched,
        Rate(matched, 2), Rate(matched, len(gold)) if gold else None)


@dataclass(frozen=True, slots=True)
class QueryOutcome:
    query_identity: str
    gold_state: str
    ranking: numeric.Ranking | None
    score: Top2Score | None


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    split: str
    fixture_sha256: str
    recipe_sha256: str
    corpus_sha256: str
    queries: tuple[QueryOutcome, ...]
    assessed: int
    unlabelled: int
    unexpanded_members: int
    metadata_json: str = field(repr=False)


def evaluate_split(split, recipe, documents, queries, *, expected_fixture_sha256):
    """Supplied observations only, with no artifact, encoding or grant admission."""
    def admit():
        numeric._require(type(split) is str and len(split) <= 16 and split in ('development', 'evaluation'))
        fixture = build_fixture()  # Corpus/gold/control definitions precede observation admission.
        numeric._require(numeric._sha(expected_fixture_sha256) == fixture.identity)
        recipe_id = recipe.identity if type(recipe) is numeric.Recipe else None
        numeric._sha(recipe_id)
        selected = fixture.development if split == 'development' else fixture.evaluation
        numeric._require(type(documents) is tuple and len(documents) <= 8 and type(queries) is tuple and len(queries) <= 6)
        return fixture, selected, recipe_id, tuple(numeric.admit_observation(value) for value in documents), tuple(numeric.admit_observation(value) for value in queries)
    fixture, selected, recipe_id, documents, queries = numeric._safe(admit)
    expected_documents = {value.identity: value for value in selected.subjects}
    expected_queries = {value.identity: value for value in selected.query_subjects}
    for observations, expected in ((documents, expected_documents), (queries, expected_queries)):
        if any(value.subject.identity not in expected or value.subject != expected[value.subject.identity]
                or value.recipe.identity != recipe_id for value in observations):
            raise numeric.EmbeddingScopeError()
        if len({value.subject.identity for value in observations}) != len(observations): raise numeric.EmbeddingObservationError()
    supplied_queries = {value.subject.identity: value for value in queries}
    labels = {value.query_identity: value for value in selected.gold}
    outcomes = []
    for subject in sorted(selected.query_subjects, key=lambda value: value.query_identity):
        gold = labels[subject.query_identity].subjects
        observed = supplied_queries.get(subject.identity)
        ranking = (numeric.rank_supplied(observed, documents, expected_subjects=selected.subjects,
            expected_recipe_sha256=recipe_id) if observed is not None else None)
        score = score_top2(ranking, gold) if ranking is not None else None
        outcomes.append(QueryOutcome(subject.query_identity, 'unknown' if gold is None else 'known', ranking, score))
    # Projection is built only from freshly admitted/reconstructed owned values.
    # No raw asdict/deepcopy/canonical method on caller-supplied structures.
    rows = []
    for row in outcomes:
        score = row.score
        rows.append(dict(query_identity=row.query_identity, gold_state=row.gold_state,
            status='unresolved' if row.ranking is None else row.ranking.status,
            candidates=None if row.ranking is None or row.ranking.status == 'unresolved' else [
                dict(subject_identity=value.subject_identity, distance=value.distance) for value in row.ranking.candidates],
            score=None if score is None else dict(returned=score.returned, expected=score.expected, matched=score.matched,
                missing=score.missing, extra=score.extra, precision_at_2=[score.precision_at_2.numerator, 2],
                recall_at_2=None if score.recall_at_2 is None else [score.recall_at_2.numerator, score.recall_at_2.denominator])))
    assessed, unlabelled = sum(row.score is not None for row in outcomes), sum(row.gold_state == 'unknown' for row in outcomes)
    wire = _json(dict(schema_version=1, fixture_sha256=fixture.identity, split=split, corpus_sha256=selected.corpus.identity,
        recipe_sha256=recipe_id, queries=rows, assessed=assessed, unlabelled=unlabelled,
        unexpanded_members=len(selected.unexpanded_associations), coverage='six_admitted_members_only',
        unit='whole_original_embedding_subject_identity', authority='unverified_supplied_numeric_observations',
        quality_claim=False, model_executed=False, precision_denominator=2))
    if len(wire.encode('ascii')) > 32768: raise numeric.EmbeddingObservationError()
    return BenchmarkReport(split, fixture.identity, recipe_id, selected.corpus.identity, tuple(outcomes),
        assessed, unlabelled, len(selected.unexpanded_associations), wire)
