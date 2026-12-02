"""Fixed synthetic shape coverage, not a claim of population representativeness."""
from dataclasses import dataclass, field
import hashlib
import json
from uuid import UUID

from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from packages.contracts.investigation import exact_search as exact

VERSION = "synthetic-defensive-retrieval-v1"
QUERY_VERSION = "synthetic-defensive-queries-v1"
GOLD_VERSION = "synthetic-defensive-document-gold-v1"
SPLIT = "evaluation"
CASE_ID = str(UUID(int=890))


@dataclass(frozen=True, slots=True)
class DocumentDeclaration:
    key: str
    association_id: str
    content: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class QueryDeclaration:
    fixture_id: str
    literal: str = field(repr=False)
    purpose: str


# Entirely invented records; reserved documentation IP/domain names only.
DOCUMENTS = (
    DocumentDeclaration("auth", str(UUID(int=901)),
        b"2026-12-02T00:00:01Z event_id=EVT-0042 user=svc_backup host=ws-17 outcome=denied\n"
        b"failed login from 192.0.2.41; authentication failure.\n"),
    DocumentDeclaration("endpoint", str(UUID(int=902)),
        b"2026-12-02T00:00:02Z event_id=EVT-0042 host=ws-17 outcome=alert\n"
        b"process=powershell.exe argument=-EncodedCommand; synthetic execution alert.\n"),
    DocumentDeclaration("proxy", str(UUID(int=903)),
        b"2026-12-02T00:00:03Z event_id=EVT-0100 host=ws-17 destination=updates.vendor.example outcome=allowed\n"
        b"Note: blocked is a documentation field name, not this request outcome.\n"),
    DocumentDeclaration("dns", str(UUID(int=904)),
        b"2026-12-02T00:00:04Z event_id=EVT-0101 host=ws-22 qname=telemetry.lab.invalid outcome=blocked\n"
        b"Synthetic DNS policy enforcement event.\n"),
    DocumentDeclaration("runbook", str(UUID(int=905)),
        b"Approved backup runbook for user=svc_backup host=ws-99; snapshot completed.\n"
        b"This runbook quotes 'failed login' as a troubleshooting example; no authentication event occurred.\n"),
    DocumentDeclaration("auth-variant", str(UUID(int=906)),
        b"2026-12-02T00:00:05Z event_id=EVT-0043 host=ws-18 outcome=denied\n"
        b"Failed Login; Failed password; synthetic authentication rejection.\n"),
    DocumentDeclaration("international", str(UUID(int=907)),
        ("2026-12-02T00:00:06Z event_id=EVT-0044 host=ws-東京 outcome=denied\n"
         "認証失敗; connexion refusée; Zugriff verweigert.\n").encode("utf-8")),
    DocumentDeclaration("decomposed", str(UUID(int=908)),
        ("2026-12-02T00:00:07Z event_id=EVT-0045 host=ws-23 outcome=denied\n"
         "message=cafe\u0301 session refused; synthetic application authentication rejection.\n").encode("utf-8")),
)

# Queries are declared separately from gold. Neither retrieval backend sees purpose/gold.
QUERIES = (
    QueryDeclaration("q01-event-id", "EVT-0042", "shared_event_identifier"),
    QueryDeclaration("q02-host-id", "ws-17", "host_correlation"),
    QueryDeclaration("q03-auth-phrase", "failed login", "event_phrase_with_quoted_decoy"),
    QueryDeclaration("q04-case-variant", "FAILED LOGIN", "case_variant_same_event_intent"),
    QueryDeclaration("q05-exact-outcome", "outcome=blocked", "structured_field_value"),
    QueryDeclaration("q06-ambiguous-token", "blocked", "event_outcome_vs_documentation_decoy"),
    QueryDeclaration("q07-process", "powershell.exe", "process_identifier"),
    QueryDeclaration("q08-source-address", "192.0.2.41", "documentation_source_address"),
    QueryDeclaration("q09-japanese", "認証失敗", "multibyte_event_message"),
    QueryDeclaration("q10-french", "connexion refusée", "accented_phrase"),
    QueryDeclaration("q11-composed", "café", "canonical_equivalence_intent"),
    QueryDeclaration("q12-decomposed", "cafe\u0301", "original_combining_bytes"),
    QueryDeclaration("q13-absent-id", "EVT-9999", "supported_empty_gold"),
    QueryDeclaration("q14-no-terms", "!!!", "postgres_no_terms_unscored"),
    QueryDeclaration("q15-empty", "", "unsupported_empty_literal"),
    QueryDeclaration("q16-overlong", "x" * 257, "unsupported_search_byte_bound"),
)

# Independent human-style relevance judgments by document key, not search outputs.
# None means intentionally unlabelled/unscored; () is an assessed empty gold set.
GOLD_DOCUMENTS = (
    ("q01-event-id", ("auth", "endpoint")),
    ("q02-host-id", ("auth", "endpoint", "proxy")),
    ("q03-auth-phrase", ("auth", "auth-variant")),
    ("q04-case-variant", ("auth", "auth-variant")),
    ("q05-exact-outcome", ("dns",)),
    ("q06-ambiguous-token", ("dns",)),
    ("q07-process", ("endpoint",)),
    ("q08-source-address", ("auth",)),
    ("q09-japanese", ("international",)),
    ("q10-french", ("international",)),
    ("q11-composed", ("decomposed",)),
    ("q12-decomposed", ("decomposed",)),
    ("q13-absent-id", ()),
    ("q14-no-terms", None),
    ("q15-empty", None),
    ("q16-overlong", None),
)


@dataclass(frozen=True, slots=True)
class RetrievalFixture:
    corpus: exact.Snapshot = field(repr=False)
    queries: baseline.QueryFixtures = field(repr=False)
    gold: comparison.GoldDocumentLabels = field(repr=False)

    def metadata(self):
        # Gold identity binds declarations using the same public scoped document IDs.
        gold = tuple(sorted((entry.fixture_id, entry.query_identity, entry.documents) for entry in self.gold.labels))
        encoded = json.dumps([GOLD_VERSION, self.corpus.identity, baseline.query_set_identity(self.queries), gold],
                             ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        return {"schema_version": 1, "fixture_version": VERSION, "query_version": QUERY_VERSION,
            "gold_version": GOLD_VERSION, "split": SPLIT, "corpus_identity": self.corpus.identity,
            "query_set_identity": baseline.query_set_identity(self.queries),
            "declared_gold_identity": hashlib.sha256(encoded).hexdigest(),
            "documents": len(self.corpus.items), "queries": len(self.queries.queries),
            "labelled_queries": sum(entry.documents is not None for entry in self.gold.labels),
            "unlabelled_queries": sum(entry.documents is None for entry in self.gold.labels),
            "corpus_bytes": sum(item.declared_bytes for item in self.corpus.items),
            "unit": "document_identity_sets_v1", "origin": "invented_synthetic_only",
            "population_representativeness": "unverified", "current_authority": "unverified"}


def build_fixture():
    """Bind separately fixed declarations using shipped public admission/identities."""
    corpus = baseline.admit_corpus(exact.Snapshot(CASE_ID, tuple(exact.SuppliedEvidence(
        CASE_ID, document.association_id, 1, hashlib.sha256(document.content).hexdigest(),
        len(document.content), document.content) for document in DOCUMENTS)))
    queries = baseline.QueryFixtures(CASE_ID, corpus.identity, SPLIT, QUERY_VERSION,
                                    tuple(baseline.QueryFixture(query.fixture_id, query.literal) for query in QUERIES))
    ids = {document.key: postgres.document_identity(corpus, document.association_id) for document in DOCUMENTS}
    gold = comparison.GoldDocumentLabels(CASE_ID, corpus.identity, baseline.query_set_identity(queries), SPLIT,
        GOLD_VERSION, tuple(comparison.GoldQueryDocuments(key, baseline.query_fixture_identity(queries, key),
            None if selected is None else tuple(sorted(ids[name] for name in selected))) for key, selected in GOLD_DOCUMENTS))
    return RetrievalFixture(corpus, queries, gold)


def compare_fixture(connection):
    """Supplied trusted live SQL port only; caller owns transaction and logging."""
    fixture = build_fixture()
    return comparison.compare_document_retrieval(connection, fixture.corpus, fixture.queries, fixture.gold)
