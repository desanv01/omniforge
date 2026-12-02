"""PREPARED real PostgreSQL fixture; no runner, connection acquisition or I/O defaults.

Main alone provisions a NEW fixed derived schema with PROVISION_SQL and one
INITIALIZE_SQL row, records Namespace native OIDs/identity, qualifies the exact
disposable cluster/database and owns both supplied connections. apply_policy is
a trusted SESSION-level timeout/privacy configuration+verification callback,
called inside an explicitly owned preflight transaction on each connection.
It must disable client echo/parameter/error/audit content disclosure and provide
finite connect/statement/lock/idle bounds; no such policy is guessed here.
Never run this on a product database or an existing populated index namespace.
"""
from dataclasses import dataclass
import hashlib
from uuid import UUID

from sqlalchemy import text

from infra.investigation import postgres_full_text as candidate
from infra.investigation import versioned_full_text_index as v
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence


class ProfileError(ValueError):
    def __init__(self): super().__init__("Disposable versioned-index profile refused.")


def require(value):
    if not value: raise ProfileError()


def _select(connection, sql):
    with connection.begin():
        result = connection.execute(text(sql))
        try: return result.fetchall()
        finally: result.close()


@dataclass(frozen=True, slots=True)
class PreparedProfileReceipt:
    profile: str = candidate.PROFILE
    result: str = "synthetic_lifecycle_exercised"
    body_disclosure: str = "not_returned"
    scope: str = "dedicated_derived_namespace_only"


def exercise_versioned_index_profile(connection, competing_connection, namespace, *, apply_policy):
    """Actual SQL when explicitly invoked; NEVER executed in the worker assignment.

    Both connections remain caller-owned/open. Main owns logging, resource
    qualification, role/catalog integrity, teardown and bounded failure reporting.
    Successful return is not a product mount, byte citation or completeness proof.
    """
    failed = False
    try:
        require(connection is not competing_connection and callable(apply_policy))
        for port in (connection, competing_connection):
            require(not port.in_transaction() and port.closed is False and port.invalidated is False)
            with port.begin():
                require(apply_policy(port) is True)
        require(_select(connection, "SELECT pg_catalog.count(*) FROM omniforge_derived_fts_v1.heads") == [(0,)])
        require(_select(connection, "SELECT pg_catalog.count(*) FROM omniforge_derived_fts_v1.documents") == [(0,)])
        case = str(UUID(int=9201))
        def corpus(raw="alpha alpha βeta".encode("utf-8"), revision=1):
            return Snapshot(case, (SuppliedEvidence(case, str(UUID(int=9202)), revision,
                hashlib.sha256(raw).hexdigest(), len(raw), raw),))
        original = corpus()
        scope = v.declare_scope(original, expected_corpus_sha256=original.identity)
        current, clock = [scope], [1000]
        authority = lambda observed: observed == current[0]
        ports = dict(current_authority=authority, now_ms=lambda:clock[0])
        first, second = v.VersionedFullTextIndex(connection, namespace), v.VersionedFullTextIndex(competing_connection, namespace)
        def publish(snapshot, generation, expires=50000, observer=authority):
            return first.publish(snapshot, expected_corpus_sha256=snapshot.identity,
                expected_generation=generation, expires_ms=expires, current_authority=observer, now_ms=lambda:clock[0])
        def refused(action, port=connection):
            denied = False
            try: action()
            except v.IndexError: denied = True
            require(denied and not port.in_transaction())
        require(publish(original, 0).generation == 1)
        require(publish(original, 1).status == "unchanged")
        refused(lambda:publish(original, 0))
        with connection.begin():
            baseline = candidate.retrieve_postgres_full_text(connection, original, "alpha")
        result = first.search(scope, "alpha", expected_generation=1, **ports)
        require((result.status, result.documents, result.match_count) == (baseline.status, baseline.documents, baseline.match_count))
        require(first.search(scope, "!!!", expected_generation=1, **ports).status == "no_terms")
        require(first.search(scope, "absentterm", expected_generation=1, **ports).status == "no_matches")
        # Real lock competition: first holds the namespace row lock before its
        # authority callback. Second must hit the caller's finite lock timeout.
        competed = []
        def competing(observed):
            if not competed:
                competed.append(True)
                refused(lambda:second.search(scope, "alpha", expected_generation=1, **ports), competing_connection)
            return authority(observed)
        require(first.search(scope, "alpha", expected_generation=1,
            current_authority=competing, now_ms=lambda:clock[0]).status == "ranked")
        changed = corpus(b"gamma authoritative replacement", 2)
        changed_scope = v.declare_scope(changed, expected_corpus_sha256=changed.identity)
        current[0] = changed_scope
        observations = []
        def revoked(observed):
            observations.append(True)
            return len(observations) < 3 and authority(observed)
        refused(lambda:publish(changed, 1, observer=revoked))
        require(_select(connection, "SELECT generation FROM omniforge_derived_fts_v1.heads") == [(1,)])
        require(publish(changed, 1).generation == 2)
        refused(lambda:first.search(scope, "alpha", expected_generation=1, **ports))
        current[0] = scope
        require(publish(original, 2).generation == 3)  # Authoritative-original rebuild.
        clock[0] = 50000
        refused(lambda:first.search(scope, "alpha", expected_generation=3, **ports))
        require(publish(original, 3, expires=60000).generation == 4)
        denied = lambda observed: False
        refused(lambda:first.delete(scope, expected_generation=4, current_authority=denied, now_ms=lambda:clock[0]))
        require(first.delete(scope, expected_generation=4, **ports) == v.Deletion())
        require(_select(connection, "SELECT pg_catalog.count(*) FROM omniforge_derived_fts_v1.documents") == [(0,)])
        require(_select(connection, "SELECT generation,corpus_sha256,documents,original_bytes,expires_ms FROM omniforge_derived_fts_v1.heads") == [(5,None,0,0,0)])
        refused(lambda:publish(original, 0, expires=60000))
        require(publish(original, 5, expires=60000).generation == 6)
        restored = first.search(scope, "alpha", expected_generation=6, **ports)
        require(restored.documents == baseline.documents)
        empty = Snapshot(case, ())
        current[0] = v.declare_scope(empty, expected_corpus_sha256=empty.identity)
        require(publish(empty, 6, expires=60000).generation == 7)
        require(first.search(current[0], "alpha", expected_generation=7, **ports).status == "empty_corpus")
        require(first.delete(current[0], expected_generation=7, **ports) == v.Deletion())
        require(not connection.in_transaction() and not competing_connection.in_transaction())
        first.close(); second.close()
        require(connection.closed is False and competing_connection.closed is False)
        return PreparedProfileReceipt()
    except Exception:
        failed = True
    if failed: raise ProfileError()
