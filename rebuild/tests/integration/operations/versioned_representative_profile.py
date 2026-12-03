"""Opt-in real two-connection PostgreSQL evaluation; no acquisition or runner.

Main provisions a fresh empty accepted derived namespace on a disposable cluster
and qualifies engine/image/database/role, privacy and finite timeout policy.
Both borrowed connections remain open. Retained-data settlement belongs to Main.
"""
from dataclasses import dataclass

from sqlalchemy import text

from infra.investigation import versioned_full_text_index as index
from infra.investigation import versioned_representative_comparison as evaluation

IDENTITY_SQL = """SELECT pg_catalog.pg_backend_pid() AS pid,
    pg_catalog.current_database() AS database, CURRENT_USER AS role, SESSION_USER AS session_role,
    d.oid::pg_catalog.int8 AS database_oid, r.oid::pg_catalog.int8 AS owner_oid,
    c.system_identifier::pg_catalog.text AS cluster,
    pg_catalog.current_setting('server_version_num') AS version,
    pg_catalog.current_setting('server_encoding') AS encoding
    FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba
    CROSS JOIN pg_catalog.pg_control_system() c WHERE d.datname=pg_catalog.current_database()"""


@dataclass(frozen=True, slots=True)
class ProfileReceipt:
    evaluation: evaluation.Evaluation
    publication_cost: evaluation.PhaseCost
    authorized_deletion_cost: evaluation.PhaseCost
    lifecycle: str = "fresh_generation_1_then_authorized_tombstone_2"
    connections: str = "two_distinct_observed_backends_remain_caller_owned"
    body_disclosure: str = "not_returned"
    actual_case_authority: str = "synthetic_callback_only"


def _one(connection, statement, parameters=None):
    result = connection.execute(text(statement), parameters or {})
    try:
        rows = result.mappings().fetchmany(2)
        evaluation._require(len(rows) == 1)
        return dict(rows[0])
    finally: result.close()


def exercise_versioned_representative_profile(connection, stateless_connection, namespace, *,
        enabled=False, apply_policy, current_authority, now_ms, tick_ns):
    """When enabled this runs actual SQL; worker preparation never invokes it.

    apply_policy is trusted SESSION timeout/privacy qualification, called inside
    an owned transaction on each port. It must match the admitted PG16.13 simple
    parser/locale/extension profile and forbid client/server body disclosure.
    Current authority must freshly admit the exact fixed synthetic scope, never
    derive authority from the receipt or stored generation. Clocks are trusted
    monotonic observation ports. No actual connection, pool or container closes
    occur here; caller owns independent positive settlement after this returns.
    """
    def exercise():
        evaluation._require(enabled is True and type(namespace) is index.Namespace and connection is not stateless_connection
            and all(callable(port) for port in (apply_policy, current_authority, now_ms, tick_ns)))
        supplied = evaluation.representative_fixture()
        scope = index.declare_scope(supplied.corpus, expected_corpus_sha256=evaluation.CORPUS)
        identities = []
        for port in (connection, stateless_connection):
            evaluation._require(port.closed is False and port.invalidated is False
                and not port.in_transaction() and port.get_isolation_level() == "READ COMMITTED")
            with port.begin():
                evaluation._require(apply_policy(port) is True)
                identities.append(_one(port, IDENTITY_SQL))
        first, second = identities
        evaluation._require(all(type(row['pid']) is int and row['pid'] > 1 for row in identities)
            and first['pid'] != second['pid']
            and all(first[key] == second[key] for key in ('database', 'role', 'session_role', 'database_oid', 'owner_oid', 'cluster'))
            and first['database_oid'] == namespace.database_oid and first['owner_oid'] == namespace.owner_oid
            and first['role'] == first['session_role']
            and all(row['version'] == '160013' and row['encoding'] == 'UTF8' for row in identities))
        with connection.begin():
            evaluation._require(_one(connection, "SELECT pg_catalog.count(*) AS count FROM omniforge_derived_fts_v1.heads")['count'] == 0
                and _one(connection, "SELECT pg_catalog.count(*) AS count FROM omniforge_derived_fts_v1.documents")['count'] == 0)
        handle = index.VersionedFullTextIndex(connection, namespace)
        def timed(phase, action):
            before = tick_ns()
            evaluation._require(type(before) is int and 0 <= before <= 2**63-1)
            result = action()
            after = tick_ns()
            evaluation._require(type(after) is int and before <= after <= before + index.MAX_LEASE_MS * 1_000_000)
            return result, evaluation.PhaseCost(phase, after-before)
        try:
            now = now_ms()
            evaluation._require(type(now) is int and 0 <= now <= 2**63-1-index.MAX_LEASE_MS)
            expires = now + 50000
            published, publication_cost = timed('publish_originals_and_vectors', lambda: handle.publish(supplied.corpus,
                expected_corpus_sha256=evaluation.CORPUS, expected_generation=0, expires_ms=expires,
                current_authority=current_authority, now_ms=now_ms))
            evaluation._require(type(published) is index.Publication and published.generation == 1
                and published.corpus_sha256 == evaluation.CORPUS and published.expires_ms == expires)
            with stateless_connection.begin():
                cursor = stateless_connection.exec_driver_sql('SET TRANSACTION READ ONLY')
                cursor.close()
                report = evaluation.evaluate_representative(stateless_connection, handle.search,
                    expected_corpus_sha256=evaluation.CORPUS, expected_query_set_sha256=evaluation.QUERIES,
                    expected_gold_sha256=evaluation.GOLD, generation=1, expires_ms=expires,
                    current_authority=current_authority, now_ms=now_ms, tick_ns=tick_ns)
            deleted, deletion_cost = timed('authorized_delete_to_tombstone', lambda: handle.delete(scope,
                expected_generation=1, current_authority=current_authority, now_ms=now_ms))
            evaluation._require(deleted == index.Deletion())
            with connection.begin():
                evaluation._require(_one(connection, "SELECT pg_catalog.count(*) AS count FROM omniforge_derived_fts_v1.documents")['count'] == 0)
                observed = _one(connection, "SELECT generation,corpus_sha256,documents,original_bytes,expires_ms FROM omniforge_derived_fts_v1.heads")
                evaluation._require(observed == dict(generation=2, corpus_sha256=None, documents=0, original_bytes=0, expires_ms=0))
            evaluation._require(not connection.in_transaction() and not stateless_connection.in_transaction()
                and connection.closed is False and stateless_connection.closed is False)
            # Callback and clock errors are not inherited public diagnostics.
            evaluation._require(current_authority(index.declare_scope(supplied.corpus, expected_corpus_sha256=evaluation.CORPUS)) is True)
            finished = now_ms()
            evaluation._require(type(finished) is int and now <= finished < expires)
            return ProfileReceipt(report, publication_cost, deletion_cost)
        finally:
            handle.close()  # Only closes the library handle, never borrowed ports.
    return evaluation._safe(exercise)
