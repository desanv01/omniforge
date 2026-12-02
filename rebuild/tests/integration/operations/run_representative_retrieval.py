"""Prepared read-only postgres-core paired retrieval; no import-time runtime I/O."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import logging
import re
import sys
import unittest
from unittest.mock import Mock, patch

from sqlalchemy import text

from infra.investigation import representative_retrieval_fixture as fixture
from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import postgres_full_text as postgres
from services.api.db import MIGRATION, engine_for, migration_at
from infra.core.doctor import _OwnedLifecycleLog
from tests.integration.core.worker_authority import snapshot, schema_projection

CORPUS = "1d7deb6d2546239f963937c8a0759c5de0b77eba47edaa51399edaed9a1010a6"
QUERIES = "faabb955a1aa5b315e24c8d028e06da3b354f1361888662c275d4d8e9c2e7b99"
GOLD = "0a9488111cf9a97232e60083f0d8e8d948dd3bf46d47382f90120b24f876365c"

# Local session policy, never persistent server/database changes. No supplied values.
LOCAL_POLICY = (
    "SET TRANSACTION READ ONLY",
    "SET LOCAL statement_timeout='5000ms'",
    "SET LOCAL lock_timeout='1000ms'",
    "SET LOCAL idle_in_transaction_session_timeout='10000ms'",
    "SET LOCAL log_statement='none'",
    "SET LOCAL log_min_duration_statement='-1'",
    "SET LOCAL log_min_duration_sample='-1'",
    "SET LOCAL log_statement_sample_rate='0'",
    "SET LOCAL log_transaction_sample_rate='0'",
    "SET LOCAL log_parameter_max_length='0'",
    "SET LOCAL log_parameter_max_length_on_error='0'",
    "SET LOCAL log_min_error_statement='panic'",
    "SET LOCAL log_min_messages='panic'",
    "SET LOCAL client_min_messages='error'",
)
EXPECTED_POLICY = {"transaction_read_only": "on", "statement_timeout": "5s", "lock_timeout": "1s",
    "idle_in_transaction_session_timeout": "10s", "log_statement": "none",
    "log_min_duration_statement": "-1", "log_min_duration_sample": "-1",
    "log_statement_sample_rate": "0", "log_transaction_sample_rate": "0",
    "log_parameter_max_length": "0", "log_parameter_max_length_on_error": "0",
    "log_min_error_statement": "panic", "log_min_messages": "panic", "client_min_messages": "error",
    "shared_preload_libraries": "", "session_preload_libraries": "", "local_preload_libraries": ""}
PROFILE_SQL = """SELECT pg_catalog.current_setting('server_version_num') AS version,
    pg_catalog.version() AS build,pg_catalog.current_setting('server_encoding') AS encoding,
    d.datctype AS ctype,d.datcollate AS collate,d.datlocprovider AS provider
    FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()"""
PARSER_SQL = """SELECT n.nspname AS config_namespace,c.cfgname,pn.nspname AS parser_namespace,p.prsname,
    dn.nspname AS dictionary_namespace,d.dictname,tn.nspname AS template_namespace,t.tmplname,
    ln.nspname AS lexize_namespace,l.proname AS lexize
    FROM pg_catalog.pg_ts_config c JOIN pg_catalog.pg_namespace n ON n.oid=c.cfgnamespace
    JOIN pg_catalog.pg_ts_parser p ON p.oid=c.cfgparser JOIN pg_catalog.pg_namespace pn ON pn.oid=p.prsnamespace
    JOIN pg_catalog.pg_ts_config_map m ON m.mapcfg=c.oid
    JOIN pg_catalog.pg_ts_dict d ON d.oid=m.mapdict JOIN pg_catalog.pg_namespace dn ON dn.oid=d.dictnamespace
    JOIN pg_catalog.pg_ts_template t ON t.oid=d.dicttemplate JOIN pg_catalog.pg_namespace tn ON tn.oid=t.tmplnamespace
    JOIN pg_catalog.pg_proc l ON l.oid=t.tmpllexize JOIN pg_catalog.pg_namespace ln ON ln.oid=l.pronamespace
    WHERE c.oid='pg_catalog.simple'::pg_catalog.regconfig"""
PARSER_EXPECTED = {"config_namespace": "pg_catalog", "cfgname": "simple", "parser_namespace": "pg_catalog",
    "prsname": "default", "dictionary_namespace": "pg_catalog", "dictname": "simple",
    "template_namespace": "pg_catalog", "tmplname": "simple", "lexize_namespace": "pg_catalog", "lexize": "dsimple_lexize"}
LIMIT_SQL = """WITH supplied AS (
    SELECT content FROM pg_catalog.jsonb_to_recordset(CAST(:documents AS pg_catalog.jsonb)) AS d(content pg_catalog.text)
), lexemes AS (
    SELECT u.lexeme,u.positions FROM supplied s CROSS JOIN LATERAL
      pg_catalog.unnest(pg_catalog.to_tsvector('pg_catalog.simple'::pg_catalog.regconfig,s.content))
      AS u(lexeme,positions,weights)
)
SELECT (SELECT pg_catalog.count(*) FROM supplied) AS documents,
    (SELECT pg_catalog.max(pg_catalog.octet_length(content)) FROM supplied) AS max_document_bytes,
    pg_catalog.count(*) AS lexemes,pg_catalog.max(pg_catalog.octet_length(lexeme)) AS max_lexeme_bytes,
    pg_catalog.max(pg_catalog.cardinality(positions)) AS max_frequency,
    (SELECT pg_catalog.max(pos) FROM lexemes CROSS JOIN LATERAL pg_catalog.unnest(positions) AS p(pos)) AS max_position
FROM lexemes"""


class ProofError(RuntimeError):
    pass


STAGES = ("preflight", "socket_cluster", "fixture_pins", "socket_identity", "engine_create", "engine_guard",
    "connection", "driver_binding", "transaction", "privacy", "identity", "migration", "profile", "catalog",
    "state_snapshot", "limits", "comparison", "state_preservation", "rollback", "connection_close", "disposal",
    "logger_restoration", "standalone_restoration", "complete")
_TRACE = ContextVar("representative_retrieval_trace", default=None)


class StageTrace:
    def __init__(self):
        self.visited, self.failures = [], []
    def enter(self, stage):
        if type(stage) is not str or stage not in STAGES or len(self.visited) >= 64:
            raise ProofError("closed_diagnostic")
        self.visited.append(stage)
    def fail(self, *, propagated=False):
        if self.visited and (not propagated or not self.failures):
            stage = self.visited[-1]
            if stage not in self.failures:
                self.failures.append(stage)
    def metadata(self):
        return {"stage": self.failures[0] if self.failures else self.visited[-1] if self.visited else "preflight",
                "breadcrumbs": list(self.visited), "failed_stages": list(self.failures)}


def stage(value):
    trace = _TRACE.get()
    if trace is not None:
        trace.enter(value)


def _failure(*, propagated=False):
    trace = _TRACE.get()
    if trace is not None:
        trace.fail(propagated=propagated)


def require(value):
    if not value:
        _failure()
        raise ProofError("qualification_or_settlement")


class StageLifecycleLog(_OwnedLifecycleLog):
    def warning(self, *_args, **_kwargs):
        _failure()
        super().warning()
    warn = error = exception = critical = warning
    def log(self, level, *_args, **_kwargs):
        if level >= logging.WARNING:
            _failure()
        super().log(level)


@contextmanager
def owned_engine(settings):
    """Protect the engine and its ORIGINAL pool through all cleanup/restore."""
    stage("engine_create")
    engine = engine_for(settings)
    original_pool = engine.pool
    sink = StageLifecycleLog()
    failed = cancelled = False
    try:
        stage("engine_guard")
        sink.install(engine)
        require(sink.active and not sink.failed and len(sink.originals) == 2
                and engine.logger is sink and original_pool.logger is sink)
        yield engine
    except KeyboardInterrupt:
        _failure(propagated=True)
        cancelled = True
    except Exception:
        _failure(propagated=True)
        failed = True
    finally:
        try:
            require(original_pool.checkedout() == 0)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        # A partial installation never releases a checkout, but still has to
        # protect both original owners before any disposal attempt.
        if engine.logger is sink and original_pool.logger is sink:
            stage("disposal")
            try:
                engine.dispose()
            except KeyboardInterrupt:
                _failure()
                cancelled = True
            except Exception:
                _failure()
                failed = True
        else:
            failed = True
        try:
            require(original_pool.checkedout() == 0)
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
        stage("logger_restoration")
        try:
            sink.restore()
        except KeyboardInterrupt:
            _failure()
            cancelled = True
        except Exception:
            _failure()
            failed = True
        # Verify restoration structurally. If interruption cut restore short,
        # settle each remaining owned binding once without formatting errors.
        for owner, had_local, previous in reversed(sink.originals):
            try:
                restored = (('logger' in vars(owner)) == had_local and getattr(owner, 'logger', None) is previous)
                if not restored:
                    failed = True
                    if had_local:
                        owner.logger = previous
                    elif 'logger' in vars(owner):
                        del owner.logger
                require(('logger' in vars(owner)) == had_local and getattr(owner, 'logger', None) is previous)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
        if sink.failed:
            # Swallowed pool cleanup warnings belong to disposal/close, not
            # restored logger bindings; preserve an earlier concrete failure.
            trace = _TRACE.get()
            if trace is not None and not trace.failures:
                trace.failures.append("disposal")
        failed = failed or sink.failed or sink.active
    if cancelled:
        raise KeyboardInterrupt()
    if failed:
        raise ProofError("qualification_or_settlement")


@contextmanager
def owned_connection(engine):
    stage("connection")
    conn = engine.connect()
    failed = cancelled = False
    try:
        yield conn
    except KeyboardInterrupt:
        _failure(propagated=True)
        cancelled = True
    except Exception:
        _failure(propagated=True)
        failed = True
    finally:
        stage("connection_close")
        try:
            conn.close()
        except KeyboardInterrupt:
            _failure()
            cancelled = True
        except Exception:
            _failure()
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    if failed:
        raise ProofError("qualification_or_settlement")


def bounded_rows(conn, sql, params=None, bound=64):
    require(conn.closed is False and conn.invalidated is False)
    result = conn.execute(text(sql), params or {})
    try:
        rows = result.mappings().fetchmany(bound + 1)
        require(len(rows) <= bound)
        return tuple(dict(row) for row in rows)
    finally:
        result.close()


def one(conn, sql, params=None):
    rows = bounded_rows(conn, sql, params, 1)
    require(len(rows) == 1)
    return rows[0]


def pinned_fixture():
    supplied = fixture.build_fixture()
    metadata = supplied.metadata()
    require(metadata == {"schema_version": 1, "fixture_version": "synthetic-defensive-retrieval-v1",
        "query_version": "synthetic-defensive-queries-v1", "gold_version": "synthetic-defensive-document-gold-v1",
        "split": "evaluation", "corpus_identity": CORPUS, "query_set_identity": QUERIES, "declared_gold_identity": GOLD,
        "documents": 8, "queries": 16, "labelled_queries": 13, "unlabelled_queries": 3, "corpus_bytes": 1156,
        "unit": "document_identity_sets_v1", "origin": "invented_synthetic_only",
        "population_representativeness": "unverified", "current_authority": "unverified"})
    return supplied


def profile(row):
    require(set(row) == {"version", "build", "encoding", "ctype", "collate", "provider"})
    require(type(row["version"]) is str and re.fullmatch(r"[0-9]{6}", row["version"]) is not None
            and 160000 <= int(row["version"]) < 190000 and row["encoding"] == "UTF8"
            and type(row["build"]) is str and 1 <= len(row["build"]) <= 1024 and row["provider"] == "c")
    require(all(type(row[key]) is str and re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", row[key]) for key in ("ctype", "collate")))
    return {"server_version_num": row["version"], "server_build_sha256": hashlib.sha256(row["build"].encode()).hexdigest(),
            "encoding": "UTF8", "lc_ctype": row["ctype"], "lc_collate": row["collate"], "locale_provider": row["provider"],
            "parser": "pg_catalog.default", "dictionary": "pg_catalog.simple", "profile": postgres.PROFILE}


def identity(conn, driver, expected):
    from tests.integration.operations.backup_restore_fixture import IDENTITY_SQL
    observed = one(conn, IDENTITY_SQL)
    require(observed["database_name"] == expected["database_name"] == driver.DATABASE
            and observed["role"] == expected["role"] == driver.USER
            and observed["database_oid"] == expected["database_oid"]
            and observed["system_identifier"] == expected["system_identifier"]
            and observed["server_port"] == driver.PORT)
    require(one(conn, "SELECT session_user AS role")["role"] == expected["session_role"] == driver.USER)


@contextmanager
def read_only(conn):
    stage("transaction")
    require(conn.closed is False and conn.invalidated is False and conn.get_isolation_level() == "READ COMMITTED")
    transaction = conn.begin()
    failed = cancelled = False
    try:
        stage("privacy")
        for statement in LOCAL_POLICY:
            result = conn.execute(text(statement))
            result.close()
        policy = {name: one(conn, "SELECT pg_catalog.current_setting(:name) AS value", {"name": name})["value"]
                  for name in EXPECTED_POLICY}
        require(policy == EXPECTED_POLICY)
        yield
        require(one(conn, "SELECT pg_catalog.current_setting('transaction_read_only') AS value")["value"] == "on")
    except KeyboardInterrupt:
        _failure(propagated=True)
        cancelled = True
    except Exception:
        _failure(propagated=True)
        failed = True
    finally:
        stage("rollback")
        try:
            transaction.rollback()
        except KeyboardInterrupt:
            _failure()
            cancelled = True
        except Exception:
            _failure()
            failed = True
        try:
            require(not conn.in_transaction())
        except KeyboardInterrupt:
            cancelled = True
        except Exception:
            failed = True
    if cancelled:
        raise KeyboardInterrupt()
    if failed:
        raise ProofError("qualification_or_settlement")


def limits(conn, supplied):
    # Per-document byte size bounds the possible raw token size too. Real vector
    # positions/frequencies are observed rather than inferred from corpus bytes.
    documents = json.dumps([{"content": item.original_bytes.decode("utf-8")} for item in supplied.corpus.items], ensure_ascii=True)
    actual = one(conn, LIMIT_SQL, {"documents": documents})
    require(set(actual) == {"documents", "max_document_bytes", "lexemes", "max_lexeme_bytes", "max_frequency", "max_position"}
            and all(type(value) is int for value in actual.values()) and actual["documents"] == 8
            and 0 < actual["max_document_bytes"] < 512 and 0 < actual["lexemes"] < 512
            and 0 < actual["max_lexeme_bytes"] < 512 and 0 < actual["max_frequency"] < 128
            and 0 < actual["max_position"] < 1024)
    return actual


def report_receipt(report, supplied):
    require(type(report) is comparison.DocumentComparison and report.corpus_identity == CORPUS
            and report.query_set_identity == QUERIES and report.query_count == 16 and report.unlabelled == 3
            and report.unit == "document_identity_sets_v1" and report.authority == "unverified")
    complete = {"supported", "supported_empty"}
    statuses = {"supported", "supported_empty", "unsupported", "no_terms", "truncated", "unresolved"}
    for query in report.queries:
        require(query.exact.status in statuses and query.postgres.status in statuses)
        assessed = query.gold_identity is not None and query.exact.status in complete and query.postgres.status in complete
        require((query.scores is not None) == assessed)
        # Unknown or capped observations are never admitted as empty candidates.
        for candidate in (query.exact, query.postgres):
            if candidate.status not in complete:
                require(candidate.documents is None)
    require(report.jointly_assessed == sum(query.scores is not None for query in report.queries)
            and report.unassessed == 16 - report.jointly_assessed)
    wire = report.canonical_json()
    require(len(wire.encode("ascii")) <= comparison.MAX_REPORT_BYTES)
    # No raw fixture UUIDs, document content or complete scored query literals.
    require(supplied.corpus.case_id not in wire and all(item.association_id not in wire for item in supplied.corpus.items))
    require(all(item.original_bytes.decode("utf-8") not in wire for item in supplied.corpus.items))
    return {"comparison": json.loads(wire), "comparison_identity": report.identity,
            "unknown_or_capped": sum(query.exact.status in {"unresolved", "truncated"}
                                     or query.postgres.status in {"unresolved", "truncated"} for query in report.queries)}


def engine_privacy(engine):
    # SQLAlchemy's shipped default is None (disabled); False is also disabled.
    # Do not treat truthy echo/debug or enabled external loggers as safe.
    require((engine.echo is False or engine.echo is None) and engine.hide_parameters is True
            and not logging.getLogger("sqlalchemy.engine.Engine").isEnabledFor(logging.INFO)
            and not logging.getLogger("psycopg").isEnabledFor(logging.DEBUG))


def prove(driver, settings, container, cluster):
    stage("fixture_pins")
    supplied = pinned_fixture()  # Before any corpus parameters enter SQL.
    stage("socket_identity")
    expected = driver.socket_identity(container, driver.DATABASE, cluster)
    with owned_engine(settings) as engine:
        engine_privacy(engine)
        require(engine.pool.checkedout() == 0)
        with owned_connection(engine) as conn:
            stage("driver_binding")
            import psycopg
            require(type(conn.connection.driver_connection) is psycopg.Connection
                    and conn.connection.driver_connection.cursor_factory is psycopg.Cursor)
            with read_only(conn):
                stage("identity")
                identity(conn, driver, expected)
                stage("migration")
                require(migration_at(conn) == MIGRATION)
                stage("profile")
                qualified = profile(one(conn, PROFILE_SQL))
                stage("catalog")
                parser = bounded_rows(conn, PARSER_SQL)
                require(bool(parser) and all(row == PARSER_EXPECTED for row in parser))
                require(bounded_rows(conn, "SELECT extname FROM pg_catalog.pg_extension ORDER BY extname") == ({"extname": "plpgsql"},))
                stage("state_snapshot")
                before, schema = snapshot(conn), schema_projection(conn)
                stage("limits")
                parser_limits = limits(conn, supplied)  # First synthetic evidence parameters.
                stage("comparison")
                report = comparison.compare_document_retrieval(conn, supplied.corpus, supplied.queries, supplied.gold)
                receipt = report_receipt(report, supplied)
                stage("state_preservation")
                require(snapshot(conn) == before and schema_projection(conn) == schema)
                stage("identity")
                identity(conn, driver, expected)
            # Fresh read-only observation after rollback proves local transaction
            # settlement plus unchanged selected core outside the retrieval TX.
            with read_only(conn):
                stage("identity")
                identity(conn, driver, expected)
                stage("state_preservation")
                require(snapshot(conn) == before and schema_projection(conn) == schema)
        require(engine.pool.checkedout() == 0)
        stage("socket_identity")
        require(driver.socket_identity(container, driver.DATABASE, cluster) == expected)
    return {"schema_version": 1, "status": "observed", "fixture": supplied.metadata(), "postgres": qualified,
            "parser_limits": parser_limits, **receipt, "read_only": True, "selected_core_preserved": True,
            "checked_out": 0, "quality_claim": False, "actual_case_authority": "unverified"}


def main():
    try:
        stage("preflight")
        # Reuses delivered Main-owned driver; missing driver is a real gate.
        from tests.integration.operations import run_backup_restore as driver
        _, settings, _, container = driver.ci_environment()
        stage("socket_cluster")
        # No helper-owned unprotected engine: socket cluster plus prove's
        # guarded SQL endpoint correlation preserves the same OID/role/cluster checks.
        cluster = driver.sql(container, driver.DATABASE,
            "SELECT system_identifier::text FROM pg_control_system()", "container_cluster").strip().decode("ascii")
        require(re.fullmatch(r"[1-9][0-9]{0,19}", cluster) is not None)
        result = prove(driver, settings, container, cluster)
    except Exception:
        _failure(propagated=True)
        return 1, {"schema_version": 1, "status": "refused"}
    # Unknown/capped observations remain in metadata but cannot pass a genuine
    # completed proof. Expected unsupported/no-term cases remain unscored.
    return (1 if result["unknown_or_capped"] else 0), result


def _standalone():
    """Redact driver cancellation channels only for this standalone command."""
    original = []
    failed = cancelled = False
    code = 1
    trace = StageTrace()
    token = _TRACE.set(trace)
    result = {"schema_version": 1, "status": "refused"}
    try:
        for name in ("psycopg", "sqlalchemy.dialects.postgresql"):
            logger = logging.getLogger(name)
            original.append((logger, logger.disabled))
            logger.disabled = True
        code, result = main()
    except KeyboardInterrupt:
        _failure(propagated=True)
        cancelled = True
    except Exception:
        _failure(propagated=True)
        failed = True
    finally:
        stage("standalone_restoration")
        for logger, disabled in reversed(original):
            try:
                logger.disabled = disabled
                require(logger.disabled is disabled)
            except KeyboardInterrupt:
                _failure()
                cancelled = True
            except Exception:
                _failure()
                failed = True
        _TRACE.reset(token)
    if cancelled:
        result, code = {"schema_version": 1, "status": "cancelled"}, 130
    elif failed:
        result, code = {"schema_version": 1, "status": "refused"}, 1
    if code == 0:
        trace.enter("complete")
    # Only here, after owned cleanup and verified standalone logger restoration,
    # may diagnostics leave the process. Every stage value is a source constant.
    result = {**result, **trace.metadata()}
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    return code


class InertTests(unittest.TestCase):
    def test_exact_fixture_pins_and_changed_gold_rejected(self):
        pinned_fixture()
        with patch.object(fixture.RetrievalFixture, "metadata", return_value={}):
            with self.assertRaises(ProofError):
                pinned_fixture()

    def test_actual_metadata_preserves_observed_scores_and_exclusions(self):
        from tests.contracts.investigation.test_representative_retrieval_fixture import FakePort
        supplied = pinned_fixture()
        report = comparison.compare_document_retrieval(FakePort(supplied), supplied.corpus, supplied.queries, supplied.gold)
        receipt = report_receipt(report, supplied)
        self.assertEqual(receipt["comparison"], json.loads(report.canonical_json()))
        self.assertEqual(receipt["unknown_or_capped"], 0)
        self.assertEqual(report.jointly_assessed, 13)
        self.assertTrue(any(q.scores and q.scores.delta.extra != 0 for q in report.queries))
        self.assertTrue(any(q.postgres.ranking for q in report.queries))
        self.assertTrue(all(q.scores is None for q in report.queries if q.gold_identity is None))
        failed = FakePort(supplied)
        failed.execute = Mock(side_effect=RuntimeError("synthetic private driver detail"))
        unresolved = comparison.compare_document_retrieval(failed, supplied.corpus, supplied.queries, supplied.gold)
        unknown = report_receipt(unresolved, supplied)
        self.assertEqual(unknown["unknown_or_capped"], 14)
        self.assertEqual(unresolved.jointly_assessed, 0)
        self.assertIsNone(unresolved.aggregate)
        self.assertTrue(all(q.scores is None for q in unresolved.queries))

    def test_profile_is_metadata_and_bad_encoding_provider_version_refuse(self):
        row = {"version": "160013", "build": "synthetic build", "encoding": "UTF8", "ctype": "en_US.utf8",
               "collate": "en_US.utf8", "provider": "c"}
        self.assertEqual(profile(row)["server_version_num"], "160013")
        for change in ({"encoding": "LATIN1"}, {"provider": "i"}, {"version": "150000"}):
            with self.assertRaises(ProofError):
                profile(row | change)

    def test_read_only_policy_and_rollback_on_success_and_failure(self):
        module = sys.modules[__name__]
        conn = Mock(closed=False, invalidated=False)
        conn.get_isolation_level.return_value = "READ COMMITTED"
        conn.in_transaction.return_value = False
        def setting(connection, sql, params=None):
            return {"value": EXPECTED_POLICY[params["name"]] if params else "on"}
        with patch.object(module, "one", side_effect=setting):
            with read_only(conn):
                pass
            conn.begin.return_value.rollback.assert_called_once()
            with self.assertRaises(ProofError):
                with read_only(conn):
                    raise RuntimeError("synthetic")
            self.assertEqual(conn.begin.return_value.rollback.call_count, 2)
        self.assertTrue(all(str(call.args[0]) in LOCAL_POLICY for call in conn.execute.call_args_list))
        self.assertTrue(all("LOCAL" in sql or sql == "SET TRANSACTION READ ONLY" for sql in LOCAL_POLICY))

    def test_bounded_result_settlement_even_on_excess_rows(self):
        conn = Mock(closed=False, invalidated=False)
        result = conn.execute.return_value
        result.mappings.return_value.fetchmany.return_value = [{}, {}]
        with self.assertRaises(ProofError):
            one(conn, "SELECT 1")
        result.close.assert_called_once()
        result.mappings.return_value.fetchmany.assert_called_once_with(2)

    def test_real_sqlalchemy_pool_failures_latch_without_formatting_and_restore(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from sqlalchemy.engine import Engine, URL
        from sqlalchemy.engine.default import DefaultDialect
        from sqlalchemy.pool import QueuePool
        module = sys.modules[__name__]
        formats = []
        class PrivateFailure(Exception):
            def __str__(self):
                formats.append(True)
                raise AssertionError("Never format cleanup detail")
        dbapi = Mock()
        dbapi.rollback.side_effect = PrivateFailure("PRIVATE_POOL_CLEANUP_SENTINEL")
        dbapi.close.side_effect = PrivateFailure("PRIVATE_POOL_CLEANUP_SENTINEL")
        pool = QueuePool(lambda: dbapi)
        engine = Engine(pool, DefaultDialect(), URL.create("postgresql"), hide_parameters=True)
        previous = [(owner, 'logger' in vars(owner), owner.logger) for owner in (engine, pool)]
        output = StringIO()
        with redirect_stderr(output), patch.object(module, "engine_for", return_value=engine):
            with self.assertRaises(ProofError):
                with owned_engine(None) as owned:
                    proxy = owned.raw_connection()
                    proxy.close()  # Real pool reset failure then invalidation/close failure.
        self.assertEqual(formats, [])
        self.assertNotIn("PRIVATE_POOL_CLEANUP_SENTINEL", output.getvalue())
        self.assertEqual(pool.checkedout(), 0)
        self.assertEqual(dbapi.rollback.call_count, 1)
        self.assertEqual(dbapi.close.call_count, 1)
        for owner, had_local, original in previous:
            self.assertIs(owner.logger, original)
            self.assertEqual('logger' in vars(owner), had_local)

    def test_cancellation_work_rollback_close_dispose_fixed_130_after_cleanup(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO
        from types import SimpleNamespace
        module = sys.modules[__name__]
        for phase in ("work", "rollback", "close", "dispose"):
            with self.subTest(phase=phase):
                pool = SimpleNamespace(logger=Mock(), checkedout=Mock(return_value=0))
                conn = Mock(closed=False, invalidated=False)
                conn.get_isolation_level.return_value = "READ COMMITTED"
                conn.in_transaction.return_value = False
                engine = SimpleNamespace(logger=Mock(), pool=pool, connect=Mock(return_value=conn), dispose=Mock())
                previous = engine.logger, pool.logger
                if phase == "rollback":
                    conn.begin.return_value.rollback.side_effect = KeyboardInterrupt("PRIVATE_CANCEL_SENTINEL")
                if phase == "close":
                    conn.close.side_effect = KeyboardInterrupt("PRIVATE_CANCEL_SENTINEL")
                if phase == "dispose":
                    engine.dispose.side_effect = KeyboardInterrupt("PRIVATE_CANCEL_SENTINEL")
                def run():
                    with owned_engine(None) as owned:
                        with owned_connection(owned) as active:
                            with read_only(active):
                                if phase == "work":
                                    raise KeyboardInterrupt("PRIVATE_CANCEL_SENTINEL")
                    return 0
                def setting(connection, sql, params=None):
                    return {"value": EXPECTED_POLICY[params["name"]] if params else "on"}
                saved = [(logging.getLogger(name), logging.getLogger(name).disabled)
                         for name in ("psycopg", "sqlalchemy.dialects.postgresql")]
                output, errors = StringIO(), StringIO()
                with patch.object(module, "engine_for", return_value=engine), patch.object(module, "main", side_effect=run), \
                        patch.object(module, "one", side_effect=setting), redirect_stdout(output), redirect_stderr(errors):
                    self.assertEqual(_standalone(), 130)
                receipt = json.loads(output.getvalue())
                self.assertEqual(receipt["status"], "cancelled")
                self.assertIn(receipt["stage"], STAGES)
                self.assertTrue(all(value in STAGES for value in receipt["breadcrumbs"] + receipt["failed_stages"]))
                self.assertEqual(receipt["breadcrumbs"][-1], "standalone_restoration")
                self.assertEqual(errors.getvalue(), "")
                self.assertNotIn("PRIVATE_CANCEL_SENTINEL", output.getvalue())
                conn.begin.return_value.rollback.assert_called_once()
                conn.close.assert_called_once()
                engine.dispose.assert_called_once()
                self.assertIs(engine.logger, previous[0])
                self.assertIs(pool.logger, previous[1])
                for logger, disabled in saved:
                    self.assertIs(logger.disabled, disabled)

    def test_shipped_lazy_engine_default_echo_none_is_disabled_without_connection(self):
        from types import SimpleNamespace
        settings = SimpleNamespace(database_url="postgresql+psycopg://fixture:synthetic@127.0.0.1:5432/omniforge_rebuild")
        # Real shipped factory, lazy only: never call connect/raw_connection.
        with owned_engine(settings) as engine:
            self.assertIsNone(engine.echo)
            engine_privacy(engine)
            self.assertEqual(engine.pool.checkedout(), 0)
        for value in (True, "debug", 0):
            with self.assertRaises(ProofError):
                engine_privacy(SimpleNamespace(echo=value, hide_parameters=True))

    def test_closed_stage_refusal_emits_only_after_standalone_restoration(self):
        from contextlib import redirect_stdout
        from io import StringIO
        module = sys.modules[__name__]
        saved = [(logging.getLogger(name), logging.getLogger(name).disabled)
                 for name in ("psycopg", "sqlalchemy.dialects.postgresql")]
        test = self
        class RestoredOutput(StringIO):
            def write(self, value):
                for logger, disabled in saved:
                    test.assertIs(logger.disabled, disabled)
                return super().write(value)
        def reject():
            stage("profile")
            raise RuntimeError("PRIVATE_STAGE_SENTINEL")
        output = RestoredOutput()
        with patch.object(module, "main", side_effect=reject), redirect_stdout(output):
            self.assertEqual(_standalone(), 1)
        receipt = json.loads(output.getvalue())
        self.assertEqual(receipt["stage"], "profile")
        self.assertEqual(receipt["failed_stages"], ["profile"])
        self.assertEqual(receipt["breadcrumbs"], ["profile", "standalone_restoration"])
        self.assertNotIn("PRIVATE_STAGE_SENTINEL", output.getvalue())
        trace = StageTrace()
        class Forged:
            def __str__(self):
                raise AssertionError("No diagnostic formatting")
        for invalid in (Forged(), "caller-stage", None):
            with self.assertRaises(ProofError):
                trace.enter(invalid)
        self.assertEqual(trace.visited, [])


if __name__ == "__main__":
    raise SystemExit(_standalone())
