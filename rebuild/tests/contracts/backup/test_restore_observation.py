from datetime import timedelta, timezone
import hashlib
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
from uuid import UUID

from sqlalchemy import create_engine
from sqlalchemy.engine import Connection, RootTransaction

from infra.backup import restore_observation as collection, restore_preservation as preservation
from packages.contracts.backup import manifest
from packages.contracts.evidence.models import Provenance
from services.api.db import MIGRATION
from services.api.errors import Problem
from tests.integration.operations import backup_restore_fixture as fixture


class _Result:
    def __init__(self, rows):
        self.rows = rows
        self.closed = False

    def mappings(self):
        return self

    def fetchmany(self, limit):
        return self.rows[:limit]

    def one_or_none(self):
        return self.rows[0] if self.rows else None

    def close(self):
        self.closed = True


class _Native:
    closed = broken = False

    def __init__(self, autocommit=False):
        self.autocommit = autocommit
        self.pgconn = SimpleNamespace(transaction_status=collection.TransactionStatus.INTRANS,
                                      backend_pid=321)


class _Transaction:
    def __init__(self):
        self.is_active = True


def _proxy(native):
    return SimpleNamespace(driver_connection=native, dbapi_connection=native,
                           is_valid=True, rollback=Mock(), close=Mock())


class _Snapshot:
    def __init__(self, identity, rows):
        self.metadata = {"database_name": identity.database_name, "database_oid": identity.database_oid,
                         "system_identifier": identity.system_identifier, "role": "proof_reader",
                         "read_only": "on", "isolation": "repeatable read",
                         "schemas": ["pg_catalog", "public"], "migration": MIGRATION, "filtered": False,
                         "transaction_started": fixture.STAMP}
        self.rows = rows
        self.closed = self.invalidated = False
        self.transaction = _Transaction()
        self.dialect = collection.PGDialect_psycopg(dbapi=collection.psycopg)
        self.engine_options, self.connection_options = {}, {}
        self.engine = SimpleNamespace(dialect=self.dialect, get_execution_options=lambda: self.engine_options)
        self.connection = _proxy(_Native())
        self.after_execute = lambda: None
        self.results = []
        self.authority_queries = []

    def get_transaction(self):
        return self.transaction

    def get_nested_transaction(self):
        return None

    def get_execution_options(self):
        return self.connection_options

    def execute(self, clause, params=None):
        sql = str(clause)
        if params is not None:
            self.authority_queries.append(params)
            self.assert_authorized(params)
            association = next(row for row in self.rows["artifact_associations"] if row["id"] == params["id"])
            artifact = next(row for row in self.rows["artifacts"] if row["id"] == association["artifact_id"])
            return _Result([{"sha256": artifact["sha256"], "bytes": artifact["bytes"],
                             "publication_status": association["publication_status"]}])
        if "pg_control_system()" in sql:
            rows = [self.metadata]
        else:
            table = sql.split(" FROM public.", 1)[1].split()[0]
            assert "token_hash" not in sql and "SELECT *" not in sql and " LIMIT " in sql
            rows = self.rows[table]
        result = _Result(rows)
        self.results.append(result)
        self.after_execute()
        return result

    def assert_authorized(self, params):
        grant = (params["principal"], params["case"])
        assert grant in {(row["principal_id"], row["case_id"]) for row in self.rows["case_grants"]}

    def close(self):
        self.transaction.is_active = False
        self.closed = True


class RestoreObservationTests(unittest.TestCase):
    def setUp(self):
        for owner, name, replacement in (
            (collection, "Connection", _Snapshot),
            (collection, "RootTransaction", _Transaction),
            (collection.psycopg, "Connection", _Native),
        ):
            substitution = patch.object(owner, name, replacement)
            substitution.start()
            self.addCleanup(substitution.stop)
        self.plan = fixture.make_plan(UUID(int=124))
        self.source = preservation.ResourceIdentity("123456", 100, "backup_source", 1, 10)
        self.target = preservation.ResourceIdentity("123456", 101, "backup_target", 1, 11)
        self.content = {association: contents for _, association, _, contents in self.plan.artifacts}
        self.reader = Mock(side_effect=self._read)

    def _snapshot(self, identity):
        initial = fixture._expected_rows(self.plan)
        return _Snapshot(identity, {
            "principals": [{"id": self.plan.principal_id, "label": initial["principal"]["label"]}],
            "cases": [initial["case"]],
            "case_grants": [initial["grant"]],
            "artifacts": [{"id": row["artifact_id"], "sha256": row["sha256"], "bytes": row["bytes"]}
                          for row in initial["members"]],
            "artifact_associations": [{key: value for key, value in row.items() if key not in {"sha256", "bytes"}}
                                      for row in initial["members"]],
        })

    def _read(self, principal, case, association, sha, start, end):
        self.assertEqual((principal, case), (self.plan.principal_id, self.plan.case_id))
        contents = self.content[association]
        self.assertEqual(hashlib.sha256(contents).hexdigest(), sha)
        return contents[start:end]

    def _collect(self, snapshot, identity=None, **changes):
        identity = self.source if identity is None else identity
        args = dict(identity=identity, role="proof_reader", snapshot_id="snapshot-1",
                    principal_id=self.plan.principal_id, read_artifact=self.reader,
                    probe_root=lambda: (identity.root_device, identity.root_inode))
        return collection.collect_restore_observation(snapshot, **(args | changes))

    def _complete(self, snapshot, identity=None, **changes):
        collected = self._collect(snapshot, identity, **changes)
        self.assertFalse(snapshot.closed)
        self.assertTrue(all(result.closed for result in snapshot.results))
        snapshot.close()
        return collection.complete_restore_observation(collected, checked_out=lambda: 0)

    def _assert_refused(self, expected, snapshot, **changes):
        with self.assertRaises(collection.RestoreObservationError) as caught:
            self._collect(snapshot, **changes)
        self.assertEqual((caught.exception.category, caught.exception.code), expected)
        self.assertEqual(str(caught.exception), "Restore observation incomplete")
        self.assertFalse(snapshot.closed)

    def test_collected_before_and_after_validate_against_shipped_bundle(self):
        source = self._snapshot(self.source)
        target = self._snapshot(self.target)
        target.rows["artifact_associations"].reverse()
        target.rows["cases"][0]["created_at"] = fixture.STAMP.astimezone(timezone(timedelta(hours=5)))
        before = self._complete(source)
        after = self._complete(target, self.target)

        objects = {"database": ("database_dump", "synthetic-db", b"inert dump")}
        for _, association, source_id, content in self.plan.artifacts:
            objects[str(association)] = ("artifact", str(source_id), content)
        declaration = manifest.build_manifest(
            backup_id="backup-1", snapshot_id="snapshot-1",
            provenance=Provenance(source_system="synthetic", source_entity="backup",
                                  source_id="fixture", migration_version="v1"),
            members=tuple(manifest.BackupMember(name, role, source_id, len(data),
                                                hashlib.sha256(data).hexdigest())
                          for name, (role, source_id, data) in objects.items()),
        )
        header = {"schema_version": 1, "kind": "backup_integrity_bundle", "manifest": declaration.metadata()}
        wire = (json.dumps(header).encode("ascii") + b"\n"
                + b"".join(objects[member.member_id][2] for member in declaration.members))
        authority = preservation.AuthorizedBackup(
            1, self.source, self.target, "backup-1", "snapshot-1", declaration.manifest_sha256,
            hashlib.sha256(wire).hexdigest(), preservation.observation_sha256(before),
        )
        receipt = preservation.validate_restore(authority, declaration, io.BytesIO(wire), before, after)
        self.assertEqual(receipt.verified_associations, 2)
        self.assertEqual(receipt.counts, tuple(sorted(fixture.COUNTS)))

    def test_shipped_reader_uses_same_caller_snapshot_and_exact_bytes(self):
        snapshot = self._snapshot(self.source)
        root = MagicMock()
        directory = MagicMock()
        root.__truediv__.return_value = directory
        blobs = {}
        for content in self.content.values():
            blob = Mock()
            blob.is_symlink.return_value = False
            blob.is_file.return_value = True
            blob.open.side_effect = lambda mode, data=content: io.BytesIO(data)
            blobs[hashlib.sha256(content).hexdigest()] = blob
        directory.__truediv__.side_effect = blobs.__getitem__
        reader = collection.bind_snapshot_artifact_reader(snapshot, root)
        observation = self._complete(snapshot, read_artifact=reader)
        self.assertEqual(len(observation.reads), 2)
        self.assertEqual(len(snapshot.authority_queries), 2)
        self.assertTrue(all(blob.open.call_count == 1 for blob in blobs.values()))

    def test_inventory_requires_unfiltered_repeatable_read_and_matching_identity(self):
        failures = (
            ("filtered", True, ("authority", "inventory_scope")),
            ("read_only", "off", ("unresolved", "snapshot_policy")),
            ("isolation", "read committed", ("unresolved", "snapshot_policy")),
            ("schemas", ["pg_temp_3", "pg_catalog", "public"], ("unresolved", "snapshot_policy")),
            ("database_oid", 999, ("conflict", "database_identity")),
            ("migration", "unknown", ("unresolved", "snapshot_schema")),
        )
        for field, value, finding in failures:
            with self.subTest(field=field):
                snapshot = self._snapshot(self.source)
                snapshot.metadata[field] = value
                self._assert_refused(finding, snapshot)
        self.reader.assert_not_called()

    def test_sqlalchemy_logical_transaction_over_native_autocommit_refuses_before_sql(self):
        engine = create_engine("postgresql+psycopg://", creator=Mock(side_effect=AssertionError))
        native = _Native(autocommit=True)
        native.pgconn.transaction_status = collection.TransactionStatus.IDLE
        proxy = _proxy(native)
        with patch.object(collection, "Connection", Connection), patch.object(
                collection, "RootTransaction", RootTransaction):
            connection = Connection(engine, connection=proxy)
            transaction = connection.begin()
            self.assertIs(connection.get_transaction(), transaction)
            self.assertTrue(transaction.is_active)
            with patch.object(connection, "execute") as execute:
                self._assert_refused(("unresolved", "snapshot_autocommit"), connection)
                execute.assert_not_called()
                self.assertTrue(transaction.is_active)
                self.assertIs(connection.connection, proxy)
                proxy.rollback.assert_not_called()
                proxy.close.assert_not_called()
            transaction.rollback()
            connection.close()
        self.reader.assert_not_called()

    def test_native_and_option_admission_fail_before_sql(self):
        failures = (
            ("snapshot_driver", lambda c: setattr(c, "dialect", object())),
            ("snapshot_isolation_option", lambda c: c.engine_options.update(isolation_level="AUTOCOMMIT")),
            ("snapshot_isolation_option", lambda c: c.connection_options.update(isolation_level="READ COMMITTED")),
            ("snapshot_isolation_option", lambda c: c.connection_options.update(isolation_level=None)),
            ("snapshot_native_handle", lambda c: setattr(c.connection, "dbapi_connection", _Native())),
            ("snapshot_native_handle", lambda c: setattr(c.connection.driver_connection, "broken", True)),
            ("snapshot_native_transaction", lambda c: setattr(c.connection.driver_connection.pgconn,
                                                               "transaction_status", collection.TransactionStatus.IDLE)),
            ("snapshot_autocommit", lambda c: setattr(c.connection.driver_connection, "autocommit", 0)),
        )
        for code, change in failures:
            with self.subTest(code=code):
                connection = self._snapshot(self.source)
                change(connection)
                self._assert_refused(("unresolved", code), connection)
                self.assertEqual(connection.results, [])
        self.reader.assert_not_called()

    def test_native_and_logical_identity_remain_pinned_during_sql_and_reads(self):
        connection = self._snapshot(self.source)
        connection.after_execute = lambda: setattr(connection, "connection", _proxy(_Native()))
        self._assert_refused(("conflict", "snapshot_changed"), connection)
        self.assertEqual(len(connection.results), 1)
        self.assertTrue(connection.results[0].closed)
        self.reader.assert_not_called()

        connection = self._snapshot(self.source)
        def read_and_replace_transaction(*args):
            connection.transaction = _Transaction()
            return self._read(*args)

        reader = Mock(side_effect=read_and_replace_transaction)
        self._assert_refused(("conflict", "snapshot_changed"), connection, read_artifact=reader)
        self.assertEqual(reader.call_count, 1)

        connection = self._snapshot(self.source)
        def read_and_begin_new_native_transaction(*args):
            connection.metadata["transaction_started"] = fixture.STAMP + timedelta(seconds=1)
            return self._read(*args)

        self._assert_refused(("conflict", "snapshot_changed"), connection,
                             read_artifact=read_and_begin_new_native_transaction)

    def test_shipped_reader_cannot_be_bound_to_another_snapshot(self):
        connection = self._snapshot(self.source)
        other = self._snapshot(self.source)
        reader = collection.bind_snapshot_artifact_reader(other, MagicMock())
        self._assert_refused(("conflict", "reader_snapshot"), connection, read_artifact=reader)
        self.assertEqual(connection.results, [])
        self.assertEqual(other.authority_queries, [])

    def test_graph_completeness_and_bounds_gate_reads(self):
        cases = (
            ("case_grants", [], ("authority", "read_grant")),
            ("artifacts", [], ("unresolved", "association_endpoint")),
            ("artifact_associations", [], ("unresolved", "unreferenced_artifact")),
            ("cases", [{}] * (preservation.MAX_ROWS + 1), ("count", "cases")),
        )
        for table, rows, finding in cases:
            snapshot = self._snapshot(self.source)
            snapshot.rows[table] = rows
            self._assert_refused(finding, snapshot)
        snapshot = self._snapshot(self.source)
        snapshot.rows["cases"][0]["title"] = "é" * collection.MAX_TEXT_BYTES
        self._assert_refused(("unresolved", "row_text"), snapshot)
        self.reader.assert_not_called()

    def test_publication_empty_and_expensive_reads_remain_unresolved_or_bounded(self):
        snapshot = self._snapshot(self.source)
        snapshot.rows["artifact_associations"][0]["publication_status"] = "pending"
        self._assert_refused(("unresolved", "artifact_publication"), snapshot)
        snapshot = self._snapshot(self.source)
        snapshot.rows["artifacts"][0]["bytes"] = 0
        self._assert_refused(("unresolved", "empty_artifact_reader"), snapshot)
        snapshot = self._snapshot(self.source)
        snapshot.rows["artifacts"][0]["bytes"] = manifest.MAX_MEMBER_BYTES
        self._assert_refused(("count", "artifact_read_budget"), snapshot)
        self.reader.assert_not_called()

    def test_range_reads_cover_entire_object_and_propagate_authority_failures(self):
        snapshot = self._snapshot(self.source)
        artifact = snapshot.rows["artifacts"][0]
        contents = b"x" * (collection.READ_WINDOW + 1)
        artifact.update(bytes=len(contents), sha256=hashlib.sha256(contents).hexdigest())
        self.content[snapshot.rows["artifact_associations"][0]["id"]] = contents
        self._complete(snapshot)
        ranges = {call.args[-2:] for call in self.reader.call_args_list}
        self.assertIn((0, collection.READ_WINDOW), ranges)
        self.assertIn((collection.READ_WINDOW, collection.READ_WINDOW + 1), ranges)

        for error, finding in (
            (Problem(404, "evidence_not_found", "not_found", "hidden"), ("authority", "read_unavailable")),
            (Problem(409, "evidence_hash_conflict", "conflict", "hidden"), ("conflict", "read_digest")),
            (OSError("private path"), ("unresolved", "artifact_read")),
        ):
            self._assert_refused(finding, self._snapshot(self.source),
                                 read_artifact=Mock(side_effect=error))
        self._assert_refused(("unresolved", "read_length"), self._snapshot(self.source),
                             read_artifact=lambda *args: b"")
        self._assert_refused(("conflict", "read_digest"), self._snapshot(self.source),
                             read_artifact=lambda *args: b"z" * (args[-1] - args[-2]))

    def test_resource_change_and_settlement_refuse_completion(self):
        probe = Mock(side_effect=[(1, 10), (1, 11)])
        self._assert_refused(("conflict", "artifact_root"), self._snapshot(self.source), probe_root=probe)
        snapshot = self._snapshot(self.source)
        collected = self._collect(snapshot)
        measure = Mock(return_value=1)
        with self.assertRaisesRegex(collection.RestoreObservationError, "incomplete"):
            collection.complete_restore_observation(collected, checked_out=measure)
        measure.assert_not_called()
        snapshot.close()
        with self.assertRaises(collection.RestoreObservationError) as caught:
            collection.complete_restore_observation(collected, checked_out=measure)
        self.assertEqual(caught.exception.code, "snapshot_settlement")
