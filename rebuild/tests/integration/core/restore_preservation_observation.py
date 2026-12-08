"""Read-only companion to the shipped quiescent synthetic restore fixture."""
import hashlib
import unittest

import psycopg
from sqlalchemy import text
from sqlalchemy.dialects.postgresql.psycopg import PGDialect_psycopg
from sqlalchemy.engine import Connection

from infra.backup import restore_observation as collector
from infra.backup import restore_preservation as preservation
from packages.contracts.backup import manifest
from tests.integration.operations import backup_restore_fixture as fixture


def _identity(resource):
    return preservation.ResourceIdentity(
        resource.identity.system_identifier, resource.identity.database_oid,
        resource.identity.database_name, resource.root.device, resource.root.inode,
    )


def _admit_pair(source, destination):
    fixture._binding(source)
    fixture._binding(destination)
    left, right = source.root.path, destination.root.path
    fixture.require(
        source.engine is not destination.engine
        and source.identity.database_name != destination.identity.database_name
        and (source.identity.system_identifier, source.identity.database_oid)
        != (destination.identity.system_identifier, destination.identity.database_oid)
        and left != right and left not in right.parents and right not in left.parents
        and (source.root.device, source.root.inode) != (destination.root.device, destination.root.inode),
        "restore_resource_separation",
    )
    for resource in (source, destination):
        fixture._settled(resource)
        fixture._root(resource)


def _probe_root(resource):
    root = fixture._root(resource)
    observed = root.lstat()
    return observed.st_dev, observed.st_ino


def _admit_connection(connection, engine):
    fixture.require(type(connection) is Connection and connection.engine is engine
                    and connection.closed is False and connection.invalidated is False
                    and connection.dialect is engine.dialect
                    and type(connection.dialect) is PGDialect_psycopg
                    and connection.dialect.dbapi is psycopg, "restore_snapshot_connection")
    for owner in (engine, connection):
        options = owner.get_execution_options()
        if "isolation_level" in options:
            level = options["isolation_level"]
            fixture.require(type(level) is str and level == "REPEATABLE READ", "restore_snapshot_isolation")
    proxy = connection.connection
    native = proxy.driver_connection
    fixture.require(type(native) is psycopg.Connection and proxy.dbapi_connection is native
                    and native.closed is False and native.broken is False
                    and native.autocommit is False, "restore_snapshot_handle")


def _fixture_graph(observation, plan):
    expected_rows = {
        ("principals", (str(plan.principal_id),)),
        ("cases", (str(plan.case_id),)),
        ("case_grants", (str(plan.principal_id), str(plan.case_id))),
    }
    expected_objects, expected_links, expected_reads = set(), set(), set()
    for artifact, association, source, content in plan.artifacts:
        sha = hashlib.sha256(content).hexdigest()
        expected_objects.add(preservation.Artifact(str(artifact), sha, len(content)))
        expected_links.add((str(association), str(plan.case_id), str(artifact), str(source)))
        expected_reads.add(preservation.ArtifactRead(str(association), sha, len(content)))
    fixture.require(
        dict(observation.counts) == dict(fixture.COUNTS)
        and {(row.table, row.key) for row in observation.rows} == expected_rows
        and set(observation.artifacts) == expected_objects
        and {(row.association_id, row.case_id, row.artifact_id, row.source_id)
             for row in observation.associations} == expected_links
        and set(observation.reads) == expected_reads,
        "restore_fixture_graph",
    )


def _observe(resource, plan, snapshot_id):
    engine = resource.engine
    fixture._settled(resource)
    try:
        with engine.connect() as connection:
            _admit_connection(connection, engine)
            transaction = connection.begin()
            try:
                connection.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")).close()
                connection.execute(text("SET LOCAL search_path TO pg_catalog, public")).close()
                reader = collector.bind_snapshot_artifact_reader(connection, resource.root.path)
                fixture._identity(connection, resource)
                collected = collector.collect_restore_observation(
                    connection, identity=_identity(resource), role=resource.identity.role,
                    snapshot_id=snapshot_id, principal_id=plan.principal_id,
                    probe_root=lambda: _probe_root(resource), read_artifact=reader,
                )
            finally:
                transaction.rollback()
    finally:
        fixture._settled(resource)
    observation = collector.complete_restore_observation(collected, checked_out=engine.pool.checkedout)
    _fixture_graph(observation, plan)
    return observation


def capture_source_observation(source, destination, *, fixture_id, snapshot_id):
    """Observe the already seeded source before the controller performs the restore."""
    plan = fixture.make_plan(fixture_id)
    fixture.require(type(snapshot_id) is str and len(snapshot_id) <= 100
                    and manifest.IDENTIFIER.fullmatch(snapshot_id) is not None, "restore_snapshot_id")
    _admit_pair(source, destination)
    return _observe(source, plan, snapshot_id)


def prove_restored_observation(source, destination, *, fixture_id, before, authorization,
                               declaration, bundle_stream):
    """Observe the restored destination and validate the independently retained bundle."""
    plan = fixture.make_plan(fixture_id)
    _admit_pair(source, destination)
    fixture.require(
        type(before) is preservation.Observation
        and type(authorization) is preservation.AuthorizedBackup
        and type(authorization.schema_version) is int and authorization.schema_version == 1
        and before.identity == authorization.source == _identity(source)
        and authorization.destination == _identity(destination)
        and type(declaration) is manifest.BackupManifest
        and before.snapshot_id == authorization.snapshot_id == declaration.snapshot_id
        and authorization.backup_id == declaration.backup_id
        and authorization.manifest_sha256 == declaration.manifest_sha256
        and type(authorization.bundle_sha256) is str
        and manifest.DIGEST.fullmatch(authorization.bundle_sha256) is not None
        and callable(getattr(bundle_stream, "read", None))
        and callable(getattr(bundle_stream, "readline", None))
        and preservation.observation_sha256(before) == authorization.source_observation_sha256,
        "restore_custody_pins",
    )
    _fixture_graph(before, plan)
    after = _observe(destination, plan, authorization.snapshot_id)
    return preservation.validate_restore(authorization, declaration, bundle_stream, before, after)


class InertContractTest(unittest.TestCase):
    def test_snapshot_setup_and_caller_pool_settlement(self):
        from contextlib import contextmanager
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from uuid import UUID

        steps = []
        plan = fixture.make_plan(UUID(int=125))
        connection = Mock(closed=False)
        connection.begin.return_value.rollback.side_effect = lambda: steps.append("rollback")

        def execute(statement):
            steps.append(str(statement))
            return Mock()

        connection.execute.side_effect = execute

        @contextmanager
        def connect():
            try:
                yield connection
            finally:
                connection.closed = True
                steps.append("close")

        pool = SimpleNamespace(checkedout=lambda: 0 if connection.closed else 1)
        resource = SimpleNamespace(
            engine=SimpleNamespace(connect=connect, pool=pool),
            identity=SimpleNamespace(system_identifier="123", database_oid=100, database_name="source",
                                     role="fixture_reader"),
            root=SimpleNamespace(device=1, inode=2, path=object()),
        )
        reader, staged, observation = object(), object(), object()

        def complete(value, *, checked_out):
            self.assertIs(value, staged)
            self.assertTrue(connection.closed)
            self.assertIs(checked_out, pool.checkedout)
            self.assertEqual(checked_out(), 0)
            steps.append("complete")
            return observation

        def collect(active_connection, **options):
            self.assertIs(active_connection, connection)
            self.assertFalse(connection.closed)
            self.assertIs(options["read_artifact"], reader)
            self.assertEqual(options["principal_id"], plan.principal_id)
            self.assertEqual(options["snapshot_id"], "synthetic-snapshot")
            self.assertEqual(options["role"], "fixture_reader")
            steps.append("collect")
            return staged

        with (
            patch(__name__ + "._admit_connection"),
            patch(__name__ + "._fixture_graph") as graph,
            patch.object(fixture, "_settled") as settled,
            patch.object(fixture, "_identity") as database,
            patch.object(collector, "bind_snapshot_artifact_reader", return_value=reader) as bind,
            patch.object(collector, "collect_restore_observation", side_effect=collect),
            patch.object(collector, "complete_restore_observation", side_effect=complete),
        ):
            self.assertIs(_observe(resource, plan, "synthetic-snapshot"), observation)
        self.assertEqual(steps, [
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
            "SET LOCAL search_path TO pg_catalog, public",
            "collect", "rollback", "close", "complete",
        ])
        self.assertEqual(settled.call_count, 2)
        database.assert_called_once_with(connection, resource)
        bind.assert_called_once_with(connection, resource.root.path)
        graph.assert_called_once_with(observation, plan)
