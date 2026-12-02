"""Prepared postgres-core service proof. Import and InertTests perform no I/O."""
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from sqlalchemy import event, text

from services.api import migration_archive_apply as application
from services.api.db import MIGRATION, engine_for, migration_at
from services.api.errors import Problem
from services.api.evidence_access import bind_read_range
from services.api.settings import Settings
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


class ProofError(RuntimeError):
    pass


def require(value, stage):
    if not value:
        raise ProofError(stage)


def scalar(conn, sql, params=None):
    result = conn.execute(text(sql), params or {})
    try:
        return result.scalar_one()
    finally:
        result.close()


def rows(conn, sql, params=None):
    result = conn.execute(text(sql), params or {})
    try:
        data = result.mappings().fetchmany(33)
        require(len(data) <= 32, "row_bound")
        return tuple(dict(row) for row in data)
    finally:
        result.close()


def settled(engine):
    require(engine.pool.checkedout() == 0, "checkout_settlement")


def retained(before, after):
    require(before.keys() == after.keys() and all(not (before[key] - after[key]) for key in before),
            "unrelated_rows_changed")


def counts(conn):
    # Fixed source identifiers; no supplied SQL or application-wide default engine.
    return tuple(scalar(conn, "SELECT count(*) FROM " + table) for table in
                 ("principals", "cases", "case_grants", "artifacts", "artifact_associations", "idempotency"))


def denied(call, code):
    try:
        call()
    except application.LegacyCaseApplyError as error:
        require(error.code == code and error.__context__ is None, "refusal_contract")
    else:
        raise ProofError("refusal_missing")


@contextmanager
def interrupted_publication():
    """One fixture-only port failure before publisher entry; not a crash test."""
    original = application.evidence.publish
    interruption = Mock(side_effect=Problem(503, "publication_unavailable", "storage",
                                            "Synthetic fixture interruption", True))
    try:
        with patch.object(application.evidence, "publish", interruption):
            yield interruption
    finally:
        require(application.evidence.publish is original, "publisher_restore")


def stage_name(name):
    if type(name) is not str or len(name) != 42 or not name.endswith(".stage"):
        return False
    try:
        value = UUID(name[:-6])
        return value.int != 0 and str(value) + ".stage" == name
    except ValueError:
        return False


def verify_member(engine, root, principal, outcome, raw):
    actual = bind_read_range(engine, root, principal.principal_id, outcome.case_id)(
        outcome.association_id, outcome.sha256, 0, len(raw))
    require(actual == raw and outcome.sha256 == hashlib.sha256(raw).hexdigest()
            and outcome.bytes == len(raw), "full_reader_bytes")
    with engine.connect() as conn:
        found = rows(conn, """SELECT a.id,a.case_id,a.artifact_id,a.source_id,a.publication_status,
            a.revision,b.sha256,b.bytes FROM artifact_associations a JOIN artifacts b ON b.id=a.artifact_id
            WHERE a.id=:association""", {"association": outcome.association_id})
        require(len(found) == 1, "member_count")
        row = found[0]
        require(row["id"] == outcome.association_id and row["case_id"] == outcome.case_id
                and row["artifact_id"] == outcome.artifact_id and row["source_id"] is not None
                and row["publication_status"] == "committed" and row["revision"] == 2
                and row["sha256"] == outcome.sha256 and row["bytes"] == len(raw), "member_identity")
        grants = rows(conn, "SELECT principal_id,can_write FROM case_grants WHERE case_id=:case",
                      {"case": outcome.case_id})
        require(grants == ({"principal_id": principal.principal_id, "can_write": True},), "selected_grant_only")
    settled(engine)


def exercise(resource, fixture, fixture_id):
    """Only newly allocated, migrated and positively identified owned resources."""
    engine, root = resource.engine, resource.root.path
    fixture._qualify(resource)
    with engine.connect() as conn:
        require(migration_at(conn) == MIGRATION and counts(conn) == (0, 0, 0, 0, 0, 0), "fresh_database")
        initial, schema = snapshot(conn), schema_projection(conn)
    require(not tuple((root / "staging").iterdir()) and not tuple((root / "blobs").iterdir()), "fresh_root")
    owner, foreign, sentinel = uuid4(), uuid4(), uuid4()
    token = hashlib.sha256(("synthetic-owner:" + str(fixture_id)).encode()).hexdigest()
    other_token = hashlib.sha256(("synthetic-foreign:" + str(fixture_id)).encode()).hexdigest()
    principal, other = PrincipalContext(owner, token), PrincipalContext(foreign, other_token)
    with engine.begin() as conn:
        for ident, digest in ((owner, token), (foreign, other_token)):
            scalar(conn, "INSERT INTO principals(id,label,token_hash) VALUES(:id,'synthetic apply fixture',:token) RETURNING id",
                   {"id": ident, "token": digest})
        scalar(conn, """INSERT INTO cases(id,revision,title,objective,policy_profile_ref)
            VALUES(:id,1,'unrelated synthetic sentinel','','local') RETURNING id""", {"id": sentinel})
        scalar(conn, """INSERT INTO case_grants(principal_id,case_id,can_write)
            VALUES(:principal,:case,false) RETURNING principal_id""", {"principal": foreign, "case": sentinel})
    with engine.connect() as conn:
        seeded = snapshot(conn)
    retained(initial, seeded)
    source = dict(source_system="synthetic-apply-" + fixture_id.hex, source_id="42", created_at="2026-12-02T00:00:00Z")
    raw = json.dumps({"id": "42", "title": "Synthetic archived case π", "question": "Synthetic byte preservation",
                      "created_at": source["created_at"], "unmapped": {"synthetic": True}}, ensure_ascii=False).encode()
    def apply(raw_bytes=raw, context=principal, identity=source):
        fixture._qualify(resource)
        value = application.apply_legacy_case_archive(engine, root, context, original_bytes=raw_bytes, **identity)
        settled(engine)
        return value
    first = apply()
    require(first.status == "applied" and not first.replayed and not first.metadata()["complete"]
            and first.metadata()["bounded_projection_complete"], "first_outcome")
    verify_member(engine, root, principal, first, raw)
    with engine.connect() as conn:
        require(counts(conn) == (2, 2, 2, 1, 1, 1), "first_counts")
        applied = snapshot(conn)
    retained(seeded, applied)
    repeat = apply()
    require(repeat.replayed and (repeat.case_id, repeat.association_id, repeat.artifact_id) ==
            (first.case_id, first.association_id, first.artifact_id), "repeat_identity")
    with engine.connect() as conn:
        require(snapshot(conn) == applied, "repeat_rows")
    verify_member(engine, root, principal, repeat, raw)
    denied(lambda: apply(raw.replace(b"Synthetic byte preservation", b"Changed same-source question")), "conflict")
    denied(lambda: apply(context=other), "forbidden")
    with engine.connect() as conn:
        require(snapshot(conn) == applied, "negative_rows")
    rotated = hashlib.sha256(("synthetic-rotated:" + str(fixture_id)).encode()).hexdigest()
    with engine.begin() as conn:
        scalar(conn, "UPDATE principals SET token_hash=:token WHERE id=:id RETURNING id", {"id": owner, "token": rotated})
    with engine.connect() as conn:
        rotation = snapshot(conn)
    denied(apply, "forbidden")
    with engine.connect() as conn:
        require(snapshot(conn) == rotation, "rotated_rows")
    with engine.begin() as conn:
        scalar(conn, "UPDATE principals SET token_hash=:token WHERE id=:id RETURNING id", {"id": owner, "token": token})
    with engine.connect() as conn:
        require(snapshot(conn) == applied, "token_restore")
    # A distinct owned source is the only intentionally interrupted application.
    pending_source = {**source, "source_id": "43"}
    pending_raw = raw.replace(b'"42"', b'"43"')
    with interrupted_publication() as interruption:
        pending = apply(pending_raw, identity=pending_source)
    require(interruption.call_count == 1 and pending.status == "pending"
            and not pending.metadata()["bounded_projection_complete"], "injected_pending")
    # Other successful source stages coexist: isolate only the new files by bytes.
    candidates = tuple((root / "staging").iterdir())
    require(1 <= len(candidates) <= 4, "stage_bound")
    saved = {}
    for path in candidates:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and not path.is_symlink() and stage_name(path.name), "stage_shape")
        with path.open("rb") as handle:
            data = handle.read(max(len(raw), len(pending_raw)) + 1)
        require(data in (raw, pending_raw), "stage_bytes")
        saved[path.name] = (info.st_dev, info.st_ino, data)
    require(any(data == pending_raw for _, _, data in saved.values()), "interrupted_stage_retained")
    require(not (root / "blobs" / pending.sha256).exists(), "interruption_before_publish")
    with engine.connect() as conn:
        require(counts(conn) == (2, 3, 3, 2, 2, 2), "pending_counts")
        pending_rows = rows(conn, "SELECT publication_status,revision FROM artifact_associations WHERE id=:id",
                            {"id": pending.association_id})
        require(pending_rows == ({"publication_status": "pending", "revision": 1},), "pending_relation")
        require(scalar(conn, "SELECT count(*) FROM idempotency WHERE status=202") == 1, "pending_marker")
    recovered = apply(pending_raw, identity=pending_source)  # Actual unpatched shipped publisher.
    require(recovered.status == "applied" and recovered.replayed and
            (recovered.case_id, recovered.association_id, recovered.artifact_id) ==
            (pending.case_id, pending.association_id, pending.artifact_id), "recovery_identity")
    verify_member(engine, root, principal, recovered, pending_raw)
    for name, (device, inode, expected) in saved.items():
        path = root / "staging" / name
        info = path.lstat()
        require((info.st_dev, info.st_ino) == (device, inode) and not path.is_symlink(), "stage_identity_retained")
        with path.open("rb") as handle:
            require(handle.read(len(expected) + 1) == expected, "stage_bytes_retained")
    with engine.connect() as conn:
        require(counts(conn) == (2, 3, 3, 2, 2, 2), "final_counts")
        require(scalar(conn, "SELECT count(*) FROM idempotency WHERE status=201") == 2, "complete_markers")
        final = snapshot(conn)
        retained(seeded, final)
        require(schema_projection(conn) == schema, "schema_preservation")
        changed = {"principals", "cases", "case_grants", "artifacts", "artifact_associations", "idempotency"}
        require(all(final[name] == initial[name] for name in final if name not in changed), "other_tables_changed")
    fixture._qualify(resource)
    settled(engine)
    return {"schema_version": 1, "proof": "synthetic_legacy_case_apply", "applied_sources": 2,
            "first_repeat_no_duplicates": True, "changed_source_refused": True,
            "ungranted_and_rotated_refused": True, "full_exact_readers": 2,
            "pending_injection": "fixture_port_before_publisher", "pending_recovered": True,
            "staged_originals_retained": True, "unrelated_rows_and_schema_preserved": True,
            "checked_out": 0, "complete_migration": False}


def checkout_guard(expected, role):
    def guard(dbapi, record, proxy):
        try:
            with dbapi.cursor() as cursor:
                cursor.execute("""SELECT current_database(),current_user,
                    (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
                    (SELECT system_identifier::text FROM pg_control_system()),
                    inet_server_addr()::text,inet_server_port(),session_user""")
                actual = cursor.fetchmany(2)
                wanted = tuple(asdict(expected).values()) + (role,)
                require(len(actual) == 1 and tuple(actual[0]) == wanted, "checkout_identity")
        finally:
            dbapi.rollback()
    return guard


def prove(driver, fixture, root, url, container, cluster):
    # The backup driver's strict quiescence helper accepts exactly this owned name family.
    ident = uuid4()
    database = "omniforge_rebuild_backup_src_" + ident.hex[:16]
    require(re.fullmatch(r"omniforge_rebuild_backup_src_[0-9a-f]{16}", database), "database_name")
    driver.sql(container, driver.DATABASE, f'CREATE DATABASE "{database}" TEMPLATE template0', "apply_allocate")
    expected = driver.socket_identity(container, database, cluster)
    # Retain disposable DB on refusal for CI service teardown; never force-drop sessions.
    with TemporaryDirectory(prefix="legacy-case-apply-", dir=root) as private:
        workspace = Path(private)
        settings = Settings(url.set(database=database).render_as_string(hide_password=False),
                            driver.prepare_root(workspace, "artifacts"))
        driver.migrate_source(settings, workspace)
        engine = engine_for(settings)
        try:
            resource = driver.pinned_resource(fixture, engine, settings, expected)
            settled(engine)
            guard = checkout_guard(resource.identity, driver.USER)
            event.listen(engine, "checkout", guard)
            result = exercise(resource, fixture, ident)
            require(driver.socket_identity(container, database, cluster) == expected, "final_socket_identity")
            settled(engine)
        finally:
            try:
                settled(engine)
            finally:
                engine.dispose()
        driver.require_quiescent(container, database)
    # Database is positively correlated, fixture named, and settled; drop without FORCE.
    require(driver.socket_identity(container, database, cluster) == expected, "drop_identity")
    driver.require_quiescent(container, database)
    driver.sql(container, driver.DATABASE, f'DROP DATABASE "{database}"', "apply_drop")
    result["database_settlement"] = "quiescent_owned_database_dropped"
    return result


def main():
    try:
        # Delivered driver is intentionally lazy: sibling preparation cannot discover runtime.
        from tests.integration.operations import run_backup_restore as driver
        from tests.integration.operations import backup_restore_fixture as fixture
        root, settings, url, container = driver.ci_environment()
        cluster = driver.prove_same_cluster(settings, container)
        result = prove(driver, fixture, root, url, container, cluster)
    except Exception:
        print("Synthetic legacy case apply proof refused; retain CI service evidence", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


class InertTests(unittest.TestCase):
    """No environment/config/file/SQL/driver runtime calls."""
    def test_scoped_interruption_and_restore(self):
        original = application.evidence.publish
        with interrupted_publication() as port:
            with self.assertRaises(Problem) as caught:
                application.evidence.publish(None, None, None)
            self.assertEqual(caught.exception.code, "publication_unavailable")
            self.assertEqual(port.call_count, 1)
        self.assertIs(application.evidence.publish, original)

    def test_fixed_denial_and_retained_multiset(self):
        from collections import Counter
        retained({"rows": Counter({"a": 2})}, {"rows": Counter({"a": 2, "b": 1})})
        with self.assertRaises(ProofError):
            retained({"rows": Counter({"a": 2})}, {"rows": Counter({"a": 1})})
        def refuse():
            raise application.LegacyCaseApplyError("forbidden")
        denied(refuse, "forbidden")
        with self.assertRaises(ProofError):
            denied(lambda: None, "forbidden")

    def test_checkout_guard_exact_identity_and_settlement(self):
        from tests.integration.operations.backup_restore_fixture import DatabaseIdentity
        expected = DatabaseIdentity("fixture", "role", 123, "456", "127.0.0.1", 5432)
        dbapi = Mock()
        cursor = Mock()
        from unittest.mock import MagicMock
        dbapi.cursor = MagicMock()
        dbapi.cursor.return_value.__enter__.return_value = cursor
        cursor.fetchmany.return_value = [tuple(asdict(expected).values()) + ("role",)]
        guard = checkout_guard(expected, "role")
        guard(dbapi, None, None)
        dbapi.rollback.assert_called_once()
        cursor.fetchmany.return_value = [("wrong cluster",)]
        with self.assertRaises(ProofError):
            guard(dbapi, None, None)
        self.assertEqual(dbapi.rollback.call_count, 2)

    def test_owned_lifecycle_order_with_fake_ports_only(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        module = sys.modules[__name__]
        calls = []
        driver = Mock()
        driver.DATABASE, driver.USER = "omniforge_rebuild", "omniforge_rebuild"
        driver.sql.side_effect = lambda *a: calls.append("create" if a[2].startswith("CREATE") else "drop")
        driver.socket_identity.return_value = {"synthetic": True}
        driver.migrate_source.side_effect = lambda *a: calls.append("migrate")
        driver.require_quiescent.side_effect = lambda *a: calls.append("quiescent")
        engine = Mock()
        engine.pool.checkedout.return_value = 0
        engine.dispose.side_effect = lambda: calls.append("dispose")
        driver.pinned_resource.return_value = SimpleNamespace(identity=Mock())
        temporary = MagicMock()
        temporary.__enter__.return_value = "/synthetic-never-opened"
        url = Mock()
        url.set.return_value.render_as_string.return_value = "synthetic-never-connected"
        def fake_exercise(*args):
            calls.append("exercise")
            return {"proof": "synthetic"}
        with patch.object(module, "TemporaryDirectory", return_value=temporary), \
                patch.object(module, "Settings", return_value=SimpleNamespace()), \
                patch.object(module, "engine_for", return_value=engine), \
                patch.object(module, "checkout_guard", return_value=Mock()), \
                patch.object(module.event, "listen"), \
                patch.object(module, "exercise", side_effect=fake_exercise):
            result = prove(driver, Mock(), Path("/synthetic-never-opened"), url, "fake", "fake")
        self.assertEqual(calls, ["create", "migrate", "exercise", "dispose", "quiescent", "quiescent", "drop"])
        self.assertEqual(result["database_settlement"], "quiescent_owned_database_dropped")

    def test_stage_filename_is_bounded_and_canonical(self):
        self.assertTrue(stage_name(str(uuid4()) + ".stage"))
        for invalid in (None, "../foreign.stage", "0" * 36 + ".stage", "x" * 1000):
            self.assertFalse(stage_name(invalid))


if __name__ == "__main__":
    raise SystemExit(main())
