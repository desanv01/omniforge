"""Prepared synthetic SQL fixture. No discovery, allocation or runtime entry point."""
from dataclasses import replace
import hashlib
import json
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid5

from sqlalchemy import event

from infra.migration import legacy_case_archive_batch as batch
from packages.contracts.migration.legacy_case import project_legacy_case
from services.api import migration_archive_apply as application
from services.api.db import MIGRATION, migration_at
from services.api.streams import PrincipalContext
from tests.integration.operations import backup_restore_fixture as ownership
from tests.integration.operations import run_legacy_case_apply as single


class BatchFixtureError(RuntimeError):
    def __init__(self):
        super().__init__("Synthetic archive batch proof refused; retain owning runtime evidence.")


def require(value):
    if not value:
        raise BatchFixtureError()


def records(fixture_id):
    """Invented supplied cases, not a sample or discovery of any legacy database."""
    require(type(fixture_id) is UUID and type(fixture_id.int) is int and fixture_id.int != 0)
    shapes = (
        {"title": "Synthetic minimal case", "question": "", "unknown_flag": True},
        {"title": "Synthetic Unicode π case", "question": "Compare invented observations\nacross lines",
         "invented_findings": [{"state": "unassessed", "note": "SYNTHETIC_PRIVATE_BODY"}]},
        {"title": "Synthetic nested state", "question": "Retain invented unmapped structure",
         "invented_runs": {"status": "unknown", "steps": [1, 2, 3]}, "invented_grants": ["not mapped"]},
    )
    output = []
    for index, shape in enumerate(shapes, 1):
        stamp = "2026-12-02T00:00:00Z"
        body = {"id": str(index), "created_at": stamp, **shape}
        output.append(batch.LegacyCaseExport("synthetic-batch-" + fixture_id.hex, str(index), stamp,
                      json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf8")))
    require(sum(len(row.original_bytes) for row in output) < 4096)
    return tuple(output)


def assert_report(report, statuses, reason):
    require(type(report) is batch.BatchResult and len(report.items) == 3)
    require(tuple(item.status for item in report.items) == statuses and report.stop_reason == reason)
    require(report.atomic is False and report.complete is False and report.cutover == "not_attested"
            and report.whole_migration == "not_attested")
    require(b"SYNTHETIC_PRIVATE_BODY" not in report.canonical_json())


def exercise(resource, fixture_id):
    """Mutate only the explicitly injected fresh, migrated, owned synthetic resource.

    Main must pin CI cluster/OID/current+session role and own full lifetime first.
    This function never creates/drops a database, disposes an engine or removes roots.
    """
    supplied = records(fixture_id)  # Validate pure fixture identity before any I/O.
    ownership._binding(resource)
    ownership._root(resource)
    engine, root = resource.engine, resource.root.path
    guard = single.checkout_guard(resource.identity, resource.identity.role)
    event.listen(engine, "checkout", guard)
    try:
        ownership._qualify(resource)
        with engine.connect() as conn:
            require(migration_at(conn) == MIGRATION and single.counts(conn) == (0, 0, 0, 0, 0, 0))
            initial, schema = single.snapshot(conn), single.schema_projection(conn)
            require(all(not values for values in initial.values()))
        require(not tuple((root / "staging").iterdir()) and not tuple((root / "blobs").iterdir()))
        principal_id = uuid5(fixture_id, "synthetic-owner")
        token = hashlib.sha256(("synthetic-batch-owner:" + fixture_id.hex).encode()).hexdigest()
        context = PrincipalContext(principal_id, token)
        with engine.begin() as conn:
            single.scalar(conn, "INSERT INTO principals(id,label,token_hash) VALUES(:id,'synthetic batch fixture',:token) RETURNING id",
                          {"id": principal_id, "token": token})
        with engine.connect() as conn:
            seeded = single.snapshot(conn)

        calls, outcomes, errors = [], [], []
        def apply(**kwargs):
            ownership._qualify(resource)
            calls.append(kwargs["source_id"])
            try:
                value = application.apply_legacy_case_archive(engine, root, context, **kwargs)
            except application.LegacyCaseApplyError as error:
                errors.append(error.code)
                raise
            single.settled(engine)
            outcomes.append((value, kwargs["original_bytes"]))
            return value

        def pending_second(**kwargs):
            if kwargs["source_id"] == "2":
                with single.interrupted_publication() as injected:
                    result = apply(**kwargs)
                require(injected.call_count == 1)
                return result
            return apply(**kwargs)

        partial = batch.apply_legacy_case_archive_batch(supplied, apply_port=pending_second)
        assert_report(partial, ("applied", "pending", "not_attempted"), "pending_item")
        require(calls == ["1", "2"] and len(outcomes) == 2)
        first, pending = outcomes[0][0], outcomes[1][0]
        single.verify_member(engine, root, context, first, supplied[0].original_bytes)
        require(not (root / "blobs" / pending.sha256).exists())
        with engine.connect() as conn:
            require(single.counts(conn) == (1, 2, 2, 2, 2, 2))
            require(single.rows(conn, "SELECT publication_status,revision FROM artifact_associations WHERE id=:id",
                                {"id": pending.association_id}) == ({"publication_status": "pending", "revision": 1},))
            require(single.scalar(conn, "SELECT count(*) FROM idempotency WHERE status=202") == 1)

        calls.clear()
        outcomes.clear()
        recovered = batch.apply_legacy_case_archive_batch(supplied, apply_port=apply)
        assert_report(recovered, ("applied", "applied", "applied"), "all_supplied_items_observed_applied")
        require(calls == ["1", "2", "3"] and tuple(item.replayed for item in recovered.items) == (True, True, False))
        require(recovered.items[0].case_id == partial.items[0].case_id
                and recovered.items[0].association_id == partial.items[0].association_id
                and recovered.items[1].association_id == partial.items[1].association_id
                and recovered.items[1].artifact_id == partial.items[1].artifact_id)
        for outcome, raw in outcomes:
            require(outcome.metadata()["complete"] is False and outcome.unmapped_fields and outcome.unassessed_state)
            single.verify_member(engine, root, context, outcome, raw)
        with engine.connect() as conn:
            require(single.counts(conn) == (1, 3, 3, 3, 3, 3))
            require(single.scalar(conn, "SELECT count(*) FROM idempotency WHERE status=201") == 3)
            committed = single.snapshot(conn)
        calls.clear()
        replay = batch.apply_legacy_case_archive_batch(supplied, apply_port=apply)
        require(replay.items == tuple(replace(item, replayed=True) for item in recovered.items))
        with engine.connect() as conn:
            require(single.snapshot(conn) == committed)

        # Existing source identity with changed bytes: first replays, second
        # conflicts through the real port, third must receive no invocation.
        changed = replace(supplied[1], original_bytes=supplied[1].original_bytes.replace(
                          b"Compare invented observations", b"Changed invented observations"))
        calls.clear()
        conflict = batch.apply_legacy_case_archive_batch((supplied[0], changed, supplied[2]), apply_port=apply)
        assert_report(conflict, ("applied", "uncertain", "not_attempted"), "port_failure")
        require(calls == ["1", "2"] and errors == ["conflict"])
        calls.clear()
        try:
            batch.apply_legacy_case_archive_batch((supplied[0], supplied[0]), apply_port=apply)
        except batch.BatchAdmissionError:
            pass
        else:
            raise BatchFixtureError()
        require(not calls)

        # Fixed injected control before second apply, never a process crash claim.
        def interrupted_second(**kwargs):
            if kwargs["source_id"] == "2":
                raise KeyboardInterrupt()
            return apply(**kwargs)
        interrupted = batch.apply_legacy_case_archive_batch(supplied, apply_port=interrupted_second)
        assert_report(interrupted, ("applied", "uncertain", "not_attempted"), "port_interrupted")
        require(calls == ["1"])
        with engine.connect() as conn:
            final = single.snapshot(conn)
            require(final == committed and single.schema_projection(conn) == schema)
            single.retained(seeded, final)
            changed_tables = {"principals", "cases", "case_grants", "artifacts", "artifact_associations", "idempotency"}
            require(all(final[name] == initial[name] for name in initial if name not in changed_tables))
        ownership._qualify(resource)
        return {"schema_version": 1, "proof": "synthetic_supplied_archive_batch", "cases": 3,
                "pending_recovered": True, "exact_real_readers": 3, "replay_rows_unchanged": True,
                "conflict_stops_later_items": True, "preflight_no_callbacks": True,
                "interruption": "injected_before_second_apply_not_process_crash",
                "checked_out": 0, "complete": False, "cutover": "not_attested"}
    finally:
        try:
            single.settled(engine)
        finally:
            event.remove(engine, "checkout", guard)


class InertTests(unittest.TestCase):
    """Pure shapes and fake refusal; never calls exercise with a real resource."""
    def test_representative_shapes_admit_and_remain_bounded(self):
        supplied = records(UUID(int=1))
        self.assertEqual(len(supplied), 3)
        for row in supplied:
            projection = project_legacy_case(row.original_bytes, source_system=row.source_system,
                                             source_id=row.source_id, created_at=row.created_at)
            self.assertTrue(projection.unmapped_fields)
            self.assertFalse(projection.complete)
        self.assertLess(sum(len(row.original_bytes) for row in supplied), 4096)
        with self.assertRaises(BatchFixtureError):
            records(UUID(int=0))

    def test_invalid_resource_refused_before_engine_or_io(self):
        engine = Mock()
        resource = Mock(engine=engine)
        with self.assertRaises(ownership.FixtureError):
            exercise(resource, UUID(int=1))
        self.assertEqual(engine.mock_calls, [])

    def test_checkout_guard_and_qualification_settlement_finally(self):
        resource = Mock()
        engine = resource.engine
        with patch.object(ownership, "_binding"), patch.object(ownership, "_root"), \
                patch.object(ownership, "_qualify", side_effect=RuntimeError("synthetic qualification refusal")), \
                patch.object(event, "listen") as listen, patch.object(event, "remove") as remove, \
                patch.object(single, "checkout_guard", return_value="synthetic guard"), \
                patch.object(single, "settled") as settled:
            with self.assertRaises(RuntimeError):
                exercise(resource, UUID(int=1))
        listen.assert_called_once_with(engine, "checkout", "synthetic guard")
        settled.assert_called_once_with(engine)
        remove.assert_called_once_with(engine, "checkout", "synthetic guard")


if __name__ == "__main__":
    unittest.main()
