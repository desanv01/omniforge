"""Recovery admission with synthetic SQL observations, no database or files."""
from contextlib import nullcontext
from datetime import datetime, timezone
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, MagicMock, Mock, patch
from uuid import UUID

from services.api import app, case_package, case_workspace, db
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import base_capacity, publication
from services.api.defense.contracts import Origin
from services.api.errors import Problem

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
CASE = UUID(int=1)
OWNER = UUID(int=2)
CONTEXT = SimpleNamespace(principal_id=OWNER, token_digest="a" * 64)


def case(revision):
    return Case(id=CASE, revision=revision, title="Synthetic", objective="",
                policy_profile_ref="local-read-only-v1", created_at=NOW, updated_at=NOW)


def item(index, *, distinct=None, size=1, pending=False):
    key = index if distinct is None else distinct
    return ArtifactAssociation(
        id=UUID(int=1000 + index), case_id=CASE, source_id=UUID(int=2000 + index),
        artifact_id=UUID(int=3000 + key), sha256=sha256(bytes([key])).hexdigest(),
        bytes=size, original_name="inert.json", media_type="application/json",
        imported_at=NOW, publication_status="pending" if pending else "committed", revision=1)


def rows(*items):
    result = MagicMock()
    result.mappings.return_value = result
    result.__iter__.return_value = items
    result.one.return_value = result.one_or_none.return_value = items[0] if items else None
    result.scalar_one.return_value = result.scalar_one_or_none.return_value = items[0] if items else None
    return result


def projection(origins, notes=(), history=None):
    return [rows(case(1 + len(origins) + len(notes)).model_dump()),
            rows() if history is None else rows({"history": history}),
            rows(*(a.model_dump() for a in origins)), rows(*(n.model_dump() for n in notes)),
            rows(db.GROUP3_MIGRATION)]


def retained(origin):
    turn = dict(id=str(UUID(int=11)), thread_id=str(UUID(int=12)), parent_id=None,
                branch=False, promoted=False, role="investigator", question="Which byte?",
                status="completed", reason=None, created_at=NOW.isoformat(),
                pins=dict(case_revision=2, passages=[dict(alias="E1", association_id=str(origin.id),
                          revision=1, sha256=origin.sha256, start=0, end=1, passage_sha256=origin.sha256)]),
                result=dict(outcome="answered", summary="First byte", gaps=[], claims=[
                    dict(text="One byte", supporting=["E1"], contradicting=[], uncertainty="Context unknown")]),
                usage=None, cost_micros=1, review=None)
    return dict(version=1, case_id=str(CASE), threads=[dict(
        id=turn["thread_id"], title="Synthetic history", archived=True, created_at=NOW.isoformat(),
        updated_at=NOW.isoformat(), items=[turn])])


class BaseCapacityTests(TestCase):
    def check(self, origins, notes=(), history=None, *, refused=False):
        conn = Mock()
        conn.execute.side_effect = projection(origins, notes, history)
        with self.assertRaises(Problem) if refused else nullcontext() as raised:
            base_capacity.preflight(conn, CASE, OWNER, len(origins) + len(notes))
        if refused:
            self.assertEqual(raised.exception.code, "defense_capacity")
            self.assertIsNone(raised.exception.__context__)
        projected, archive, associations, *_ = conn.execute.call_args_list
        self.assertIn("FOR UPDATE", str(projected.args[0]))
        self.assertEqual(projected.args[1], {"case": CASE, "revision": len(origins) + len(notes)})
        self.assertEqual(archive.args[1], {"case": CASE, "owner": OWNER})
        self.assertIn("FOR SHARE OF a,b", str(associations.args[0]))
        self.assertNotIn("publication_status=", str(associations.args[0]))

    def test_pending_and_committed_fill_both_record_limits(self):
        originals = [item(i, pending=i % 2 == 0) for i in range(64)]
        self.check(originals)
        self.check(originals + [item(64)], refused=True)
        repeated = originals + [item(i + 64, distinct=i, pending=True) for i in range(64)]
        self.check(repeated)
        self.check(repeated + [item(128, distinct=1)], refused=True)
        self.assertEqual(originals[0].publication_status, "pending")

    def test_unique_byte_limit_and_conflicting_original_identity(self):
        originals = [item(1, size=25 << 20), item(2, size=25 << 20, pending=True), item(3, size=14 << 20)]
        self.check(originals + [item(4, distinct=1, size=25 << 20, pending=True)])
        self.check(originals + [item(4, pending=True)], refused=True)
        self.check(originals + [item(4, distinct=1, size=1)], refused=True)

    def test_review_reservation_at_limit_and_one_byte_over(self):
        from services.api.review import capacity

        for excess in (0, 1):
            conn = Mock()
            budget = capacity.budget(conn, CASE, OWNER, base_bytes=4096)
            # Production reserves room for the complete link and receipt catalogs.
            used = budget - (32 * 17408 + (512 << 10)) + excess
            conn.execute.side_effect = [*projection([item(1)])[:-1], rows(db.GROUP4_MIGRATION), rows((used, 1))]
            with self.assertRaises(Problem) if excess else nullcontext() as failure:
                base_capacity.preflight(conn, CASE, OWNER, 1)
            if excess:
                self.assertEqual(failure.exception.code, "defense_capacity")

    def test_projection_matches_actual_canonical_wire_and_exact_package_limit(self):
        pending = item(2, pending=True, size=2).model_copy(update={"sha256": sha256(b"ab").hexdigest(),
                                                                  "revision": 9})
        projected = case_package.Snapshot(case=case(3), origins=[item(1), pending], notes=[])
        committed = pending.model_copy(update={"revision": 10, "publication_status": "committed"})
        snapshot = case_package.Snapshot(case=case(3), origins=[item(1), committed], notes=[])
        history = retained(item(1))
        package = case_package.Package(snapshot, snapshot.manifest(),
                                       {item(1).sha256: b"\x01", committed.sha256: b"ab"}, history)
        size = len(package.verify().encode())
        self.assertEqual(base_capacity._base_size(projected, history), size)
        with patch.object(case_package, "MAX_PACKAGE", size):
            self.check(projected.origins, history=history)
        with patch.object(case_package, "MAX_PACKAGE", size - 1):
            self.check(projected.origins, history=history, refused=True)

    def test_note_and_claim_share_header_budget_with_retained_history(self):
        original = item(1)
        origins = [original]
        history = retained(original)
        note = case_package.Note(
            id=UUID(int=40), case_id=CASE, case_revision=2, author="Owner", created_at=NOW,
            association_id=original.id, association_revision=1, sha256=original.sha256,
            start_byte=0, end_byte=1, passage_sha256=original.sha256, text='字"☃' * 1000)
        snapshot = case_package.Snapshot(case=case(3), origins=origins, notes=[note])
        package = case_package.Package(snapshot, snapshot.manifest(), {}, history)
        metadata = package.header()[len(b'{"metadata":'):].split(b',"metadata_sha256":')[0]
        self.assertEqual(metadata.count('字\\"☃'.encode()), 2000)
        with patch.object(case_package, "MAX_METADATA", len(metadata)):
            self.check(origins, [note], history)
        with patch.object(case_package, "MAX_METADATA", len(metadata) - 1):
            self.check(origins, [note])
            self.check(origins, history=history)
            self.check(origins, [note], history, refused=True)

    def test_source_publication_refuses_before_copy(self):
        data = b"A"
        pin = Origin(association_id=item(65).id, association_revision=1, sha256=sha256(data).hexdigest())
        conn = Mock()
        conn.execute.side_effect = [None, rows(item(65).artifact_id), None,
                                    *projection([item(i) for i in range(1, 66)])]
        log = SimpleNamespace(conn=conn, writable=True, case_id=CASE, owner=OWNER, case_revision=65,
                              session=SimpleNamespace(root=None))
        with patch.object(publication, "_copy") as copy, self.assertRaises(Problem) as raised:
            publication.publish(log, data, pin, "audit-projection.jsonl")
        self.assertEqual(raised.exception.code, "defense_capacity")
        copy.assert_not_called()

    def test_defense_note_checked_before_revision_and_idempotency_only_on_defense(self):
        original = item(1)
        note = case_package.NewNote(expected_revision=2, text="Synthetic", association_id=original.id,
            association_revision=1, start_byte=0, end_byte=1, sha256=original.sha256)
        for defense in (True, False):
            conn, save = Mock(), Mock()
            conn.execute.side_effect = [rows(0), rows({
                **note.model_dump(exclude={"expected_revision"}), "id": UUID(int=9), "case_id": CASE,
                "case_revision": 2, "author": "Owner", "passage_sha256": original.sha256, "created_at": NOW,
            }), None]
            with (patch.object(case_workspace.destination, "current_case", return_value=case(2)) as current,
                  patch.object(case_workspace.destination, "owner", return_value="Owner"),
                  patch.object(case_workspace, "_passage", return_value=original.sha256),
                  patch.object(base_capacity, "preflight", side_effect=Problem(429, "defense_capacity",
                                                                               "conflict", "Fixed")) as gate,
                  self.assertRaises(Problem) if defense else nullcontext()):
                case_workspace._add(conn, None, CONTEXT, CASE, note, "one", Mock(return_value=None), save,
                                    defense=defense)
            current.assert_called_once_with(conn, CONTEXT, CASE, write=True)
            if defense:
                gate.assert_called_once_with(conn, CASE, OWNER, 2)
                self.assertEqual(conn.execute.call_count, 2)
                save.assert_not_called()
            else:
                gate.assert_not_called()
                save.assert_called_once()

    def test_multipart_capacity_refusal_retires_only_new_stage_before_publication(self):
        conn = Mock()
        conn.execute.side_effect = [rows(True), None, rows(), None, rows(item(65).artifact_id), None,
                                    *projection([item(i, pending=i == 65) for i in range(1, 66)])]
        engine = Mock()
        engine.connect.return_value = nullcontext(conn)
        engine.begin.return_value = nullcontext(conn)
        staged = Mock(receive=AsyncMock(), size=1, original_name="synthetic.txt", media_type="text/plain",
                      hash=sha256(b"A"))
        staged.name = "synthetic.stage"
        request = SimpleNamespace(headers={}, state=SimpleNamespace(check_defense_owner=Mock()))
        settings = SimpleNamespace(artifact_root=None, upload_limit=25 << 20)
        with patch.object(app, "admit_runtime_engine"):
            core = app.create_app(settings, runtime_engine=engine, expected_migration=db.GROUP3_MIGRATION,
                                  group1_principal_id=OWNER, defense_owner=lambda _: True)
        upload = next(r.endpoint for r in core.routes if getattr(r, "operation_id", None) == "upload_artifact")
        with (patch.object(case_workspace, "WorkspaceUpload", return_value=staged),
              patch.object(app, "run_in_threadpool", AsyncMock()),
              patch.object(case_workspace.destination, "current_case", return_value=case(65)) as current,
              patch.object(app.evidence, "publish") as publish, self.assertRaises(Problem) as raised):
            # All awaited ports are synchronous fakes. No event loop or server.
            upload(CASE, request, CONTEXT, 65, None, "one").send(None)
        current.assert_called_once_with(conn, CONTEXT, CASE, write=True)
        self.assertEqual(raised.exception.code, "defense_capacity")
        staged.path.unlink.assert_called_once_with(missing_ok=True)
        publish.assert_not_called()
        self.assertFalse(any("UPDATE cases" in str(call.args[0]) for call in conn.execute.call_args_list))
