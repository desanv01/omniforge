"""Synthetic, offline link contract tests. No service or database is started."""
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch
from uuid import UUID

from services.api.ai_routes import parse
from services.api.contracts import ArtifactAssociation
from services.api.errors import Problem
from services.api.review import contracts as wire, routes, store

CASE, OWNER, PAGE, MEMBER = (UUID(int=i) for i in range(1, 5))
ACCESS = UUID(int=5)
TEXT = "Café · Review ready".encode()
HTML = b"<p>" + TEXT + b"</p>\r\n<p>" + TEXT + b"</p>"
PYTHON = b'\xef\xbb\xbfA = "' + TEXT + b'"\r\nB = "' + TEXT + b'"\r\n'


def origin(association, name, data):
    return ArtifactAssociation(
        id=association, case_id=CASE, source_id=UUID(int=10 + association.int),
        artifact_id=UUID(int=20 + association.int), original_name=name,
        media_type="application/octet-stream", bytes=len(data), sha256=sha256(data).hexdigest(),
        imported_at=datetime(2026, 12, 26, tzinfo=timezone.utc), publication_status="committed", revision=2)


def pin(item, data):
    start = data.rindex(TEXT)
    return wire.Pin(association_id=item.id, association_revision=item.revision,
                    sha256=item.sha256, start_byte=start, end_byte=start + len(TEXT))


class LinkTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "blobs").mkdir()
        self.page = origin(PAGE, "handbook.html", HTML)
        self.member = origin(MEMBER, "handbook.py", PYTHON)
        self.origins = {PAGE: self.page, MEMBER: self.member}
        for item, raw in ((self.page, HTML), (self.member, PYTHON)):
            (self.root / "blobs" / item.sha256).write_bytes(raw)
        self.request = wire.NewLink(expected_revision=3, access_revision=ACCESS,
                                    reason="Same wording, attribution unresolved",
                                    page=pin(self.page, HTML), member=pin(self.member, PYTHON))
        self.conn = Mock()
        self.links = store.Links(self.conn, self.root, CASE, OWNER, 3, ACCESS)
        result = self.conn.execute.return_value
        result.mappings.return_value.one_or_none.return_value = None
        result.scalar_one.return_value = 0

        def lookup(conn, case, ref):
            self.assertIs(conn, self.conn)
            self.assertEqual(case, CASE)
            if ref.association_id not in self.origins:
                raise ValueError()
            return self.origins[ref.association_id]

        active = patch.object(store.case_workspace, "_origin", side_effect=lookup)
        active.start()
        self.addCleanup(active.stop)

    def save(self):
        link = self.links.append("one-action", self.request)
        params = self.conn.execute.call_args.args[1]
        self.assertNotIn("one-action", str(params))
        self.assertNotIn("Review ready", params["body"])
        row = dict(id=params["id"], case_id=params["case"], owner_id=params["owner"],
                   created_at=params["created"], case_revision=params["revision"],
                   page_id=params["page"], member_id=params["member"],
                   request_hash=params["digest"], body=json.loads(params["body"]))
        return link, row

    def test_exact_second_occurrences_and_lost_acknowledgement(self):
        link, row = self.save()
        for value, raw in ((link.page, HTML), (link.member, PYTHON)):
            self.assertEqual(value.start_byte, raw.rindex(TEXT))
            self.assertEqual(value.text.encode(), TEXT)
            self.assertEqual(value.passage_sha256, sha256(TEXT).hexdigest())
        self.conn.execute.return_value.mappings.return_value.one_or_none.return_value = row
        self.conn.execute.reset_mock()
        later = store.Links(self.conn, self.root, CASE, OWNER, 4, ACCESS)
        self.assertEqual(later.append("one-action", self.request), link)
        self.conn.execute.assert_called_once()
        with self.assertRaises(Problem) as caught:
            later.append("one-action", self.request.model_copy(update={"reason": "Different"}))
        self.assertEqual(caught.exception.code, "idempotency_conflict")

    def test_hidden_end_has_no_details_counts_or_replay(self):
        link, row = self.save()
        del self.origins[MEMBER]
        self.conn.execute.return_value.mappings.return_value.one_or_none.return_value = row
        for read in (lambda: self.links.detail(link.id), lambda: self.links.append("one-action", self.request)):
            with self.assertRaises(Problem) as caught:
                read()
            self.assertEqual(caught.exception.status, 404)
            self.assertNotIn(str(MEMBER), caught.exception.message)
        self.conn.execute.return_value.mappings.return_value = [row]
        self.assertEqual(self.links.listing().model_dump(), {
            "case_revision": 3, "access_revision": ACCESS, "schema_version": 1, "items": []})

    def test_regranted_access_can_reopen_but_never_replay_an_earlier_approval(self):
        link, row = self.save()
        self.assertEqual(row["body"]["request"]["access_revision"], str(ACCESS))
        fresh = store.Links(self.conn, self.root, CASE, OWNER, 3, UUID(int=6))
        self.conn.execute.return_value.mappings.return_value.one_or_none.return_value = row
        self.conn.execute.reset_mock()
        with self.assertRaises(Problem) as caught:
            fresh.append("one-action", self.request)
        self.assertEqual(caught.exception.code, "review_access_changed")
        self.assertEqual(caught.exception.status, 409)
        self.conn.execute.assert_not_called()
        self.assertEqual(fresh.detail(link.id), link)
        self.conn.execute.return_value.mappings.return_value = [row]
        page = fresh.listing()
        self.assertEqual(page.access_revision, UUID(int=6))
        self.assertEqual(page.items, [link])
        self.assertNotIn(str(ACCESS), page.model_dump_json())

    def test_tampered_or_stale_record_refused(self):
        _, row = self.save()
        for delta in ({"case_id": OWNER}, {"owner_id": CASE}, {"page_id": MEMBER}, {"case_revision": 2},
                      {"request_hash": "0" * 64}, {"body": {**row["body"], "member_sha256": "0" * 64}}):
            with self.subTest(delta=delta), self.assertRaises(Problem) as caught:
                self.links.reopen({**row, **delta})
            self.assertEqual(caught.exception.status, 404)
        (self.root / "blobs" / self.member.sha256).write_bytes(PYTHON[:-1] + b"!")
        with self.assertRaises(Problem) as caught:
            self.links.reopen(row)
        self.assertEqual(caught.exception.status, 503)

    def test_stale_or_full_case_refused_before_file_read(self):
        with patch.object(store.portable, "blob_bytes") as read:
            with self.assertRaises(Problem) as caught:
                self.links.append("k", self.request.model_copy(update={"expected_revision": 2}))
            self.assertEqual(caught.exception.code, "stale_revision")
            self.conn.execute.return_value.scalar_one.return_value = 32
            with self.assertRaises(Problem) as caught:
                self.links.append("k", self.request)
            self.assertEqual(caught.exception.code, "review_capacity")
            read.assert_not_called()

    def test_closed_body_strict_numbers_and_private_reasons(self):
        raw = self.request.model_dump(mode="json")
        self.assertEqual(parse(wire.NewLink, json.dumps(raw).encode()), self.request)
        cases = [{"reason": text} for text in (" ", "x" * 501, "a\nb", "secret=test",
                                               "C:\\temp\\x", "sample@example.invalid")]
        cases.extend([{"subject": "other"}, {"expected_revision": True}, {"member": raw["page"]}])
        cases.extend([{"access_revision": False}, {"access_revision": "not-a-uuid"}])
        with self.assertRaises(Problem):
            parse(wire.NewLink, self.request.model_dump_json(exclude={"access_revision"}).encode())
        for invalid in ({"start_byte": False}, {"end_byte": 10000}, {"end_byte": 0},
                        {"association_revision": "2"}, {"text": "supplied"}):
            cases.append({"member": {**raw["member"], **invalid}})
        for delta in cases:
            with self.subTest(delta=delta), self.assertRaises(Problem) as caught:
                parse(wire.NewLink, json.dumps({**raw, **delta}).encode())
            self.assertEqual(caught.exception.status, 422)
        with self.assertRaises(Problem):
            parse(wire.NewLink, b'{"reason":"duplicate",' + json.dumps(raw).encode()[1:])

    def test_revocation_raises_inside_transaction_and_old_schema_fails_closed(self):
        context, engine = Mock(principal_id=OWNER), MagicMock()
        transaction = engine.return_value.begin.return_value
        transaction.__enter__.return_value = self.conn
        self.conn.execute.return_value.scalar_one.return_value = ACCESS
        revoked = Problem(401, "review_session", "unauthenticated", "Session expired.")
        check = Mock(side_effect=[None, revoked])
        with patch.object(routes.db, "migration_at", return_value="0015_review_journal") as migration, \
                patch.object(routes.case_restore, "current_case", return_value=Mock(id=CASE, revision=3)) as current:
            with self.assertRaises(Problem) as caught:
                with routes._transaction(engine, self.root, context, CASE, check, write=True) as links:
                    self.assertEqual(links, self.links)
            self.assertIs(caught.exception, revoked)
            self.assertIs(transaction.__exit__.call_args.args[1], revoked)
            migration.return_value = "0013_defense_workspace"
            with self.assertRaises(Problem) as caught:
                with routes._transaction(engine, self.root, context, CASE, Mock()):
                    self.fail("An earlier edition cannot authorize a link")
            self.assertEqual(caught.exception.code, "schema_unavailable")
            current.assert_called_once_with(self.conn, context, CASE, write=True)
            self.assertEqual(self.conn.execute.call_args.args[1], {"case": CASE, "owner": OWNER})

    def test_regrant_while_receiving_body_and_immediately_after_commit(self):
        context, engine = Mock(principal_id=OWNER), MagicMock()
        changed = store.Links(self.conn, self.root, CASE, OWNER, 3, UUID(int=6))
        with patch.object(routes, "_locked", side_effect=[changed, self.links, changed]):
            with self.assertRaises(Problem) as caught:
                with routes._transaction(engine, self.root, context, CASE, Mock(), write=True, admitted=ACCESS):
                    self.fail("Access changed while reading the body")
            self.assertEqual(caught.exception.code, "review_access_changed")
            with self.assertRaises(Problem) as caught:
                with routes._transaction(engine, self.root, context, CASE, Mock(), write=True, admitted=ACCESS):
                    pass
            self.assertEqual(caught.exception.code, "review_access_changed")

    def test_unrelated_case_advance_after_commit_keeps_receipt(self):
        newer = store.Links(self.conn, self.root, CASE, OWNER, 4, ACCESS)
        for write in (True, False):
            with patch.object(routes, "_locked", side_effect=[self.links, newer]):
                tx = routes._transaction(MagicMock(), self.root, Mock(), CASE, Mock(), write=write)
                if write:
                    with tx as original:
                        self.assertEqual(original.revision, 3)
                else:
                    with self.assertRaises(Problem) as caught:
                        with tx:
                            pass
                    self.assertEqual(caught.exception.code, "stale_revision")

    def test_invalid_original_and_split_utf8_refused(self):
        for delta, status in (({"revision": 3}, 409), ({"publication_status": "pending"}, 404),
                              ({"original_name": "con.py"}, 422), ({"original_name": "x.js"}, 422),
                              ({"bytes": wire.MAX_ORIGINAL + 1}, 413)):
            self.origins[MEMBER] = self.member.model_copy(update=delta)
            with self.subTest(delta=delta), self.assertRaises(Problem) as caught:
                self.links.resolve(self.request)
            self.assertEqual(caught.exception.status, status)
        self.origins[MEMBER] = self.member
        split = self.request.member.model_copy(update={"start_byte": PYTHON.rindex(TEXT) + 4})
        with self.assertRaises(Problem) as caught:
            self.links.resolve(self.request.model_copy(update={"member": split}))
        self.assertEqual(caught.exception.status, 422)
        for prefix in (b"\xff", b"\x00", b"cookie=placeholder\n"):
            data = prefix + HTML
            page = origin(PAGE, "example.txt", data)
            (self.root / "blobs" / page.sha256).write_bytes(data)
            with self.assertRaises(Problem) as caught:
                store.passage(self.root, page, pin(page, data), member=False)
            self.assertEqual(caught.exception.status, 422)
