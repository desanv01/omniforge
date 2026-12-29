"""Case-origin recovery and passive review with synthetic files and an offline journal."""
from base64 import b64encode
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from infra.source import verify_bundle
from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.contracts import ArtifactAssociation
from services.api.errors import Problem
from services.api.review import contracts, journal, source_links as api
from services.api.review.store import Links, unavailable

CASE = UUID(int=1)
PHRASE = "Café · Review ready"
SAMPLE = f'from math import *\nA="{PHRASE}"\nB="{PHRASE}"\nraise RuntimeError()\n'.encode()


class Journal:
    def __init__(self, root):
        self.links = SimpleNamespace(conn=object(), root=root, case_id=CASE)
        self.rows = []

    def get(self, record_id, kind=None):
        for row in self.records(kind=kind):
            if row["id"] == record_id:
                return row
        unavailable()

    def records(self, *, kind=None):
        return [row for row in self.rows if kind is None or row["kind"] == kind]

    def sql(self, statement):
        assert "jsonb_array_length" in statement and "case_id=:case" in statement
        count = sum(len(row["data"]["members"]) for row in self.records(kind="snapshot"))
        return SimpleNamespace(scalar_one=lambda: count)

    def add(self, kind, data, record_id=None):
        identity = str(record_id or uuid4())
        self.rows.append(dict(id=identity, kind=kind, seq=len(self.rows) + 1, data=data, archived=False))
        return identity


class ScanReceiptTests(TestCase):
    def setUp(self):
        self.key, self.binding = str(uuid4()), "fixture-session"
        self.snapshot, self.other, self.scan = (str(uuid4()) for _ in range(3))
        self.links = Links(Mock(), Path("."), CASE, uuid4(), 5, uuid4())
        self.request = contracts.Work(action="state", expected_revision=5, version=7,
            access_revision=self.links.access_revision, payload={"scan_snapshot_id": self.snapshot})
        original = self.request.model_copy(update=dict(action="source_scan", payload={"snapshot_id": self.snapshot}))
        self.receipt = dict(action="source_scan", status="committed", base_version=8,
            request_hash=journal.db.digest(original.model_dump(mode="json")), binding=self.binding,
            grant_id=self.links.access_revision, result={"id": self.scan})
        self.items = [dict(kind="snapshot", id=self.snapshot), dict(kind="snapshot", id=self.other),
                      dict(kind="scan", id=self.scan, data=dict(snapshot_id=self.snapshot, findings=[]))]
        result = self.links.conn.execute.return_value
        result.scalar_one_or_none.return_value = 10  # Later changes must not hide a committed scan.
        self.lookup = result.mappings.return_value.one_or_none
        self.lookup.return_value = self.receipt

    def read(self, binding=None, **changes):
        transaction = Mock(return_value=nullcontext(self.links))
        with patch.object(journal, "visible", return_value=deepcopy(self.items)), \
                patch.object(journal.Journal, "visible_capacity", return_value=(100, 3)), \
                patch.object(journal.Journal, "activity", return_value=([], None)), \
                patch("services.api.review.example.available", return_value=False):
            reply = journal.execute(transaction, self.request.model_copy(update=changes), self.key,
                                    binding or self.binding, None)
        transaction.assert_called_once_with(write=False, observed=[10])
        for call in self.links.conn.execute.call_args_list:
            self.assertTrue(str(call.args[0]).startswith("SELECT "))
        return reply.result

    def test_lost_response_reconciles_exact_operation_after_later_changes(self):
        state = self.read()
        self.assertEqual(state["scan_status"], {"status": "committed", "id": self.scan})
        query, params = self.links.conn.execute.call_args.args
        self.assertIn("case_id=:case AND owner_id=:owner AND key_hash=:key", str(query))
        self.assertEqual(params, dict(case=CASE, owner=self.links.owner_id, key=sha256(self.key.encode()).hexdigest()))
        for private in (self.key, params["key"], self.binding, self.receipt["request_hash"]):
            self.assertNotIn(private, json.dumps(state))
        self.lookup.return_value = None
        self.assertEqual(self.read()["scan_status"], {"status": "unknown", "id": None})
        self.lookup.reset_mock()
        self.assertNotIn("scan_status", self.read(payload={}))
        self.lookup.assert_not_called()

    def test_changed_scope_or_withdrawn_scan_cannot_release_receipt(self):
        for change in (dict(binding="different"), dict(expected_revision=6), dict(version=8),
                       dict(access_revision=uuid4()), dict(payload={"scan_snapshot_id": self.other})):
            with self.subTest(change=change), self.assertRaises(Problem) as caught:
                self.read(**change)
            self.assertEqual(caught.exception.status, 409)
        for delta in (dict(grant_id=uuid4()), dict(status="failed"), dict(action="source_review"),
                      dict(base_version=10), dict(result={"id": self.other})):
            self.lookup.return_value = {**self.receipt, **delta}
            with self.subTest(delta=delta), self.assertRaises(Problem):
                self.read()
        self.lookup.return_value = self.receipt
        self.items.pop()
        with self.assertRaises(Problem) as caught:
            self.read()
        self.assertEqual(caught.exception.status, 404)
        self.items.clear()
        self.lookup.reset_mock()
        with self.assertRaises(Problem) as caught:
            self.read()
        self.assertEqual(caught.exception.status, 404)
        self.lookup.assert_not_called()
        with self.assertRaises(Problem) as caught:
            self.read(payload={"scan_snapshot_id": self.snapshot, "extra": True})
        self.assertEqual(caught.exception.status, 422)


def bundle(content=SAMPLE, path="src/sample.py"):
    tree = source.build_source_snapshot(source.SourceTreeRequest(
        Provenance(source_system="fixture", source_entity="tree", source_id="Training", source_commit="a" * 40,
                   migration_version="v1"),
        (source.SourceFileInput(path, content, sha256(content).hexdigest(), len(content)),)))
    return dict(schema_version=1, kind="source_capture_bundle", profile=verify_bundle.PROFILE,
                snapshot=tree.metadata(), content=[dict(sha256=blob.sha256, bytes=blob.bytes,
                                                       base64=b64encode(blob.content).decode()) for blob in tree.blobs])


class SourceTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "blobs").mkdir()
        self.j = Journal(self.root)
        self.origins = {}

        def lookup(conn, case_id, pin):
            self.assertIs(conn, self.j.links.conn)
            self.assertEqual(case_id, CASE)
            if pin.association_id not in self.origins:
                raise ValueError()
            return self.origins[pin.association_id]

        active = patch.object(api.case_workspace, "_origin", side_effect=lookup)
        active.start()
        self.addCleanup(active.stop)

    def select(self, *files, mode="files"):
        pins = []
        for name, raw in files:
            digest = sha256(raw).hexdigest()
            (self.root / "blobs" / digest).write_bytes(raw)
            origin = ArtifactAssociation(id=uuid4(), case_id=CASE, source_id=uuid4(), artifact_id=uuid4(),
                original_name=name, media_type="application/octet-stream", sha256=digest, bytes=len(raw),
                publication_status="committed", revision=2, imported_at=datetime(2026, 12, 26, tzinfo=timezone.utc))
            self.origins[origin.id] = origin
            pins.append(dict(association_id=str(origin.id), association_revision=2, sha256=digest))
        return dict(mode=mode, repository="Training", revision=None, origins=pins)

    def call(self, action, **payload):
        return api.dispatch(self.j, "source_" + action, payload)

    def commit(self, selection):
        manifest = self.call("preview", **selection)
        response = self.call("commit", **selection, manifest_sha256=manifest["manifest_sha256"])
        return {"snapshot_id": response["id"], "member_id": manifest["members"][0]["id"]}

    def test_no_write_on_preview_and_no_substitution_by_filename_or_digest(self):
        selected = self.select(("training.py", SAMPLE))
        manifest = self.call("preview", **selected)
        self.assertEqual(self.j.rows, [])
        self.assertIsNone(manifest["revision"])
        self.assertEqual(manifest["local_revision"], "local:" + manifest["snapshot_sha256"])
        other = self.select(("training.py", SAMPLE))
        with self.assertRaises(Problem):
            self.call("commit", **other, manifest_sha256=manifest["manifest_sha256"])
        key = self.commit(selected)
        self.assertEqual(self.commit(selected), key)
        self.assertEqual(len(self.j.rows), 1)
        self.assertNotIn("Review ready", json.dumps(self.j.rows))
        pin = UUID(selected["origins"][0]["association_id"])
        original = self.origins[pin]
        for change in ({"revision": 3}, {"publication_status": "pending"}, {"case_id": uuid4()},
                       {"original_name": "renamed.py"}):
            self.origins[pin] = original.model_copy(update=change)
            with self.assertRaises(Problem):
                self.call("read", **key)
        self.origins[pin] = original
        (self.root / "blobs" / original.sha256).write_bytes(SAMPLE[:-1] + b"!")
        with self.assertRaises(Problem) as caught:
            self.call("read", **key)
        self.assertEqual(caught.exception.status, 503)

    def test_exact_utf8_ranges_pages_and_lines(self):
        raw = b"\xef\xbb\xbf" + SAMPLE.replace(b"\n", b"\r\n")
        key = self.commit(self.select(("review.py", raw)))
        chosen = self.call("locate", **key, text=PHRASE, occurrence=2)
        start = raw.rindex(PHRASE.encode())
        self.assertEqual((chosen["start_byte"], chosen["line"]), (start, 3))
        self.assertEqual(self.call("locate", **key, line=3)["text"], f'B="{PHRASE}"\r\n')
        self.assertEqual(self.call("read", **key, start_byte=start, end_byte=chosen["end_byte"]), chosen)
        for delta in ({"start_byte": start + 4}, {"end_byte": start + 4}, {"start_byte": True},
                      {"member_id": str(uuid4())}, {"start_byte": -1}, {"end_byte": len(raw) + 1}):
            with self.assertRaises(Problem):
                self.call("read", **{**key, **delta})
        long = b"x" * (api.PAGE - 1) + "é".encode() + b"\n"
        key = self.commit(self.select(("long.txt", long)))
        first = self.call("read", **key)
        self.assertEqual(first["next_byte"], api.PAGE - 1)
        self.assertEqual(self.call("read", **key, start_byte=first["next_byte"])["text"], "é\n")

    def test_verified_bundle_and_rejections(self):
        value = bundle()
        key = self.commit(self.select(("fixture.json", json.dumps(value).encode()), mode="bundle"))
        member, raw = api.member_bytes(self.j, **key)
        self.assertEqual(raw, SAMPLE)
        self.assertEqual(member["path"], "src/sample.py")
        self.assertEqual(self.j.rows[0]["data"]["revision"], "a" * 40)
        api.validate_records(self.j)
        value["snapshot"]["files"][0]["path"] = "../sample.py"
        for bad in (value, bundle(b"PK\x03\x04payload", "fake.txt"), bundle(b"x", "data.tar")):
            with self.assertRaises(Problem):
                self.call("preview", **self.select(("fixture.json", json.dumps(bad).encode()), mode="bundle"))
        for path in ("CON.py", "café.py", ".git", "C:bad.py", "root/file.py", "fake.zip"):
            with self.assertRaises(Problem):
                self.call("preview", **self.select((path, b"x")))
        with self.assertRaises(Problem):
            self.call("preview", **self.select(("Doc.py", b"x"), ("doc.py", b"y")))

    def test_binary_comment_cannot_create_an_unreadable_finding(self):
        key = self.commit(self.select(("controls.py", b"from math import *  # \x1b\n")))
        with self.assertRaises(Problem):
            self.call("read", **key)
        scan = self.j.get(self.call("scan", snapshot_id=key["snapshot_id"])["id"])["data"]
        self.assertEqual(scan["coverage"]["reviewed"], 0)
        self.assertEqual(scan["coverage"]["skipped"], 1)
        self.assertEqual(scan["findings"], [])

    def test_catalog_capacity_and_unsupported_members(self):
        key = self.commit(self.select(*[(f"item{i}.bin", b"\xff\x00") for i in range(32)]))
        with self.assertRaises(Problem):
            self.call("read", **key)
        with self.assertRaises(Problem) as caught:
            self.call("preview", **self.select(("extra.py", b"pass")))
        self.assertEqual(caught.exception.status, 413)
        self.call("scan", snapshot_id=key["snapshot_id"])
        scan = self.j.rows[-1]["data"]
        self.assertEqual(scan["coverage"]["reviewed"], 0)
        self.assertEqual(scan["coverage"]["skipped"], 32)
        self.assertEqual(scan["findings"], [])

    def test_coverage_never_executes_code_and_scan_retries_reuse_stable_findings(self):
        key = self.commit(self.select(("sample.py", SAMPLE), ("broken.py", b"def (\n"),
            ("too_big.py", b"x" * 65537), ("example.js", b"x"), ("valid.py", b"pass"),
            ("bom.py", b"\xef\xbb\xbfpass"), ("mixed.py", b"pass\r\npass\n")))
        scan_id = self.call("scan", snapshot_id=key["snapshot_id"])
        self.assertEqual(scan_id, self.call("scan", snapshot_id=key["snapshot_id"]))
        self.assertEqual(len(self.j.rows), 2)
        scan = self.j.rows[-1]["data"]
        self.assertEqual(scan["coverage"], dict(planned=7, eligible=4, reviewed=2, skipped=3, malformed=1, truncated=1))
        self.assertEqual(len(scan["findings"]), 1)
        finding = scan["findings"][0]
        evidence = self.call("read", snapshot_id=key["snapshot_id"], member_id=finding["member_id"],
                             start_byte=finding["start_byte"], end_byte=finding["end_byte"])
        self.assertEqual(evidence["text"], "from math import *")
        self.assertEqual(evidence["passage_sha256"], finding["passage_sha256"])
        api.validate_records(self.j)
        scan["coverage"]["reviewed"] += 1
        with self.assertRaises(Problem):
            api.validate_records(self.j)

    def test_decision_history_contradiction_and_loss_of_visibility(self):
        key = self.commit(self.select(("sample.py", SAMPLE)))
        scan = self.call("scan", snapshot_id=key["snapshot_id"])["id"]
        finding = self.j.get(scan)["data"]["findings"][0]
        other = self.commit(self.select(("note.md", b"Different version")))
        excerpt = self.call("read", **other)
        contrary = {**other, **{k: excerpt[k] for k in ("start_byte", "end_byte", "passage_sha256")}}
        first = dict(scan_id=scan, finding_id=finding["id"], contradiction=contrary, status="disputed",
                     revision=1, severity="low", reason="This example concerns a different version.")
        with self.assertRaises(Problem) as invalid:
            self.call("review", **{**first, "finding_id": 1})
        self.assertEqual(invalid.exception.status, 422)
        bad = deepcopy(first)
        bad["contradiction"]["passage_sha256"] = "0" * 64
        with self.assertRaises(Problem):
            self.call("review", **bad)
        self.call("review", **first)
        with self.assertRaises(Problem):
            self.call("review", **first)
        self.call("review", **{**first, "revision": 2, "status": "retest", "contradiction": None})
        self.assertEqual(self.j.rows[-2]["data"], first)
        api.validate_records(self.j)
        visible = [r for r in self.j.rows if r["id"] != other["snapshot_id"]]
        self.assertEqual([r["kind"] for r in api.visible_records(self.j, visible)], ["snapshot", "scan"])
        self.j.rows = visible
        with self.assertRaises(Problem):
            api.validate_records(self.j)
