"""Detached-copy contracts with an isolated in-memory journal and synthetic UTF-8 bytes."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.review import edits
from services.api.review.store import unavailable

ORIGINAL = 'from math import *\r\nNAME = "Café"\r\n'.encode()
AFTER = ORIGINAL.replace(b"*", b"sqrt")


class Journal:
    def __init__(self, raw):
        self.version = 3
        self.links = SimpleNamespace(case_id=uuid4(), owner_id=uuid4(), access_revision=uuid4(), revision=2)
        self.request = source.SourceTreeRequest(
            Provenance(source_system="fixture", source_entity="file", source_id="handbook", migration_version="1"),
            (source.SourceFileInput("training.py", raw, sha256(raw).hexdigest(), len(raw)),))
        self.tree = source.build_source_snapshot(self.request)
        self.member = {"id": str(self.tree.files[0].id), "path": "training.py", "editable": True}
        self.rows = []
        self.hidden = set()
        self.snapshot = self.add("snapshot", {"members": [self.member]})
        self.key = dict(snapshot_id=self.snapshot, member_id=self.member["id"])

    def load(self, journal, identity):
        return self.get(identity, "snapshot")["data"], self.request, self.tree

    def add(self, kind, data):
        identity = str(uuid4())
        self.rows.append(dict(id=identity, seq=len(self.rows) + 1, kind=kind, data=data, archived=False))
        return identity

    def get(self, identity, kind):
        for row in self.records(kind=kind):
            if row["id"] == identity:
                return row
        unavailable()

    def records(self, *, kind=None):
        return [r for r in self.rows if r["id"] not in self.hidden and r["kind"] != "removed"
                and (kind is None or kind == r["kind"])]

    def sql(self, statement, **params):
        if "UPDATE review_records" in statement:
            self.get(str(params["id"]), "draft").update(kind="removed", data={})
            return
        assert "kind='copy'" in statement
        heads = [r["id"] for r in self.rows if r["kind"] == "copy" and
                 (r["data"]["snapshot_id"], r["data"]["member_id"]) == (params["snapshot"], params["member"])]
        return SimpleNamespace(scalar_one_or_none=lambda: heads[-1] if heads else None)


def change(start, end, value):
    return {"start_byte": start, "end_byte": end, "replacement": value}


class EditTests(TestCase):
    def setUp(self):
        self.j = Journal(ORIGINAL)
        self.value = dict(**self.j.key, parent_id=None, base_sha256=sha256(ORIGINAL).hexdigest(),
                          edits=[change(17, 18, "sqrt")], reason="Name the dependency.")
        active = patch.object(edits.source_links, "load", side_effect=lambda j, key: j.load(j, key))
        active.start()
        self.addCleanup(active.stop)

    def call(self, action, **payload):
        return edits.dispatch(self.j, "edit_" + action, payload)

    def publish(self, value=None, draft=None):
        payload = dict(value or self.value, draft_id=draft)
        preview = self.call("preview", **payload)
        return self.call("publish", **payload, preview_sha256=preview["preview_sha256"])["id"]

    def test_draft_publication_and_rollback_are_independent_history(self):
        draft = self.call("draft", **self.value)["id"]
        self.assertEqual(self.j.get(draft, "draft")["data"], self.value)
        first = self.publish(draft=draft)
        self.assertEqual(self.j.rows[1]["data"], {})
        copy = self.j.get(first, "copy")["data"]
        self.assertNotIn(draft, str(copy))
        self.assertEqual(copy["text"].encode(), AFTER)
        self.assertEqual(copy["changed_lines"], 1)
        self.assertEqual((copy["before"]["findings"], copy["after"]["findings"]), (1, 0))
        rollback = dict(**self.j.key, parent_id=first, target_id=None, reason="Restore initial wording.")
        preview = self.call("rollback_preview", **rollback)
        last = self.call("rollback", **rollback, preview_sha256=preview["preview_sha256"])["id"]
        self.assertNotEqual(first, last)
        for identity, raw in ((None, ORIGINAL), (first, AFTER), (last, ORIGINAL)):
            opened = self.call("open", **self.j.key, copy_id=identity)
            self.assertEqual(opened["text"].encode(), raw)
            self.assertEqual(opened["head_id"], last)
        self.assertEqual(self.j.tree.content_for("training.py"), ORIGINAL)
        self.assertEqual(self.j.get(last, "copy")["data"]["revision"], 2)
        edits.validate_records(self.j)

    def test_binding_drift_and_changed_proposal_never_publish(self):
        proof = self.call("preview", **self.value)["preview_sha256"]
        for delta in ({"reason": "Changed"}, {"edits": [change(17, 18, "cos")]}, {"base_sha256": "0" * 64}):
            with self.assertRaises(Problem):
                self.call("publish", **{**self.value, **delta}, preview_sha256=proof)
        self.j.links.access_revision = uuid4()
        with self.assertRaises(Problem):
            self.call("publish", **self.value, preview_sha256=proof)
        self.assertEqual(len(self.j.rows), 1)
        head = self.publish()
        with self.assertRaises(Problem):
            self.call("preview", **self.value)
        self.j.hidden.add(head)
        with self.assertRaises(Problem):
            self.call("preview", **self.value)

    def test_span_validation_and_format_preservation(self):
        split = ORIGINAL.index("é".encode()) + 1
        for changes in ([change(split, split, "x")], [change(19, 19, "x")], [change(17, 18, "*")],
                        [change(0, 8, "x"), change(5, 9, "y")], [change(6, 7, "x"), change(0, 1, "z")],
                        [change(17, 18, "x"), change(18, 18, "y")], [change(True, 7, "x")],
                        [change(0, len(ORIGINAL), "import math\n")], [change(0, 0, "\ufeff")],
                        [change(0, 1, "password=example")], [change(17, 18, "x" * 65536)]):
            with self.assertRaises(Problem):
                self.call("preview", **{**self.value, "edits": changes})
        self.assertEqual(len(self.j.rows), 1)

    def test_multispan_utf8_bom_and_validated_restore(self):
        raw = b"\xef\xbb\xbf" + ORIGINAL
        self.j = Journal(raw)
        position = raw.index("é".encode())
        value = dict(**self.j.key, parent_id=None, base_sha256=sha256(raw).hexdigest(),
                     edits=[change(20, 21, "sqrt"), change(position, position+2, "è")], reason="Clarify.")
        first = self.publish(value)
        result = self.j.get(first, "copy")["data"]
        self.assertTrue(result["text"].startswith("\ufeff"))
        self.assertIn("Cafè", result["text"])
        self.assertEqual(result["after"]["outcome"], "skipped")
        edits.validate_records(self.j)
        for patch_value in ({"text": result["text"] + "x"}, {"revision": 3}, {"manifest_sha256": "0" * 64},
                            {"after": {}}, {"spans": []}, {"parent_id": first}, {"draft_id": str(uuid4())}):
            self.j.rows[-1]["data"] = {**result, **patch_value}
            with self.assertRaises(Problem):
                edits.validate_records(self.j)

    def test_visibility_clears_orphans_and_drafts_never_restore(self):
        draft = self.call("draft", **self.value)["id"]
        with self.assertRaises(Problem):
            edits.validate_records(self.j)
        self.call("discard", id=draft)
        edits.validate_records(self.j)
        first = self.publish()
        self.publish({**self.value, "parent_id": first, "base_sha256": sha256(AFTER).hexdigest(),
                      "edits": [change(17, 21, "cos")]})
        before = deepcopy(self.j.rows)
        visible = edits.visible_records(self.j, self.j.records())
        self.assertNotIn("text", visible[-1]["data"])
        self.assertEqual(before, self.j.rows)
        self.j.hidden.add(first)
        self.assertEqual([r["kind"] for r in edits.visible_records(self.j, self.j.records())], ["snapshot"])
        with self.assertRaises(Problem):
            edits.validate_records(self.j)
        self.j.hidden.add(self.j.snapshot)
        self.assertEqual(edits.visible_records(self.j, self.j.records()), [])
