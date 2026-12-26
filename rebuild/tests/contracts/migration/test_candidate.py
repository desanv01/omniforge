"""Public synthetic five-journey rehearsal. No imported sources or live adapters."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from infra.migration import candidate, source6

from infra.migration.training import AT, TEXT, sha, training


class CandidateTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve() / "copy"
        self.manifest, self.blobs = training()
        self.params = dict(owner=str(uuid4()), workspace=str(uuid4()), operation=str(uuid4()),
                           check=lambda scope: True)

    def test_invalid_minute_and_comparison_projection(self):
        from services.api.workbench.release import Counts
        when = self.manifest["items"][1]["at"]
        self.manifest["items"][1]["at"] = when[:-6] + "+01:60"
        with self.assertRaises(candidate.CandidateError):
            self.run_import()
        self.assertFalse(self.root.exists())
        self.manifest["items"][1]["at"] = when
        self.run_import()
        self.assertEqual(Counts.model_validate(self.compare()["counts"]).conflicting, 0)

    def run_import(self, **options):
        return candidate.run(self.root, self.manifest, self.blobs, **{**self.params, **options})

    def compare(self, **options):
        return candidate.compare(self.root, self.manifest, self.blobs, **{**self.params, **options})

    def read(self, kind, key="1", **options):
        args = dict(self.params, scope="North", revision=1)
        return candidate.read(self.root, self.manifest, self.blobs, kind=kind, key=key, **{**args, **options})

    def edit(self, sql):
        db = sqlite3.connect(self.root / candidate.DB)
        try:
            with db:
                db.execute(sql)
        finally:
            db.close()

    def test_five_journeys_and_inert_history(self):
        report = self.run_import(batch_size=2)
        self.assertEqual(report, self.compare())
        self.assertEqual(report, self.run_import())
        self.assertEqual(report["completed"], 16)
        self.assertEqual(report["counts"]["excluded"], 1)
        first = self.read("case")
        self.assertEqual(first["converted"], dict(id=1, created_at=AT, title="G6 – Handoff",
                                                   objective="Review this case"))
        self.assertEqual(json.loads(first["data"]["payload"])["id"], "0")
        self.assertNotEqual(first["target_id"], self.read("case", scope="South")["target_id"])
        original, b = self.read("original"), self.read("original", "2")
        self.assertEqual(original["artifact"], b["artifact"])
        self.assertNotEqual(original["target_id"], b["target_id"])
        note = self.read("note", check=lambda scope: scope == "North")
        self.assertEqual(note["refs"][0]["key"], "2")
        self.assertEqual(self.read("association", "2")["refs"][1]["key"], "2")
        self.assertEqual((len(TEXT), b["artifact"][28:40]), (42, b"Review ready"))
        for kind in ("provider", "investigation", "finding", "retest", "detection", "edge", "report", "archive"):
            self.assertFalse(self.read(kind)["actions_enabled"])
        self.assertEqual([r["kind"] for r in self.read("report")["refs"]], ["note","finding","retest","detection"])
        self.assertEqual(self.read("archive")["artifact"], b"Historical preference only.\r\n")
        with self.assertRaises(candidate.CandidateError):
            self.read("excluded")

    def test_interrupt_and_lost_reply(self):
        for point in ("before_batch","after_batch","before_compare","before_publish","after_publish"):
            def interrupt(stage, count):
                if stage == point:
                    raise InterruptedError()
            with self.subTest(point=point), self.assertRaises(InterruptedError):
                self.run_import(fault=interrupt, batch_size=2)
            self.assertEqual(self.compare()["ready"], point == "after_publish")
            if point != "after_publish":
                with self.assertRaises(candidate.CandidateError):
                    self.read("case")
        self.assertEqual(self.run_import()["completed"], 16)

    def test_changed_replay_and_access_revocation(self):
        self.run_import()
        self.assertEqual(self.compare(workspace=str(uuid4()))["issues"][0]["code"], "wrong_workspace")
        with self.assertRaises(candidate.CandidateError):
            self.run_import(operation=str(uuid4()))
        with self.assertRaises(candidate.CandidateError):
            self.read("case", scope="South", check=lambda scope: scope == "North")
        calls = []
        def revoked(scope):
            calls.append(scope)
            return len(calls) < 25
        with self.assertRaises(candidate.CandidateError):
            self.read("note", check=revoked)
        self.assertEqual(set(calls), {"North"})
        self.manifest["mapping_sha256"] = "e"*64
        with self.assertRaises(candidate.CandidateError):
            self.run_import()

    def test_preflight_and_redacted_failures_before_reservation(self):
        rows = self.manifest["items"]
        original = deepcopy(self.manifest)
        for code, index, field, value in (
            ("unknown_case_field",0,"data",dict(rows[0]["data"],unexpected="private-marker")),
            ("reordered_association",4,"ordinal",1),
            ("citation_mismatch",5,"data",dict(rows[5]["data"],start_byte=27)),
            ("broken_link",5,"refs",[dict(kind="association",key="99",revision=1)]),
            ("unknown_field",6,"data",dict(label="private-marker",enabled=True)),
            ("changed_revision",8,"revision",False),
            ("exclusion_reason",14,"data",dict(reason="private-marker")),
        ):
            self.manifest = deepcopy(original)
            self.manifest["items"][index][field] = value
            with self.subTest(code=code), self.assertRaises(candidate.CandidateError):
                self.run_import()
            self.assertEqual(self.compare()["issues"], [dict(index=index+1, code=code)])
            self.assertNotIn("private-marker", str(self.compare()))
            self.assertFalse(self.root.exists())
        self.manifest = deepcopy(original)
        self.manifest["items"].append(dict(rows[6], key="another", ordinal=2))
        self.assertEqual(self.compare()["issues"][0]["code"], "duplicate_label")
        self.manifest = original
        self.blobs.pop(sha(TEXT))
        self.assertEqual(self.compare()["issues"][0]["code"], "missing_attachment")

    def test_actual_destination_faults_quarantine(self):
        for index, (query, expected) in enumerate((
            ("DELETE FROM artifacts WHERE position=3", "missing_attachment"),
            ("UPDATE artifacts SET content=zeroblob(42) WHERE position=3", "mismatched_digest"),
            ("UPDATE records SET ordinal=1 WHERE position=5", "reordered_association"),
            ("UPDATE records SET revision=2 WHERE position=6", "changed_revision"),
            ("UPDATE links SET endpoint=(SELECT target_id FROM records WHERE position=2) "
             "WHERE position=5 AND slot=2", "broken_link"),
            ("UPDATE records SET scope='South' WHERE position=6", "wrong_workspace"),
            ("UPDATE links SET slot=5 WHERE position=13 AND slot=1", "report_order"),
            ("CREATE TABLE grants (id TEXT)", "schema_or_authority"),
            ("DELETE FROM units WHERE step=1", "journal_count"),
        )):
            self.root = self.root.parent / f"sample-{index}"
            self.run_import()
            self.edit(query)
            self.assertEqual(self.compare()["issues"][0]["code"], expected)
            with self.assertRaises(candidate.CandidateError):
                self.read("note")
            with self.assertRaises(candidate.CandidateError):
                self.run_import()

    def test_low_space_occupied_and_changed_checkpoint(self):
        with patch.object(candidate.shutil, "disk_usage") as space:
            space.return_value.free = 0
            with self.assertRaises(candidate.CandidateError):
                self.run_import()
        self.assertFalse(self.root.exists())
        self.root.mkdir()
        with self.assertRaises(candidate.CandidateError):
            self.run_import()
        self.root = self.root.parent / "partial"
        def stop(stage, count):
            if stage == "after_batch":
                raise InterruptedError()
        with self.assertRaises(InterruptedError):
            self.run_import(batch_size=3, fault=stop)
        self.edit("UPDATE artifacts SET content=zeroblob(42)")
        with self.assertRaises(candidate.CandidateError):
            self.run_import()

    def test_boundaries_and_whole_run_inventory(self):
        from infra.migration.candidate_plan import prepare, MIB
        excluded = self.manifest["items"][14]
        rows = [dict(excluded, ordinal=i, key=str(i)) for i in range(1,1026)]
        for count in (1023, 1024):
            self.assertEqual(len(prepare(dict(self.manifest, items=rows[:count]), {}, **self.params).order), count)
        with self.assertRaises(candidate.CandidateError):
            prepare(dict(self.manifest, items=rows), {}, **self.params)
        rows = [dict(self.manifest["items"][8], ordinal=i, key=str(i), refs=[], data=dict(text="x"*3900))
                for i in range(1,258)]
        manifest = dict(self.manifest, items=rows)
        for row in rows:
            room = MIB - len(candidate.encode(manifest))
            if room <= 0:
                break
            row["data"]["text"] += "x"*min(room, 196)
        self.assertEqual(len(candidate.encode(manifest)), MIB)
        prepare(manifest, {}, **self.params)
        rows[-1]["data"]["text"] += "y"
        with self.assertRaises(candidate.CandidateError):
            prepare(manifest, {}, **self.params)
        rows[-1]["data"]["text"] = rows[-1]["data"]["text"][:-2]
        prepare(manifest, {}, **self.params)
        for size in (0,17):
            with self.assertRaises(candidate.CandidateError):
                self.run_import(batch_size=size)

    def test_revision_and_cross_scope_boundaries(self):
        rows = self.manifest["items"]
        note = rows[5]
        rows.append(dict(note, revision=2, ordinal=2, data=dict(note["data"], text="Revised observation.")))
        self.run_import(batch_size=1)
        self.assertNotEqual(self.read("note")["target_id"], self.read("note", revision=2)["target_id"])
        rows[-1]["scope"] = "South"
        rows[-1]["ordinal"] = 1
        self.assertEqual(self.compare()["issues"][0]["code"], "broken_link")
