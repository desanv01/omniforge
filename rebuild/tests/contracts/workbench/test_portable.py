"""Synthetic v5 package tests. No database, profile, process or external source."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive, recovery
from services.api.defense.engine_inputs import digest, encoded
from services.api.review import envelope as v4
from services.api.workbench import envelope, portable


def seal(**body):
    return dict(body, sha256=digest(body))


class WorkbenchPortableTests(TestCase):
    def setUp(self):
        now = datetime(2026, 12, 26, tzinfo=timezone.utc)
        case = self.case = Case(id=UUID(int=1), revision=3, title="Training", objective="Verify the citation",
                                 policy_profile_ref="local-read-only-v1", created_at=now, updated_at=now)
        original = "Review ready · Review ready".encode()
        pin = sha256(original).hexdigest()
        origins = [ArtifactAssociation(id=UUID(int=i), case_id=case.id, artifact_id=UUID(int=4),
            source_id=UUID(int=i + 10), sha256=pin, bytes=len(original), original_name=f"training-{i}.txt",
            media_type="text/plain", imported_at=now, publication_status="committed", revision=1)
            for i in (2, 3)]
        snapshot = case_package.Snapshot(case=case, origins=origins, notes=[])
        self.package = case_package.Package(snapshot, snapshot.manifest(), {pin: original})
        self.defense = seal(schema=archive.SCHEMA, case_id=str(case.id), case_revision=3,
                            entries=[], exposures=[], operations=[])
        self.review = seal(schema_version=1, case_id=str(case.id), case_revision=3,
                           version=2, excluded_drafts=2, records=[], links=[], activity=[])
        start = original.rindex(b"Review")
        self.note = dict(id=str(UUID(int=5)), generation=1, kind="research_note", created_at=now.isoformat(),
            case_revision=3, references=[], data=dict(association_id=str(origins[1].id),
            association_revision=1, sha256=pin, start_byte=start, end_byte=len(original),
            passage_sha256=sha256(original[start:]).hexdigest(), text="Second occurrence · second copy"))
        self.appendix = self.build(self.note)
        self.base, _ = v4.prepare(self.package, self.defense, self.review)
        self.wire, self.preview = self.prepare(self.appendix)

    def build(self, *records):
        return portable.build(self.case.id, self.case.revision, records, excluded_drafts=1)

    def prepare(self, appendix, **kwargs):
        return envelope.prepare(self.package, self.defense, self.review, appendix, **kwargs)

    def refused(self, wire):
        with self.assertRaisesRegex(ValueError, "^Invalid v5 case package$") as caught:
            envelope.decode(wire)
        self.assertIsNone(caught.exception.__context__)

    def rejected(self, appendix):
        with self.assertRaises(ValueError):
            self.prepare(appendix)
        self.refused(envelope.frame(self.base, encoded(appendix)))

    def test_note_expiry_and_copied_pins_are_canonical(self):
        from services.api.workbench import journal
        for expiry in ("2099-01-01 12:00:00+00:00", "2099-01-01T12:00:00Z", False, 0, ""):
            self.rejected(self.build(dict(self.note, data=dict(self.note["data"], expires_at=expiry))))
        data = dict(self.note["data"], text="Corrected", expires_at="2099-01-01T12:00:00+00:00")
        changed = dict(self.note, data=data, kind="research_correction", generation=2, id=str(UUID(int=6)),
                       references=[self.note["id"]])
        self.prepare(self.build(self.note, changed), validators=journal.validators())
        for field, value in (("association_revision", True), ("start_byte", float(data["start_byte"]))):
            with self.assertRaises(ValueError):
                self.prepare(self.build(self.note, dict(changed, data={**data, field: value})),
                             validators=journal.validators())

    def test_corrected_citation_survives_terminal_history_without_forks(self):
        from services.api.workbench import research
        at = datetime.fromisoformat(self.note["created_at"])
        prior = {self.note["id"]: self.note}
        correction = dict(previous_id=self.note["id"], text="Corrected note", expires_at=None)
        kind, data, refs = research.propose("research_correction", correction, prior, at)
        changed = dict(self.note, id=str(UUID(int=6)), generation=2, kind=kind, data=data, references=refs)
        prior[changed["id"]] = changed
        for outcome in ("research_delete", "research_expire"):
            target = dict(previous_id=changed["id"], reason="Superseded by a newer review")
            for bad in (dict(target, reason="  "), dict(target, previous_id=self.note["id"])):
                with self.assertRaises(ValueError):
                    research.propose(outcome, bad, prior, at)
            kind, data, refs = research.propose(outcome, target, prior, at)
            end = dict(changed, id=str(UUID(int=7)), generation=3, kind=kind, data=data, references=refs)
            wire, _ = self.prepare(self.build(self.note, changed, end), validators=research.VALIDATORS)
            *_, restored = envelope.decode(wire, validators=research.VALIDATORS)
            original, corrected, terminal = restored["records"]
            self.assertEqual(corrected["data"], dict(original["data"], text="Corrected note", expires_at=None))
            self.assertEqual(terminal["data"], {"reason": target["reason"]})
            self.assertEqual(terminal["references"], [corrected["id"]])
            fork = dict(end, id=str(UUID(int=8)), generation=4)
            with self.assertRaises(ValueError):
                self.prepare(self.build(self.note, changed, end, fork), validators=research.VALIDATORS)
            moved = dict(changed, data=dict(changed["data"], association_id=str(self.package.snapshot.origins[0].id)))
            with self.assertRaises(ValueError):
                self.prepare(self.build(self.note, moved, end), validators=research.VALIDATORS)

    def test_exact_v4_inside_v5_reexport_and_separate_draft_counts(self):
        for appendix in (self.appendix, self.build()):
            wire, summary = self.prepare(appendix)
            start = wire.index(envelope.BASE) + len(envelope.BASE)
            self.assertEqual(wire[start:start + len(self.base)], self.base)
            self.assertEqual(json.loads(wire)["workbench"], appendix)
            self.assertEqual(summary.format, "omniforge-case-v5")
            self.assertEqual(summary.sha256, sha256(wire).hexdigest())
            self.assertEqual(summary.confirmation, summary.sha256)
            self.assertEqual((summary.excluded_drafts, summary.workbench_excluded_drafts), (2, 1))
            self.assertEqual(summary.workbench_sha256, digest(appendix))
            self.assertEqual(summary.workbench_generation, len(appendix["records"]))
            self.assertEqual(summary.workbench_entries, len(appendix["records"]))
            self.assertEqual(summary.workbench_bytes, len(encoded(appendix)))
            self.assertEqual(summary.package_bytes, envelope.encoded_size(len(self.base), len(encoded(appendix))))
            self.assertEqual(summary.package_bytes, len(wire))
            buffer = bytearray(wire)
            package, defense, preview, review, checked = envelope.decode(buffer)
            buffer.clear()
            self.assertEqual((checked, review, preview), (appendix, self.review, summary))
            self.assertEqual(envelope.prepare(package, json.loads(defense.raw), review, checked), (wire, summary))

    def test_corrupt_framing_and_incompatible_inner_readers(self):
        self.refused(self.base)
        self.assertEqual(v4.decode(self.base)[0], self.package)
        with self.assertRaises(ValueError):
            v4.decode(self.wire)
        raw = encoded(self.appendix)
        for base in (self.package.encode(), recovery.encode(self.package, self.defense),
                     self.base[:-1], self.base.replace(b"Training", b"Changing", 1)):
            self.refused(envelope.frame(base, raw))
        for raw in (b" " + raw, b'{"generation":1,' + raw[1:], b"NaN", b"\xff", raw + b"{}"):
            self.refused(envelope.frame(self.base, raw))
        for index in (0, self.wire.index(envelope.BASE), self.wire.index(envelope.NEXT), len(self.wire)-1):
            self.refused(self.wire[:index])
            self.refused(self.wire[:index] + b"!" + self.wire[index + 1:])
        self.refused(self.wire + b"\n")
        self.refused(self.wire.replace(b'"header":', b'"header": ', 1))
        self.refused(self.wire.replace(b"Second occurrence", b"second occurrence"))
        with self.assertRaises(ValueError):
            envelope.frame(self.base, b"[" * 49 + b"]" * 49)

    def test_resealed_wrong_case_revision_schema_generation_or_authority(self):
        body = {k: v for k, v in self.appendix.items() if k != "sha256"}
        for edit in (dict(case_id=str(UUID(int=6))), dict(case_revision=2), dict(schema_version=True),
                     dict(schema_version=2), dict(excluded_drafts=True), dict(excluded_drafts=-1),
                     dict(generation=True), dict(generation=2), dict(grants=[]), dict(jobs=[])):
            self.rejected(seal(**(body | edit)))
        foreign = portable.build(UUID(int=6), 3, [self.note])
        self.rejected(seal(**(body | {"records": foreign["records"]})))
        altered = deepcopy(body)
        altered["records"][0]["data"]["text"] = "Changed"
        self.rejected(seal(**altered))

    def test_closed_citation_rechecks_origin_passage_and_bounds_after_reseal(self):
        for edit in (dict(association_id=str(UUID(int=80))), dict(association_revision=2),
                     dict(association_revision=True), dict(sha256="f"*64), dict(passage_sha256="0"*64),
                     dict(start_byte=True), dict(start_byte=0), dict(end_byte=200), dict(text=" "),
                     dict(text="x"*4001), dict(text="password=synthetic"), dict(token="synthetic"),
                     dict(status="running")):
            self.rejected(self.build(dict(self.note, data=self.note["data"] | edit)))

    def test_chronology_identity_reference_and_sequence_after_reseal(self):
        for edit in (dict(id=str(UUID(int=0))), dict(generation=True), dict(generation=2),
                     dict(case_revision=4), dict(case_revision=1), dict(case_revision=True),
                     dict(kind="job"), dict(kind="draft"), dict(kind="lease"), dict(kind="grant"),
                     dict(references=[self.note["id"]]), dict(created_at="2026-12-26T00:00:00"),
                     dict(created_at="2026-12-25T00:00:00+00:00")):
            self.rejected(self.build(self.note | edit))
        second = dict(self.note, id=str(UUID(int=6)), generation=2, created_at="2026-12-26T00:00:02+00:00")
        for edit in (dict(generation=3), dict(id=self.note["id"]), dict(case_revision=2)):
            self.rejected(self.build(self.note, second | edit))
        self.rejected(self.build(dict(self.note, created_at="2026-12-26T00:00:03+00:00"), second))
        # Swap in a valid signed row from another branch. Its prior hash no longer agrees.
        branch = self.build(dict(self.note, data=dict(self.note["data"], text="Other")), second)
        body = self.build(self.note, second)
        body["records"][1] = branch["records"][1]
        del body["sha256"]
        self.rejected(seal(**body))

    def test_explicit_kind_validator_sees_verified_base_and_prior_only(self):
        second = dict(self.note, id=str(UUID(int=6)), generation=2, kind="synthetic_decision",
                      references=[self.note["id"]], data={"decision": "accepted"})
        seen = []

        def decision(row, prior, package, defense, review):
            self.assertEqual((package, defense, review), (self.package, self.defense, self.review))
            self.assertEqual(list(prior), [self.note["id"]])
            if row["references"] != list(prior) or row["data"] != {"decision": "accepted"}:
                raise ValueError()
            seen.append(row["id"])

        validators = {"synthetic_decision": decision}
        appendix = self.build(self.note, second)
        self.rejected(appendix)
        wire, _ = self.prepare(appendix, validators=validators)
        self.assertEqual(envelope.decode(wire, validators=validators)[4], appendix)
        self.assertEqual(seen, [second["id"]] * 2)
        for refs in ([second["id"]], [self.note["id"]] * 2, [str(UUID(int=80))], []):
            with self.assertRaises(ValueError):
                self.prepare(self.build(self.note, dict(second, references=refs)), validators=validators)
        with self.assertRaises(ValueError):
            self.prepare(self.appendix, validators={"research_note": decision})

    def test_exact_encoded_limits_before_inner_decode(self):
        self.assertEqual((recovery.MAX_PACKAGE, portable.MAX_BYTES), (128 << 20, 8 << 20))
        extra = portable.MAX_BYTES
        base = recovery.MAX_PACKAGE - extra
        overhead = envelope.encoded_size(base - 1024, extra) - (base - 1024 + extra)
        for step in (-1, 0):
            self.assertEqual(envelope.encoded_size(base - overhead + step, extra), recovery.MAX_PACKAGE + step)
            self.assertEqual(envelope.encoded_size(base - overhead, extra + step), recovery.MAX_PACKAGE + step)
        for sizes in ((base - overhead + 1, extra), (1, extra + 1), (True, 1), (1, False)):
            with self.assertRaises(ValueError):
                envelope.encoded_size(*sizes)
        for module, attr, limit in ((recovery, "MAX_PACKAGE", len(self.wire)),
                                    (portable, "MAX_BYTES", self.preview.workbench_bytes)):
            with patch.object(module, attr, limit):
                self.assertEqual(envelope.decode(self.wire)[2], self.preview)
                self.assertEqual(self.prepare(self.appendix), (self.wire, self.preview))
            with patch.object(module, attr, limit - 1):
                with patch.object(v4, "decode", side_effect=AssertionError("unbounded inner decode")):
                    self.refused(self.wire)
                with self.assertRaises(ValueError):
                    self.prepare(self.appendix)


import unittest


class ProjectedRevision(unittest.TestCase):
    def test_decimal_boundary(self):
        from unittest.mock import patch
        from services.api.workbench import journal
        for revision in (9, 99, 999):
            with patch.object(journal, "reserved", return_value=portable.MAX_BYTES), \
                    patch.object(journal, "capture", side_effect=lambda *args: {"case_revision": args[-1], "records": []}):
                projected = len(journal.encoded({"case_revision": revision + 1, "records": []}))
                with patch.object(portable, "MAX_BYTES", projected):
                    journal.preflight_revision(None, None, None, revision)
                with patch.object(portable, "MAX_BYTES", projected - 1), self.assertRaises(ValueError):
                    journal.preflight_revision(None, None, None, revision)
