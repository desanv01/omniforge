"""Label-free subset review over invented originals and the scripted owner log."""
from hashlib import sha256
import unittest
from unittest.mock import patch

from pydantic import ValidationError

from services.api.defense import library as lib, library_evidence as evidence
from services.api.defense.engine_inputs import EngineError, digest, encoded
from services.api.errors import Problem

if __package__:
    from . import test_defense_library as fixtures
else:
    import test_defense_library as fixtures


def event(name, day=1):
    stamp = {"occurred_at": f"2026-01-{day:02d}T12:00:00Z"} if day else {}
    return encoded({"event_id": name, "fields": {"private_field": "hidden-" + name},
                    "label": "disputed", **stamp})


class ExclusionTests(unittest.TestCase):
    def setUp(self):
        self.log = fixtures.Log()
        self.raw = b"\r\n".join((event("selected"), event("missing", None), event("late", 3)))
        self.origin = self.log.attach(self.raw)
        self.tuning = self.log.attach(event("other") + b"\n" + event("other"))
        options = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}
        self.source = {"kind": "profile", "origin": self.origin, "options": options}
        self.profile = lib.save(self.log, "profile", lib.Save.model_validate_json(encoded({
            "expected_case_revision": 7, "title": "Profile", "reason": "Time window", "spec": self.source})))
        self.body = {"profile": fixtures.pin(self.profile), "tuning": self.tuning}

    def review(self, key="preview", **changes):
        request = lib.ExclusionRequest.model_validate_json(encoded({
            "expected_case_revision": 7, **self.body, **changes}))
        return lib.exclusions(self.log, key, request)

    def save(self, receipt, key="save", **changes):
        request = lib.Save.model_validate_json(encoded({
            "expected_case_revision": 7, "title": "Selected", "reason": "Review projection",
            "spec": {"kind": "dataset", **self.body, "acknowledge_exclusions": True, **changes},
            "exclusion_review_sha256": receipt}))
        return lib.save(self.log, key, request)

    def test_only_omissions_in_order_with_exact_reasons_and_source_intervals(self):
        real = evidence.membership

        def detached(data):
            self.assertFalse(self.log.open)
            return real(data)

        with patch.object(evidence, "membership", detached), patch.object(
                evidence.analysis, "preview", side_effect=AssertionError("ordinary preview")):
            result = self.review()
            self.assertEqual(self.review(), result)
        self.assertEqual(len(self.log.operations), 2)
        self.assertEqual(len(self.log.entries), 1)
        wire = result.model_dump(mode="json")
        self.assertEqual(wire.pop("review_sha256"), digest(["defense-exclusion-review-v1", wire]))
        self.assertEqual(wire["origin"], self.origin)
        self.assertEqual(wire["profile"], fixtures.pin(self.profile))
        self.assertEqual(wire["tuning"], self.tuning)
        self.assertEqual([(r.split, r.event_id, r.reason) for r in result.excluded],
                         [("evaluation", "missing", "missing_time"), ("evaluation", "late", "out_of_window"),
                          ("tuning", "other", "duplicate")])
        for row in result.excluded:
            origin = result.origin if row.split == "evaluation" else result.tuning
            source = self.log.origins[origin.association_id]
            self.assertEqual(row.sha256, sha256(source[row.start:row.end]).hexdigest())
        for term in ("selected", "label", "disputed", "private_field", "hidden-", "projection", "group"):
            self.assertNotIn(term, result.model_dump_json())
        self.assertFalse(self.log.exposed)
        saved = self.save(result.review_sha256)
        self.assertEqual(saved, self.save(result.review_sha256))
        self.assertEqual(saved.snapshot.excluded, 3)
        self.assertFalse(saved.evaluation_reviewed)
        self.assertEqual(self.log.exposed, {self.tuning["sha256"]})
        self.assertNotIn("exclusion_review_sha256", saved.model_dump_json())
        lib.validate_materialization(saved, self.profile, self.raw, event("other") + b"\n" + event("other"))

    def test_exact_historical_save_replay_survives_new_request_field(self):
        saved = self.save(self.review().review_sha256)
        old = {"title": saved.title, "reason": saved.reason, "spec": saved.spec.model_dump(mode="json"),
               "expected_case_revision": 7}
        # Simulate the stored operation digest from before review was required.
        self.log.operations["library_save", "save"]["digest"] = digest(["library_save", ["None", old]])
        del self.log.operations["library_exclusions", "preview"]
        self.assertEqual(self.save(None), saved)
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save(None, key="new")
        self.assertEqual(len(self.log.entries), 2)

    def test_tuning_clock_counts_only_use_accepted_rows_and_bind_review(self):
        def clock(key, day):
            return encoded({"event_id": key, "fields": {"private_field": "hidden-" + key},
                            "occurred_at": f"2026-01-{day:02d}T10:00:00Z",
                            "ingested_at": "2026-01-01T09:59:59Z", "label": "attack"})

        row = clock("private_trial", 1)
        self.body["tuning"] = self.log.attach(b"\n".join((row, row, clock("outside", 3))))
        result = self.review()
        wire = result.model_dump(mode="json")
        self.assertEqual(wire["clock_disagreements"], {"evaluation": 0, "tuning": 1})
        self.assertEqual(wire.pop("review_sha256"), digest(["defense-exclusion-review-v2", wire]))
        self.assertEqual([r.reason for r in result.excluded],
                         ["missing_time", "out_of_window", "duplicate", "out_of_window"])
        for term in ("private_field", "selected", "hidden-", "attack", "disputed", "ingested_at"):
            self.assertNotIn(term, result.model_dump_json())
        self.assertFalse(self.log.exposed)
        wire["clock_disagreements"]["tuning"] = 2
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save(digest(["defense-exclusion-review-v2", wire]))

        # Successful V1 operation keys replay their original shape even if
        # the current engine also finds an accepted row with a clock issue.
        wire.pop("clock_disagreements")
        v1 = digest(["defense-exclusion-review-v1", wire])
        self.log.operations["library_exclusions", "preview"]["scope"] = encoded({"digest": v1})
        self.assertEqual(self.review().model_dump(mode="json"), {**wire, "review_sha256": v1})
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save(v1)
        with self.assertRaises(Problem):
            self.save(result.review_sha256)
        self.assertEqual(self.review("updated"), result)
        self.assertEqual(self.save(result.review_sha256).snapshot.excluded, 4)

    def test_requires_earlier_matching_review_and_acknowledgment(self):
        receipt = self.review().review_sha256
        for changes in ({"acknowledge_exclusions": False}, {"tuning": None}):
            with self.assertRaisesRegex(EngineError, "review_exclusions"):
                self.save(receipt, **changes)
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            self.save("0" * 64)
        record = self.log.operations["library_exclusions", "preview"]
        record["state"] = "committed"
        with self.assertRaises(Problem):
            self.save(receipt)
        del self.log.operations["library_exclusions", "preview"]
        with self.assertRaises(Problem):
            self.save(receipt)
        self.assertFalse(self.log.exposed)
        self.assertEqual(len(self.log.entries), 1)

    def test_recheck_inputs_before_issuing_receipt_or_saving(self):
        with self.assertRaises(Problem):
            self.review(expected_case_revision=6)
        with self.assertRaises(Problem):
            self.review(profile={**self.body["profile"], "digest": "f" * 64})
        self.log.between = lambda: setattr(self.log, "case_revision", 8)
        with self.assertRaises(Problem):
            self.review()
        self.log.case_revision = 7
        receipt = self.review().review_sha256
        with self.assertRaises(Problem):
            self.review(tuning=None)
        self.log.between = self.log.origins.clear
        with self.assertRaises(Problem):
            self.save(receipt)
        self.assertEqual(len(self.log.entries), 1)
        self.assertFalse(self.log.exposed)

    def test_changed_source_after_capture_cannot_issue_a_review(self):
        self.log.between = self.log.origins.clear
        with self.assertRaises(Problem):
            self.review()
        self.assertNotIn(("library_exclusions", "preview"), self.log.operations)
        self.assertFalse(self.log.exposed)

    def test_admission_stays_strict(self):
        with self.assertRaises(ValidationError):
            self.review(corrections=[])
        with self.assertRaisesRegex(EngineError, "split_overlap"):
            self.review(tuning=self.log.attach(event("selected")))
        with self.assertRaisesRegex(EngineError, "too_many_events"):
            self.review(tuning=self.log.attach(b"\n".join(event(str(i)) for i in range(998))))
        with self.assertRaisesRegex(EngineError, "empty_selection"):
            self.review(tuning=self.log.attach(event("outside", 3)))
        self.assertEqual(len(self.log.operations), 1)
        self.assertFalse(self.log.exposed)
