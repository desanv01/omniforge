"""New partial-use decisions and historical recovery on a scripted owner log."""
import unittest

from services.api.defense import archive_validation, comparisons, contracts, library as lib, library_evidence
from services.api.defense.engine_inputs import EngineError, digest, encoded
from services.api.errors import Problem

if __package__:
    from . import test_defense_library as fixtures
else:
    import test_defense_library as fixtures


def event(key, conflict):
    return {"event_id": key, "fields": {"verb": "hidden-" + key}, "label": "disputed",
            "occurred_at": "2026-01-01T12:00:00Z",
            "ingested_at": "2026-01-01T11:59:59Z" if conflict else "2026-01-01T12:01:00Z"}


class Log(fixtures.Log):
    def append(self, *args, parent_id=None, **kwargs):
        assert parent_id is None
        key = super().append(*args, **kwargs)
        self.entries[key][0]["restored"] = False
        return key


class PartialAcceptanceTests(unittest.TestCase):
    def setup_pair(self, evaluation=True, tuning=True):
        self.log = Log()
        self.original, self.trial = encoded([event("A", evaluation)]), encoded([event("B", tuning)])
        self.source = self.log.attach(self.original)
        self.tuning = self.log.attach(self.trial)
        source = {"kind": "profile", "origin": self.source, "options": {"format": "json"}}
        self.profile = lib.save(self.log, "profile", lib.Save.model_validate_json(encoded({
            "expected_case_revision": 7, "title": "Profile", "reason": "Check clocks", "spec": source})))
        selection = {"profile": fixtures.pin(self.profile), "tuning": self.tuning}
        self.spec = {"kind": "dataset", **selection}
        self.review = lib.exclusions(self.log, "review", lib.ExclusionRequest.model_validate_json(encoded({
            "expected_case_revision": 7, **selection})))

    def request(self, receipt, ack, revision=None):
        model = lib.Revise if revision else lib.Save
        version = {"expected_revision": revision} if revision else {"expected_case_revision": 7}
        return model.model_validate_json(encoded({
            **version, "title": "Selection", "reason": "Freeze", "exclusion_review_sha256": receipt,
            "spec": {**self.spec, "acknowledge_exclusions": ack}}))

    def test_clock_only_save_and_revision_require_exact_label_free_review(self):
        for evaluation, tuning in ((True, False), (False, True), (True, True)):
            with self.subTest(evaluation=evaluation, tuning=tuning):
                self.setup_pair(evaluation, tuning)
                digest_pin = self.review.review_sha256
                self.assertEqual(self.review.excluded, [])
                self.assertEqual(self.review.clock_disagreements.model_dump(),
                                 {"evaluation": int(evaluation), "tuning": int(tuning)})
                for term in ('"A"', '"B"', "disputed", "hidden-", "verb", "label"):
                    self.assertNotIn(term, self.review.model_dump_json())
                for receipt, ack in ((None, False), (None, True), (digest_pin, False), ("f"*64, True)):
                    with self.assertRaisesRegex(EngineError, "review_exclusions"):
                        lib.save(self.log, "save", self.request(receipt, ack))
                self.assertFalse(self.log.exposed)
                value = self.request(digest_pin, True)
                saved = lib.save(self.log, "save", value)
                self.assertEqual(saved.snapshot.excluded, 0)
                self.assertFalse(saved.evaluation_reviewed)
                self.assertNotIn("clock_disagreements", saved.model_dump_json())
                with self.assertRaisesRegex(EngineError, "review_exclusions"):
                    lib.revise(self.log, "rev", saved.id, self.request(None, True, 1))
                revised = self.request(digest_pin, True, 1)
                second = lib.revise(self.log, "rev", saved.id, revised)
                self.assertEqual(second.revision, 2)
                del self.log.operations["library_exclusions", "review"]
                self.assertEqual(lib.revise(self.log, "rev", saved.id, revised), second)
                with self.assertRaises(Problem):
                    lib.revise(self.log, "rev2", saved.id, self.request(digest_pin, True, 2))

    def test_old_clock_dataset_rebuild_retry_and_restore_keep_original_body(self):
        self.setup_pair()
        old = self.request(None, False)
        # Materialize the exact pre-gate entry and idempotency record.
        data = library_evidence.Capture(self.profile.spec, self.original, self.trial)
        snapshot = library_evidence.prepare(old.spec, data)
        saved = lib.Saved(title=old.title, reason=old.reason, spec=old.spec, snapshot=snapshot,
                          restored_from=None, parent=None, prior_exposure=False)
        body = saved.model_dump(mode="json")
        wire = ["None", old.model_dump(mode="json", exclude={"exclusion_review_sha256"})]
        with self.log.transaction(write=True):
            args, _ = self.log.operation("library_save", "old", wire)
            self.log.reveal(self.tuning["sha256"], "library_tuning")
            key = self.log.append("library_dataset", old.title, body)
            self.log.finish(args, key, {"item": str(key), "kind": "dataset"})
        item = lib.save(self.log, "old", old)
        self.assertEqual(item.digest, digest(["defense-library-v1", body]))
        lib.validate_materialization(item, self.profile, self.original, self.trial)
        archive_validation._library(self.log, self.log.series(key))
        with self.assertRaisesRegex(EngineError, "review_exclusions"):
            lib.save(self.log, "new", old)
        lib.revise(self.log, "rev", key, self.request(self.review.review_sha256, True, 1))
        restored = lib.restore(self.log, "restore", key,
                               lib.Restore(expected_revision=2, source=item.pin(), reason="Historical recovery"))
        self.assertEqual((restored.spec, restored.snapshot), (item.spec, item.snapshot))
        archive_validation._library(self.log, self.log.series(key))

    def test_new_comparison_gates_only_source_issues_on_either_split(self):
        for condition in ("evaluation_clock", "tuning_clock", "evaluation_duplicate", "tuning_duplicate", "none"):
            with self.subTest(condition=condition):
                log = Log()
                a = event("A", condition == "evaluation_clock")
                b = event("B", condition == "tuning_clock")
                source = log.attach(encoded([a, a] if condition == "evaluation_duplicate" else [a]))
                trial = log.attach(encoded([b, b] if condition == "tuning_duplicate" else [b]))
                request = contracts.Compare.model_validate_json(encoded({
                    **source, **{"tuning_" + k: v for k, v in trial.items()}, "options": {"format": "json"},
                    "expected_case_revision": 7, "title": "Trial", "baseline": fixtures.rule("one"),
                    "candidate": fixtures.rule("two")}))
                if condition != "none":
                    with self.assertRaises(Problem) as denied:
                        comparisons.compare(log, "freeze", request)
                    self.assertEqual((denied.exception.status, denied.exception.code), (409, "review_exclusions"))
                    self.assertFalse(log.entries or log.exposed or log.operations)
                    request = request.model_copy(update={"acknowledge_exclusions": True})
                preview = comparisons.compare(log, "preview", request, action="preview")
                saved = comparisons.compare(log, "freeze", request)
                self.assertEqual(saved.result.result_sha256, preview["result_sha256"])
                self.assertEqual(comparisons.compare(log, "freeze", request), saved)
                self.assertNotIn("acknowledge_exclusions", log.entries[saved.id][1]["selection"])
                if condition == "tuning_clock":
                    # Before this gate a direct comparison with only a tuning
                    # clock issue could succeed with the flag omitted.
                    old = request.model_copy(update={"acknowledge_exclusions": False})
                    wire = ["None", old.model_dump(mode="json", exclude_none=True)]
                    log.operations["compare", "freeze"]["digest"] = digest(["compare", wire])
                    self.assertEqual(comparisons.compare(log, "freeze", old), saved)
                    with self.assertRaises(Problem):
                        comparisons.compare(log, "another", old)
