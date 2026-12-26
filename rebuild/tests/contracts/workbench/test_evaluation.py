"""Deterministic workflow and scenario contracts over invented receipts only."""
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from services.api import case_package
from services.api.contracts import ArtifactAssociation, Case
from services.api.defense import archive
from services.api.defense.engine_inputs import digest, encoded
from services.api.workbench import envelope, evaluation, evaluation_fixtures as examples
from services.api.workbench import evaluation_workflow as workflow, portable

CASE = UUID(int=1)
LATER = datetime(2026, 12, 27, tzinfo=timezone.utc)
QUERY = "review ready"
CHOICES = ["Draft awaiting review", "Ready for Review", "Training notes"]


def package(kind="json_logs"):
    entries = [
        dict(event_id="a", entity="demo", outcome="success", ground_truth="positive",
             timestamp="2026-12-26T02:00:00+02:00", arrival="2026-12-26T00:00:01Z"),
        dict(event_id="b", entity="demo", outcome="failure", ground_truth="negative"),
        dict(event_id="c", entity="demo", ground_truth="negative"),
        dict(event_id="d", entity="demo", outcome="failure"),
        dict(event_id="e", outcome="success", ground_truth="positive"),
        dict(event_id="f", entity="other", outcome="failure", ground_truth="negative"),
    ]
    if kind == "windows_events":
        keys = dict(event_id="RecordID", entity="Computer", outcome="Outcome", ground_truth="GroundTruth",
                    timestamp="SystemTime", arrival="Arrival")
        entries = [{keys[k]: v for k, v in row.items()} for row in entries]
    raw = encoded(dict(kind=kind, version=1, records=entries))
    item = ArtifactAssociation(id=UUID(int=2), case_id=CASE, artifact_id=UUID(int=3),
        source_id=UUID(int=4), sha256=sha256(raw).hexdigest(), bytes=len(raw), original_name="training.json",
        media_type="application/json", imported_at=LATER, publication_status="committed", revision=1)
    case = Case(id=CASE, revision=2, title="Training", objective="", policy_profile_ref="local-read-only-v1",
                created_at=LATER, updated_at=LATER)
    snapshot = case_package.Snapshot(case=case, origins=[item], notes=[])
    return case_package.Package(snapshot, snapshot.manifest(), {item.sha256: raw})


class EvaluationTests(TestCase):
    def setUp(self):
        self.package = package()
        self.rows = []
        self.scenario = dict(association_id=str(UUID(int=2)), kind="json_logs", mode="replay", previous_id=None,
                             field="outcome", baseline="failure", candidate="success",
                             filter_field="entity", filter_value="demo")

    def prior(self):
        return {r["id"]: r for r in portable.build(CASE, 2, self.rows)["records"]}

    def add(self, action, **payload):
        kind, data, references = evaluation.propose(action, payload, self.prior(), self.package, {}, {})
        key = str(UUID(int=len(self.rows) + 10))
        self.rows.append(dict(id=key, kind=kind, data=data, references=references, case_revision=2,
                              generation=len(self.rows) + 1, created_at=LATER.isoformat()))
        return key

    def promote(self, key, *, candidate="lexical-v1", previous=None):
        return self.add("promote", experiment_id=key, candidate=candidate, previous_id=previous,
                        reason="Independent example comparison reviewed")

    def test_equivalent_offline_mappings_keep_filtered_and_missing_results_separate(self):
        for source in ("json_logs", "windows_events"):
            request = dict(self.scenario, kind=source)
            report = evaluation.preview("scenario", request, {}, package(source))
            old, new = report["results"]["baseline"], report["results"]["candidate"]
            self.assertEqual((old["tp"], old["tn"], old["fp"], old["fn"], old["unknown"]), (0, 0, 1, 1, 3))
            self.assertEqual((new["tp"], new["tn"], new["fp"], new["fn"], new["unknown"]), (1, 1, 0, 0, 3))
            self.assertEqual((report["filtered_out"], report["unknown_filter"]), (1, 1))
            self.assertEqual(report["window"]["zones"], ["+02:00"])
            self.assertEqual(report["window"]["missing_timestamp"], 5)
            first = report["observations"][0]
            self.assertNotIn("ground_truth", first["fields"])
            self.assertEqual(first["fields"]["ingestion_delay_ms"], 1000)
            self.assertFalse(first["baseline"])
            self.assertTrue(first["candidate"])
            self.assertEqual(report["provenance"]["actual_alerts"], "unknown")
            self.assertEqual(report["provenance"]["human_action"], "none")

    def test_replay_shadow_revision_and_frozen_baseline(self):
        first = self.add("scenario", **self.scenario)
        old = deepcopy(self.rows[0])
        self.add("scenario", **dict(self.scenario, previous_id=first, mode="shadow", filter_value="other"))
        self.assertEqual(self.rows[0], old)
        last = self.rows[-1]
        self.assertEqual(last["references"], [first])
        self.assertEqual(last["data"]["revision"], 2)
        self.assertEqual(last["data"]["provenance"]["method"], "shadow")
        self.assertNotEqual(last["data"]["filter_sha256"], old["data"]["filter_sha256"])
        for edit in (dict(previous_id=first), dict(field="ground_truth"), dict(mode="native"),
                     dict(filter_field="ground_truth"), dict(filter_value=None), dict(actual_alerts=True),
                     dict(previous_id=last["id"], baseline="success")):
            with self.assertRaises(evaluation.EvaluationError):
                self.add("scenario", **(self.scenario | edit))

    def test_tuning_preview_does_not_open_or_return_holdout_judgments(self):
        original = examples.answers

        def tuning_only(scope, split):
            self.assertEqual(split, "tuning")
            return original(scope, split)

        with patch.object(examples, "answers", side_effect=tuning_only):
            preview = evaluation.preview("experiment", {"scope": "documents"}, {}, self.package)
        self.assertEqual(preview["selected"], "lexical-v1")
        self.assertNotIn("held_out", preview)
        self.assertNotIn("chapter-", json.dumps(preview))
        self.assertNotIn("candidates", preview)
        self.assertEqual(len(preview["measurements"]["exact-v1"]), 4)
        with self.assertRaises(evaluation.EvaluationError):
            evaluation.preview("experiment", {"scope": "documents", "answers": []}, {}, self.package)

    def test_deterministic_citations_and_deliberate_regression(self):
        first = workflow.experiment("documents")
        second = workflow.experiment("documents")
        measurements = first.pop("measurements")
        second.pop("measurements")
        self.assertEqual(first, second)
        self.assertTrue(first["candidates"]["lexical-v1"]["eligible"])
        self.assertEqual(first["candidates"]["regression-v1"]["decision"], "rejected")
        self.assertEqual(first["held_out"]["lexical-v1"]["citation_fidelity"], {"correct": 3, "assessed": 3})
        self.assertEqual(first["held_out"]["exact-v1"]["fn"], 2)
        self.assertTrue(all(v["retained_bytes"] and v["latency_us"] >= 0 for v in measurements["lexical-v1"]))
        self.assertEqual(first["budget"]["paid_cost"], 0)
        self.assertTrue(workflow.experiment("tasks")["candidates"]["lexical-v1"]["eligible"])

    def test_contamination_limits_and_unknowns_block_promotion(self):
        tuning, held = examples.origins("documents")
        for attr in ("origin", "query", "choices"):
            changed = replace(held[0], **{attr: getattr(tuning[0], attr)})
            with patch.object(examples, "origins", return_value=(tuning, (changed, *held[1:]))):
                with self.assertRaises(evaluation.EvaluationError):
                    workflow.experiment("documents")
        for count in (127, 128, 129):
            rows = tuple(examples.Example(f"example-{n}", f"term {n}", (f"choice {n}",)) for n in range(count))
            if count <= 128:
                workflow._split(rows[:4], rows[4:])
            else:
                with self.assertRaises(evaluation.EvaluationError):
                    workflow._split(rows[:4], rows[4:])
        key = self.add("experiment", scope="detection")
        self.assertEqual(self.rows[-1]["data"]["held_out"]["lexical-v1"]["unknown"], 1)
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(key)
        with patch.object(workflow, "_time", return_value=None):
            key = self.add("experiment", scope="documents")
        candidate = self.rows[-1]["data"]["candidates"]["lexical-v1"]
        self.assertIn("missing_measurement", candidate["reasons"])
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(key)
        self.assertEqual(evaluation.active(self.prior(), "documents")["version"], "exact-v1")

    def test_capacity_reserves_slot_and_bytes_for_each_rollback(self):
        key = self.add("experiment", scope="documents")
        with patch.object(evaluation, "MAX_RECORDS", 2), self.assertRaises(evaluation.EvaluationError):
            self.promote(key)
        with patch.object(evaluation, "MAX_RECORDS", 4):
            promotion = self.promote(key)
            self.add("experiment", scope="tasks")
            with self.assertRaises(evaluation.EvaluationError):
                self.add("experiment", scope="tasks")
            history = portable.build(CASE, 2, self.rows)
            size = len(encoded(history))
            with patch.object(portable, "MAX_BYTES", size + portable.REVERSAL_BYTES - 1):
                with self.assertRaises(ValueError):
                    portable.validate(history, self.package, {}, {}, validators=evaluation.VALIDATORS)
            with patch.object(portable, "MAX_BYTES", size + portable.REVERSAL_BYTES):
                portable.validate(history, self.package, {}, {}, validators=evaluation.VALIDATORS)
                self.add("rollback", promotion_id=promotion, reason=chr(0x1f4d6) * 1000)
                portable.validate(portable.build(CASE, 2, self.rows), self.package, {}, {}, validators=evaluation.VALIDATORS)
            self.assertEqual(evaluation.active(self.prior(), "documents")["version"], "exact-v1")

    def test_manual_scope_local_promotion_and_rollback(self):
        experiment = self.add("experiment", scope="documents")
        self.assertEqual(evaluation.apply(self.prior(), "documents", QUERY, CHOICES), [])
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(experiment, candidate="regression-v1")
        promotion = self.promote(experiment)
        self.assertEqual(evaluation.apply(self.prior(), "documents", QUERY, CHOICES), [1])
        self.assertEqual(evaluation.apply(self.prior(), "tasks", QUERY, CHOICES), [])
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(experiment)
        reversal = self.add("rollback", promotion_id=promotion, reason="Return to the prior method")
        self.assertEqual(evaluation.apply(self.prior(), "documents", QUERY, CHOICES), [])
        with self.assertRaises(evaluation.EvaluationError):
            self.add("rollback", promotion_id=promotion, reason="Duplicate")
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(experiment, previous=reversal)
        new = self.add("experiment", scope="documents")
        self.promote(new, previous=reversal)
        self.assertEqual(self.rows[-1]["references"], [new, reversal])

    def test_missing_and_exceeded_measurements_cannot_authorize_promotion(self):
        initial = workflow.experiment("documents")
        for version, key, value, reason in (("lexical-v1", "retained_bytes", None, "missing_measurement"),
                                           ("lexical-v1", "retained_bytes", (1 << 20) + 1, "memory_budget"),
                                           ("exact-v1", "latency_us", 1500001, "latency_budget")):
            costs = deepcopy(initial["measurements"])
            costs[version][0][key] = value
            result = workflow.experiment("documents", saved=costs)
            candidate = result["candidates"]["lexical-v1"]
            self.assertFalse(candidate["eligible"])
            self.assertIn(reason, candidate["reasons"])
        experiment = self.add("experiment", scope="documents")
        self.rows[0]["data"]["candidates"]["regression-v1"]["eligible"] = True
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(experiment, candidate="regression-v1")

    def test_newer_or_foreign_experiment_invalidates_stale_review(self):
        first = self.add("experiment", scope="documents")
        second = self.add("experiment", scope="documents")
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(first)
        self.rows[-1]["data"]["case_id"] = str(UUID(int=99))
        with self.assertRaises(evaluation.EvaluationError):
            self.promote(second)

    def test_resealed_score_pointer_or_count_tampering_cannot_pass_replay(self):
        self.add("scenario", **self.scenario)
        trial = self.add("experiment", scope="documents")
        promotion = self.promote(trial)
        self.add("rollback", promotion_id=promotion, reason="Rehearse reversal")
        for index, edit in ((0, dict(filtered_out=2)), (1, dict(selected="regression-v1")),
                            (2, dict(version="regression-v1")), (3, dict(prior_version="exact-v1"))):
            rows = deepcopy(self.rows)
            rows[index]["data"].update(edit)
            with self.assertRaises(ValueError):
                portable.validate(portable.build(CASE, 2, rows), self.package, {}, {}, validators=evaluation.VALIDATORS)
        self.rows[1]["data"]["measurements"]["exact-v1"][0]["latency_us"] = True
        with self.assertRaises(ValueError):
            portable.validate(portable.build(CASE, 2, self.rows), self.package, {}, {}, validators=evaluation.VALIDATORS)

    def test_v5_replays_paired_scores_without_new_clock_or_actions(self):
        self.add("scenario", **self.scenario)
        self.promote(self.add("experiment", scope="documents"))
        appendix = portable.build(CASE, 2, self.rows)
        defense = dict(schema=archive.SCHEMA, case_id=str(CASE), case_revision=2, entries=[], exposures=[], operations=[])
        review = dict(schema_version=1, case_id=str(CASE), case_revision=2, version=0,
                      excluded_drafts=0, records=[], links=[], activity=[])
        with patch.object(workflow, "_time", side_effect=AssertionError("recovery must not retime")):
            wire, _ = envelope.prepare(self.package, dict(defense, sha256=digest(defense)),
                dict(review, sha256=digest(review)), appendix, validators=evaluation.VALIDATORS)
            package, checked, _, restored, history = envelope.decode(wire, validators=evaluation.VALIDATORS)
            self.assertEqual(history, appendix)
            self.assertEqual(envelope.prepare(package, json.loads(checked.raw), restored, history,
                validators=evaluation.VALIDATORS)[0], wire)
