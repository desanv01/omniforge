"""Invented originals and a scripted log. No database, session or server."""
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import scenarios as api
from services.api.defense.engine_inputs import digest, encoded
from services.api.defense.store import entry_digest, stale, unavailable
from services.api.errors import Problem


class ScriptedLog:
    case_id = UUID(int=1)
    owner = UUID(int=2)
    case_revision = 4

    def __init__(self):
        self.entries, self.operations, self.files = {}, {}, {}
        self.reads = []

    def attach(self, raw):
        key = UUID(int=200 + len(self.files))
        self.files[key] = raw
        return {"association_id": str(key), "association_revision": 1,
                "sha256": sha256(raw).hexdigest(), "start": 0, "end": len(raw)}

    def origin(self, pin, *, limit):
        self.reads.append(pin.association_id)
        if pin.association_id not in self.files:
            unavailable()
        raw = self.files[pin.association_id]
        if len(raw) > limit or pin.association_revision != 1 or pin.sha256 != sha256(raw).hexdigest():
            stale()
        return raw

    def append(self, kind, title, body, *, previous=None):
        key = UUID(int=500 + len(self.entries))
        row = {"case_id": self.case_id, "owner_id": self.owner, "id": key,
               "parent_id": previous["id"] if previous else None,
               "series_id": previous["series_id"] if previous else key, "kind": kind,
               "title": title, "revision": previous["revision"] + 1 if previous else 1,
               "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc) + timedelta(seconds=len(self.entries)),
               "body": encoded(body)}
        row["digest"] = entry_digest(row, body)
        self.entries[key] = (row, body)
        return key

    def series(self, series_id):
        entries = [(row, body) for row, body in self.entries.values() if row["series_id"] == series_id]
        if not entries:
            unavailable()
        return entries

    def read(self, entry_id, kind=None):
        row, body = self.entries[entry_id]
        if kind is not None and kind != row["kind"]:
            unavailable()
        return row, body

    def operation(self, action, key, request):
        previous = self.operations.get((action, key))
        if previous and previous["digest"] != digest(request):
            stale()
        return (action, key, digest(request)), previous

    def finish(self, args, entry, scope):
        action, key, pin = args
        self.operations[action, key] = {"state": "committed", "entry_id": entry, "digest": pin, "scope": scope}


def stage(name, *earlier):
    return {"id": name, "question": "Was a start recorded?", "alternative": "Routine update",
            "data_type": "service", "source": "Attached export", "depends_on": list(earlier),
            "required_fields": ["action"]}


def definition(**changes):
    return {"title": "Service review", "question": "What changed?", "basis": "case",
            "stages": [stage("check"), stage("follow", "check"), stage("confirm", "follow")], **changes}


def start_request(**changes):
    return api.Start.model_validate_json(encoded({**definition(**changes), "expected_case_revision": 4}))


def revise_request(revision, **changes):
    return api.Revise.model_validate_json(encoded({**definition(**changes), "expected_revision": revision,
                                                  "reason": "Updated source basis"}))


def review_request(revision, stage_id, **changes):
    return api.Review.model_validate_json(encoded({"expected_revision": revision, "stage_id": stage_id,
                                                  "reason": "Reviewed original", "conclusion": "observed", **changes}))


class ScenarioTests(TestCase):
    def setUp(self):
        self.log = ScriptedLog()
        self.raw = "港 • start\r\nstop".encode()
        self.pin = self.log.attach(self.raw)
        self.ref = {**self.pin, "start": self.raw.index(b"start"), "end": self.raw.index(b"\r"),
                    "role": "supporting", "occurred_at": "2026-12-26T11:11:11+01:00"}

    def save(self, scenario, stage_id="check", **changes):
        value = review_request(scenario.revision, stage_id, **{"evidence": [self.ref], **changes})
        return api.review(self.log, str(scenario.revision), scenario.id, value)

    def test_start_and_cited_decision_with_replay_and_context(self):
        request = start_request(basis="history", basis_citation=self.pin)
        scenario = api.start(self.log, "k", request)
        self.assertEqual(scenario.history[0].basis_sha256, self.pin["sha256"])
        self.assertEqual([s.state for s in scenario.stages], ["pending", "blocked", "blocked"])
        self.assertEqual(api.start(self.log, "k", request), scenario)
        self.assertEqual(len(self.log.entries), 1)
        with self.assertRaises(Problem):
            api.start(self.log, "k", start_request(title="Another"))
        contradicted = {**self.ref, "start": self.raw.index(b"stop"), "end": len(self.raw),
                        "role": "contradictory", "note": "Later stop"}
        assessment = review_request(1, "check", evidence=[self.ref, contradicted],
                                    detection="detected", prevention="inconclusive", follow_up="Verify ordering")
        reviewed = api.review(self.log, "r", scenario.id, assessment)
        self.assertEqual(api.review(self.log, "r", scenario.id, assessment), reviewed)
        self.assertEqual(len(self.log.entries), 2)
        self.assertEqual(reviewed.stages[1].state, "pending")
        item = reviewed.reviews[0]
        self.assertEqual(item.evidence_sha256, [sha256(v).hexdigest() for v in (b"start", b"stop")])
        self.assertEqual((item.author, item.detection, item.prevention), ("Owner", "detected", "inconclusive"))
        self.assertLess(reviewed.created_at, item.created_at)
        self.assertEqual(api.Scenario.model_validate_json(reviewed.model_dump_json()), reviewed)
        self.assertNotIn("港", reviewed.model_dump_json())
        with self.assertRaises(Problem) as caught:
            api.review(self.log, "stale", scenario.id, assessment)
        self.assertEqual(caught.exception.status, 409)
        self.log.files[UUID(self.pin["association_id"])] = b"changed"
        with self.assertRaises(Problem):
            api.detail(self.log, scenario.id)
        with self.assertRaises(Problem):
            api.review(self.log, "r", scenario.id, assessment)

    def test_transitive_history_and_failed_attempts_after_revision(self):
        scenario = api.start(self.log, "first", start_request())
        with self.assertRaises(Problem):
            self.save(scenario, "follow")
        for key in ("check", "follow", "confirm"):
            scenario = self.save(scenario, key)
        scenario = self.save(scenario, conclusion="failed", evidence=[], gaps=["Unusable interval"])
        self.assertEqual([r.historical for r in scenario.reviews], [True, True, True, False])
        self.assertEqual([s.state for s in scenario.stages], ["failed", "blocked", "blocked"])
        scenario = self.save(scenario, "follow", conclusion="insufficient", gaps=["No earlier witness"], evidence=[])
        self.assertEqual(scenario.stages[1].blocked_by, ["check"])
        scenario = self.save(scenario, conclusion="inferred", gaps=["Missing second source"])
        self.assertEqual(scenario.stages[1].state, "blocked")
        self.assertTrue(scenario.reviews[-2].historical)
        revised = api.revise(self.log, "new", scenario.id, revise_request(scenario.revision, title="Next review"))
        self.assertTrue(all(r.historical for r in revised.reviews))
        self.assertEqual(revised.failure_count, 1)
        self.assertEqual([d.historical for d in revised.history], [True, False])
        self.assertEqual(revised.stages[0].state, "pending")

    def test_supplied_time_index_disagreement_and_missing_time(self):
        saved = self.save(api.start(self.log, "start", start_request()))
        ref = {**self.ref, "occurred_at": "2026-12-26T05:00:00.000000001Z"}
        no_time = {**self.pin, "role": "contradictory"}
        revised = self.save(saved, evidence=[no_time, ref])
        self.assertEqual([item.review_revision for item in revised.timeline], [3, 2, 3])
        self.assertEqual([item.historical for item in revised.timeline], [False, True, False])
        self.assertEqual([item.time_conflict for item in revised.timeline], [True, True, False])
        self.assertEqual(revised.timeline[0].occurred_at_utc, ref["occurred_at"])
        self.assertIsNone(revised.timeline[2].occurred_at_utc)
        source, = revised.source_counts
        self.assertEqual((source.supporting, source.contradictory, source.historical, source.missing_time),
                         (2, 1, 1, 1))

    def test_foreign_or_out_of_bounds_and_malformed_history(self):
        for pin in ({**self.pin, "association_id": str(UUID(int=888))},
                    {**self.pin, "end": len(self.raw) + 1}, {**self.pin, "association_revision": 2}):
            with self.assertRaises(Problem):
                api.start(self.log, "same", start_request(basis="asset", basis_citation=pin))
        self.assertEqual(self.log.entries, {})
        scenario = self.save(api.start(self.log, "created", start_request()))
        for mutate in ("evidence_sha256", "definition_revision", "owner_id", "parent_id", "case_id"):
            entries = deepcopy(self.log.series(scenario.id))
            row, body = entries[-1]
            if mutate in body:
                body[mutate] = ["f" * 64] if mutate == "evidence_sha256" else 99
            else:
                row[mutate] = UUID(int=999)
            with self.assertRaises(Problem):
                api.validate_history(self.log, entries)

    def test_multibyte_citations_are_reopenable_on_both_write_and_history_read(self):
        broken = {**self.pin, "start": 1, "end": 2}
        with self.assertRaises(Problem) as refused:
            api.start(self.log, "bad", start_request(basis="history", basis_citation=broken))
        self.assertEqual(refused.exception.status, 422)
        self.assertIsNone(refused.exception.__context__)
        intact = {**self.pin, "start": 0, "end": len("港".encode())}
        scenario = api.start(self.log, "ok", start_request(basis="history", basis_citation=intact))
        with self.assertRaises(Problem):
            self.save(scenario, evidence=[{**broken, "role": "supporting"}])
        scenario = self.save(scenario, evidence=[{**intact, "role": "supporting"}])
        self.assertEqual(api.detail(self.log, scenario.id), scenario)
        expected = sha256("港".encode()).hexdigest()
        self.assertEqual(scenario.history[0].basis_sha256, expected)
        self.assertEqual(scenario.reviews[0].evidence_sha256, [expected])
        for index in (0, 1):
            entries = deepcopy(self.log.series(scenario.id))
            body = entries[index][1]
            if index == 0:
                body["definition"]["basis_citation"] = broken
                body["basis_sha256"] = sha256(self.raw[1:2]).hexdigest()
            else:
                body["review"]["evidence"][0].update(broken)
                body["evidence_sha256"] = [sha256(self.raw[1:2]).hexdigest()]
            with self.assertRaises(Problem):
                api.validate_history(self.log, entries)
        self.assertEqual(self.log.files[UUID(self.pin["association_id"])], self.raw)

    def test_strict_graph_and_nonportable_input(self):
        for stages in ([], [stage("a", "b"), stage("b", "a")], [stage("a"), stage("a")],
                       [stage("a", "a")], [stage("a"), stage("b", "a", "a")],
                       [stage("a"), stage("b"), stage("c"), stage("d"), stage("e")]):
            with self.assertRaises(ValidationError):
                start_request(stages=stages)
        for changes in ({"basis": "finding"}, {"basis_citation": self.pin}, {"comparison_revision": 1},
                        {"owner": "client"}, {"basis": "history", "basis_citation": {**self.pin, "end": 0}}):
            with self.assertRaises(ValidationError):
                start_request(**changes)
        with self.assertRaises(Problem):
            start_request(question="private\x00field")
        for changes in ({"conclusion": "failed"}, {"evidence": [self.ref, self.ref]}, {},
                        {"evidence": [{**self.ref, "role": "contradictory"}]},
                        {"conclusion": "insufficient", "gaps": ["Unobserved"], "detection": "not_detected"},
                        {"evidence": [{**self.ref, "occurred_at": "2026-12-26"}]}):
            with self.assertRaises(ValidationError):
                review_request(1, "check", **changes)

    def test_current_comparison_revision_required_for_review(self):
        comparison_id = UUID(int=989)
        linked = SimpleNamespace(revision=1, digest="a" * 64)
        with patch.object(api.comparisons, "detail", return_value=linked) as reader:
            request = start_request(basis="comparison", comparison_id=str(comparison_id), comparison_revision=1)
            saved = self.save(api.start(self.log, "start", request))
            reader.assert_called_with(self.log, comparison_id)
            linked.revision += 1
            history = api.detail(self.log, saved.id)
            self.assertTrue(history.stale)
            self.assertTrue(history.reviews[0].historical)
            with self.assertRaises(Problem):
                self.save(history)
            fresh = revise_request(saved.revision, basis="comparison", comparison_id=str(comparison_id),
                                   comparison_revision=2)
            updated = api.revise(self.log, "fresh", saved.id, fresh)
            self.assertFalse(updated.stale)
            self.assertTrue(updated.reviews[0].historical)

    def test_fixed_synthetic_correlation_is_not_a_control_judgment(self):
        subject = "subject-" + "a" * 64
        payload = encoded({"kind": "login", "outcome": "failure", "subject_key": subject})
        start = datetime(2026, 12, 26, tzinfo=timezone.utc)
        rows = [{"source_id": "synthetic-auth-fixture-v1", "mapping_version": "synthetic-login-normalized-v1",
                 "event_timestamp": (start + timedelta(seconds=i)).isoformat(), "schema_version": 1,
                 "event_id": str(i), "ingest_timestamp": "2026-12-26T02:00:00Z",
                 "original_base64": base64.b64encode(payload).decode()} for i in (0, 15, 30, 45, 60)]
        fixture = encoded({"schema_version": 1, "source_id": rows[0]["source_id"],
                           "mapping_version": rows[0]["mapping_version"], "batch_complete": True,
                           "batch_ndjson": "\n".join(json.dumps(row) for row in rows),
                           "window": {"start": start.isoformat(), "end": "2026-12-26T01:00:00Z"}})
        ref = {**self.log.attach(fixture), "role": "supporting", "profile": "synthetic_auth_v1"}
        saved = api.start(self.log, "new", start_request())
        with self.assertRaises(ValidationError):
            review_request(1, "check", evidence=[ref], detection="detected")
        with self.assertRaises(Problem):
            self.save(saved, evidence=[{**ref, "end": len(fixture) - 1}])
        checked = self.save(saved, evidence=[ref])
        proof = checked.reviews[0].correlations[0]
        self.assertEqual((proof.outcome, proof.failures, proof.witnesses), ("matched", 5, 1))
        self.assertEqual(proof.actual_alert, "not_established")
        self.assertNotIn(subject, checked.model_dump_json())
        self.assertEqual(api.detail(self.log, checked.id), checked)
