"""Case reports over scripted Log rows and invented originals only."""
from copy import deepcopy
from hashlib import sha256
import json
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from services.api.defense import case_reports as api, comparisons, engine, intel, library, scenarios
from services.api.defense.contracts import Selection
from services.api.defense.engine_inputs import digest, encoded
from services.api.errors import Problem

if __package__:
    from . import test_defense_library as fixtures, test_defense_intel as feed, test_defense_scenarios as study
else:
    import test_defense_library as fixtures, test_defense_intel as feed, test_defense_scenarios as study


class ReportTests(TestCase):
    def setUp(self):
        self.log = fixtures.Log()

    def _save(self, title, spec):
        review = {}
        if spec.get("acknowledge_exclusions"):
            request = library.ExclusionRequest.model_validate_json(encoded({
                "expected_case_revision": 7, "profile": spec["profile"]}))
            review["exclusion_review_sha256"] = library.exclusions(self.log, "review", request).review_sha256
        request = library.Save.model_validate_json(encoded({"title": title, "reason": "Owner library reason",
                                                            "spec": spec, "expected_case_revision": 7, **review}))
        return library.save(self.log, title, request)

    def _comparison(self):
        first = fixtures.line("identity-private", "private-action", "unknown")
        second = fixtures.line("event-private", "second-action", "benign")
        third = encoded({"event_id": "third", "fields": {"other": "unmapped"}, "label": "attack"})
        raw = b"\n".join((first, second, third, third))
        origin = self.log.attach(raw)
        options = {"field_map": {"verb": "operation"}}
        profile = self._save("Profile", {"kind": "profile", "origin": origin, "options": options})
        link = fixtures.pin(profile)
        left, right = fixtures.rule("private-action"), fixtures.rule("second-action")
        baseline = self._save("Left", {"kind": "rule", "profile": link, "rule": left})
        candidate = self._save("Right", {"kind": "rule", "profile": link, "rule": right})
        correction = {"event_id": "identity-private", "sha256": sha256(first).hexdigest(),
                      "label": "attack", "origin": "owner", "reason": "Owner label correction"}
        dataset = self._save("Dataset", {"kind": "dataset", "profile": link, "corrections": [correction],
                                         "acknowledge_exclusions": True})
        query = {"kind": "filter", "profile": link, "query": {"limit": 1}}
        self._save("Filter", query)
        refs = {"baseline": fixtures.pin(baseline), "candidate": fixtures.pin(candidate),
                "dataset": fixtures.pin(dataset)}
        selection = Selection.model_validate_json(encoded({**origin, "title": "Private review title",
             "options": options, "baseline": left, "candidate": right, "library": refs}))
        result = engine.compare(raw, left, right, options=options, labels={"identity-private": "attack"})
        seal = comparisons._content(selection, result)
        with self.log.transaction(write=True):
            key = self.log.append("comparison", selection.title,
                                  {"selection": selection.model_dump(mode="json", exclude_none=True),
                                   "result": result, "digest": seal, "prior_exposure": True})
            row, _ = self.log.entries[key]
            row["restored"] = False
            self.log.append("decision", selection.title, {"decision": "keep_baseline",
                            "reason": "Preserve coverage", "comparison_digest": seal}, previous=row)
        return selection, key

    def _scenario(self):
        raw = b"private event data"
        origin = self.log.attach(raw)
        start = study.start_request(question="Observed event?").model_copy(update={"expected_case_revision": 7})
        with self.log.transaction(write=True):
            key = scenarios.start(self.log, "s", start).id
            refs = [{**origin, "start": 0, "end": 7, "role": "supporting"},
                    {**origin, "start": 8, "end": 13, "role": "contradictory",
                     "occurred_at": "2026-12-25T01:00:00Z"}]
            review = study.review_request(1, "check", evidence=refs, gaps=["Missing sensor"],
                                          detection="detected", prevention="inconclusive",
                                          reason="=FORMULA\n## Forged heading", follow_up="Check coverage")
            scenarios.review(self.log, "r", key, review)
            scenarios.review(self.log, "r2", key, study.review_request(
                2, "follow", conclusion="failed", reason="Review blocked", gaps=["No events"]))
        return origin

    def test_evidence_and_trade_off_report_rechecks_scoped_pins(self):
        selection, key = self._comparison()
        with patch.object(engine, "compare", side_effect=AssertionError("must not reevaluate")):
            report = api.build(self.log)
        item, = report["comparisons"]
        self.assertEqual(item["entry_id"], str(key))
        self.assertEqual(item["trade_off"], {"fp": 1, "fn": 1})
        self.assertEqual(item["quality"]["duplicates"], 1)
        self.assertEqual(item["paired"], 2)
        self.assertEqual(item["citations"][2]["baseline"], "unknown")
        self.assertEqual(item["excluded"][0]["reason"], "duplicate")
        self.assertEqual(item["rule_diff"]["changed_literal_positions"], [[1, 1]])
        self.assertEqual(item["decisions"][0]["decision"], "keep_baseline")
        self.assertEqual(len(report["library"]), 5)
        dataset, = [r for r in report["library"] if r["kind"] == "dataset"]
        self.assertTrue(dataset["evaluation_reviewed"])
        self.assertEqual(dataset["blind_status"], "not_established")
        self.assertEqual(dataset["digest"], item["library"]["dataset"]["digest"])
        correction, = dataset["corrections"]
        self.assertEqual(correction["sha256"], item["citations"][0]["sha256"])
        self.assertEqual(correction["label"], "attack")
        self.assertEqual(correction["origin"], "owner")
        for fmt in ("json", "md"):
            data = api.render(report, fmt)
            self.assertIn(b"keep_baseline", data)
            for private in (b"private-action", b"second-action", b"identity-private", b"event-private",
                            b"Preserve coverage", b"Owner label correction", b"Private review title", b"Service action"):
                self.assertNotIn(private, data)
        self.assertIn(b"Preserve coverage", api.render(api.build(self.log, include_owner_text=True), "markdown"))
        self.log.origins[selection.association_id] = b"changed"
        with self.assertRaises(Problem):
            api.build(self.log)

    def test_scenario_unknown_dependencies_dates_evidence_and_safe_owner_scope(self):
        pin = self._scenario()
        default = api.build(self.log)
        private = api.build(self.log, include_owner_text=True)
        self.assertEqual(private["sensitivity"], "private_owner_text")
        self.assertNotEqual(default["report_sha256"], private["report_sha256"])
        scenario, = private["scenarios"]
        self.assertEqual(scenario["failure_count"], 1)
        self.assertEqual(scenario["definitions"][0]["stages"][2]["state"], "blocked")
        review = scenario["reviews"][0]
        self.assertEqual((review["detection"], review["prevention"]), ("detected", "inconclusive"))
        a, b = review["citations"]
        self.assertEqual(a["sha256"], pin["sha256"])
        self.assertEqual(a["association_id"], pin["association_id"])
        self.assertEqual(a["range_sha256"], sha256(b"private").hexdigest())
        self.assertIsNone(a["occurred_at"])
        self.assertEqual(b["occurred_at"], "2026-12-25T01:00:00.000000000Z")
        self.assertEqual(b["role"], "contradictory")
        self.assertTrue(review["reason"].startswith("'="))
        for fmt in ("json", "markdown"):
            raw, owner = api.render(default, fmt), api.render(private, fmt)
            for term in (b"Missing sensor", b"Observed event?", b"Routine update", b"Check coverage"):
                self.assertNotIn(term, raw)
                self.assertIn(term, owner)
            self.assertNotIn(b"\n## Forged heading", owner)
            self.assertNotIn(b"private event data", owner)
            self.assertNotIn(b"check\"", raw)

    def test_advisory_history_links_and_free_text_redaction(self):
        with self.log.transaction(write=True):
            ids, bodies = {}, {}
            for kind, doc in (("kev", feed.catalog(feed.advisory())),
                              ("inventory", feed.inventory(feed.assertion(asset="lab-asset")))):
                raw = encoded(doc)
                body = intel.compact(intel.snapshot(raw, kind=kind, origin=self.log.attach(raw), retrieved_at=feed.AT))
                title = "Saved KEV catalog" if kind == "kev" else "Saved inventory"
                ids[kind] = str(self.log.append("intel_" + kind, title, body))
                bodies[kind] = body
            review = {"id": feed.FIRST, "expected_case_revision": 7, "snapshot_id": ids["kev"],
                      "item_digest": bodies["kev"]["heads"][feed.FIRST][2], "previous_id": None,
                      "inventory_id": ids["inventory"], "reason": "See https://example.invalid/link",
                      "asset_id": "lab-asset", "asset_digest": bodies["inventory"]["heads"]["lab-asset"][2],
                      "priority": "high", "state": "needs_evidence", "note": None, "finding": None, "link_case": True}
            self.log.append("intel_review", "Review " + feed.FIRST, review)
        result = api.build(self.log, include_owner_text=True)
        self.assertEqual(len(result["snapshots"]), 2)
        decision, = result["advisory_reviews"]
        self.assertEqual(decision["applicability"], "unknown")
        self.assertTrue(decision["latest_snapshots"])
        self.assertEqual(decision["item_digest"], review["item_digest"])
        for fmt in ("json", "markdown"):
            raw = api.render(result, fmt)
            self.assertIn(feed.FIRST.encode(), raw)
            self.assertIn(b"needs_evidence", raw)
            for term in (b"lab-asset", b"example.invalid", b"https://", b"Training notice"):
                self.assertNotIn(term, raw)

    def test_later_revisions_preserve_old_decisions_and_retire_scenario_assessments(self):
        selection, comparison_id = self._comparison()
        with self.log.transaction(write=True):
            request = study.start_request(basis="comparison", comparison_id=str(comparison_id),
                                          comparison_revision=2).model_copy(update={"expected_case_revision": 7})
            item = scenarios.start(self.log, "review", request)
            scenarios.review(self.log, "gap", item.id, study.review_request(
                1, "check", conclusion="insufficient", gaps=["Unrecorded outcome"]))
            last, prior = self.log.series(comparison_id)[-1]
            self.log.append("decision", selection.title,
                            {**prior, "decision": "needs_evidence", "reason": "Look again"}, previous=last)
        old = library.detail(self.log, selection.library.dataset.id)
        review = library.exclusions(self.log, "later-review", library.ExclusionRequest(
            expected_case_revision=7, profile=old.spec.profile))
        revised = library.Revise(title=old.title, reason="New version", spec=old.spec, expected_revision=1,
                                 exclusion_review_sha256=review.review_sha256)
        library.revise(self.log, "later", old.id, revised)
        report = api.build(self.log)
        decisions = report["comparisons"][0]["decisions"]
        self.assertEqual([d["decision"] for d in decisions], ["keep_baseline", "needs_evidence"])
        case, = report["scenarios"]
        self.assertTrue(case["stale"])
        self.assertTrue(case["reviews"][0]["historical"])
        self.assertEqual(case["definitions"][0]["comparison_revision"], 2)
        a, b = [v for v in report["library"] if v["kind"] == "dataset"]
        self.assertTrue(a["historical"])
        self.assertEqual(b["parent"]["digest"], a["digest"])
        self.assertFalse(b["historical"])

    def test_stable_order_unknown_entries_and_render_integrity(self):
        self._scenario()
        with self.log.transaction(write=True):
            self.log.append("new_private_kind", "endpoint", {"secret": "do-not-emit"})
        report = api.build(self.log)
        self.log.entries = dict(reversed(self.log.entries.items()))
        self.assertEqual(api.build(self.log), report)
        wire = api.render(report, "json")
        self.assertEqual(json.loads(wire), report)
        self.assertEqual(report["omitted_entries"], 1)
        self.assertNotIn(b"new_private_kind", wire)
        self.assertNotIn(b"do-not-emit", wire)
        self.assertNotIn(str(self.log.owner).encode(), wire)
        self.assertEqual(report["report_sha256"], digest({k: v for k, v in report.items() if k != "report_sha256"}))
        copy = deepcopy(report)
        copy["scenarios"].clear()
        with self.assertRaises(Problem):
            api.render(copy, "md")
        with self.assertRaises(Problem):
            api.render(report, "html")
        with self.assertRaises(Problem):
            api.build(self.log, include_owner_text=1)

    def test_wrong_scope_bad_seal_and_overflow_have_no_partial_render(self):
        self._scenario()
        report = api.build(self.log)
        with patch.object(api, "MAX_OUTPUT", 96):
            for action in (lambda: api.build(self.log), lambda: api.render(report, "markdown")):
                with self.assertRaises(Problem) as fail:
                    action()
                self.assertEqual(fail.exception.status, 413)
        with patch.object(api, "_markdown", return_value=b"x" * (api.MAX_OUTPUT + 1)):
            with self.assertRaises(Problem) as fail:
                api.render(report, "markdown")
            self.assertEqual(fail.exception.status, 413)
        row, _ = next(iter(self.log.entries.values()))
        for field, wrong in (("owner_id", UUID(int=99)), ("case_id", UUID(int=99)), ("digest", "0"*64)):
            with patch.dict(row, {field: wrong}), self.assertRaises(Problem):
                api.build(self.log)
