"""Supplemental unknown rows require a previously disclosed, exact v1 result."""
from hashlib import sha256
import unittest
from unittest.mock import patch

from pydantic import ValidationError

from services.api.defense import analysis, library, research
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.errors import Problem

if __package__:
    from . import test_defense_analysis as data, test_defense_library as fixtures
else:
    import test_defense_analysis as data, test_defense_library as fixtures


class UnknownRows(unittest.TestCase):
    def setUp(self):
        self.log = fixtures.Log()
        good = data.event("A", op="start", approved="yes")
        self.raw = data.data(good, good, data.event("B", op="stop"),
                             data.event("Z", op="start", detail="private"), data.event("Y", detail="hidden"))
        self.origin = self.log.attach(self.raw)
        self.source = {"kind": "profile", "origin": self.origin}
        self.query = {"filters": [data.condition("op", "start"), data.condition("approved", "yes")],
                      "limit": 1, "sort_by": "event_id"}
        self.input = {"expected_case_revision": 7, "profile": self.source, "query": self.query}
        self.inspect = research.Inspect.model_validate_json(encoded(self.input))
        self.preview = analysis.preview(self.raw, query=self.query)

    def request(self, key="inspect", **changes):
        request = research.UnknownRequest.model_validate_json(encoded({
            "expected_case_revision": 7, "page": 1, "preview": self.input,
            "result_sha256": self.preview["receipt"]["result_sha256"], **changes}))
        return research.unknowns(self.log, key, request)

    def test_exact_preview_only_unknowns_and_missing_reasons(self):
        with self.assertRaises(Problem), patch.object(analysis, "unknowns") as inspect:
            self.request()
        inspect.assert_not_called()
        preview = research.inspect(self.log, "first", self.inspect)
        self.assertEqual(preview, self.preview)
        self.assertEqual([preview[k] for k in ("accepted", "filtered", "no_match", "unknown")], [4, 1, 1, 2])
        self.assertEqual(preview["quality"]["duplicates"], 1)
        real = analysis.unknowns

        def detached(*args, **kwargs):
            self.assertFalse(self.log.open)
            return real(*args, **kwargs)

        with patch.object(analysis, "unknowns", detached):
            page = self.request()
        self.assertEqual(self.request(), page)
        self.assertEqual(page.total, 2)
        self.assertEqual([(r.event_id, r.missing) for r in page.rows],
                         [("Y", ["approved", "op"]), ("Z", ["approved"])])
        for row in page.rows:
            self.assertEqual(row.sha256, sha256(self.raw[row.start:row.end]).hexdigest())
        for raw in ("attack", "detail", "hidden", "private", "yes"):
            self.assertNotIn(raw, page.model_dump_json())
        self.assertEqual(research.inspect(self.log, "first", self.inspect), preview)
        with self.assertRaisesRegex(EngineError, "invalid_page"):
            self.request("page2", page=2)
        with self.assertRaises(Problem):
            self.request(page=2)

    def test_no_guessed_digest_or_other_prior_disclosure(self):
        self.log.exposed.add(self.origin["sha256"])
        with self.assertRaises(Problem):
            self.request()
        research.inspect(self.log, "first", self.inspect)
        with self.assertRaisesRegex(EngineError, "stale_preview"):
            self.request(result_sha256="0" * 64)
        copied = self.log.attach(self.raw)
        with self.assertRaises(Problem), patch.object(analysis, "unknowns") as inspect:
            self.request(preview={**self.input, "profile": {**self.source, "origin": copied}})
        inspect.assert_not_called()
        # A substituted result scope cannot release rows, even on matching request pins.
        record = self.log.operations["source_preview", "first"]
        scope = record["scope"]
        record["scope"] = b"{}"
        with self.assertRaises(Problem):
            self.request()
        self.log.operations["source_preview", "first"]["scope"] = scope
        self.log.between = self.log.origins.clear
        with self.assertRaises(Problem):
            self.request()
        self.assertNotIn(("analysis_unknowns", "inspect"), self.log.operations)

    def test_replay_requires_exact_current_filter_and_prior_replay(self):
        def save(title, spec):
            return library.save(self.log, title, library.Save.model_validate_json(encoded({
                "expected_case_revision": 7, "title": title, "reason": "Local test", "spec": spec})))
        source = save("mapping", self.source)
        saved = save("filter", {"kind": "filter", "profile": fixtures.pin(source), "query": self.query})
        body = {"preview": None, "replay": fixtures.pin(saved)}
        research.inspect(self.log, "first", self.inspect)
        with self.assertRaises(Problem):
            self.request(**body)
        replay = library.replay(self.log, "second", saved.id, library.Replay(expected_revision=1))
        self.assertEqual(self.preview, replay.preview)
        self.assertEqual(self.request(**body).rows, self.request(key="fresh").rows)
        self.assertEqual(saved.snapshot.receipt.receipt(), replay.preview["receipt"])
        with self.assertRaises(Problem):
            self.request("forged", preview=None, replay={**body["replay"], "digest": "0" * 64})
        library.revise(self.log, "revise", saved.id, library.Revise(
            expected_revision=1, title="new", reason="Revision", spec=saved.spec))
        with self.assertRaises(Problem):
            self.request(**body)

    def test_distinct_pages_obey_order_with_stable_ties_and_nulls_last(self):
        self.raw = data.data(data.event("match", op="start", approved="yes"),
                             *(data.event(f"U{i}", rank="a" if i % 2 else "z") for i in range(102)),
                             data.event("null", other="x"))
        self.input["profile"]["origin"] = self.log.attach(self.raw)
        self.query.update(sort_by="rank", descending=True)
        self.preview = research.inspect(self.log, "first", research.Inspect.model_validate_json(encoded(self.input)))
        first, second = self.request(), self.request("next", page=2)
        self.assertEqual((first.total, len(first.rows), len(second.rows)), (103, 100, 3))
        self.assertEqual([r.event_id for r in first.rows + second.rows],
                         [f"U{i}" for start in (0, 1) for i in range(start, 102, 2)] + ["null"])
        self.assertEqual([r["event_id"] for r in self.preview["rows"]], ["match"])
        for changes in ({"page": 11}, {"page": True}, {"preview": None}, {"expected_case_revision": 8}):
            with self.assertRaises(ValidationError):
                self.request(**changes)
