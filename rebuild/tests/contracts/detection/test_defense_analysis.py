"""Synthetic-only checks for typed local previews, overlap guards and numeric rules."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from services.api.defense import analysis
from services.api.defense.engine import EngineError, compare
from services.api.defense.engine_inputs import digest


def data(*rows):
    return b"\r\n".join(json.dumps(row, ensure_ascii=False).encode() for row in rows)


def condition(field, value):
    return {"field": field, "op": "equals", "case_sensitive": False, "value": value}


def event(key, label="attack", **fields):
    return {"event_id": key, "label": label, "fields": fields}


BASE = {"name": "Starts", "any": [{"all": [condition("verb", "start")]}]}
T0 = "2026-12-26T00:00:00Z"
T1 = "2026-12-26T01:00:00Z"
T2 = "2026-12-26T02:00:00Z"


class LocalAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.raw = data(event("Z", verb="START", service="local"),
                        event("C", verb="start", service="other"),
                        event("B", verb="start", service="local"),
                        event("M", service="not-projected"),
                        event("T", verb="stop", service="not-projected"))
        self.query = {"filters": [condition("verb", "start")], "group_by": "service",
                      "sort_by": "service", "limit": 1}

    def test_aggregate_all_matched_before_page_and_redacted_reference(self):
        out = analysis.preview(self.raw, query=self.query)
        self.assertEqual([out[k] for k in ("total", "accepted", "filtered", "no_match", "unknown", "returned")],
                         [5, 5, 3, 1, 1, 1])
        self.assertTrue(out["capped"])
        self.assertEqual(out["rows"][0]["event_id"], "Z")
        self.assertEqual(out["status"], "incomplete")
        self.assertEqual([(v["value"], v["count"]) for v in out["groups"]], [("local", 2), ("other", 1)])
        self.assertEqual(out["fields"][1], {"field": "verb", "present": 4, "missing": 1})
        self.assertNotIn("not-projected", str(out))
        self.assertNotIn("attack", str(out))
        projection = analysis.reference_projection(self.raw, options=None, query=self.query,
                                                   expected_receipt=out["receipt"])
        self.assertEqual(digest(projection), out["reference_sha256"])
        self.assertEqual(len(projection["rows"]), 5)
        self.assertEqual([g["count"] for g in projection["expected"]["groups"]], [2, 1])
        self.assertTrue(all(set(r) == {"ordinal", "disposition", "group_sha256"} for r in projection["rows"]))
        for private in ("other", "service", "verb", "not-projected", "attack"):
            self.assertNotIn(private, str(projection))

    def test_replay_strict_fresh_scope_and_exact_result(self):
        opts = {"field_map": {"service": "service", "verb": "verb"}}
        out = analysis.preview(self.raw, options=opts, query=self.query, observed_at=T2)
        request = dict(original=self.raw, options=opts, query=self.query, observed_at=T2,
                       expected_receipt=out["receipt"])
        self.assertEqual(analysis.replay(**request), out)
        for change in ({"original": self.raw + b"\n"}, {"options": {}}, {"query": {**self.query, "limit": 2}},
                       {"observed_at": T1}, {"expected_receipt": None},
                       {"expected_receipt": {**out["receipt"], "extra": "stale"}}):
            with self.subTest(change=change.keys()), patch.object(analysis, "inspect_records") as parser:
                with self.assertRaisesRegex(EngineError, "stale_preview") as caught:
                    analysis.replay(**{**request, **change})
                self.assertEqual(caught.exception.status, 409)
                parser.assert_not_called()
        for key in out["receipt"]:
            invalid = {**out["receipt"], key: "a" * 64}
            with self.assertRaisesRegex(EngineError, "stale_preview"):
                analysis.reference_projection(**{**request, "expected_receipt": invalid})

    def test_diagnostic_exclusions_and_conflicts_never_score(self):
        duplicate = event("D", verb="start")
        raw = b"\xef\xbb\xbf" + data(event("X", verb="start"), duplicate, duplicate, event("X", verb="stop"))
        raw += b'\r\n{"private":'
        out = analysis.preview(raw)
        self.assertEqual([out["quality"][k] for k in ("total", "accepted", "duplicates", "conflicting", "rejected")],
                         [5, 1, 1, 2, 1])
        self.assertEqual(out["status"], "incomplete")
        self.assertEqual([r["event_id"] for r in out["rows"]], ["D"])
        self.assertNotIn("private", str(out))
        for ref in out["rows"] + out["excluded"]:
            self.assertEqual(sha256(raw[ref["start"]:ref["end"]]).hexdigest(), ref["sha256"])
        with self.assertRaisesRegex(EngineError, "ambiguous_source"):
            analysis.reference_projection(raw, options=None, query=None, expected_receipt=out["receipt"])
        with self.assertRaises(EngineError):
            compare(raw, BASE, BASE)
        with self.assertRaises(EngineError):
            analysis.preview(b'event_id,x\nA,1\nB,"bad', options={"format": "csv"})
        with self.assertRaises(EngineError):
            analysis.preview(b"[" + data(duplicate) + b",", options={"format": "json"})

    def test_time_normalization_lag_bucket_null_last_and_future(self):
        items = [event(key, verb="start") for key in "YXZM"]
        items[0].update(occurred_at="2026-12-26T01:00:00.000000002+01:00",
                        ingested_at="2026-12-26T00:00:00.000000009Z")
        items[1].update(occurred_at=T1, ingested_at=T0)
        items[2].update(occurred_at=T1, ingested_at=T2)
        raw = data(*items)
        query = {"bucket": "hour", "sort_by": "occurred_at", "descending": True}
        out = analysis.preview(raw, query=query, observed_at=T0)
        self.assertEqual([r["event_id"] for r in out["rows"]], list("XZYM"))
        self.assertEqual(out["quality"]["future_event"], 3)
        self.assertEqual(out["quality"]["without_timestamp"], 1)
        self.assertEqual(out["quality"]["clock_disagreement"], 1)
        self.assertIsNone(out["rows"][0]["supplied_lag_ns"])
        self.assertEqual(out["rows"][2]["supplied_lag_ns"], "7")
        self.assertEqual(out["rows"][2]["times"]["occurred_at"]["offset"], "+01:00")
        self.assertEqual(out["buckets"], [{"utc": T0, "count": 1}, {"utc": T1, "count": 2},
                                          {"utc": None, "count": 1}])
        bounded = analysis.preview(raw, options={"start": T0, "end": T1}, query={"bucket": "day"}, observed_at=T2)
        self.assertTrue(bounded["window_closed"])
        self.assertEqual(bounded["quality"]["missing_time"], 1)
        self.assertEqual(bounded["quality"]["late"], 1)
        self.assertEqual(bounded["buckets"], [{"utc": T0, "count": 3}])

    def test_caps_and_null_group(self):
        items = [event(f"K{i}", name="é" * 65, other=True) for i in range(3)]
        items += [event("Missing", other=True)]
        out = analysis.preview(data(*items), query={"group_by": "name"})
        self.assertEqual(out["groups"][0]["count"], 3)
        self.assertTrue(out["groups"][0]["omitted"])
        self.assertIsNone(out["groups"][0]["value"])
        self.assertIsNone(out["groups"][1]["group_sha256"])
        self.assertFalse(out["groups"][1]["omitted"])
        raw = data(*(event(f"A{i}", name=str(i)) for i in range(120)))
        out = analysis.preview(raw, query={"group_by": "name", "limit": 100})
        self.assertEqual((len(out["groups"]), out["group_count"], out["returned"]), (32, 120, 100))
        self.assertTrue(out["groups_capped"])
        self.assertTrue(out["capped"])

    def test_invalid_or_unsupported_query_refused(self):
        for query in ({"limit": True}, {"limit": 101}, {"descending": 1}, {"bucket": "auto"},
                      {"filters": None}, {"filters": [condition("label", "attack")]},
                      {"sql": "unavailable"}, {"group_by": "missing"}, {"group_by": "group_id"},
                      {"sort_by": "label"}, {"filters": [condition("unknown_field", "x")]}):
            with self.subTest(query=query), self.assertRaises(EngineError):
                analysis.preview(self.raw, query=query)


class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.original = data(event("E", verb="held-value", state="held-private"))
        self.trial = data(event("T1", verb="stop", state="busy"),
                          event("T2", verb="idle", state="busy"),
                          event("T3", "benign", verb="stop", state="normal"))

    def test_no_evaluation_value_or_label_affects_candidate(self):
        original = deepcopy(BASE)
        result = analysis.suggest(self.original, BASE, tuning=self.trial, fields=["state"])
        self.assertEqual(result["supports"], [2])
        self.assertEqual(result["unresolved"], 0)
        self.assertEqual(result["added_conditions"], [{**condition("state", "busy"), "case_sensitive": True}])
        self.assertEqual(BASE, original)
        self.assertNotIn("held-", str(result))
        changed = analysis.suggest(data(event("E", "benign", verb="different")),
                                   BASE, tuning=self.trial, fields=["state"])
        self.assertEqual(result["candidate"], changed["candidate"])
        self.assertNotEqual(result["split_sha256"], changed["split_sha256"])
        checked = compare(self.original, BASE, result["candidate"], tuning=self.trial)
        self.assertEqual(checked["split_sha256"], result["split_sha256"])
        self.assertEqual(checked["tuning"]["candidate"]["tp"], 2)
        self.assertEqual(checked["tuning"]["candidate"]["fp"], 0)

    def test_controls_and_overlap_fences(self):
        control = data(event("C", "unknown", verb="stop"))
        no = analysis.suggest(self.original, BASE, tuning=self.trial + b"\n" + control, fields=["state"])
        self.assertIsNone(no["candidate"])
        self.assertEqual(no["unresolved"], 2)
        for held in (event("T2", state="different"), event("X", verb="STOP", state="BUSY")):
            with patch("services.api.defense.analysis_rules._propose") as training:
                with self.assertRaisesRegex(EngineError, "split_overlap"):
                    analysis.suggest(data(held), BASE, tuning=self.trial, fields=["state"])
                training.assert_not_called()
        for fields in ([], ["label"], ["token"], ["device_id"], ["state", "state"]):
            with self.assertRaises(EngineError):
                analysis.suggest(self.original, BASE, tuning=self.trial, fields=fields)
        with self.assertRaisesRegex(EngineError, "tuning_controls_required"):
            analysis.suggest(self.original, BASE, tuning=data(event("X", state="only")), fields=["state"])


class NumericTests(unittest.TestCase):
    xml = b'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
    <EventID>1</EventID><Version>5</Version><TimeCreated SystemTime="2026-12-08T03:20:11.123456789Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
    <EventData><Data Name="ProcessGuid">{12345678-AbCd-4000-9000-000000000001}</Data>
    <Data Name="ProcessId">41</Data></EventData></Event>'''

    def rule(self, **selection):
        return json.dumps({"title": "Invented event", "id": "69dcd6c6-59bb-4a85-9949-2426aa181c33",
                           "logsource": {"product": "windows", "category": "process_creation"},
                           "detection": {"selection": selection, "condition": "selection"}}).encode()

    def test_numeric_preview_on_one_checked_event(self):
        for selection, state in (({"EventID": 1, "ProcessId": 41}, "match"), ({"ProcessId": 3}, "no_match"),
                                 ({"ParentProcessId": 1}, "unknown")):
            raw = self.rule(**selection)
            result = analysis.numeric_preview(self.xml, raw, ingested_at=T0)
            self.assertEqual(result["status"], state)
            self.assertEqual(result["level"], "offline_match")
            self.assertEqual(result["deployed_rule"], "not_established")
            self.assertEqual(result["source_sha256"], sha256(self.xml).hexdigest())
            self.assertEqual(result["rule_sha256"], sha256(raw).hexdigest())
            self.assertEqual(result["missing"], ["ParentProcessId"] if state == "unknown" else [])
            self.assertNotIn("Invented event", str(result))
            self.assertNotIn("ProcessGuid", str(result))

    def test_invalid_or_unsupported_rule_and_event(self):
        for raw in (self.rule(ProcessId=True), self.rule(ProcessId="41"), self.rule(Name=1),
                    self.rule(ProcessId=41).replace(b'"ProcessId": 41', b'"ProcessId": 41,"ProcessId": 42'),
                    self.rule(EventID=1).replace(b'"windows"', b'"other"'), b"title: unsupported"):
            with self.assertRaises(EngineError) as caught:
                analysis.numeric_preview(self.xml, raw, ingested_at=T0)
            self.assertIsNone(caught.exception.__context__)
        with self.assertRaises(EngineError):
            analysis.numeric_preview(b"<!DOCTYPE Event>" + self.xml, self.rule(EventID=1), ingested_at=T0)

    def test_shipped_query_proof_only_for_identical_supported_profile(self):
        options = {"format": "sysmon", "ingested_at": T1, "start": T0, "end": T1}
        xml = self.xml.replace(b"2026-12-08T03:20:11.123456789Z", T0.encode())
        query = {"filters": [condition("ProcessId", "41")]}
        out = analysis.preview(xml, options=options, query=query, observed_at=T2)
        self.assertEqual(out["sysmon_query"]["status"], "matched_supplied_records")
        self.assertEqual(out["filtered"], 1)
        self.assertEqual(out, analysis.replay(xml, options=options, query=query, observed_at=T2,
                                              expected_receipt=out["receipt"]))
        out = analysis.preview(xml, options=options, query=query, observed_at=T0)
        self.assertEqual(out["sysmon_query"]["reasons"], ["window_not_closed"])
        out = analysis.preview(self.xml, options=options, query=query, observed_at=T2)
        self.assertIsNone(out["sysmon_query"])
        query = {"filters": [condition("ProcessId", "041")]}
        out = analysis.preview(xml, options=options, query=query, observed_at=T2)
        self.assertIsNone(out["sysmon_query"])
        self.assertEqual(out["filtered"], 0)
