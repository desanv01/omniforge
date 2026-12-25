"""Independent, invented event labels and byte spans for the offline engine."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

from services.api.defense.engine import EngineError, compare, validate_rule, validate_options


def condition(field, value, op="equals", sensitive=False):
    return {"field": field, "value": value, "op": op, "case_sensitive": sensitive}


def rule(*branches):
    return {"name": "Test", "any": [{"all": list(conditions)} for conditions in branches]}


START = condition("action", "start")
UNAPPROVED = condition("approved", "false")
BASELINE = {**rule([START]), "name": "Service start"}
CANDIDATE = {**rule([START, UNAPPROVED]), "name": "Unapproved service start"}


def event(key, label="attack", **fields):
    return {"event_id": key, "label": label, "fields": fields}


def example():
    return [event(key, "attack" if key.startswith("P") else "benign", service="svc-" + key,
                  action="start" if key in ("P1", "P2", "P3", "N1", "N2") else "stop",
                  approved=key not in ("P1", "P2", "N1"))
            for key in ("P1", "P2", "P3", "P4", "N1", "N2", "N3", "N4")]


def lines(items):
    return b"\r\n".join(json.dumps(item, ensure_ascii=False).encode() for item in items)


def run(raw, **kwargs):
    return compare(raw, BASELINE, CANDIDATE, **kwargs)


class DefenseComparisonTests(unittest.TestCase):
    def test_eight_paired_events_and_replay(self):
        raw = b"\xef\xbb\xbf" + lines(example()) + b"\r\n"
        result = run(raw)
        self.assertEqual(run(raw), result)
        self.assertTrue(result["comparable"])
        self.assertEqual(result["paired"], 8)
        self.assertEqual(result["quality"]["total"], 8)
        self.assertEqual(result["source_sha256"], sha256(raw).hexdigest())
        for name, expected in (("baseline", (3, 2, 2, 1, .6, .75, .5)),
                               ("candidate", (2, 1, 3, 2, 2/3, .5, .25))):
            got = result[name]
            self.assertEqual(tuple(got[k] for k in ("tp", "fp", "tn", "fn", "precision",
                                                     "recall", "false_positive_rate")), expected)
            self.assertEqual(got["scored"], 8)
        self.assertEqual(result["delta"]["recall"], -.25)
        self.assertEqual(result["delta"]["fp"], -1)
        self.assertEqual([r["event_id"] for r in result["rows"] if r["changed"]], ["P3", "N2"])
        for row, expected in zip(result["rows"], example(), strict=True):
            span = raw[row["start"]:row["end"]]
            self.assertEqual(span, lines([expected]))
            self.assertEqual(sha256(span).hexdigest(), row["sha256"])
        self.assertNotIn("svc-", json.dumps(result))
        reverse = compare(raw, CANDIDATE, BASELINE)
        self.assertEqual(reverse["delta"]["fp"], 1)
        self.assertEqual(result["dataset_sha256"], reverse["dataset_sha256"])
        self.assertNotEqual(result["comparison_sha256"], reverse["comparison_sha256"])

    def test_omitted_and_disputed_labels_survive_without_promoting_partial_rates(self):
        data = example() + [{"event_id": "U", "fields": {"action": "start"}}]
        result = run(lines(data))
        self.assertEqual((result["total"], result["paired"]), (9, 8))
        self.assertEqual(result["baseline"]["unlabelled"], 1)
        self.assertIsNone(result["baseline"]["recall"])
        self.assertEqual(result["baseline"]["subset"]["recall"], .75)
        self.assertEqual(result["rows"][-1]["label"], "unknown")
        self.assertEqual(result["rows"][-1]["candidate_missing"], ["approved"])
        data[-1]["label"] = "disputed"
        disputed = run(lines(data))
        self.assertEqual(disputed["quality"]["disputed"], 1)
        self.assertNotEqual(disputed["label_revision_sha256"], result["label_revision_sha256"])
        self.assertEqual(disputed["paired"], 8)

    def test_unequal_populations_and_empty_classes(self):
        data = example()
        del data[5]["fields"]["approved"]
        result = run(lines(data))
        self.assertFalse(result["comparable"])
        self.assertIsNone(result["delta"])
        self.assertEqual(result["paired"], 7)
        self.assertEqual(result["baseline"]["scored"], 8)
        self.assertEqual(result["candidate"]["unknown_benign"], 1)
        self.assertEqual(result["candidate"]["scored"], 7)
        self.assertIsNone(result["candidate"]["false_positive_rate"])
        self.assertEqual(result["candidate"]["subset"]["false_positive_rate"], 1/3)
        self.assertEqual(result["candidate"]["recall"], .5)
        self.assertEqual(result["intersection"]["baseline"]["fp"], 1)
        self.assertEqual(result["intersection"]["dropped"], 1)
        for data, measure in ((example()[:4], "false_positive_rate"), (example()[4:], "recall")):
            for side in ("baseline", "candidate"):
                summary = run(lines(data))[side]
                self.assertIsNone(summary[measure])
                self.assertIsNone(summary["subset"][measure])
                self.assertEqual(summary["denominators"][measure], 0)

    def test_go_matching_truth_table_and_scalar_lexemes(self):
        raw = (b'{"event_id":"F","fields":{"action":"stop"}}\n'
               b'{"event_id":"U","fields":{"action":"START"}}\n'
               b'{"event_id":"A","fields":{"action":"sTART","code":1.20e+2}}\n'
               b'{"event_id":"B","fields":{"action":"start","approved":false}}')
        alt = rule([START, UNAPPROVED], [condition("code", "1.20e+2", "contains")])
        result = compare(raw, CANDIDATE, alt)
        self.assertEqual([(r["baseline"], r["candidate"]) for r in result["rows"]],
                         [("no_match", "unknown"), ("unknown", "unknown"),
                          ("unknown", "match"), ("match", "match")])
        self.assertEqual(result["rows"][0]["baseline_missing"], [])
        self.assertEqual(result["rows"][2]["candidate_missing"], [])
        raw = lines([event("test", x="ΟΣİ")])
        sensitive = rule([condition("x", "οσi", sensitive=True)])
        folded = rule([condition("x", "οσi")])
        row = compare(raw, sensitive, folded)["rows"][0]
        self.assertEqual((row["baseline"], row["candidate"]), ("no_match", "match"))

    def test_identity_and_split_boundaries(self):
        raw = lines([example()[0]])
        result = run(raw + b"\n" + raw)
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["quality"]["duplicates"], 1)
        self.assertEqual(result["excluded"][0]["start"], len(raw) + 1)
        with self.assertRaisesRegex(EngineError, "event_conflict"):
            run(raw + b"\n" + raw.replace(b"attack", b"benign"))
        alternate = {**example()[0], "event_id": "other", "label": "benign"}
        # Distinct identities in one split remain distinct. Copies across splits refuse.
        self.assertEqual(run(raw + b"\n" + lines([alternate]))["total"], 2)
        for other in (alternate, event("p1", action="stop"), event("q", action="START",
                      service="SVC-P1", approved="false")):
            with self.assertRaisesRegex(EngineError, "split_overlap"):
                run(raw, tuning=lines([other]))
        with self.assertRaisesRegex(EngineError, "split_overlap"):
            run(lines([{**example()[0], "group_id": "sensor-1"}]),
                tuning=lines([{**example()[1], "group_id": "sensor-1"}]))
        valid = run(raw, tuning=lines([example()[3]]))
        self.assertEqual(valid["tuning"]["status"], "separate")
        self.assertEqual(valid["tuning"]["baseline"]["fn"], 1)
        self.assertEqual(valid["baseline"]["fn"], 0)
        self.assertNotIn("rows", valid["tuning"])
        self.assertNotEqual(valid["comparison_sha256"], run(raw)["comparison_sha256"])

    def test_split_canonical_numeric_spelling_and_mapping(self):
        raw = b'{"event_id":"E","fields":{"signal":100.0,"x":"unique"}}'
        other = b'{"event_id":"T","fields":{"signal":1e+2,"x":"different"}}'
        with self.assertRaisesRegex(EngineError, "split_overlap"):
            run(raw, options={"field_map": {"action": "signal"}}, tuning=other)
        disjoint = other.replace(b"1e+2", b"1e9999999")
        self.assertEqual(run(raw, tuning=disjoint)["tuning"]["status"], "separate")

    def test_strict_rule_and_option_admission(self):
        for field in ("label", "Event_ID", "held_out", "occurred_at", "group_id", "ground_truth"):
            with self.assertRaises(EngineError):
                validate_rule(rule([condition(field, "x")]))
            with self.assertRaises(EngineError):
                validate_options({"field_map": {"approved": field}})
        for value in (rule([]), rule(), rule([condition("x", "z", "regex")]),
                      rule([condition("x", "z", sensitive=1)]), rule([START] * 13),
                      rule(*([[START]] * 25)), {**BASELINE, "extra": False},
                      rule([condition("x", "é" * 513)]), rule([condition("x", "\ud800")])):
            with self.assertRaises(EngineError):
                validate_rule(value)
        original = deepcopy(BASELINE)
        copy = validate_rule(original)
        original["any"][0]["all"][0]["op"] = "modified"
        self.assertEqual(copy, BASELINE)

    def test_row_and_dataset_limits(self):
        raw = lines([event(f"K{i}", action="start", approved=True) for i in range(1000)])
        self.assertEqual(run(raw)["paired"], 1000)
        for source in (raw + b"\n" + lines([event("extra", x=1)]), b"x" * 65536, b"x" * (2**21 + 1)):
            with self.assertRaises(EngineError) as caught:
                run(source)
            self.assertEqual(caught.exception.status, 413)


class DefenseSourceTests(unittest.TestCase):
    def test_timestamp_boundaries_and_quality(self):
        instant = "2026-12-26T01:00:00.000000001+01:00"
        stop = "2026-12-26T00:00:00.000000002Z"
        data = example()[:4]
        data[0].update(occurred_at=instant, ingested_at="2026-12-26T01:00:00Z")
        data[1].update(occurred_at=stop, ingested_at="2026-12-26T00:00:00Z")
        data[2].update(occurred_at="2026-12-26T00:00:00Z")
        result = run(lines(data), options={"start": instant, "end": stop})
        self.assertEqual([r["event_id"] for r in result["rows"]], ["P1", "P2"])
        self.assertEqual(result["rows"][0]["times"]["occurred_at"]["utc"],
                         "2026-12-26T00:00:00.000000001Z")
        quality = result["quality"]
        self.assertEqual([quality[k] for k in ("late", "clock_disagreement", "missing_time",
                                                "out_of_window")], [1, 1, 1, 1])
        empty = run(lines(data), options={"start": "2027-01-01T00:00:00Z", "end": "2027-01-01T00:00:00Z"})
        self.assertFalse(empty["comparable"])
        self.assertIn("empty_selection", empty["warnings"])
        for bad in ("2026-12-26T00:00:00", "2026-12-26T00:00:00-00:00", "2026-12-26T00:00:00+00:60"):
            with self.assertRaisesRegex(EngineError, "invalid_timestamp"):
                run(lines([{**data[0], "occurred_at": bad}]))

    def test_json_and_csv_byte_spans_with_unicode_and_quoted_newline(self):
        data = [event("X", message="港\nname", verb="start"), event("Y", verb="stop")]
        array = b"\xef\xbb\xbf [ " + lines(data[:1]) + b", \r\n" + lines(data[1:]) + b" ] "
        csv = '\ufeffevent_id,label,message,verb\r\nX,attack,"港\r\nname",start\r\nY,attack,,stop'.encode()
        for source, kind, originals in ((array, "json", [lines([r]) for r in data]),
                                        (csv, "csv", ['X,attack,"港\r\nname",start'.encode(), b"Y,attack,,stop"])):
            result = run(source, options={"format": kind, "field_map": {"action": "verb"}})
            self.assertEqual(result["baseline"]["tp"], 1)
            for row, original in zip(result["rows"], originals, strict=True):
                self.assertEqual(source[row["start"]:row["end"]], original)
                self.assertEqual(row["sha256"], sha256(original).hexdigest())
            self.assertNotIn("港", str(result))

    def test_bad_tail_duplicate_fields_and_wrong_types_are_not_partial_success(self):
        for kind, raw in (("jsonl", lines(example()) + b'\n{"private":'),
                          ("jsonl", b'{"event_id":"ID","fields":{"x":"a","x":"b"}}'),
                          ("jsonl", b'{"event_id":"ID","fields":{"x":NaN}}'),
                          ("jsonl", b'{"event_id":"ID","fields":{"x":null}}'),
                          ("jsonl", b'{"event_id":1,"fields":{"x":1}}'),
                          ("jsonl", b'\xff\xfe'), ("json", b'[{"x":true},]'),
                          ("csv", b"event_id,x,x\nX,a,b"), ("csv", b'event_id,x\nX,"private'),
                          ("csv", b'event_id,x\nX,un"quoted'),
                          ("csv", b"event_id,x\nX,a,b")):
            with self.subTest(kind=kind), self.assertRaises(EngineError) as caught:
                run(raw, options={"format": kind})
            self.assertNotIn("private", str(caught.exception))
            self.assertIsNone(caught.exception.__context__)

    def test_csv_doubled_quotes_and_empty_field(self):
        row = run(b'event_id,action,approved,note\r\nA,start,,"a""b"', options={"format": "csv"})["rows"][0]
        self.assertEqual(row["candidate_missing"], ["approved"])

    def test_single_passive_sysmon_event(self):
        xml = b'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
        <EventID>1</EventID><Version>5</Version><TimeCreated SystemTime="2026-12-08T03:20:11.123456789Z"/>
        <Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
        <EventData><Data Name="ProcessGuid">{12345678-AbCd-4000-9000-000000000001}</Data>
        <Data Name="ProcessId">41</Data></EventData></Event>'''
        options = {"format": "sysmon", "ingested_at": "2026-12-08T04:00:00Z"}
        result = compare(xml, rule([condition("ProcessId", "41")]),
                         rule([condition("ParentProcessId", "3")]), options=options)
        row = result["rows"][0]
        self.assertEqual((row["baseline"], row["candidate"]), ("match", "unknown"))
        self.assertEqual((row["start"], row["end"]), (0, len(xml)))
        with self.assertRaisesRegex(EngineError, "xml_passage_too_large"):
            run(xml + b" " * 1048576, options=options)
        self.assertEqual(result["paired"], 0)
        for bad in (b'<!DOCTYPE Event>' + xml, xml.replace(b">5<", b">6<"), xml.replace(b"Sysmon", b"Other")):
            with self.assertRaisesRegex(EngineError, "unsupported_sysmon_event"):
                run(bad, options=options)
