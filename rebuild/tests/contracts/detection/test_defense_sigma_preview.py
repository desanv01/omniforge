"""Real local numeric preview and an entirely synthetic pySigma boundary."""
from hashlib import sha256
from io import BytesIO
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from services.api.defense import analysis, sigma_preview as api
from services.api.defense.engine_inputs import EngineError, digest, encoded

if __package__:
    from . import test_defense_analysis as examples
else:
    import test_defense_analysis as examples

XML = examples.NumericTests.xml
TIME = examples.T0


def request(**terms):
    rule = examples.NumericTests().rule(**terms)
    local = analysis.numeric_preview(XML, rule, ingested_at=TIME)
    return api.request_bytes(XML, rule, ingested_at=TIME, expected_result_sha256=local["result_sha256"])


def run(raw, *, output=None):
    target = output if output is not None else BytesIO()
    code = api._run(BytesIO(raw), target)
    return code, target.getvalue()


def fakes(captured, *, omit_transform=False):
    class FakeRule:
        @staticmethod
        def from_dict(rule):
            captured.append(rule)
            return SimpleNamespace(logsource=SimpleNamespace(**rule["logsource"]),
                                   selection=rule["detection"]["selection"])

    pipeline = object()

    class Backend:
        def __init__(self, *, processing_pipeline, collect_errors):
            assert processing_pipeline is pipeline and collect_errors is False

        def convert(self, collection, *, output_format):
            assert output_format == "default"
            item, = collection.rules
            item.logsource.service = "sysmon"
            applied = {"sysmon_process_creation_eventid"}
            if not omit_transform:
                applied.add("sysmon_process_creation_logsource")
            self.last_processing_pipeline = SimpleNamespace(applied_ids=applied)
            return ["EventID=1 " + " ".join(k + "=" + str(n) for k, n in item.selection.items())]

    return patch.dict(sys.modules, {
        "sigma": SimpleNamespace(), "sigma.backends": SimpleNamespace(), "sigma.pipelines": SimpleNamespace(),
        "sigma.backends.splunk": SimpleNamespace(SplunkBackend=Backend),
        "sigma.pipelines.sysmon": SimpleNamespace(sysmon_pipeline=lambda: pipeline),
        "sigma.collection": SimpleNamespace(SigmaCollection=lambda rules: SimpleNamespace(rules=rules)),
        "sigma.rule": SimpleNamespace(SigmaRule=FakeRule)})


class SigmaPreviewTests(unittest.TestCase):
    def test_numeric_conjunction_keeps_local_truth_separate(self):
        cases = [
            ({"ProcessId": 41}, "EventID=1 ProcessId=41", "match", "sysmon_event_id_added"),
            ({"ProcessId": 41, "EventID": 1}, "EventID=1 EventID=1 ProcessId=41",
             "match", "sysmon_event_id_repeated"),
            ({"EventID": 2}, "EventID=1 EventID=2", "no_match", "sysmon_event_id_conflict"),
            ({"ProcessId": 4294967295}, "EventID=1 ProcessId=4294967295", "no_match", "sysmon_event_id_added"),
            ({"ProcessId": 41, "ParentProcessId": 3, "EventID": 1},
             "EventID=1 EventID=1 ParentProcessId=3 ProcessId=41", "unknown", "sysmon_event_id_repeated"),
        ]
        for terms, expected, outcome, condition in cases:
            with self.subTest(terms=terms):
                raw = request(**terms)
                captured = []
                with patch.object(api, "_qualified", return_value=True), fakes(captured):
                    code, response = run(raw)
                self.assertEqual(code, 0)
                self.assertLessEqual(len(raw), api.MAX_INPUT)
                self.assertLessEqual(len(response), api.MAX_OUTPUT)
                self.assertEqual(len(captured), 1)
                self.assertEqual(captured[0]["detection"], {"selection": terms, "condition": "selection"})
                self.assertEqual(captured[0]["logsource"], {"category": "process_creation", "product": "windows"})
                for private in (b"Invented event", b"69dcd6c6", b"ProcessGuid", b"EventData", b"SystemTime"):
                    self.assertNotIn(private, raw + response + encoded(captured))
                result = api.verify_output(raw, response)
                self.assertEqual(result["review_query"], expected)
                self.assertEqual(result["query_sha256"], sha256(expected.encode()).hexdigest())
                self.assertEqual(result["local_status"], outcome)
                self.assertIn(condition, result["diagnostics"])
                self.assertEqual(result["source_sha256"], sha256(XML).hexdigest())
                self.assertEqual(result["native_equivalence"], "not_established")
                self.assertEqual(result["native_result"], "not_observed")
                self.assertIs(result["connector_allowed"], False)
                self.assertEqual("missing_parent_local_unknown" in result["diagnostics"], outcome == "unknown")

    def test_invalid_authored_sources_and_stale_local_pin(self):
        good = examples.NumericTests().rule(ProcessId=41)
        rules = [b"title: Example", b"!!python/object:unsafe", b"[" * 1500, b"x" * 65537,
                 good.replace(b'"ProcessId": 41', b'"ProcessId": 41, "ProcessId": 3'),
                 good.replace(b'"ProcessId"', b'"ProcessId|contains"'),
                 good.replace(b'"ProcessId"', b'"processid"'),
                 good.replace(b'{"title"', b'{"links":[],"title"'),
                 good.replace(b'"selection"}', b'"not selection"}'),
                 good.replace(b'process_creation', b'file_change'),
                 examples.NumericTests().rule(ProcessId="41"), examples.NumericTests().rule(EventID=65536),
                 examples.NumericTests().rule(ParentProcessId=False)]
        for rule in rules:
            with self.assertRaises(EngineError):
                api.request_bytes(XML, rule, ingested_at=TIME, expected_result_sha256="1" * 64)
        with self.assertRaises(api.SigmaPreviewError):
            api.request_bytes(XML, good, ingested_at=TIME, expected_result_sha256="1" * 64)
        source_pin = analysis.numeric_preview(XML, good, ingested_at=TIME)["result_sha256"]
        with self.assertRaises(api.SigmaPreviewError):
            api.request_bytes(XML.replace(b">41<", b">42<"), good, ingested_at=TIME,
                              expected_result_sha256=source_pin)

    def test_child_rechecks_shape_and_seals_before_backend_import(self):
        raw = request(ProcessId=41)
        bad = [raw[:-1], b"[" * 1300, b"x" * (api.MAX_INPUT + 1), raw + b"extra",
               b'{"schema":"x",' + raw[1:], raw.replace(b":41", b":41.0")]
        for mutate in (lambda d: d.update(backend="other"), lambda d: d.update(profile_sha256="1" * 64),
                       lambda d: d.update(selection={"ProcessId": True}),
                       lambda d: d.update(selection={"ProcessId": 3}),
                       lambda d: d.update(selection={"ProcessId": 2 ** 32}),
                       lambda d: d.update(selection={"EventID": -1}),
                       lambda d: d.update(selection={"unexpected": 1}),
                       lambda d: d["local"].update(mapping_sha256="0" * 64),
                       lambda d: d["local"].update(native_equivalence="verified"),
                       lambda d: d["local"].update(missing=["ProcessId"]),
                       lambda d: d["local"].update(end=True)):
            data = json.loads(raw)
            mutate(data)
            local = data["local"]
            local["result_sha256"] = digest({k: v for k, v in local.items() if k != "result_sha256"})
            bad.append(encoded(data) + b"\n")
        with patch.object(api, "_qualified") as qualify, patch.object(api, "_convert") as convert:
            for value in bad:
                self.assertEqual(run(value), (2, b""))
            qualify.assert_not_called()
            convert.assert_not_called()

    def test_fixed_versions_and_all_three_license_pins(self):
        raw = request(EventID=1)
        notice = b"n" * 26526
        seen = []
        class Distribution:
            def __init__(self, package):
                self.package = package
                self.version = api.VERSIONS[package]

            def locate_file(self, path):
                self.assert_location = path
                seen.append(path)
                return SimpleNamespace(open=lambda mode: BytesIO(notice))
        with patch("importlib.metadata.distribution", side_effect=Distribution), \
                patch.object(api, "_LICENSE", sha256(notice).hexdigest()):
            self.assertTrue(api._qualified())
            self.assertEqual(seen, [n.replace("-", "_") + "-" + v + ".dist-info/licenses/LICENSE"
                                    for n, v in api.VERSIONS.items()])
            notice = b"x" * 26526
            self.assertFalse(api._qualified())
        with patch("importlib.metadata.distribution", return_value=SimpleNamespace(version="0.0.1")), \
                patch.object(api, "_convert") as backend:
            self.assertEqual(run(raw), (3, b""))
            backend.assert_not_called()

    def test_divergent_backend_and_forged_receipt_are_refused(self):
        raw = request(ProcessId=41)
        with patch.object(api, "_qualified", return_value=True):
            with fakes([], omit_transform=True):
                self.assertEqual(run(raw), (5, b""))
            with patch.object(api, "_convert", side_effect=ValueError("private error")):
                self.assertEqual(run(raw), (4, b""))
            for value in (None, [], ["ProcessId=41"], ["EventID=1 ProcessId=41 | extra"],
                          ["EventID=1 ProcessId=41", "more"], ["EventID=1 ProcessId=42"]):
                with patch.object(api, "_convert", return_value=value):
                    self.assertEqual(run(raw), (5, b""))
            with fakes([]):
                code, out = run(raw)
                self.assertEqual(code, 0)
        for value in (out + b" ", out.replace(b"false", b"true"), out.replace(b"41", b"42"),
                      out.replace(b"2.5.0", b"2.5.1"), b"x" * (api.MAX_OUTPUT + 1)):
            with self.assertRaises(api.SigmaPreviewError):
                api.verify_output(raw, value)
        with self.assertRaises(api.SigmaPreviewError):
            api.verify_output(request(ProcessId=42), out)

    def test_no_default_cli_or_extra_arguments_and_incomplete_output(self):
        with patch.object(api, "_qualified") as check:
            for args in (["entry"], ["entry", "arbitrary"], ["entry", api.ARGUMENT, "extra"]):
                with patch.object(sys, "argv", args):
                    self.assertEqual(api.main(), 2)
            check.assert_not_called()
        class Short(BytesIO):
            def write(self, wire):
                return 0
        with patch.object(api, "_qualified", return_value=True), fakes([]):
            self.assertEqual(run(request(EventID=1), output=Short()), (7, b""))
