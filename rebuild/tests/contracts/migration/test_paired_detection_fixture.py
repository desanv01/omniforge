"""Inert Python validation only; old-shaped results below are synthetic stubs."""
import copy
import ast
import hashlib
import json
import unittest
from unittest.mock import Mock, patch

from tests.integration.migration import paired_detection_fixture as f
from tests.integration.operations import run_paired_detection as controller


def supplied_result():
    out = []
    # Source-independent expected predictions/counts are asserted by production
    # fixture; this inert stub only exercises admission/mapping, never Go parity.
    for case in f.cases():
        name = case["name"]
        if name in ("id_overlap", "content_overlap"):
            out.append({"name": name, "status": "refused", "result": None})
            continue
        rows = [json.loads(x) for x in case["input"]["evaluation_logs"].splitlines()]
        prediction_left, prediction_right, left_counts, right_counts = f.EXPECTED[name]
        sides = {}
        for side, counts in (("baseline", left_counts), ("candidate", right_counts)):
            tp, fp, tn, fn = counts
            unknown = name == "unknown_classes"
            sides[side] = {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
                "unknown_attack": int(unknown), "unknown_benign": int(unknown),
                "precision": tp / (tp + fp) if tp + fp else None,
                "recall": None if unknown or not tp + fn else tp / (tp + fn),
                "false_positive_rate": None if unknown or not fp + tn else fp / (fp + tn),
                "accuracy": None if unknown else (tp + tn) / len(rows),
                "timed_detections": 0, "mttd_seconds": None}
        evidence = [{"event_id": row["event_id"], "label": row["label"],
                     "baseline": l, "candidate": r, "missing_fields": ["path"] if l == "unknown" else []}
                    for row, l, r in zip(rows, prediction_left, prediction_right)]
        out.append({"name": name, "status": "evaluated", "result": {
            "engine": "aegis-exact-contains-v1", "scope": "offline_labeled_rule_evaluation",
            "evaluation_comparison": sides, "evidence": evidence}})
    return out


class PairedPreparationProof(unittest.TestCase):
    def test_six_fixed_passive_cases_and_fresh_copy(self):
        request = f.request_bytes()
        self.assertLessEqual(len(request), f.MAX_REQUEST)
        self.assertEqual(tuple(x["name"] for x in json.loads(request)), f.NAMES)
        changed = f.cases()
        changed[0]["input"]["scenario"] = "changed"
        self.assertEqual(f.request_bytes(), request)
        self.assertEqual(f.cases()[0]["input"]["baseline_rule"]["any"][0]["all"][0]["op"], "equals")
        self.assertEqual(f.cases()[0]["input"]["candidate_rule"]["any"][0]["all"][0]["op"], "contains")

    def test_actual_new_contracts_with_explicitly_synthetic_old_results(self):
        result = f.reconcile(f.wire(supplied_result()))
        self.assertEqual(result["fixture_sha256"], hashlib.sha256(f.request_bytes()).hexdigest())
        self.assertEqual(len(result["cases"]), 6)
        self.assertFalse(result["independent_new_rule_execution"])
        unknown = result["cases"][2]
        self.assertEqual(unknown["disposition"], "documented_unknown_rate_difference")
        for side in unknown["sides"]:
            self.assertIsNone(side["old_recall"])
            self.assertEqual(side["new_subset_recall"], 1.0)
            self.assertEqual(side["coverage"]["incomplete"], 2)
        self.assertEqual(result["cases"][3]["disposition"], "shared_refusal")
        self.assertEqual(result["cases"][4]["disposition"], "documented_content_overlap_difference")

    def test_wrong_predictions_counts_unknown_policy_or_order_refuse(self):
        original = supplied_result()
        for index, mutate in enumerate((
                lambda x: x[0]["result"]["evidence"][0].update(baseline="no_match"),
                lambda x: x[0]["result"]["evaluation_comparison"]["baseline"].update(tp=99),
                lambda x: x[0]["result"]["evaluation_comparison"]["baseline"].update(tp=True),
                lambda x: x[2]["result"]["evaluation_comparison"]["baseline"].update(recall=1.0),
                lambda x: x[4].update(status="evaluated"),
                lambda x: x.reverse())):
            with self.subTest(index=index):
                raw = copy.deepcopy(original)
                mutate(raw)
                with self.assertRaises(f.PairError) as caught:
                    f.reconcile(f.wire(raw))
                self.assertIsNone(caught.exception.__cause__)
                self.assertIsNone(caught.exception.__context__)

    def test_bounds_duplicate_keys_and_missing_results_refuse(self):
        for raw in (b"x" * (f.MAX_RESULT + 1), b"[]", b"[{\"name\":1,\"name\":2}]", b"NaN", b"PRIVATE_INVALID"):
            with self.assertRaises(f.PairError) as caught:
                f.reconcile(raw)
            self.assertNotIn("PRIVATE", str(caught.exception))

    def test_execution_requires_enforced_descendant_custody(self):
        from pathlib import Path
        owner = Mock()
        for settled, boundary, code in ((False, "enforced_job", 0), (True, "process_group_only", 0),
                                        (True, "leader_only", 0), (True, "enforced_job", 1)):
            owner.run.return_value = controller.ExecutionReceipt(b"bounded", b"", code, settled, boundary)
            with self.assertRaises(controller.ControllerError):
                controller._run(owner, ("never-launched",), Path("/synthetic"), {})
        owner.run.return_value = controller.ExecutionReceipt(b"ok", b"", 0, True, "enforced_job")
        self.assertEqual(controller._run(owner, ("never-launched",), Path("/synthetic"), {}), b"ok")
        self.assertEqual(owner.run.call_args.kwargs["timeout_seconds"], 60)
        self.assertEqual(owner.run.call_args.kwargs["output_limit"], f.MAX_RESULT)
        owner.run.return_value = controller.ExecutionReceipt(b"x" * f.MAX_RESULT, b"x", 0, True, "enforced_job")
        with self.assertRaises(controller.ControllerError):
            controller._run(owner, (), Path("/synthetic"), {})

    def test_controller_no_owner_refuses_before_file_or_execution(self):
        from pathlib import Path
        with patch.object(controller, "_file", side_effect=AssertionError("must not acquire")), \
                patch.object(Path, "mkdir", side_effect=AssertionError("must not copy")):
            with self.assertRaises(controller.ControllerError):
                controller.prepare_and_run(legacy_source=Path("/unused"), legacy_license=Path("/unused-license"),
                    rebuild_root=Path("/unused-root"), destination=Path("/unused-destination"),
                    go_executable=Path("/unused-go"), execution_owner=None)

    def test_go_wrapper_is_pinned_template_materialized_only_in_scratch(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[3]
        template = root / f.HARNESS_TEMPLATE
        self.assertEqual(template.name, "paired_detection_legacy_main.go.txt")
        self.assertFalse(template.with_suffix("").exists())
        raw = template.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), f.HARNESS_SHA256)
        self.assertIn(b'closedloop "pairedsmoke/legacy"', raw)
        self.assertEqual(f.SCRATCH_HARNESS, "main.go")
        # Inspect actual controller AST without calling its I/O or executor.
        tree = ast.parse(Path(controller.__file__).read_text(encoding="utf8"))
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        template_reads = [call for call in calls if isinstance(call.func, ast.Name) and call.func.id == "_file"
                          and len(call.args) == 2 and isinstance(call.args[1], ast.Attribute)
                          and call.args[1].attr == "HARNESS_SHA256"]
        self.assertEqual(len(template_reads), 1)
        writes = [call for call in calls if isinstance(call.func, ast.Attribute) and call.func.attr == "write_bytes"
                  and call.args and isinstance(call.args[0], ast.Name) and call.args[0].id == "harness"]
        self.assertEqual(len(writes), 1)
        target = writes[0].func.value
        self.assertIsInstance(target, ast.BinOp)
        self.assertEqual(target.left.id, "destination")
        self.assertEqual(target.right.attr, "SCRATCH_HARNESS")


if __name__ == "__main__":
    unittest.main()
