"""Supplied defensive finding metadata only; no scanner or reproduction runs."""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
import traceback
import unittest
from unittest.mock import patch

from packages.contracts.findings import identity, retest


CASE = "00000000-0000-0000-0000-000000000001"
CONTEXT = retest.RetestContext(CASE, "declared-scope", "passive-detector-v1", "baseline-v1", "current-v2")


def evidence(index=2, digest="a", **changes):
    value = {"id": f"00000000-0000-0000-0000-{index:012d}",
             "association_id": f"00000000-0000-0000-0000-{index + 100:012d}",
             "sha256": digest * 64, "kind": "bytes", "start": 0, "end": 8, "encoding": None}
    value.update(changes)
    return value


def record(revision="baseline-v1", subject="subject", status="reproduced", refs=None, **changes):
    value = {"case_id": CASE, "scope_id": CONTEXT.scope_id, "detector_id": CONTEXT.detector_id,
             "subject_id": subject, "observed_revision": revision, "status": status,
             "evidence": (evidence(),) if refs is None else refs}
    value.update(changes)
    return value


def compare(baseline=None, current=None, context=CONTEXT):
    return retest.compare_retest(context, baseline=(record(),) if baseline is None else baseline,
        current=(record("current-v2"),) if current is None else current)


class PassiveRetestTests(unittest.TestCase):
    def refuses(self, code, function):
        with self.assertRaises(retest.RetestError) as caught:
            function()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), retest.MESSAGES[code])
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE_SYNTHETIC", "".join(traceback.format_exception(caught.exception)))

    def test_retained_changed_evidence_and_changed_status_are_separate(self):
        result = compare()
        entry = result.entries[0]
        self.assertEqual((entry.outcome, entry.evidence_agreement, entry.status_agreement), ("retained", "retained", "retained"))
        changed = compare(current=(record("current-v2", refs=(evidence(3, "b"),)),)).entries[0]
        self.assertEqual((changed.outcome, changed.evidence_agreement, changed.status_agreement), ("changed", "changed", "retained"))
        rejected = compare(current=(record("current-v2", status="rejected"),)).entries[0]
        self.assertEqual((rejected.outcome, rejected.evidence_agreement, rejected.status_agreement), ("changed", "retained", "changed"))
        self.assertEqual(result.metadata()["remediation"], "unverified")
        self.assertEqual(result.metadata()["evidence_validation"], "reference_metadata_only")
        self.assertEqual(result.metadata()["reproduction"], "not_attested")

    def test_absence_and_inconclusive_observations_never_resolve_remediation(self):
        missing = compare(current=()).entries[0]
        self.assertEqual((missing.outcome, missing.reason, missing.current), ("unresolved", "missing_current", None))
        new = compare(baseline=()).entries[0]
        self.assertEqual((new.outcome, new.reason, new.baseline), ("unresolved", "missing_baseline", None))
        for status in ("suspected", "unresolved"):
            entry = compare(current=(record("current-v2", status=status),)).entries[0]
            self.assertEqual((entry.outcome, entry.reason, entry.evidence_agreement), ("unresolved", "inconclusive_current", "unresolved"))
        for status in identity.STATUSES:
            entry = compare(current=(record("current-v2", status=status, refs=()),)).entries[0]
            self.assertEqual(entry.outcome, "unresolved")
        entry = compare(baseline=(record(status="suspected"),), current=(record("current-v2", status="unresolved"),)).entries[0]
        self.assertEqual(entry.reason, "inconclusive_both")
        self.assertEqual(compare(baseline=(), current=()).entries, ())

    def test_conflicts_and_duplicates_reuse_existing_identity_rules(self):
        base = record()
        first = record("current-v2")
        conflicting = record("current-v2", status="rejected")
        result = compare(baseline=(base, deepcopy(base)), current=(first, conflicting))
        self.assertEqual(result.entries[0].baseline.exact_duplicates, 1)
        self.assertTrue(result.entries[0].current.indeterminate)
        self.assertEqual(len(result.entries[0].current.observation_ids), 2)
        self.assertEqual(result.entries[0].outcome, "unresolved")
        divergent = record("current-v2", refs=(evidence(3, "b"),))
        self.assertEqual(compare(current=(first, divergent)).entries[0].reason, "inconclusive_current")
        for refs in ((evidence(digest="b"),), (evidence(3, "b", association_id=evidence()["association_id"]),)):
            self.refuses("invalid_observations", lambda refs=refs: compare(current=(record("current-v2", refs=refs),)))

    def test_revision_scope_detector_case_and_canonical_context_binding(self):
        for field, value in (("case_id", "00000000-0000-0000-0000-000000000009"),
                             ("scope_id", "foreign"), ("detector_id", "other")):
            self.refuses("context_mismatch", lambda field=field, value=value: compare(current=(record("current-v2", **{field: value}),)))
        self.refuses("revision_mismatch", lambda: compare(current=(record("baseline-v1"),)))
        self.refuses("invalid_revisions", lambda: compare(context=replace(CONTEXT, current_revision=CONTEXT.baseline_revision)))
        self.refuses("invalid_revisions", lambda: compare(context=replace(CONTEXT, baseline_revision=True)))
        for context in (None, replace(CONTEXT, case_id="0" * 36), replace(CONTEXT, scope_id="x" * 201),
                        object.__new__(retest.RetestContext)):
            self.refuses("invalid_context", lambda context=context: compare(context=context))

    def test_deterministic_revision_identities_metadata_immutability_and_no_operations(self):
        baseline = (record(subject="two"), record(subject="one"))
        current = (record("current-v2", subject="two"), record("current-v2", subject="one", refs=(evidence(3, "b"),)))
        with patch("builtins.open", side_effect=AssertionError("No files")), \
             patch("os.open", side_effect=AssertionError("No files")), \
             patch("socket.socket", side_effect=AssertionError("No target/network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")):
            result = compare(baseline, current)
        self.assertEqual(result, compare(baseline[::-1], current[::-1]))
        changed_revision = replace(CONTEXT, current_revision="current-v3")
        v3 = tuple(dict(row, observed_revision="current-v3") for row in current)
        next_result = compare(baseline, v3, changed_revision)
        self.assertEqual(result.baseline_sha256, next_result.baseline_sha256)
        self.assertNotEqual(result.current_sha256, next_result.current_sha256)
        baseline[0]["subject_id"] = "changed-after-call"
        self.assertEqual(result.entries[1].finding.subject_id, "two")
        metadata = result.metadata()
        metadata["entries"].clear()
        self.assertEqual(len(result.metadata()["entries"]), 2)
        with self.assertRaises(FrozenInstanceError):
            result.entries[0].outcome = "remediated"
        with self.assertRaises(FrozenInstanceError):
            result.context.scope_id = "other"

    def test_byte_line_evidence_metadata_and_invalid_reference_shapes(self):
        lines = evidence(kind="lines", start=1, end=1, encoding="utf-8")
        result = compare(baseline=(record(refs=(lines,)),), current=(record("current-v2", refs=(lines,)),))
        self.assertEqual(result.entries[0].evidence_agreement, "retained")
        for changes in ({"start": True}, {"end": 2**63}, {"encoding": "utf-8"}, {"id": "bad"},
                        {"association_id": "bad"}, {"extra": "PRIVATE_SYNTHETIC"}, {"end": 0}):
            self.refuses("invalid_observations", lambda changes=changes: compare(current=(record("current-v2", refs=(evidence(**changes),)),)))
        self.refuses("invalid_observations", lambda: compare(current=(record("current-v2", refs=(evidence(), evidence())),)))

    def test_closed_primitive_admission_and_dependency_failures_are_context_free(self):
        calls = []
        class Poison:
            def __hash__(self):
                calls.append("hash")
                return hash("case_id")

            def __eq__(self, other):
                calls.append("eq")
                raise RuntimeError("PRIVATE_SYNTHETIC")

            def __deepcopy__(self, memo):
                calls.append("deepcopy")
                raise RuntimeError("PRIVATE_SYNTHETIC")
        bad_key = {Poison(): "value"}
        calls.clear()
        self.refuses("invalid_observations", lambda: compare(current=(bad_key,)))
        self.refuses("invalid_observations", lambda: compare(current=(record("current-v2", subject=Poison()),)))
        self.assertEqual(calls, [])
        for current in ([record("current-v2")], (None,), (dict(record("current-v2"), extra="PRIVATE_SYNTHETIC"),)):
            self.refuses("invalid_observations", lambda current=current: compare(current=current))
        error = SyntaxError("PRIVATE_SYNTHETIC", ("private", 1, 1, "PRIVATE_SYNTHETIC"))
        with patch.object(identity, "group_observations", side_effect=error):
            self.refuses("invalid_observations", compare)

    def test_combined_record_and_metadata_limits_refuse_without_partial_result(self):
        self.refuses("invalid_observations", lambda: compare(baseline=(record(),) * retest.MAX_OBSERVATIONS,
                                                           current=(record("current-v2"),)))
        many = compare(baseline=(record(),) * (retest.MAX_OBSERVATIONS - 1), current=(record("current-v2"),))
        self.assertEqual(many.entries[0].baseline.exact_duplicates, retest.MAX_OBSERVATIONS - 2)
        result = compare()
        size = len(retest._canonical(result.metadata()))
        with patch.object(retest, "MAX_METADATA_BYTES", size):
            self.assertEqual(compare(), result)
        with patch.object(retest, "MAX_METADATA_BYTES", size - 1):
            self.refuses("metadata_limit", compare)


if __name__ == "__main__":
    unittest.main()
