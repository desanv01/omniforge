"""Exercise the offline digest evaluator with invented, harmless bytes."""

from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
import unittest

from infra.detection import stix_indicator_exchange as stix
from packages.contracts.detection import file_digest_rules as rules


PAYLOAD = b"invented alpha\n\x00\xff"
OTHER = b"invented beta\n"
PAYLOAD_HASH = sha256(PAYLOAD).hexdigest()
OTHER_HASH = sha256(OTHER).hexdigest()
EMPTY_HASH = sha256(b"").hexdigest()


def rule(*indicators, version="r1", **options):
    return rules.FileDigestRule("invented-digests", version, tuple(indicators), **options)


def evaluate(selected_rule, raw=PAYLOAD, *, start=0, size=len(PAYLOAD), artifact_id="example-artifact"):
    return rules.evaluate_file_digest_rule(selected_rule, source_id="example-source", artifact_id=artifact_id,
                                           supplied_bytes=raw, range_start=start, declared_artifact_size=size)


class FileDigestRuleTests(unittest.TestCase):
    def test_exact_match_and_nonmatch_bind_the_original_bytes(self):
        selected_rule = rule(PAYLOAD_HASH, EMPTY_HASH)
        match = evaluate(selected_rule)
        self.assertEqual((match.coverage, match.outcome), ("whole_supplied_artifact", "match"))
        self.assertEqual((match.evidence_sha256, match.matched_sha256), (PAYLOAD_HASH, PAYLOAD_HASH))
        self.assertEqual((match.range_start, match.range_end, match.byte_count), (0, len(PAYLOAD), len(PAYLOAD)))
        self.assertEqual(match.rule_identity, selected_rule.identity)
        self.assertEqual(match.rule_version, "r1")
        self.assertEqual(match.schema, rules.RESULT_SCHEMA)
        self.assertEqual(match.identity, evaluate(rule(EMPTY_HASH, PAYLOAD_HASH)).identity)
        miss = evaluate(selected_rule, OTHER, size=len(OTHER))
        self.assertEqual((miss.outcome, miss.matched_sha256, miss.evidence_sha256), ("known_empty", None, OTHER_HASH))
        self.assertNotIn("invented alpha", repr(match.metadata()))
        with self.assertRaises(FrozenInstanceError):
            match.outcome = "unknown"

    def test_empty_bytes_empty_list_and_absent_bytes_are_distinct(self):
        empty_file = evaluate(rule(EMPTY_HASH), b"", size=0)
        self.assertEqual((empty_file.outcome, empty_file.byte_count, empty_file.evidence_sha256), ("match", 0, EMPTY_HASH))
        empty_rule = evaluate(rule(), b"", size=0)
        self.assertEqual((empty_rule.coverage, empty_rule.outcome), ("whole_supplied_artifact", "known_empty"))
        missing = evaluate(rule(EMPTY_HASH), None, start=None, size=0)
        self.assertEqual((missing.coverage, missing.outcome), ("unknown", "unknown"))
        self.assertEqual((missing.byte_count, missing.evidence_sha256, missing.range_end), (None, None, None))
        self.assertEqual(missing.declared_artifact_size, 0)

    def test_partial_and_unknown_coverage_cannot_produce_whole_file_matches(self):
        for start, size, coverage in ((0, len(PAYLOAD) + 2, "partial"), (2, len(PAYLOAD) + 2, "partial"),
                                      (0, None, "unknown")):
            with self.subTest(start=start, size=size):
                receipt = evaluate(rule(PAYLOAD_HASH), start=start, size=size)
                self.assertEqual((receipt.coverage, receipt.outcome, receipt.matched_sha256), (coverage, "unknown", None))
                self.assertEqual((receipt.range_start, receipt.range_end, receipt.evidence_sha256),
                                 (start, start + len(PAYLOAD), PAYLOAD_HASH))

    def test_range_size_scope_and_rule_revision_participate_in_result_identity(self):
        baseline = evaluate(rule(PAYLOAD_HASH), size=len(PAYLOAD) + 3)
        variants = (evaluate(rule(PAYLOAD_HASH), size=len(PAYLOAD) + 4),
                    evaluate(rule(PAYLOAD_HASH), size=len(PAYLOAD) + 3, start=1),
                    evaluate(rule(PAYLOAD_HASH), size=len(PAYLOAD) + 3, artifact_id="another-artifact"),
                    evaluate(rule(PAYLOAD_HASH, version="r2"), size=len(PAYLOAD) + 3),
                    evaluate(rule(PAYLOAD_HASH, OTHER_HASH), size=len(PAYLOAD) + 3))
        self.assertEqual(len({result.identity for result in (baseline, *variants)}), 1 + len(variants))

    def test_hash_list_changes_are_explicit_and_version_conflicts_refused(self):
        baseline = rule(PAYLOAD_HASH, EMPTY_HASH)
        candidate = rule(OTHER_HASH, EMPTY_HASH, version="r2")
        delta = rules.compare_file_digest_rules(baseline, candidate)
        self.assertEqual((delta.added, delta.removed), ((OTHER_HASH,), (PAYLOAD_HASH,)))
        self.assertEqual((delta.baseline_rule_identity, delta.candidate_rule_identity),
                         (baseline.identity, candidate.identity))
        unchanged = rules.compare_file_digest_rules(baseline, rule(EMPTY_HASH, PAYLOAD_HASH))
        self.assertEqual((unchanged.added, unchanged.removed), ((), ()))
        with self.assertRaisesRegex(rules.FileDigestRuleError, "^rule_version_conflict$"):
            rules.compare_file_digest_rules(baseline, rule(OTHER_HASH))

    def test_unsupported_and_invalid_indicator_inputs_have_distinct_refusals(self):
        for code, operation in (
            ("unsupported_algorithm", lambda: rule(PAYLOAD_HASH, algorithm="sha512")),
            ("unsupported_rule_schema", lambda: rule(PAYLOAD_HASH, schema="file-digest-rule-v2")),
            ("invalid_sha256_indicator", lambda: rule(PAYLOAD_HASH.upper())),
            ("invalid_sha256_indicator", lambda: rule("sha256:" + PAYLOAD_HASH)),
            ("duplicate_indicator", lambda: rule(PAYLOAD_HASH, PAYLOAD_HASH)),
            ("invalid_indicator_list", lambda: rule(*("0" * 64 for _ in range(rules.MAX_INDICATORS + 1)))),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(rules.FileDigestRuleError, f"^{code}$"):
                operation()

    def test_evidence_bounds_and_inconsistent_ranges(self):
        selected_rule = rule(PAYLOAD_HASH)
        for code, operation in (
            ("invalid_evidence_bytes", lambda: evaluate(selected_rule, bytearray(PAYLOAD))),
            ("invalid_evidence_bytes", lambda: evaluate(selected_rule, b"x" * (rules.MAX_EVIDENCE_BYTES + 1))),
            ("invalid_evidence_range", lambda: evaluate(selected_rule, None, start=0)),
            ("invalid_evidence_range", lambda: evaluate(selected_rule, start=True)),
            ("invalid_evidence_range", lambda: evaluate(selected_rule, start=-1)),
            ("invalid_evidence_range", lambda: evaluate(selected_rule, size=len(PAYLOAD) - 1)),
            ("invalid_evidence_range", lambda: evaluate(selected_rule, start=rules.MAX_ARTIFACT_SIZE, size=None)),
            ("invalid_artifact_size", lambda: evaluate(selected_rule, size=True)),
            ("invalid_artifact_size", lambda: evaluate(selected_rule, size=rules.MAX_ARTIFACT_SIZE + 1)),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(rules.FileDigestRuleError, f"^{code}$"):
                operation()

    def test_exact_sha256_literal_from_existing_stix_exchange(self):
        creator = "identity--12345678-1234-4234-8234-123456789abc"
        timestamp = "2026-12-08T00:00:00.000Z"
        indicator = {
            "type": "indicator", "spec_version": "2.1", "id": "indicator--12345678-1234-4234-8234-123456789abc",
            "created_by_ref": creator, "created": timestamp, "modified": timestamp, "valid_from": timestamp,
            "revoked": False, "pattern_type": "stix", "pattern_version": "2.1",
            "pattern": f"[file:hashes.'SHA-256' = '{PAYLOAD_HASH}']",
        }
        raw = json.dumps({"type": "bundle", "id": "bundle--87654321-4321-4321-8321-123456789abc",
                          "objects": [indicator]}).encode()
        snapshot = stix.import_bundle(raw, verified_scope=stix.VerifiedFeedScope("invented-feed", creator), as_of=timestamp)
        admitted = snapshot.indicators[0]
        self.assertEqual(admitted.kind, "sha256")
        self.assertEqual(evaluate(rule(admitted.value)).outcome, "match")


if __name__ == "__main__":
    unittest.main()
