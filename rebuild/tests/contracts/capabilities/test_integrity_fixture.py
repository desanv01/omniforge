"""Synthetic supplied bytes only; no configuration or artifact reads."""
from dataclasses import replace
import hashlib
import json
import unittest

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, FixtureLimits, FixturePrivileges, IntegrityParameters, MAX_INPUT_BYTES,
)
from services.worker.integrity_fixture import IntegrityFixtureError, evaluate_integrity


class IntegrityFixtureProof(unittest.TestCase):
    def manifest(self, content=b"synthetic\x00fixture", **limits):
        values = dict(input_bytes=MAX_INPUT_BYTES, output_bytes=4096, wall_time_ms=100,
                      cpu_time_ms=50, memory_bytes=1048576)
        values.update(limits)
        return CapabilityManifest(IntegrityParameters(hashlib.sha256(content).hexdigest(), len(content)),
                                  FixtureLimits(**values))

    def refusal(self, code, manifest, content):
        with self.assertRaises(IntegrityFixtureError) as caught:
            evaluate_integrity(manifest, content)
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))
        self.assertLess(len(str(caught.exception).encode()), 100)

    def test_identity_and_fixed_deterministic_receipt(self):
        content = b"synthetic\x00fixture"
        manifest = self.manifest(content)
        encoded = evaluate_integrity(manifest, content)
        self.assertEqual(encoded, evaluate_integrity(manifest, content))
        receipt = json.loads(encoded)
        self.assertEqual(set(receipt), {"schema_version", "manifest_id", "manifest_sha256",
                         "actual_bytes", "actual_sha256", "length_matches", "sha256_matches",
                         "integrity_verdict", "resource_limits"})
        self.assertEqual(receipt["manifest_id"], str(manifest.id))
        self.assertEqual(receipt["manifest_sha256"], manifest.manifest_sha256)
        self.assertEqual(receipt["integrity_verdict"], "match")
        self.assertEqual(receipt["resource_limits"], "not_evaluated")
        self.assertEqual(encoded, json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                                            ensure_ascii=True).encode("ascii"))
        self.assertNotIn(content, encoded)

    def test_empty_binary_and_maximum_input(self):
        for content in (b"", b"\x00\xff\x80\r\n", b"a" * MAX_INPUT_BYTES):
            manifest = self.manifest(content, input_bytes=len(content))
            encoded = evaluate_integrity(manifest, content)
            receipt = json.loads(encoded)
            self.assertEqual(receipt["actual_bytes"], len(content))
            self.assertEqual(receipt["actual_sha256"], hashlib.sha256(content).hexdigest())
            self.assertTrue(receipt["length_matches"] and receipt["sha256_matches"])
            self.assertLessEqual(len(encoded), manifest.limits.output_bytes)

    def test_independent_hash_and_length_mismatch(self):
        content = b"abc"
        original = self.manifest(content)
        for digest, size, hash_match, length_match in (
                ("0" * 64, 3, False, True),
                (hashlib.sha256(content).hexdigest(), 2, True, False),
                ("0" * 64, 2, False, False)):
            manifest = replace(original, parameters=IntegrityParameters(digest, size))
            receipt = json.loads(evaluate_integrity(manifest, content))
            self.assertEqual(receipt["integrity_verdict"], "mismatch")
            self.assertEqual(receipt["sha256_matches"], hash_match)
            self.assertEqual(receipt["length_matches"], length_match)

    def test_exact_immutable_input_and_input_ceiling(self):
        class BytesChild(bytes): pass
        for content in (bytearray(b"PRIVATE_SENTINEL"), memoryview(b"x"),
                        BytesChild(b"x"), "PRIVATE_SENTINEL", None):
            self.refusal("invalid_input", self.manifest(), content)
        self.refusal("input_limit", self.manifest(b"", input_bytes=0), b"x")
        self.refusal("input_limit", self.manifest(), b"a" * (MAX_INPUT_BYTES + 1))

    def test_exact_encoded_output_boundary(self):
        content = b"abc"
        manifest = self.manifest(content)
        size = len(evaluate_integrity(manifest, content))
        exact = replace(manifest, limits=replace(manifest.limits, output_bytes=size))
        self.assertEqual(len(evaluate_integrity(exact, content)), size)
        for ceiling in (256, size - 1):
            self.refusal("output_limit", replace(manifest, limits=replace(manifest.limits,
                         output_bytes=ceiling)), content)

    def test_invalid_top_level_and_nested_records(self):
        class ManifestChild(CapabilityManifest): pass
        original = self.manifest()
        for invalid in (None, {}, "PRIVATE_SENTINEL", object.__new__(CapabilityManifest),
                        ManifestChild(original.parameters, original.limits)):
            self.refusal("invalid_manifest", invalid, b"")
        for key in ("parameters", "limits", "privileges"):
            forged = self.manifest()
            object.__setattr__(forged, key, {"PRIVATE_SENTINEL": True})
            self.refusal("invalid_manifest", forged, b"")

    def test_forged_nested_and_manifest_scalars_readmitted(self):
        for record, field, value in (
                ("parameters", "expected_sha256", "PRIVATE_SENTINEL"),
                ("parameters", "expected_bytes", True),
                ("limits", "input_bytes", -1), ("limits", "output_bytes", 999999),
                ("limits", "cpu_time_ms", 101), ("privileges", "network", True),
                ("privileges", "shell", 0), (None, "tool_id", "PRIVATE_SENTINEL"),
                (None, "schema_version", True), (None, "output_media_type", "PRIVATE_SENTINEL")):
            manifest = self.manifest()
            # Use a detached privileges record to avoid mutating the shared default.
            object.__setattr__(manifest, "privileges", FixturePrivileges())
            object.__setattr__(getattr(manifest, record) if record else manifest, field, value)
            self.refusal("invalid_manifest", manifest, b"")

    def test_resource_declarations_remain_unevaluated(self):
        content = b"abc"
        manifest = self.manifest(content, wall_time_ms=1, cpu_time_ms=1, memory_bytes=65536)
        receipt = json.loads(evaluate_integrity(manifest, content))
        self.assertEqual(receipt["resource_limits"], "not_evaluated")
        self.assertEqual(receipt["integrity_verdict"], "match")
        self.assertEqual(manifest.metadata()["integrity_verdict"], "not_evaluated")


if __name__ == "__main__":
    unittest.main()
