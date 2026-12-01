"""Synthetic two-record comparisons, actual commands and compatible verifier behavior."""
import base64
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from infra.source import compare_bundles as compare, verify_bundle as verify
from infra.source.capture import PROFILE
from packages.contracts.evidence.models import Provenance
from packages.contracts.source.snapshot import SourceFileInput, SourceTreeRequest, build_source_snapshot


ROOT = Path(__file__).resolve().parents[3]
COMMAND = [sys.executable, "-B", "-m", "infra.source.compare_bundles"]


def bundle(files=(), *, capture=None, **provenance_changes):
    values = dict(source_system="synthetic", source_entity="source_tree", source_id="fixture",
                  migration_version="mapping-v1", source_schema_version="schema-v1", source_revision="rev-1")
    values.update(provenance_changes)
    members = tuple(SourceFileInput(path, data, hashlib.sha256(data).hexdigest(), len(data), executable=executable)
                    for path, data, executable in files)
    snapshot = build_source_snapshot(SourceTreeRequest(Provenance(**values), members,
                                                       captured_at_original=capture))
    return {"schema_version": 1, "kind": "source_capture_bundle", "profile": PROFILE,
            "snapshot": snapshot.metadata(), "content": [
                {"sha256": blob.sha256, "bytes": blob.bytes,
                 "base64": base64.b64encode(blob.content).decode("ascii")} for blob in snapshot.blobs]}


def raw(value):
    return verify._canonical(value)


def framed(left, right):
    return raw(left) + b"\n" + raw(right) + b"\n"


class CompareBundlesTests(unittest.TestCase):
    def invoke(self, data, argv=()):
        output, errors = io.BytesIO(), io.BytesIO()
        status = compare.main(argv, stdin=io.BytesIO(data), stdout=output, stderr=errors)
        return status, output.getvalue(), errors.getvalue()

    def invalid(self, data):
        self.assertEqual(self.invoke(data), (2, b"", compare.INVALID_INPUT))

    def test_presence_content_flags_metadata_only_and_no_acquisition(self):
        left = bundle((("same", b"PRIVATE_BODY\x00\xff", False), ("changed", b"a", False),
                       ("mode", b"b", False), ("left", b"c", False)))
        right = bundle((("same", b"PRIVATE_BODY\x00\xff", False), ("changed", b"z", False),
                        ("mode", b"b", True), ("right", b"c", False)))
        with patch("builtins.open", side_effect=AssertionError("No path opens")), \
             patch("os.open", side_effect=AssertionError("No path opens")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No contained execution")):
            status, output, errors = self.invoke(framed(left, right))
        self.assertEqual((status, errors), (0, b""))
        result = json.loads(output)
        self.assertEqual(result["counts"], {"both_present": 3, "left_only": 1, "right_only": 1})
        rows = {row["path"]: row for row in result["observations"]}
        self.assertEqual(list(rows), sorted(rows))
        self.assertTrue(rows["same"]["content_matches"])
        self.assertTrue(rows["same"]["executable_matches"])
        self.assertFalse(rows["changed"]["content_matches"])
        self.assertTrue(rows["mode"]["content_matches"])
        self.assertFalse(rows["mode"]["executable_matches"])
        self.assertIsNone(rows["left"]["right"])
        self.assertIsNone(rows["right"]["left"])
        self.assertIsNone(rows["left"]["content_matches"])
        self.assertEqual(result["enumeration"], "supplied_sets")
        for field in ("tree_completeness", "rename", "deletion", "remediation", "provenance_authenticity"):
            self.assertEqual(result[field], "unverified")
        self.assertNotIn(b"PRIVATE_BODY", output)
        self.assertNotIn(b"base64", output)
        self.assertEqual(self.invoke(framed(left, right))[1], output)

    def test_provenance_matching_boundaries_revision_commit_and_capture_allowed(self):
        left = bundle((("a", b"x", False),))
        for name in compare.IDENTITY_FIELDS:
            for value in ("other", None) if name == "source_schema_version" else ("other",):
                right = bundle((("a", b"x", False),), **{name: value})
                self.invalid(framed(left, right))
        right = bundle((("a", b"x", False),), source_revision="rev-2", source_commit="commit-2",
                       capture="2026-12-01T01:02:03+08:00")
        result = compare.compare_documents(raw(left), raw(right))
        self.assertTrue(result["observations"][0]["content_matches"])
        self.assertNotEqual(result["left"]["snapshot_sha256"], result["right"]["snapshot_sha256"])
        self.assertEqual(result["left"]["tree_sha256"], result["right"]["tree_sha256"])
        self.assertEqual(result["right"]["source_revision"], "rev-2")
        # Null source schemas match each other, but do not alias a named schema.
        unknown = bundle(source_schema_version=None)
        self.assertEqual(self.invoke(framed(unknown, unknown))[0], 0)

    def test_tampered_content_metadata_identity_and_claims_refused(self):
        left = bundle((("a", b"x", False),))
        cases = []
        for field, value in (("snapshot_sha256", "0" * 64), ("schema_version", True),
                             ("enumeration", "asserted_complete_tree")):
            right = deepcopy(left)
            right["snapshot"][field] = value
            cases.append(right)
        right = deepcopy(left)
        right["content"][0]["base64"] = "eQ=="
        cases.append(right)
        right = deepcopy(left)
        right["snapshot"]["files"][0]["executable"] = True
        cases.append(right)
        right = deepcopy(left)
        right["snapshot"]["provenance"]["source_id"] = "foreign"
        cases.append(right)
        right = deepcopy(left)
        right["snapshot"]["capture"]["captured_at_provenance"] = "authentic"
        cases.append(right)
        for right in cases:
            self.invalid(framed(left, right))
            self.invalid(framed(right, left))

    def test_framing_exact_eof_compactness_encoding_and_record_bound(self):
        empty = bundle()
        valid = framed(empty, empty)
        for data in (b"", raw(empty), raw(empty) + b"\n", valid[:-1], valid + b" ",
                     valid + b"\n", valid + raw(empty) + b"\n", b"\xff\n" + raw(empty) + b"\n",
                     valid.replace(b"\n", b"\r\n"), b" " + valid,
                     json.dumps(empty, indent=2).encode() + b"\n" + raw(empty) + b"\n"):
            self.invalid(data)
        with patch.object(compare, "MAX_RECORD_BYTES", len(raw(empty))):
            self.assertEqual(self.invoke(valid)[0], 0)
            self.invalid(b"x" + valid)
        with patch.object(compare, "MAX_RECORD_BYTES", len(raw(empty)) - 1):
            self.invalid(valid)
        self.assertEqual(self.invoke(valid, argv=("PRIVATE_ARGUMENT",)), (2, b"", compare.INVALID_INPUT))

    def test_empty_sets_case_sensitive_paths_maximum_union_and_output_bound(self):
        empty = bundle()
        self.assertEqual(json.loads(self.invoke(framed(empty, empty))[1])["observations"], [])
        left, right = bundle((("Case", b"x", False),)), bundle((("case", b"x", False),))
        result = compare.compare_documents(raw(left), raw(right))
        self.assertEqual(result["counts"], {"both_present": 0, "left_only": 1, "right_only": 1})
        def maximum(side):
            return bundle(tuple((side + str(index).zfill(2) + "x" * 77 + "/" + "y" * 80 + "/" + "z" * 78,
                                 b"PRIVATE_BODY", False) for index in range(64)))
        left, right = maximum("L"), maximum("R")
        status, output, errors = self.invoke(framed(left, right))
        self.assertEqual((status, errors), (0, b""))
        self.assertEqual(len(json.loads(output)["observations"]), 128)
        self.assertLessEqual(len(output), compare.MAX_OUTPUT_BYTES)
        self.assertNotIn(b"PRIVATE_BODY", output)
        with patch.object(compare, "MAX_OUTPUT_BYTES", len(output)):
            self.assertEqual(self.invoke(framed(left, right))[0], 0)
        with patch.object(compare, "MAX_OUTPUT_BYTES", len(output) - 1):
            self.invalid(framed(left, right))

    def test_actual_module_and_script_commands_valid_wrong_source_and_tamper(self):
        left = bundle((("binary", b"\x00\xffPRIVATE_BODY", True),))
        right = bundle((("binary", b"\x00\xffPRIVATE_BODY", False),), source_revision="new")
        for invocation in (COMMAND, [sys.executable, "-B", str(ROOT / "infra/source/compare_bundles.py")]):
            child = subprocess.run(invocation, input=framed(left, right), capture_output=True,
                                   cwd=ROOT, timeout=15)
            self.assertEqual((child.returncode, child.stderr), (0, b""))
            self.assertFalse(json.loads(child.stdout)["observations"][0]["executable_matches"])
            self.assertNotIn(b"PRIVATE_BODY", child.stdout)
        foreign = bundle(source_id="foreign")
        tampered = deepcopy(right)
        tampered["content"][0]["sha256"] = "0" * 64
        for right in (foreign, tampered):
            child = subprocess.run(COMMAND, input=framed(left, right), capture_output=True, cwd=ROOT, timeout=15)
            self.assertEqual((child.returncode, child.stdout, child.stderr), (2, b"", compare.INVALID_INPUT))

    def test_actual_closed_output_and_error_pipes(self):
        empty = bundle()
        for closed in ("stdout", "stderr"):
            child = subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=ROOT)
            try:
                getattr(child, closed).close()
                child.stdin.write(framed(empty, empty) if closed == "stdout" else b"{}\n{}\n")
                child.stdin.close()
                self.assertEqual(child.wait(timeout=15), 74)
                other = child.stderr if closed == "stdout" else child.stdout
                self.assertEqual(other.read(1024), compare.IO_FAILURE if closed == "stdout" else b"")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                for stream in (child.stdin, child.stdout, child.stderr):
                    if not stream.closed:
                        stream.close()

    def test_input_failure_and_compatible_verifier_snapshot_extraction(self):
        class BrokenInput:
            def readline(self, size):
                raise OSError("PRIVATE_IO_ERROR")
        output, errors = io.BytesIO(), io.BytesIO()
        self.assertEqual(compare.main((), stdin=BrokenInput(), stdout=output, stderr=errors), 74)
        self.assertEqual((output.getvalue(), errors.getvalue()), (b"", compare.IO_FAILURE))
        wire = bundle((("a", b"x", True),))
        snapshot = verify.verify_snapshot(raw(wire))
        self.assertEqual(snapshot.metadata(), wire["snapshot"])
        self.assertEqual(snapshot.content_for("a"), b"x")
        receipt = verify.verify_document(raw(wire))
        self.assertEqual(receipt, {
            "schema_version": 1, "kind": "source_capture_bundle_verification", "profile": PROFILE,
            "integrity": "verified_bundle_contents", "snapshot_id": str(snapshot.id),
            "tree_sha256": snapshot.tree_sha256, "snapshot_sha256": snapshot.snapshot_sha256,
            "file_count": 1, "blob_count": 1, "total_member_bytes": 1, "distinct_content_bytes": 1})


if __name__ == "__main__":
    unittest.main()
