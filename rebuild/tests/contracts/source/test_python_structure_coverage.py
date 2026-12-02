"""Inert supplied syntax, exact span registration and finite composition bounds."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import coverage, python_structure as structure, snapshot as source
from packages.contracts.source import python_structure_coverage as bridge


def fixture(data=b"def PRIVATE_DECLARATION():\n    return 'PRIVATE_BODY'\n", count=2):
    entries = [("selected.py", data)] + [("other" + str(i), b"\x00\xff") for i in range(count - 1)]
    request = source.SourceTreeRequest(Provenance(source_system="synthetic", source_entity="source_tree",
        source_id="fixture", source_revision="captured", migration_version="v1"), tuple(source.SourceFileInput(
        path, body, hashlib.sha256(body).hexdigest(), len(body)) for path, body in entries))
    snapshot = source.build_source_snapshot(request)
    return request, dict(expected_snapshot_sha256=snapshot.snapshot_sha256, path="selected.py",
                         member_sha256=hashlib.sha256(data).hexdigest(), member_bytes=len(data))


def build(data, count=2):
    request, context = fixture(data, count)
    return bridge.build_python_structure_coverage(request, **context)


class PythonStructureCoverageTests(unittest.TestCase):
    def fixed_failure(self, error_type, code, function):
        with self.assertRaises(error_type) as caught:
            function()
        self.assertEqual(caught.exception.code, code)
        messages = structure.MESSAGES if error_type is structure.PythonStructureError else coverage.MESSAGES
        self.assertEqual(str(caught.exception), messages[code])
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE_BODY", "".join(traceback.format_exception(caught.exception)))

    def test_selected_member_exact_multibyte_crlf_nested_spans_and_other_unreported(self):
        data = ('é=1; import module\r\nclass PRIVATE_DECLARATION:\r\n'
                '    async def method(self):\r\n        return "PRIVATE_BODY"\r\n').encode()
        request, context = fixture(data)
        navigation = structure.locate_python_structure(request, **context)
        result = bridge.build_python_structure_coverage(request, **context)
        selected = next(row for row in result.ledger.rows if row.path == "selected.py")
        self.assertEqual([(ref.start, ref.end) for ref in selected.references],
                         sorted({(item.start, item.end) for item in navigation.locations}))
        self.assertEqual(data[selected.references[0].start:selected.references[0].end], b"import module")
        self.assertEqual(selected.snapshot_sha256, context["expected_snapshot_sha256"])
        self.assertEqual(selected.member_sha256, context["member_sha256"])
        self.assertEqual(selected.member_bytes, len(data))
        self.assertEqual(result.outcome, "registered_spans")
        other = next(row for row in result.ledger.rows if row.path != "selected.py")
        self.assertEqual((other.status, other.reason, other.references), ("unreported", "no_observation", ()))
        self.assertEqual(result.ledger.metadata()["counts"]["processed"], 1)
        self.assertEqual(result.ledger.metadata()["analysis_completeness"], "unverified")

    def test_no_spans_empty_comment_and_plain_expression_are_processed_without_references(self):
        for data in (b"", b"# comment\n", b"x = 1\n"):
            result = build(data)
            row = next(row for row in result.ledger.rows if row.path == "selected.py")
            self.assertEqual((result.outcome, result.declaration_count, result.distinct_span_count), ("no_spans", 0, 0))
            self.assertEqual((row.status, row.reason, row.references), ("processed", "declared_processed", ()))
            self.assertEqual(result.metadata()["parser_completeness"], "unverified")

    def test_span_overflow_skips_whole_registration_without_truncation(self):
        result = build(b"import module\n" * 9)
        row = next(row for row in result.ledger.rows if row.path == "selected.py")
        self.assertEqual((result.outcome, result.distinct_span_count, result.declaration_count), ("span_overflow", 9, 9))
        self.assertEqual((row.status, row.reason, row.references), ("skipped", "method_limit", ()))
        boundary = build(b"import module\n" * coverage.MAX_REFERENCES_PER_ROW)
        row = next(row for row in boundary.ledger.rows if row.path == "selected.py")
        self.assertEqual(len(row.references), coverage.MAX_REFERENCES_PER_ROW)
        with patch.object(coverage, "MAX_REFERENCES", 2):
            self.assertEqual(build(b"import module\n" * 3).outcome, "span_overflow")

    def test_multiple_import_labels_share_one_exact_registered_interval(self):
        data = b"import a,b,c,d,e,f,g,h,i,j\n"
        result = build(data)
        row = next(row for row in result.ledger.rows if row.path == "selected.py")
        self.assertEqual((result.declaration_count, result.distinct_span_count), (10, 1))
        self.assertEqual(result.outcome, "registered_spans")
        self.assertEqual([(ref.start, ref.end) for ref in row.references], [(0, len(data) - 1)])

    def test_snapshot_member_errors_and_parser_limits_keep_fixed_contract_codes(self):
        request, context = fixture()
        for changes in ({"expected_snapshot_sha256": "0" * 64}, {"member_sha256": "0" * 64},
                        {"path": "other0"}, {"member_bytes": True}):
            self.fixed_failure(structure.PythonStructureError, "invalid_context",
                lambda changes=changes: bridge.build_python_structure_coverage(request, **dict(context, **changes)))
        self.fixed_failure(structure.PythonStructureError, "invalid_snapshot",
            lambda: bridge.build_python_structure_coverage(None, **context))
        self.fixed_failure(structure.PythonStructureError, "invalid_syntax", lambda: build(b"def PRIVATE_BODY(:\n"))
        self.fixed_failure(structure.PythonStructureError, "unsupported_encoding", lambda: build(b"\xff"))
        self.fixed_failure(structure.PythonStructureError, "structure_limit", lambda: build(b"#" * (structure.MAX_MEMBER_BYTES + 1)))
        self.fixed_failure(structure.PythonStructureError, "structure_limit", lambda: build(b"import m\n" * 257))

    def test_content_free_immutable_deterministic_public_ledger_and_bound(self):
        request, context = fixture(count=64)
        result = bridge.build_python_structure_coverage(request, **context)
        reordered = bridge.build_python_structure_coverage(replace(request, files=request.files[::-1]), **context)
        self.assertEqual(result, reordered)
        self.assertEqual(len(result.ledger.rows), 64)
        metadata = result.metadata()
        encoded = json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        for secret in (b"PRIVATE_BODY", b"PRIVATE_DECLARATION", b"base64"):
            self.assertNotIn(secret, encoded)
        self.assertLessEqual(len(encoded), bridge.MAX_METADATA_BYTES)
        with self.assertRaises(FrozenInstanceError):
            result.outcome = "other"
        metadata["ledger"]["rows"].clear()
        self.assertEqual(len(result.metadata()["ledger"]["rows"]), 64)
        with patch.object(bridge, "MAX_METADATA_BYTES", len(encoded)):
            self.assertEqual(bridge.build_python_structure_coverage(request, **context), result)
        with patch.object(bridge, "MAX_METADATA_BYTES", len(encoded) - 1):
            self.fixed_failure(coverage.SourceCoverageError, "metadata_limit",
                lambda: bridge.build_python_structure_coverage(request, **context))

    def test_no_acquisition_execution_or_import_and_private_replay_provenance(self):
        request, context = fixture(b"@undefined()\ndef inert():\n    return 'PRIVATE_BODY'\nimport missing_module\n")
        actual_locate = structure.locate_python_structure
        def locate_after_caller_change(replay, **identity):
            request.provenance.source_revision = "changed-after-admission"
            self.assertEqual(replay.provenance.source_revision, "captured")
            return actual_locate(replay, **identity)
        with patch("builtins.open", side_effect=AssertionError("No acquisition")), \
             patch("os.open", side_effect=AssertionError("No acquisition")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")), \
             patch("builtins.exec", side_effect=AssertionError("No execution")), \
             patch.object(structure, "locate_python_structure", side_effect=locate_after_caller_change):
            result = bridge.build_python_structure_coverage(request, **context)
        self.assertEqual(result.ledger.snapshot_sha256, context["expected_snapshot_sha256"])
        self.assertEqual(result.outcome, "registered_spans")

    def test_source_bearing_dependency_errors_are_replaced_without_chain_or_reflection(self):
        request, context = fixture()
        syntax = SyntaxError("PRIVATE_BODY", ("private", 1, 1, "PRIVATE_BODY"))
        with patch.object(structure, "locate_python_structure", side_effect=syntax):
            self.fixed_failure(structure.PythonStructureError, "structure_limit",
                lambda: bridge.build_python_structure_coverage(request, **context))
        forged = coverage.SourceCoverageError("invalid_rows")
        forged.args = ("PRIVATE_BODY",)
        with patch.object(coverage, "build_coverage", side_effect=forged):
            self.fixed_failure(coverage.SourceCoverageError, "invalid_rows",
                lambda: bridge.build_python_structure_coverage(request, **context))
        forged.code = "PRIVATE_BODY"
        with patch.object(coverage, "build_coverage", side_effect=forged):
            self.fixed_failure(coverage.SourceCoverageError, "invalid_rows",
                lambda: bridge.build_python_structure_coverage(request, **context))

    def test_exception_metadata_dict_subclass_and_colliding_keys_use_hook_free_fallback(self):
        request, context = fixture()
        calls = []
        class HookDict(dict):
            def get(self, key, default=None):
                calls.append("get")
                raise RuntimeError("PRIVATE_BODY")

            def __len__(self):
                calls.append("len")
                raise RuntimeError("PRIVATE_BODY")

            def __iter__(self):
                calls.append("iter")
                raise RuntimeError("PRIVATE_BODY")

        class CollidingKey:
            def __hash__(self):
                calls.append("hash")
                return hash("code")

            def __eq__(self, other):
                calls.append("eq")
                raise RuntimeError("PRIVATE_BODY")

        class HookString(str):
            def __hash__(self):
                calls.append("str_hash")
                return hash("code")

            def __eq__(self, other):
                calls.append("str_eq")
                raise RuntimeError("PRIVATE_BODY")

        malformed = (HookDict(code="invalid_reference"), {CollidingKey(): "invalid_reference"},
                     {HookString("code"): "invalid_reference"},
                     {"code": "invalid_reference", **{str(index): None for index in range(17)}},
                     {"code": "invalid_reference", "x" * 101: None})
        calls.clear()  # Dictionary construction hashes keys; refusal must not.
        for index, metadata in enumerate(malformed):
            failure = coverage.SourceCoverageError("invalid_reference")
            failure.__dict__ = metadata
            with self.subTest(index=index), patch.object(coverage, "build_coverage", side_effect=failure):
                self.fixed_failure(coverage.SourceCoverageError, "invalid_rows",
                    lambda: bridge.build_python_structure_coverage(request, **context))
            self.assertEqual(calls, [])
        normal = coverage.SourceCoverageError("invalid_reference")
        with patch.object(coverage, "build_coverage", side_effect=normal):
            self.fixed_failure(coverage.SourceCoverageError, "invalid_reference",
                lambda: bridge.build_python_structure_coverage(request, **context))


if __name__ == "__main__":
    unittest.main()
