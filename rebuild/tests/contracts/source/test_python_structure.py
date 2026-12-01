"""Inert supplied Python syntax and exact original-byte location fixtures."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import sys
import traceback
import unittest
from unittest.mock import patch

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import python_structure as structure, snapshot as source


def supplied(data=b"def function():\n    pass\n"):
    member = source.SourceFileInput("selected.py", data, hashlib.sha256(data).hexdigest(), len(data), executable=True)
    # The other member is not Python and must never be parsed or imported.
    other = b"\x00\xff"
    request = source.SourceTreeRequest(Provenance(source_system="synthetic", source_entity="source_tree",
        source_id="fixture", migration_version="v1"), (member, source.SourceFileInput(
            "other.bin", other, hashlib.sha256(other).hexdigest(), len(other))))
    snapshot = source.build_source_snapshot(request)
    return request, dict(expected_snapshot_sha256=snapshot.snapshot_sha256, path=member.path,
                         member_sha256=member.expected_sha256, member_bytes=member.expected_bytes)


def locate(data):
    request, context = supplied(data)
    return structure.locate_python_structure(request, **context)


class PythonStructureTests(unittest.TestCase):
    def refuses(self, code, data):
        with self.assertRaises(structure.PythonStructureError) as caught:
            locate(data)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), structure.MESSAGES[code])
        self.assertNotIn("PRIVATE_SYNTHETIC", "".join(traceback.format_exception(caught.exception)))
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_multibyte_columns_and_imports_are_exact_original_byte_intervals(self):
        data = 'é = 1; import package as alias, other\nfrom ..module import member\n'.encode()
        result = locate(data)
        self.assertEqual([(item.kind, item.label) for item in result.locations],
                         [("import", "other"), ("import", "package"), ("import_from", "..module")])
        first_start, first_end = data.index(b"import package"), data.index(b"\n")
        for item in result.locations[:2]:
            self.assertEqual((item.start, item.end), (first_start, first_end))
            self.assertEqual(data[item.start:item.end], b"import package as alias, other")
        final = result.locations[2]
        self.assertEqual(data[final.start:final.end], b"from ..module import member")
        self.assertEqual(final.start, data.index(b"from"))

    def test_crlf_nested_async_class_decorators_and_multiline_spans(self):
        data = ('# leading\r\n@decorator()\r\nclass Café:\r\n'
                '    @decorator()\r\n    async def méthode(self):\r\n'
                '        def inner():\r\n            pass\r\n        return inner\r\n').encode()
        result = locate(data)
        self.assertEqual([(item.kind, item.label) for item in result.locations],
                         [("class", "Café"), ("async_function", "méthode"), ("function", "inner")])
        outer, method, inner = result.locations
        self.assertEqual(outer.start, data.index(b"class"))
        self.assertEqual(method.start, data.index(b"async def"))
        self.assertEqual(inner.start, data.index(b"def inner"))
        self.assertEqual(data[inner.start:inner.end], b"def inner():\r\n            pass")
        self.assertEqual(data[method.start:method.end], data[data.index(b"async def"):data.rindex(b"\r\n")])
        self.assertEqual(outer.end, method.end)
        self.assertNotIn(b"@decorator", data[inner.start:inner.end])
        self.assertEqual(result, locate(data))

    def test_passive_only_no_module_import_execution_or_acquisition(self):
        data = b'@undefined_decorator()\ndef inert():\n    return undefined_call()\nimport nonexistent_module\n'
        request, context = supplied(data)
        with patch("builtins.open", side_effect=AssertionError("No acquisition")), \
             patch("os.open", side_effect=AssertionError("No acquisition")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("builtins.exec", side_effect=AssertionError("No execution")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")), \
             patch("importlib.import_module", side_effect=AssertionError("No runtime import")):
            result = structure.locate_python_structure(request, **context)
        self.assertEqual([item.kind for item in result.locations], ["function", "import"])
        self.assertEqual(result.parser_version, ".".join(map(str, sys.version_info[:3])))
        self.assertEqual(result.metadata()["module_resolution"], "not_performed")

    def test_context_and_snapshot_admission_precede_parsing(self):
        request, context = supplied()
        for changes in ({"expected_snapshot_sha256": "0" * 64}, {"path": "missing.py"},
                        {"path": "SELECTED.py"}, {"member_sha256": "0" * 64},
                        {"member_bytes": context["member_bytes"] + 1}, {"member_bytes": True}):
            with patch.object(structure.ast, "parse") as parse:
                with self.assertRaises(structure.PythonStructureError) as caught:
                    structure.locate_python_structure(request, **dict(context, **changes))
                self.assertEqual(caught.exception.code, "invalid_context")
                parse.assert_not_called()
        for bad in (None, replace(request, schema_version=True), replace(request, files=(replace(
                request.files[0], expected_sha256="0" * 64),))):
            with self.assertRaises(structure.PythonStructureError) as caught:
                structure.locate_python_structure(bad, **context)
            self.assertEqual(caught.exception.code, "invalid_snapshot")
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)

    def test_encoding_syntax_grammar_and_newline_refusals_are_fixed(self):
        for data in (b"\xff", b"pass\ntext = '\xff'\n", b"\xef\xbb\xbfpass\n",
                     b"# coding: latin-1\npass\n", b"pass\rpass\r"):
            self.refuses("unsupported_encoding", data)
        for data in (b"def PRIVATE_SYNTHETIC(:\n", b"x = \x00", b"type Alias = int\n"):
            self.refuses("invalid_syntax", data)
        utf8_cookie = b"# coding: utf-8\nimport module\n"
        self.assertEqual(locate(utf8_cookie).locations[0].label, "module")
        self.assertEqual(locate(b"").locations, ())
        self.assertEqual(locate(b"# comment only\n").locations, ())
        # AST parsing is not semantic compilation: top-level return is an AST.
        self.assertEqual(locate(b"return 1\n").locations, ())

    def test_size_node_depth_location_label_and_metadata_caps(self):
        self.assertEqual(locate(b"#" + b"x" * (structure.MAX_MEMBER_BYTES - 1)).locations, ())
        self.refuses("structure_limit", b"#" + b"x" * structure.MAX_MEMBER_BYTES)
        self.refuses("structure_limit", b"x = 1\n" * 1100)
        self.refuses("structure_limit", ("x = " + "+".join(["a"] * 100) + "\n").encode())
        self.refuses("structure_limit", b"import a\n" * (structure.MAX_LOCATIONS + 1))
        self.refuses("structure_limit", ("def " + "x" * (structure.MAX_LABEL_CHARS + 1) + "():\n pass\n").encode())
        valid = b"import a\n" * structure.MAX_LOCATIONS
        self.assertEqual(len(locate(valid).locations), structure.MAX_LOCATIONS)
        size = len(json.dumps(locate(valid).metadata(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
        with patch.object(structure, "MAX_METADATA_BYTES", size):
            self.assertEqual(len(locate(valid).locations), structure.MAX_LOCATIONS)
        with patch.object(structure, "MAX_METADATA_BYTES", size - 1):
            self.refuses("structure_limit", valid)

    def test_immutable_metadata_only_output_and_normalized_ast_identifier_labels(self):
        data = 'def K():\n    return "PRIVATE_SYNTHETIC_BODY"\n'.encode()
        result = locate(data)
        self.assertEqual(result.locations[0].label, "K")
        self.assertEqual(data[result.locations[0].start:result.locations[0].end], data.rstrip(b"\n"))
        metadata = result.metadata()
        self.assertNotIn("PRIVATE_SYNTHETIC_BODY", json.dumps(metadata))
        self.assertEqual(metadata["positions"], "original_utf8_half_open_bytes")
        self.assertEqual(metadata["grammar"], "python-3.11")
        with self.assertRaises(FrozenInstanceError):
            result.member_bytes = 0
        with self.assertRaises(FrozenInstanceError):
            result.locations[0].start = 0
        metadata["locations"][0]["start"] = 999
        self.assertEqual(result.metadata()["locations"][0]["start"], 0)

    def test_runtime_scope_and_parser_resource_errors_refuse_without_source_diagnostics(self):
        request, context = supplied()
        with patch.object(structure.sys, "version_info", (3, 12, 0)):
            with self.assertRaises(structure.PythonStructureError) as caught:
                structure.locate_python_structure(request, **context)
            self.assertEqual(caught.exception.code, "unsupported_runtime")
        for error in (MemoryError("PRIVATE_SYNTHETIC"), RecursionError("PRIVATE_SYNTHETIC")):
            with patch.object(structure.ast, "parse", side_effect=error):
                self.refuses("structure_limit", b"pass\n")
            with patch.object(structure.tokenize, "detect_encoding", side_effect=error):
                self.refuses("structure_limit", b"pass\n")
        builder_error = SyntaxError("PRIVATE_SYNTHETIC", ("private.py", 1, 1, "PRIVATE_SYNTHETIC_SOURCE"))
        with patch.object(source, "build_source_snapshot", side_effect=builder_error):
            with self.assertRaises(structure.PythonStructureError) as caught:
                structure.locate_python_structure(request, **context)
        self.assertEqual(caught.exception.code, "invalid_snapshot")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)


if __name__ == "__main__":
    unittest.main()
