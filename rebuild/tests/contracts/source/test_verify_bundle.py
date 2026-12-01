"""Synthetic shipped-wire round trips and receiving-command tamper checks."""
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

from infra.source import capture, capture_bundle, verify_bundle as verify
from packages.contracts.evidence.models import Provenance
from packages.contracts.source.snapshot import SourceFileInput, SourceTreeRequest, build_source_snapshot


ROOT = Path(__file__).resolve().parents[3]
COMMAND = [sys.executable, "-B", "-m", "infra.source.verify_bundle"]


def encoded(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def shipped_wire(empty=False):
    provenance = Provenance(source_system="synthetic", source_entity="source_tree",
                            source_id="receiving-fixture", source_revision="v1", migration_version="v1")
    payloads = () if empty else (("one.py", b"f"), ("copy.py", b"f"),
                                 ("binary.dat", b"\x00\xffprivate-canary\r\n"), ("empty", b""))
    entries = tuple(SourceFileInput(path, content, hashlib.sha256(content).hexdigest(), len(content))
                    for path, content in payloads)
    snapshot = build_source_snapshot(SourceTreeRequest(provenance, entries))
    result = capture.LocalSourceCapture(capture.PROFILE, snapshot, ())
    request = {"schema_version": 1, "root": "/unused-synthetic", "paths": [path for path, _ in payloads],
               "provenance": provenance.model_dump(), "captured_at_original": None}
    with patch.object(capture_bundle, "capture_source", return_value=result):
        wire = capture_bundle.document(encoded(request))
    return wire, snapshot


def invoke(raw, *, argv=(), stdin=None, stdout=None):
    output = io.BytesIO() if stdout is None else stdout
    errors = io.BytesIO()
    status = verify.main(argv, stdin=io.BytesIO(raw) if stdin is None else stdin,
                         stdout=output, stderr=errors)
    return status, output.getvalue(), errors.getvalue()


class VerifyBundleTests(unittest.TestCase):
    def assert_invalid(self, wire):
        self.assertEqual(invoke(encoded(wire)), (2, b"", verify.INVALID_INPUT))

    def test_shipped_wire_round_trip_recomputes_identity_without_path_io(self):
        wire, snapshot = shipped_wire()
        with patch("builtins.open", side_effect=AssertionError("unexpected file I/O")), \
             patch("os.open", side_effect=AssertionError("unexpected path open")), \
             patch("socket.socket", side_effect=AssertionError("unexpected network")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected process")):
            status, output, errors = invoke(encoded(wire))
        self.assertEqual((status, errors), (0, b""))
        result = json.loads(output)
        self.assertEqual(result["integrity"], "verified_bundle_contents")
        self.assertEqual(result["snapshot_id"], str(snapshot.id))
        self.assertEqual(result["tree_sha256"], snapshot.tree_sha256)
        self.assertEqual(result["snapshot_sha256"], snapshot.snapshot_sha256)
        self.assertEqual((result["file_count"], result["blob_count"]), (4, 3))
        self.assertEqual(result["total_member_bytes"], snapshot.total_member_bytes)
        self.assertEqual(result["distinct_content_bytes"], snapshot.distinct_content_bytes)
        for omitted in (b"one.py", b"private-canary", b"provenance", b"base64", b"/unused-synthetic"):
            self.assertNotIn(omitted, output)

    def test_actual_command_accepts_shipped_populated_and_empty_wire(self):
        for empty in (False, True):
            wire, snapshot = shipped_wire(empty)
            child = subprocess.run(COMMAND, input=encoded(wire), capture_output=True,
                                   cwd=ROOT, timeout=10)
            self.assertEqual((child.returncode, child.stderr), (0, b""))
            result = json.loads(child.stdout)
            self.assertEqual(result["snapshot_id"], str(snapshot.id))
            self.assertEqual(result["file_count"], snapshot.file_count)

    def test_actual_command_rejects_tamper_and_raw_arguments_safely(self):
        wire, _ = shipped_wire()
        wire["snapshot"]["snapshot_sha256"] = "0" * 64
        for arguments, raw in (([], encoded(wire)), (["private-canary"], b"")):
            child = subprocess.run(COMMAND + arguments, input=raw, capture_output=True,
                                   cwd=ROOT, timeout=10)
            self.assertEqual((child.returncode, child.stdout, child.stderr),
                             (2, b"", verify.INVALID_INPUT))

    def test_content_bytes_hash_length_and_canonical_base64(self):
        original, _ = shipped_wire()
        index = next(index for index, blob in enumerate(original["content"]) if blob["base64"] == "Zg==")
        for changes in ({"base64": "Zw=="}, {"base64": "Zh=="}, {"base64": "Zg==\n"},
                        {"base64": "Zg==="}, {"base64": "-g=="}, {"base64": "é==="},
                        {"bytes": True}, {"bytes": 2}, {"bytes": 1024 * 1024 + 1},
                        {"sha256": "0" * 64}):
            wire = deepcopy(original)
            wire["content"][index].update(changes)
            with self.subTest(fields=tuple(changes)):
                self.assert_invalid(wire)

    def test_complete_unique_member_and_blob_sets_and_order(self):
        original, _ = shipped_wire()
        wires = []
        for field in ("content",):
            missing = deepcopy(original)
            missing[field].pop()
            wires.append(missing)
            duplicate = deepcopy(original)
            duplicate[field].append(duplicate[field][0])
            wires.append(duplicate)
            reverse = deepcopy(original)
            reverse[field].reverse()
            wires.append(reverse)
        for field in ("files", "blobs"):
            missing = deepcopy(original)
            missing["snapshot"][field].pop()
            wires.append(missing)
            duplicate = deepcopy(original)
            duplicate["snapshot"][field].append(duplicate["snapshot"][field][0])
            wires.append(duplicate)
            reverse = deepcopy(original)
            reverse["snapshot"][field].reverse()
            wires.append(reverse)
        extra = deepcopy(original)
        payload = b"unused"
        extra["content"].append({"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload),
                                 "base64": base64.b64encode(payload).decode("ascii")})
        wires.append(extra)
        for wire in wires:
            self.assert_invalid(wire)

    def test_every_identity_capture_and_reference_is_recomputed(self):
        original, _ = shipped_wire()
        changes = (
            (("schema_version",), True), (("profile",), "other-profile"), (("kind",), "other-kind"),
            (("snapshot", "schema_version"), True), (("snapshot", "enumeration"), "asserted_complete_tree"),
            (("snapshot", "integrity"), "unverified"), (("snapshot", "id"), "0" * 36),
            (("snapshot", "tree_sha256"), "0" * 64), (("snapshot", "snapshot_sha256"), "0" * 64),
            (("snapshot", "file_count"), True), (("snapshot", "total_member_bytes"), 0),
            (("snapshot", "distinct_content_bytes"), 0),
            (("snapshot", "provenance", "source_revision"), "v2"),
            (("snapshot", "provenance", "source_revision"), "\ud800"),
            (("snapshot", "capture", "captured_at"), "2026-12-01T00:00:00.000000Z"),
            (("snapshot", "files", 0, "path"), "../private-canary"),
            (("snapshot", "files", 0, "executable"), 0),
            (("snapshot", "files", 0, "kind"), "symlink"),
            (("snapshot", "files", 0, "id"), "0" * 36),
            (("snapshot", "blobs", 0, "path"), "other/path"),
            (("snapshot", "blobs", 0, "bytes"), True),
        )
        for path, value in changes:
            wire = deepcopy(original)
            parent = wire
            for key in path[:-1]:
                parent = parent[key]
            parent[path[-1]] = value
            with self.subTest(path=path):
                self.assert_invalid(wire)

    def test_closed_shapes_strict_json_and_bounds(self):
        original, _ = shipped_wire()
        for path in ((), ("snapshot",), ("snapshot", "capture"), ("snapshot", "provenance"),
                     ("snapshot", "files", 0), ("snapshot", "blobs", 0), ("content", 0)):
            wire = deepcopy(original)
            parent = wire
            for key in path:
                parent = parent[key]
            parent["unexpected"] = "private-canary"
            self.assert_invalid(wire)
        malformed = (b"\xff", b"{}trailing", b'{"schema_version":1,"schema_version":1}',
                     b'{"x":NaN}', b'{"x":1.0}', b'{"x":123456789}', b"[" * 9 + b"]" * 9)
        for raw in malformed:
            self.assertEqual(invoke(raw), (2, b"", verify.INVALID_INPUT))
        with patch.object(verify, "MAX_INPUT_BYTES", 64):
            stream = io.BytesIO(b" " * 100)
            self.assertEqual(invoke(b"", stdin=stream), (2, b"", verify.INVALID_INPUT))
            self.assertEqual(stream.tell(), 65)
        wire = deepcopy(original)
        wire["snapshot"]["files"] *= 17
        self.assert_invalid(wire)
        with patch.object(verify, "MAX_TOTAL_BYTES", 1):
            self.assert_invalid(original)
        with patch.object(verify, "MAX_RESULT_BYTES", 1):
            self.assert_invalid(original)

    def test_stream_errors_return_fixed_io_status(self):
        class BrokenInput(io.BytesIO):
            def read(self, size):
                raise OSError("private-canary")

        class BrokenOutput(io.BytesIO):
            def write(self, value):
                raise BrokenPipeError("private-canary")

        wire, _ = shipped_wire()
        self.assertEqual(invoke(b"", stdin=BrokenInput()), (74, b"", verify.IO_FAILURE))
        self.assertEqual(invoke(encoded(wire), stdout=BrokenOutput()), (74, b"", verify.IO_FAILURE))

    def test_actual_closed_stdout_and_stderr_preserve_io_status(self):
        wire, _ = shipped_wire()
        for closed, raw in (("stdout", encoded(wire)), ("stderr", b"{}")):
            child = subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=ROOT)
            try:
                getattr(child, closed).close()
                child.stdin.write(raw)
                child.stdin.close()
                child.wait(timeout=10)
                self.assertEqual(child.returncode, 74)
                if closed == "stdout":
                    self.assertEqual(child.stderr.read(1024), verify.IO_FAILURE)
                else:
                    self.assertEqual(child.stdout.read(1024), b"")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                for stream in (child.stdin, child.stdout, child.stderr):
                    if not stream.closed:
                        stream.close()


if __name__ == "__main__":
    unittest.main()
