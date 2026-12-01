"""Bounded source bundle command, with real POSIX cases gated explicitly."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from infra.source import capture, capture_bundle as bundle
from packages.contracts.evidence.models import Provenance
from packages.contracts.source.snapshot import SourceFileInput, SourceTreeRequest, build_source_snapshot


ROOT = Path(__file__).resolve().parents[3]
COMMAND = [sys.executable, "-B", "-m", "infra.source.capture_bundle"]
PAYLOAD = b"\x00\xff\xef\xbb\xbfline\r\n"


def provenance():
    return Provenance(source_system="synthetic", source_entity="source_tree",
                      source_id="bundle-fixture", source_revision="v1", migration_version="v1")


def request(root="/synthetic", paths=None):
    return {"schema_version": 1, "root": root,
            "paths": ["b.py", "a.py"] if paths is None else paths,
            "provenance": provenance().model_dump(), "captured_at_original": None}


def encoded(value):
    return json.dumps(value, ensure_ascii=True).encode("utf-8")


def captured():
    entries = tuple(SourceFileInput(path, PAYLOAD, hashlib.sha256(PAYLOAD).hexdigest(), len(PAYLOAD))
                    for path in ("a.py", "b.py"))
    snapshot = build_source_snapshot(SourceTreeRequest(provenance(), entries))
    return capture.LocalSourceCapture(capture.PROFILE, snapshot,
                                      (capture.FileObservation("a.py", 7, 8, 9, len(PAYLOAD), 10, 11),))


def invoke(raw, *, argv=(), stdout=None, stdin=None):
    output = io.BytesIO() if stdout is None else stdout
    errors = io.BytesIO()
    status = bundle.main(argv, stdin=io.BytesIO(raw) if stdin is None else stdin,
                         stdout=output, stderr=errors)
    return status, output.getvalue(), errors.getvalue()


class BundleContractTests(unittest.TestCase):
    def test_bundle_preserves_bytes_identity_and_drops_acquisition_metadata(self):
        result = captured()
        with patch.object(bundle, "capture_source", return_value=result) as acquisition:
            status, output, errors = invoke(encoded(request()))
        self.assertEqual((status, errors), (0, b""))
        acquisition.assert_called_once_with("/synthetic", ("a.py", "b.py"), provenance(),
                                            captured_at_original=None)
        value = json.loads(output)
        self.assertEqual(value["schema_version"], 1)
        self.assertEqual(value["snapshot"], result.snapshot.metadata())
        self.assertEqual(len(value["content"]), 1)
        self.assertEqual(base64.b64decode(value["content"][0]["base64"], validate=True), PAYLOAD)
        self.assertEqual(value["content"][0]["sha256"], hashlib.sha256(PAYLOAD).hexdigest())
        self.assertEqual(set(value), {"schema_version", "kind", "profile", "snapshot", "content"})
        self.assertNotIn(b"/synthetic", output)
        self.assertNotIn(b"observations", output)
        self.assertNotIn(b"inode", output)
        self.assertTrue(output.endswith(b"\n"))

    def test_closed_shapes_and_member_rules_reject_before_acquisition(self):
        cases = []
        for field, value in (("schema_version", True), ("schema_version", 2), ("root", "relative"),
                             ("root", "/a/../b"), ("root", "/" + "a" * 4096),
                             ("paths", ["../secret.py"]), ("paths", ["A.py", "a.py"]),
                             ("paths", ["a", "a/b"]), ("paths", ["d/" * 16 + "a"]),
                             ("paths", [str(i) for i in range(65)]), ("captured_at_original", 1)):
            value_request = request()
            value_request[field] = value
            cases.append(encoded(value_request))
        extra = request()
        extra["unexpected"] = "untrusted-value"
        cases.append(encoded(extra))
        missing = request()
        del missing["captured_at_original"]
        cases.append(encoded(missing))
        extra_provenance = request()
        extra_provenance["provenance"]["token"] = "untrusted-value"
        cases.append(encoded(extra_provenance))
        for field, value in (("source_id", 1), ("source_revision", "\ud800"),
                             ("source_system", None), ("source_id", "api_key=untrusted-value")):
            bad_provenance = request()
            bad_provenance["provenance"][field] = value
            cases.append(encoded(bad_provenance))
        with patch.object(bundle, "capture_source", side_effect=AssertionError("unexpected acquisition")):
            for raw in cases:
                with self.subTest(raw_size=len(raw)):
                    self.assertEqual(invoke(raw), (2, b"", bundle.INVALID_REQUEST))

    def test_strict_json_encoding_depth_and_input_byte_limit(self):
        cases = (b"", b"\xff", b"{}trailing", b'{"schema_version":1,"schema_version":1}',
                 b'{"x":NaN}', b'{"x":1.0}', b'{"x":123456789}', b"[" * 9 + b"]" * 9)
        with patch.object(bundle, "capture_source", side_effect=AssertionError("unexpected acquisition")):
            for raw in cases:
                self.assertEqual(invoke(raw), (2, b"", bundle.INVALID_REQUEST))
            stream = io.BytesIO(b" " * (bundle.MAX_INPUT_BYTES + 100))
            self.assertEqual(invoke(b"", stdin=stream), (2, b"", bundle.INVALID_REQUEST))
            self.assertEqual(stream.tell(), bundle.MAX_INPUT_BYTES + 1)

    def test_capture_errors_have_fixed_diagnostics(self):
        for code, message in (("unsupported_profile", bundle.UNSUPPORTED_PROFILE),
                              ("source_changed", bundle.CAPTURE_REFUSED),
                              ("cleanup_unconfirmed", bundle.CAPTURE_REFUSED)):
            with patch.object(bundle, "capture_source", side_effect=capture.SourceCaptureError(code)):
                self.assertEqual(invoke(encoded(request())), (69, b"", message))

    def test_output_bound_and_partial_writes(self):
        class PartialOutput(io.BytesIO):
            def write(self, value):
                return super().write(value[:3])

        with patch.object(bundle, "capture_source", return_value=captured()):
            status, output, errors = invoke(encoded(request()), stdout=PartialOutput())
            self.assertEqual((status, errors), (0, b""))
            self.assertEqual(json.loads(output)["snapshot"]["file_count"], 2)
            with patch.object(bundle, "MAX_OUTPUT_BYTES", 1):
                self.assertEqual(invoke(encoded(request())), (2, b"", bundle.INVALID_REQUEST))

    def test_stream_errors_and_arguments_are_sanitized(self):
        class BrokenStream(io.BytesIO):
            def read(self, count):
                raise OSError("untrusted-value")

        class BrokenOutput(io.BytesIO):
            def write(self, value):
                raise BrokenPipeError("untrusted-value")

        self.assertEqual(invoke(b"", stdin=BrokenStream()), (74, b"", bundle.IO_FAILURE))
        self.assertEqual(invoke(b"", argv=("untrusted-value",)), (2, b"", bundle.INVALID_REQUEST))
        with patch.object(bundle, "capture_source", return_value=captured()):
            self.assertEqual(invoke(encoded(request()), stdout=BrokenOutput()), (74, b"", bundle.IO_FAILURE))

    def test_actual_command_rejects_malformed_input_and_arguments(self):
        for arguments, raw in (([], b"{}"), (["untrusted-value"], b"")):
            child = subprocess.run(COMMAND + arguments, input=raw, capture_output=True,
                                   cwd=ROOT, timeout=10)
            self.assertEqual((child.returncode, child.stdout, child.stderr),
                             (2, b"", bundle.INVALID_REQUEST))

    def test_actual_command_closed_stderr_preserves_io_failure_exit(self):
        child = subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, cwd=ROOT)
        try:
            child.stderr.close()
            child.stdin.write(b"{}")
            child.stdin.close()
            child.wait(timeout=10)
            self.assertEqual(child.returncode, 74)
            self.assertEqual(child.stdout.read(1024), b"")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdout.close()
            if not child.stdin.closed:
                child.stdin.close()

    @unittest.skipIf(capture.supported_profile(), "host supports the POSIX capture profile")
    def test_actual_command_reports_unsupported_host(self):
        child = subprocess.run(COMMAND, input=encoded(request()), capture_output=True,
                               cwd=ROOT, timeout=10)
        self.assertEqual((child.returncode, child.stdout, child.stderr),
                         (69, b"", bundle.UNSUPPORTED_PROFILE))


@unittest.skipUnless(capture.supported_profile(), "requires actual POSIX dirfd/no-follow capture")
class PosixBundleCommandTests(unittest.TestCase):
    def setUp(self):
        allocation = os.environ.get("OMNIFORGE_SOURCE_CAPTURE_TEST_ROOT", tempfile.gettempdir())
        self.temporary = tempfile.TemporaryDirectory(dir=allocation)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        for path in ("a.py", "b.py"):
            member = self.root / path
            member.write_bytes(PAYLOAD)
            member.chmod(0o600)

    def test_actual_command_captures_exact_temporary_bundle(self):
        child = subprocess.run(COMMAND, input=encoded(request(str(self.root))), capture_output=True,
                               cwd=ROOT, timeout=10)
        self.assertEqual((child.returncode, child.stderr), (0, b""))
        value = json.loads(child.stdout)
        self.assertEqual(value["snapshot"], captured().snapshot.metadata())
        self.assertEqual(len(value["content"]), 1)
        self.assertEqual(base64.b64decode(value["content"][0]["base64"], validate=True), PAYLOAD)
        self.assertNotIn(str(self.root).encode(), child.stdout)
        self.assertEqual((self.root / "a.py").read_bytes(), PAYLOAD)
        self.assertEqual((self.root / "b.py").read_bytes(), PAYLOAD)

    def test_actual_command_refuses_selected_symlink(self):
        (self.root / "alias.py").symlink_to("a.py")
        child = subprocess.run(COMMAND, input=encoded(request(str(self.root), ["alias.py"])),
                               capture_output=True, cwd=ROOT, timeout=10)
        self.assertEqual((child.returncode, child.stdout, child.stderr),
                         (69, b"", bundle.CAPTURE_REFUSED))

    def test_actual_command_closed_stdout_has_fixed_exit_and_diagnostic(self):
        child = subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, cwd=ROOT)
        try:
            child.stdout.close()
            child.stdin.write(encoded(request(str(self.root))))
            child.stdin.close()
            child.wait(timeout=10)
            self.assertEqual(child.returncode, 74)
            self.assertEqual(child.stderr.read(1024), bundle.IO_FAILURE)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stderr.close()
            if not child.stdin.closed:
                child.stdin.close()


if __name__ == "__main__":
    unittest.main()
