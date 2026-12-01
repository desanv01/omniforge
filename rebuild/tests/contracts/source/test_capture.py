"""Temporary synthetic explicit-member capture, with platform results visible."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra.source import capture
from packages.contracts.evidence.models import Provenance


def provenance():
    return Provenance(source_system="synthetic", source_entity="source_tree",
                      source_id="capture-fixture", source_revision="supplied-v1", migration_version="v1")


class CaptureAdmissionTests(unittest.TestCase):
    def test_unsupported_profile_refuses_before_open(self):
        with patch.object(capture, "supported_profile", return_value=False), \
             patch.object(capture.os, "open", side_effect=AssertionError("unexpected open")):
            with self.assertRaises(capture.SourceCaptureError) as caught:
                capture.capture_source("/synthetic", ("one.py",), provenance())
        self.assertEqual(caught.exception.code, "unsupported_profile")

    def test_invalid_manifest_refuses_before_filesystem_access(self):
        invalid = (["one.py"], ("../one.py",), ("a\\b.py",), ("one.py", "ONE.py"),
                   ("src", "src/a.py"), ("x/" * 16 + "a.py",), tuple(str(i) for i in range(65)))
        with patch.object(capture.os, "open", side_effect=AssertionError("unexpected open")):
            for paths in invalid:
                with self.subTest(paths=paths):
                    with self.assertRaises(capture.SourceCaptureError) as caught:
                        capture.capture_source("/synthetic", paths, provenance())
                    self.assertEqual(caught.exception.code, "invalid_manifest")

    @unittest.skipIf(capture.supported_profile(), "unsupported-host assertion is specific to this host")
    def test_actual_unsupported_host_reports_profile_refusal(self):
        with patch.object(capture.os, "open", side_effect=AssertionError("unexpected open")):
            with self.assertRaises(capture.SourceCaptureError) as caught:
                capture.capture_source("/synthetic", ("one.py",), provenance())
        self.assertEqual(caught.exception.code, "unsupported_profile")


@unittest.skipUnless(capture.supported_profile(), "requires actual POSIX dirfd/no-follow support")
class PosixCaptureTests(unittest.TestCase):
    def setUp(self):
        allocation = os.environ.get("OMNIFORGE_SOURCE_CAPTURE_TEST_ROOT", tempfile.gettempdir())
        self.temporary = tempfile.TemporaryDirectory(dir=allocation)
        self.addCleanup(self.temporary.cleanup)
        self.allocation = Path(self.temporary.name).resolve()
        self.root = self.allocation / "selected"
        self.root.mkdir()
        self.member = self.root / "one.py"
        self.member.write_bytes(b"hello\r\n\x00\xff")

    def assert_refused(self, code, paths=("one.py",), root=None):
        with self.assertRaises(capture.SourceCaptureError) as caught:
            capture.capture_source(str(self.root if root is None else root), paths, provenance())
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_success_preserves_exact_selected_bytes_without_discovery(self):
        nested = self.root / "src"
        nested.mkdir()
        (nested / "empty.py").write_bytes(b"")
        (self.root / "unselected.py").write_bytes(b"excluded")
        original = self.member.read_bytes()
        with patch("os.listdir", side_effect=AssertionError("discovery")), \
             patch("os.scandir", side_effect=AssertionError("discovery")), \
             patch("os.walk", side_effect=AssertionError("discovery")):
            result = capture.capture_source(str(self.root), ("src/empty.py", "one.py"), provenance())
        self.assertEqual(result.profile, capture.PROFILE)
        self.assertEqual(result.snapshot.enumeration, "supplied_set")
        self.assertEqual(result.snapshot.content_for("one.py"), original)
        self.assertEqual(result.snapshot.content_for("src/empty.py"), b"")
        self.assertEqual(result.snapshot.file_count, 2)
        self.assertEqual(tuple(item.path for item in result.observations), ("one.py", "src/empty.py"))
        self.assertEqual(self.member.read_bytes(), original)
        self.assertEqual((self.root / "unselected.py").read_bytes(), b"excluded")
        empty = capture.capture_source(str(self.root), (), provenance())
        self.assertEqual(empty.snapshot.file_count, 0)

    def test_symlink_file_intermediate_and_root_refuse(self):
        (self.root / "alias.py").symlink_to("one.py")
        self.assert_refused("unsupported_member", ("alias.py",))
        (self.root / "alias-dir").symlink_to(self.root, target_is_directory=True)
        self.assert_refused("capture_unavailable", ("alias-dir/one.py",))
        root_alias = self.allocation / "root-alias"
        root_alias.symlink_to(self.root, target_is_directory=True)
        self.assert_refused("capture_unavailable", root=root_alias)

    def test_directory_fifo_and_hardlink_members_refuse(self):
        (self.root / "folder").mkdir()
        self.assert_refused("unsupported_member", ("folder",))
        os.mkfifo(self.root / "pipe")
        self.assert_refused("unsupported_member", ("pipe",))
        os.link(self.member, self.root / "hard.py")
        self.assert_refused("unsupported_member", ("hard.py",))

    def test_oversized_file_and_capture_resource_limits_refuse(self):
        (self.root / "big").write_bytes(b"x" * (capture.MAX_FILE_BYTES + 1))
        self.assert_refused("size_limit", ("big",))
        with patch.object(capture, "MAX_TOTAL_BYTES", 1):
            self.assert_refused("size_limit")
        with patch.object(capture, "MAX_DIRECTORIES", 1):
            self.assert_refused("directory_limit")
        self.assert_refused("invalid_root", root=str(self.root) + "/../selected")

    def test_change_during_read_is_observed(self):
        real_read = os.read
        changed = False

        def read_and_change(descriptor, size):
            nonlocal changed
            value = real_read(descriptor, size)
            if value and not changed:
                changed = True
                self.member.write_bytes(b"different-size")
            return value

        with patch.object(capture.os, "read", side_effect=read_and_change):
            self.assert_refused("source_changed")
        self.assertTrue(changed)

    def test_equal_byte_path_replacement_is_observed_at_final_recheck(self):
        real_build = capture.build_source_snapshot
        calls = 0

        def build_and_replace(request):
            nonlocal calls
            calls += 1
            if calls == 2:
                payload = self.member.read_bytes()
                self.member.rename(self.root / "old.py")
                self.member.write_bytes(payload)
            return real_build(request)

        with patch.object(capture, "build_source_snapshot", side_effect=build_and_replace):
            self.assert_refused("source_changed")
        self.assertEqual(calls, 2)

    def test_directory_replacement_is_observed_at_final_recheck(self):
        directory = self.root / "src"
        directory.mkdir()
        (directory / "a.py").write_bytes(b"one")
        real_build = capture.build_source_snapshot
        calls = 0

        def build_and_replace(request):
            nonlocal calls
            calls += 1
            if calls == 2:
                directory.rename(self.root / "previous")
                directory.mkdir()
                (directory / "a.py").write_bytes(b"one")
            return real_build(request)

        with patch.object(capture, "build_source_snapshot", side_effect=build_and_replace):
            self.assert_refused("source_changed", ("src/a.py",))

    def test_symlink_swap_before_open_refuses_and_owned_fds_close(self):
        real_open = os.open
        opened = []

        def open_with_swap(name, flags, **kwargs):
            if name == "one.py":
                self.member.unlink()
                self.member.symlink_to(self.root / "unselected.py")
            descriptor = real_open(name, flags, **kwargs)
            opened.append(descriptor)
            return descriptor

        (self.root / "unselected.py").write_bytes(b"excluded")
        with patch.object(capture, "supported_profile", return_value=True), \
             patch.object(capture.os, "open", side_effect=open_with_swap):
            self.assert_refused("capture_unavailable")
        self.assertTrue(opened)
        for descriptor in opened:
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def test_success_closes_all_owned_fds_and_cleanup_error_prevents_success(self):
        real_open, real_close = os.open, os.close
        opened = []

        def record_open(name, flags, **kwargs):
            descriptor = real_open(name, flags, **kwargs)
            opened.append(descriptor)
            return descriptor

        with patch.object(capture, "supported_profile", return_value=True), \
             patch.object(capture.os, "open", side_effect=record_open):
            capture.capture_source(str(self.root), ("one.py",), provenance())
        for descriptor in opened:
            with self.assertRaises(OSError):
                os.fstat(descriptor)
        raised = False

        def close_with_unknown_ack(descriptor):
            nonlocal raised
            real_close(descriptor)
            if not raised:
                raised = True
                raise OSError("synthetic acknowledgement loss")

        with patch.object(capture.os, "close", side_effect=close_with_unknown_ack):
            error = self.assert_refused("cleanup_unconfirmed")
        self.assertEqual(len(error.unsettled_descriptors), 1)
        self.assertNotIn("synthetic acknowledgement loss", str(error))


if __name__ == "__main__":
    unittest.main()
