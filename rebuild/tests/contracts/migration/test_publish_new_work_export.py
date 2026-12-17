from dataclasses import replace
import hashlib
from io import BytesIO
import os
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from infra.migration import build_new_work_export as producer, publish_new_work_export as publisher
from infra.migration.verify_new_work_export import NewWorkExportError
from packages.contracts.migration import final_snapshot, reconcile


class MemoryDirectory:
    """Descriptor double with distinct inode and name lifetimes."""

    name = "posix"
    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NOFOLLOW, O_NONBLOCK = (1, 2, 4, 8, 16, 32)

    def __init__(self):
        self.names = {}
        self.handles = {}
        self.syncs = []
        self.fail_sync = None
        self.mutate_on_link = False
        self.mutate_on_write = False
        self.root = self.file(stat.S_IFDIR | 0o700)

    def file(self, mode=stat.S_IFREG | 0o600, data=b""):
        return SimpleNamespace(mode=mode, data=data, inode=object())

    def geteuid(self):
        return 1

    def dup(self, fd):
        assert fd == 9
        self.handles[10] = self.root
        return 10

    def open(self, name, flags, mode=0, *, dir_fd):
        assert dir_fd == 10 and flags & self.O_NOFOLLOW
        if flags & self.O_EXCL:
            if name in self.names:
                raise FileExistsError()
            self.names[name] = self.file(mode | stat.S_IFREG)
        elif name not in self.names:
            raise FileNotFoundError()
        self.handles[11] = self.names[name]
        return 11

    def _info(self, item):
        return SimpleNamespace(st_mode=item.mode, st_uid=1, st_dev=2, st_ino=item.inode,
                               st_size=len(item.data), st_mtime_ns=0,
                               st_nlink=sum(other is item for other in self.names.values()))

    def fstat(self, fd):
        return self._info(self.handles[fd])

    def stat(self, name, *, dir_fd, follow_symlinks):
        assert dir_fd == 10 and not follow_symlinks
        return self._info(self.names[name])

    def write(self, fd, data):
        self.handles[fd].data += bytes(data)
        if self.mutate_on_write:
            self.handles[fd].data += b"trailing"
        return len(data)

    def fsync(self, fd):
        self.syncs.append(fd)
        if self.fail_sync == len(self.syncs):
            raise OSError("private failure")

    def fdopen(self, fd, mode, *, closefd):
        assert mode == "rb" and closefd is False
        return BytesIO(self.handles[fd].data)

    def link(self, stage, final, *, src_dir_fd, dst_dir_fd, follow_symlinks):
        assert src_dir_fd == dst_dir_fd == 10 and not follow_symlinks
        if final in self.names:
            raise FileExistsError()
        self.names[final] = self.names[stage]
        if self.mutate_on_link:
            self.names[final].data += b"trailing"

    def unlink(self, name, *, dir_fd):
        assert dir_fd == 10 and name.endswith(".pending")
        del self.names[name]

    def close(self, fd):
        del self.handles[fd]


class PublishTests(unittest.TestCase):
    def setUp(self):
        data = b"new-work\x00\xff"
        source = reconcile.SourceIdentity("new", "cases", "one")
        self.inventory = final_snapshot.build_snapshot(
            final_snapshot.SnapshotIdentity("new", "cases", "inventory", "r2", "v1"),
            (final_snapshot.InventoryEntry(source, "r1", hashlib.sha256(data).hexdigest(), len(data)),),
        )
        self.package = producer.build_new_work_export(
            self.inventory, (producer.Original(source, "r1", data),),
            expected_inventory_sha256=self.inventory.manifest_sha256,
            export_id="test-export", legacy_backup_id="legacy",
        )
        key = hashlib.sha256(b"test-export").hexdigest()
        self.final, self.stage = f"{key}.export", f"{key}.pending"

    def publish(self, fd=9, **changes):
        args = dict(package=self.package, inventory=self.inventory, expected=self.package.receipt)
        return publisher.publish_new_work_export(fd, **(args | changes))

    def test_exact_publication_replay_and_durability_order(self):
        fs = MemoryDirectory()
        with patch.object(publisher, "os", fs):
            self.assertEqual(self.publish(), self.package.receipt)
            first = fs.names[self.final]
            self.assertEqual(first.data, self.package.wire)
            self.assertEqual(fs.syncs, [11, 11, 10])
            self.assertEqual(self.publish(), self.package.receipt)
        self.assertIs(fs.names[self.final], first)
        self.assertNotIn(self.stage, fs.names)
        self.assertEqual(fs.handles, {})

    def test_preflight_and_conflicting_existing_package_leave_storage_intact(self):
        fs = MemoryDirectory()
        with patch.object(publisher, "os", fs):
            bad = replace(self.package, wire=self.package.wire[:-1] + b"x")
            with self.assertRaises(NewWorkExportError):
                self.publish(package=bad)
            self.assertEqual(fs.names, {})
            first = fs.file(data=self.package.wire + b"extra")
            fs.names[self.final] = first
            with self.assertRaises(NewWorkExportError):
                self.publish()
        self.assertEqual(fs.names, {self.final: first})

    def test_interrupted_states_are_fail_closed_and_replayable_after_link(self):
        fs = MemoryDirectory()
        with patch.object(publisher, "os", fs):
            fs.names[self.stage] = fs.file(data=b"partial")
            with self.assertRaises(NewWorkExportError) as caught:
                self.publish()
            self.assertEqual(caught.exception.scope, "staging_exists")
            self.assertEqual(fs.names[self.stage].data, b"partial")
            fs.names[self.final] = fs.names[self.stage] = fs.file(data=self.package.wire)
            self.assertEqual(self.publish(), self.package.receipt)
        self.assertIs(fs.names[self.final], fs.names[self.stage])

    def test_failed_sync_cannot_issue_receipt_and_exact_replay_can_finish(self):
        fs = MemoryDirectory()
        with patch.object(publisher, "os", fs):
            fs.fail_sync = 1
            with self.assertRaises(NewWorkExportError):
                self.publish()
            self.assertEqual(fs.names, {})
            fs.fail_sync = 4
            with self.assertRaises(NewWorkExportError):
                self.publish()
            self.assertIn(self.final, fs.names)
            self.assertEqual(self.publish(), self.package.receipt)

    def test_persisted_corruption_and_unapproved_root_refuse(self):
        fs = MemoryDirectory()
        with patch.object(publisher, "os", fs):
            fs.root.mode |= 0o040
            with self.assertRaises(NewWorkExportError) as caught:
                self.publish()
            self.assertEqual(caught.exception.scope, "publication_root")
            fs.root.mode &= ~0o040
            fs.mutate_on_write = True
            with self.assertRaises(NewWorkExportError):
                self.publish()
            self.assertEqual(fs.names, {})
            fs.mutate_on_write = False
            fs.mutate_on_link = True
            with self.assertRaises(NewWorkExportError) as caught:
                self.publish()
            self.assertEqual(caught.exception.scope, "package_eof")
        self.assertEqual(fs.handles, {})

    @unittest.skipUnless(os.name == "posix", "requires a POSIX directory descriptor")
    def test_real_private_root_and_symlink_refusal(self):
        with TemporaryDirectory() as root:
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.symlink("missing", self.final, dir_fd=fd)
                with self.assertRaises(NewWorkExportError):
                    self.publish(fd)
                os.unlink(self.final, dir_fd=fd)
                self.assertEqual(self.publish(fd), self.package.receipt)
                self.assertEqual(self.publish(fd), self.package.receipt)
            finally:
                os.close(fd)
