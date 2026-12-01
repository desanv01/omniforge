"""Synthetic reader/OS mocks only; no host cgroup reads."""
from dataclasses import FrozenInstanceError, replace
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from services.worker import integrity_cgroup as c


IDENTITY = c.CgroupIdentity(12, 34)


class Reader:
    def __init__(self):
        self.data = {"cpu.stat": b"usage_usec 1234567\nuser_usec 1000000\nsystem_usec 234567\nnr_periods 10\n",
                     "memory.peak": b"12345\n", "cpu.max": b"100000 100000\n",
                     "memory.max": b"16777216\n", "pids.max": b"16\n",
                     "cgroup.events": b"populated 1\nfrozen 0\n"}
        self.calls, self.identities = [], 0
        self.change_at = None
    def identify(self, fd):
        self.identities += 1
        if self.change_at == self.identities: return replace(IDENTITY, inode=35)
        return IDENTITY
    def read(self, fd, name):
        self.calls.append((fd, name))
        return self.data[name]


class CgroupProof(unittest.TestCase):
    def refusal(self, code, reader, fd=7, identity=IDENTITY):
        with self.assertRaises(c.CgroupObservationError) as caught:
            c.observe_cgroup(fd, identity, reader=reader)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))

    def test_exact_controls_counters_and_immutable_observation(self):
        reader = Reader()
        result = c.observe_cgroup(7, IDENTITY, reader=reader)
        self.assertEqual(result, c.CgroupObservation(IDENTITY, 1234567000, 12345, 100000, 100000,
                                                    16777216, 16, True))
        self.assertEqual(reader.calls, [(7, name) for name in c._FILES])
        with self.assertRaises(FrozenInstanceError): result.populated = False
        reader.data["cpu.stat"] = b"usage_usec 18446744073709551615\nuser_usec 0\nsystem_usec 0\n"
        self.assertEqual(c.observe_cgroup(7, IDENTITY, reader=reader).cpu_total_ns,
                         18446744073709551615000)

    def test_empty_population_is_not_cleanup_confirmation(self):
        reader = Reader()
        reader.data["cgroup.events"] = b"populated 0\n"
        reader.data["memory.peak"] = b"0\n"
        result = c.observe_cgroup(7, IDENTITY, reader=reader)
        self.assertFalse(result.populated)
        self.assertFalse(hasattr(result, "cleanup_resolved"))
        self.assertEqual(result.memory_peak_bytes, 0)

    def test_identity_filesystem_and_changes_refuse(self):
        for fd, identity in ((True, IDENTITY), (-1, IDENTITY), (7, replace(IDENTITY, inode=0)),
                             (7, replace(IDENTITY, filesystem_type=0)), (7, {})):
            self.refusal("invalid_identity", Reader(), fd, identity)
        reader = Reader()
        reader.identify = lambda fd: replace(IDENTITY, filesystem_type=0)
        self.refusal("identity_refused", reader)
        for sample in (1, 3, 7, 14):
            reader = Reader()
            reader.change_at = sample
            self.refusal("identity_refused", reader)

    def test_missing_malformed_unlimited_and_oversized_refuse(self):
        cases = (("cpu.stat", b"user_usec 0\nsystem_usec 0\n"),
                 ("cpu.stat", b"usage_usec 1\nusage_usec 2\nuser_usec 0\nsystem_usec 0\n"),
                 ("cpu.stat", b"usage_usec -1\nuser_usec 0\nsystem_usec 0\n"),
                 ("cpu.max", b"max 100000"), ("cpu.max", b"100000"), ("cpu.max", b"0 100000"),
                 ("memory.max", b"max"), ("pids.max", b"max"), ("pids.max", b"0"),
                 ("memory.peak", b"18446744073709551616"), ("memory.peak", b"1 2"),
                 ("cgroup.events", b"frozen 0"), ("cgroup.events", b"populated 2"),
                 ("memory.peak", b"1" * 4097), ("memory.peak", b""), ("memory.peak", bytearray(b"1")))
        for name, value in cases:
            reader = Reader()
            reader.data[name] = value
            self.refusal("invalid_data", reader)

    def test_unavailable_reads_and_non_ascii_are_fixed(self):
        reader = Reader()
        def missing(fd, name): raise OSError("PRIVATE_SENTINEL")
        reader.read = missing
        self.refusal("unavailable", reader)
        reader = Reader()
        reader.data["memory.peak"] = b"\xffPRIVATE_SENTINEL"
        self.refusal("unavailable", reader)

    def test_kernel_reader_uses_readonly_relative_nofollow_and_closes(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_dev=12, st_ino=34)
        child = SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_dev=12, st_ino=35)
        with patch.object(c.sys, "platform", "linux"), patch.object(c, "_filesystem_type", return_value=c.CGROUP2_SUPER_MAGIC), \
             patch.object(c.os, "fstat", side_effect=lambda fd: directory if fd == 7 else child), \
             patch.object(c.os, "open", return_value=8) as opened, \
             patch.object(c.os, "read", side_effect=[b"12", b"3\n", b""]) as read, \
             patch.object(c.os, "close") as close, \
             patch.object(c.os, "O_CLOEXEC", 0x80000, create=True), \
             patch.object(c.os, "O_NOFOLLOW", 0x20000, create=True), \
             patch.object(c.os, "O_NONBLOCK", 0x800, create=True):
            kernel = c._KernelReader()
            self.assertEqual(kernel.identify(7), IDENTITY)
            self.assertEqual(kernel.read(7, "memory.peak"), b"123\n")
            opened.assert_called_once_with("memory.peak", c.os.O_RDONLY | 0x80000 | 0x20000 | 0x800, dir_fd=7)
            self.assertEqual(read.call_args_list[0].args, (8, 4097))
            close.assert_called_once_with(8)

    def test_kernel_reader_oversize_and_changed_file_are_bounded(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=12, st_ino=34)
        child = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=12, st_ino=35)
        changed = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=12, st_ino=36)
        with patch.object(c.os, "fstat", side_effect=[child, directory, changed]), \
             patch.object(c.os, "open", return_value=8), patch.object(c.os, "read", return_value=b"x" * 4097) as read, \
             patch.object(c.os, "close") as close, \
             patch.object(c.os, "O_CLOEXEC", 0, create=True), patch.object(c.os, "O_NOFOLLOW", 0, create=True), \
             patch.object(c.os, "O_NONBLOCK", 0, create=True):
            with self.assertRaises(OSError): c._KernelReader().read(7, "memory.peak")
            read.assert_called_once_with(8, 4097)
            close.assert_called_once_with(8)


if __name__ == "__main__":
    unittest.main()
