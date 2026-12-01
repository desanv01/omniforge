"""Supplied synthetic backup declarations and explicit chunk streams only."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import traceback
import unittest

from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance


def provenance():
    return Provenance(source_system="synthetic", source_entity="backup", source_id="source-1",
                      migration_version="backup-v1")


def member(name="database", role="database_dump", source="db", data=b"dump"):
    return backup.BackupMember(name, role, source, len(data), hashlib.sha256(data).hexdigest())


def build(*members, **changes):
    arguments = dict(backup_id="backup-1", snapshot_id="snapshot-1", provenance=provenance(),
                     members=members or (member(),))
    arguments.update(changes)
    return backup.build_manifest(**arguments)


def streams(data=b"dump"):
    return (backup.SuppliedStream("database", (data,)),)


class BackupManifestTests(unittest.TestCase):
    def refuses(self, code, function, *args, **kwargs):
        with self.assertRaises(backup.BackupIntegrityError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), backup.MESSAGES[code])

    def test_database_binary_and_empty_artifact_streams(self):
        binary = b"\x00\xff\r\n\x80"
        manifest = build(member(), member("blob", "artifact", "blob-1", binary),
                         member("empty", "artifact", "blob-2", b""))
        result = backup.verify_streams(manifest, (
            backup.SuppliedStream("empty", ()), backup.SuppliedStream("database", iter((b"du", b"mp"))),
            backup.SuppliedStream("blob", (binary[:1], binary[1:]))))
        self.assertEqual(result.verified_members, 3)
        self.assertEqual(result.verified_bytes, 4 + len(binary))
        self.assertEqual(result.manifest_sha256, manifest.manifest_sha256)
        self.assertEqual(result.metadata()["byte_integrity"], "matched")
        for field in ("snapshot_consistency", "credentials", "restore"):
            self.assertEqual(result.metadata()[field], "unverified")

    def test_determinism_scope_and_immutable_provenance(self):
        p = provenance()
        artifact = member("artifact", "artifact", "a", b"x")
        first = build(member(), artifact, provenance=p)
        self.assertEqual(first, build(artifact, member()))
        self.assertNotEqual(first.manifest_sha256, build(member(), artifact, snapshot_id="snapshot-2").manifest_sha256)
        p.source_id = "changed"
        self.assertEqual(dict(first.provenance)["source_id"], "source-1")
        metadata = first.metadata()
        metadata["members"].clear()
        self.assertEqual(len(first.members), 2)
        with self.assertRaises(FrozenInstanceError):
            first.backup_id = "other"

    def test_missing_extra_and_duplicate_streams_precede_consumption(self):
        def untouched():
            raise AssertionError("Stream must remain untouched")
            yield b""
        manifest = build()
        self.refuses("missing_member", backup.verify_streams, manifest, ())
        self.refuses("extra_member", backup.verify_streams, manifest,
                     (backup.SuppliedStream("extra", untouched()),))
        self.refuses("duplicate_stream", backup.verify_streams, manifest,
                     (backup.SuppliedStream("database", untouched()), backup.SuppliedStream("database", untouched())))

    def test_size_digest_and_read_failures_are_distinct(self):
        manifest = build()
        self.refuses("size_mismatch", backup.verify_streams, manifest, streams(b"du"))
        self.refuses("digest_mismatch", backup.verify_streams, manifest, streams(b"xxxx"))
        def overflowing():
            yield b"dump!"
            raise AssertionError("Overlong stream must not drain")
        self.refuses("size_mismatch", backup.verify_streams, manifest,
                     (backup.SuppliedStream("database", overflowing()),))
        def unreadable():
            raise OSError("synthetic-private-sentinel")
            yield b""
        self.refuses("stream_error", backup.verify_streams, manifest,
                     (backup.SuppliedStream("database", unreadable()),))

    def test_role_source_and_portable_id_refusals(self):
        self.refuses("database_role", build, member(role="artifact"))
        self.refuses("database_role", build, member(), member("db2", source="second"))
        self.refuses("duplicate_member", build, member(), member("DATABASE", "artifact", "x"))
        self.refuses("duplicate_source", build, member(), member("a", "artifact", "same"), member("b", "artifact", "same"))
        for name in ("../dump", "C:\\dump", "/dump", "", "x" * 101):
            self.refuses("invalid_identity", build, member(name))

    def test_caller_iterator_exceptions_cannot_select_or_reflect_diagnostics(self):
        sentinel = "synthetic-private-iterator-message"
        for phase in ("iter", "next"):
            for public_error in (False, True):
                error = OSError(sentinel)
                if public_error:
                    error = backup.BackupIntegrityError("digest_mismatch")
                    error.args = (sentinel,)

                class BrokenChunks:
                    calls = 0

                    def __iter__(self):
                        if phase == "iter":
                            self.calls += 1
                            raise error
                        return self

                    def __next__(self):
                        self.calls += 1
                        raise error

                chunks = BrokenChunks()
                with self.subTest(phase=phase, public_error=public_error):
                    with self.assertRaises(backup.BackupIntegrityError) as caught:
                        backup.verify_streams(build(), (backup.SuppliedStream("database", chunks),))
                    self.assertEqual(caught.exception.code, "stream_error")
                    self.assertEqual(str(caught.exception), backup.MESSAGES["stream_error"])
                    self.assertNotIn(sentinel, "".join(traceback.format_exception(caught.exception)))
                    self.assertTrue(caught.exception.__suppress_context__)
                    self.assertEqual(chunks.calls, 1)

    def test_manifest_and_declaration_limits(self):
        for changes in ({"bytes": True}, {"bytes": -1}, {"sha256": "A" * 64}, {"role": "credential"}):
            self.refuses("invalid_member", build, replace(member(), **changes))
        self.refuses("member_limit", build, replace(member(), bytes=backup.MAX_MEMBER_BYTES + 1))
        self.refuses("member_limit", build, members=(member(),) * 65)
        self.refuses("member_limit", build, *(replace(member(str(index), "artifact", str(index)), bytes=backup.MAX_MEMBER_BYTES)
                                              for index in range(3)))
        self.refuses("invalid_manifest", backup.verify_streams, replace(build(), manifest_sha256="0" * 64), streams())
        self.refuses("invalid_manifest", backup.verify_streams, replace(build(), schema_version=True), streams())
        p = provenance()
        p.source_id = "authorization: synthetic"
        self.refuses("invalid_provenance", build, provenance=p)

    def test_chunk_type_and_progress_bounds(self):
        self.refuses("invalid_stream", backup.verify_streams, build(),
                     (backup.SuppliedStream("database", (bytearray(b"dump"),)),))
        self.refuses("chunk_limit", backup.verify_streams, build(), streams(b"x" * (backup.MAX_CHUNK_BYTES + 1)))
        empty = build(member(data=b""))
        self.refuses("chunk_limit", backup.verify_streams, empty,
                     (backup.SuppliedStream("database", (b"" for _ in range(backup.MAX_CHUNKS_PER_MEMBER + 1))),))
        self.assertEqual(backup.verify_streams(empty, () + (backup.SuppliedStream("database", (b"",)),)).verified_bytes, 0)


if __name__ == "__main__":
    unittest.main()
