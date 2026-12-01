"""Supplied synthetic source trees through the normal package import."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import unittest
from unittest.mock import patch

from packages.contracts.evidence.models import Artifact, Provenance
from packages.contracts.source import snapshot as source


def provenance(**changes):
    fields = dict(source_system="synthetic", source_entity="source_tree", source_id="fixture-1",
                  source_commit="a" * 40, source_revision="revision-1", migration_version="v1")
    fields.update(changes)
    return Provenance(**fields)


def file_entry(path="src/a.py", content=b"hello\r\n", **changes):
    fields = dict(path=path, content=content, expected_sha256=hashlib.sha256(content).hexdigest(),
                  expected_bytes=len(content))
    fields.update(changes)
    return source.SourceFileInput(**fields)


def request(files=(), **changes):
    fields = dict(provenance=provenance(), files=files)
    fields.update(changes)
    return source.SourceTreeRequest(**fields)


class SourceSnapshotTests(unittest.TestCase):
    def rejects(self, code, tree):
        with self.assertRaises(source.SourceSnapshotError) as caught:
            source.build_source_snapshot(tree)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_tree_integrity_deduplication_and_fresh_portable_artifacts(self):
        tree = request((file_entry("src/a.py", b"one"), file_entry("copy.py", b"one"),
                        file_entry("data.bin", b"\x00\xff")))
        result = source.build_source_snapshot(tree)
        self.assertEqual(result.file_count, 3)
        self.assertEqual(result.total_member_bytes, 8)
        self.assertEqual(result.distinct_content_bytes, 5)
        self.assertEqual(len(result.blobs), 2)
        self.assertEqual([entry.path for entry in result.files], ["copy.py", "data.bin", "src/a.py"])
        self.assertEqual(result.content_for("data.bin"), b"\x00\xff")
        self.assertEqual(result.integrity, "verified_supplied_bytes")
        artifacts = result.artifact_models()
        self.assertTrue(all(type(item) is Artifact for item in artifacts))
        self.assertEqual({item.path for item in artifacts},
                         {"blobs/" + hashlib.sha256(value).hexdigest() for value in (b"one", b"\x00\xff")})
        self.assertFalse(any("case_id" in item for item in result.metadata()["files"]))

    def test_empty_tree_golden_identity_and_order_independence(self):
        empty = source.build_source_snapshot(request())
        # Independently hashed literal canonical record, outside the product module.
        self.assertEqual(empty.tree_sha256,
                         "0d19e2683f8e383e4304c6f53554918fbb10fd3c188856c974700adef1154ca1")
        self.assertEqual((empty.file_count, empty.total_member_bytes, empty.blobs), (0, 0, ()))
        first = file_entry("z.py", b"z")
        second = file_entry("a.py", b"a")
        left = source.build_source_snapshot(request((first, second)))
        right = source.build_source_snapshot(request((second, first)))
        self.assertEqual(left, right)
        self.assertEqual(left.metadata(), right.metadata())
        self.assertEqual(source.build_source_snapshot(request((first, second))), left)

    def test_tree_changes_and_provenance_changes_have_distinct_scopes(self):
        base = source.build_source_snapshot(request((file_entry(),)))
        for member in (file_entry(content=b"hello\n"), file_entry("src/b.py"),
                       file_entry(executable=True)):
            with self.subTest(member=member.path, executable=member.executable):
                changed = source.build_source_snapshot(request((member,)))
                self.assertNotEqual(changed.tree_sha256, base.tree_sha256)
                self.assertNotEqual(changed.id, base.id)
        for fields in (dict(provenance=provenance(source_revision="revision-2")),
                       dict(enumeration="asserted_complete_tree"),
                       dict(captured_at_original="2026-12-01T10:00:00+08:00")):
            changed = source.build_source_snapshot(request((file_entry(),), **fields))
            self.assertEqual(changed.tree_sha256, base.tree_sha256)
            self.assertNotEqual(changed.snapshot_sha256, base.snapshot_sha256)
        self.assertEqual(base.provenance.source_commit, "a" * 40)

    def test_mismatch_fails_whole_result_and_sanitizes_errors(self):
        caller = provenance()
        good = file_entry("a.py")
        bad = file_entry("sensitive-name.py", expected_sha256="0" * 64)
        tree = request((good, bad), provenance=caller)
        error = self.rejects("hash_mismatch", tree)
        self.assertEqual(error.entry_index, 1)
        self.assertNotIn("sensitive-name", str(error))
        self.assertEqual(tree.files, (good, bad))
        self.assertEqual(caller.source_revision, "revision-1")
        self.rejects("size_mismatch", request((file_entry(expected_bytes=1),)))

    def test_portable_path_admission(self):
        invalid = ("", "/a.py", "C:/a.py", "//host/a.py", "a\\b.py", "../a.py", "a/./b.py",
                   "a//b.py", "a/", "a%2fb.py", "a:stream", "a\x00.py", "é.py",
                   "CON", "con.txt", "LPT9.py", "COM1 .py", "a. ", " a.py", "a./b.py",
                   ".git/config", "src/.HG/x", "a/" + "x" * 101, "a" * 241)
        for path in invalid:
            with self.subTest(path=path):
                self.rejects("invalid_path", request((file_entry(path),)))
        valid = "src/Sub dir/file-name_1.py"
        self.assertEqual(source.build_source_snapshot(request((file_entry(valid),))).files[0].path, valid)

    def test_duplicate_and_directory_path_collisions(self):
        for paths in (("a.py", "a.py"), ("A.py", "a.py"), ("src", "src/a.py"),
                      ("SRC", "src/a.py"), ("Src/a.py", "src/b.py"),
                      ("Src/Sub/a.py", "Src/sub/b.py")):
            for ordered in (paths, paths[::-1]):
                with self.subTest(paths=ordered):
                    self.rejects("path_collision", request(tuple(file_entry(path) for path in ordered)))

    def test_exact_and_excess_file_count_and_byte_bounds(self):
        block = b"x" * source.MAX_FILE_BYTES
        member = file_entry("0.bin", block)
        self.assertEqual(source.build_source_snapshot(request((member,))).total_member_bytes,
                         source.MAX_FILE_BYTES)
        self.rejects("size_limit", request((file_entry(content=block + b"x"),)))
        eight = tuple(replace(member, path=str(i) + ".bin") for i in range(8))
        result = source.build_source_snapshot(request(eight))
        self.assertEqual(result.total_member_bytes, 8 * 1024 * 1024)
        self.rejects("size_limit", request(eight + (file_entry("extra", b"x"),)))
        sixty_four = tuple(file_entry(str(i), b"") for i in range(64))
        self.assertEqual(source.build_source_snapshot(request(sixty_four)).file_count, 64)
        self.rejects("entry_limit", request(sixty_four + (file_entry("extra", b""),)))

    def test_closed_types_and_unsupported_kinds(self):
        for tree, code in (({}, "invalid_record"), (request([],), "invalid_record"),
                           (request(({},)), "invalid_record"),
                           (request(schema_version=True), "invalid_version"),
                           (request(schema_version=2), "invalid_version"),
                           (request(enumeration="complete"), "invalid_record")):
            with self.subTest(code=code):
                self.rejects(code, tree)
        for updates in (dict(executable=1), dict(expected_bytes=True), dict(expected_bytes=-1),
                        dict(expected_sha256="ABC"), dict(content=bytearray(b"x")),
                        dict(content=memoryview(b"x"))):
            self.rejects("invalid_record", request((file_entry(**updates),)))
        for kind in ("directory", "symlink", "hardlink", "submodule", "device"):
            self.rejects("unsupported_entry_kind", request((file_entry(kind=kind),)))

    def test_opaque_content_is_retained_without_text_conversion(self):
        payload = b"\xef\xbb\xbfline\r\n\x00\xff"
        result = source.build_source_snapshot(request((file_entry(content=payload), file_entry("empty", b""))))
        self.assertEqual(result.content_for("src/a.py"), payload)
        self.assertEqual(result.content_for("empty"), b"")
        with self.assertRaises(source.SourceSnapshotError) as caught:
            result.content_for("SRC/A.PY")
        self.assertEqual(caught.exception.code, "unknown_path")

    def test_capture_and_portable_provenance(self):
        left = source.build_source_snapshot(request(captured_at_original="2026-12-01T10:00:00+08:00"))
        right = source.build_source_snapshot(request(captured_at_original="2026-12-01T02:00:00Z"))
        self.assertEqual(left.capture.captured_at, "2026-12-01T02:00:00.000000Z")
        self.assertEqual(left.capture.captured_at, right.capture.captured_at)
        self.assertNotEqual(left.snapshot_sha256, right.snapshot_sha256)
        unknown = source.build_source_snapshot(request())
        self.assertIsNone(unknown.capture.captured_at)
        self.assertEqual(unknown.capture.captured_at_provenance, "unknown")
        for value in ("yesterday", "2026-12-01T02:00:00", 1, "x" * 41):
            self.rejects("invalid_capture", request(captured_at_original=value))
        for caller in (provenance(source_id=""), provenance(source_id="C:/Users/private"),
                       provenance(source_id="api_key=value"), provenance(source_revision="")):
            self.rejects("invalid_provenance", request(provenance=caller))
        forged = provenance()
        forged.source_revision = 1
        self.rejects("invalid_provenance", request(provenance=forged))

    def test_immutability_and_projection_ownership(self):
        caller = provenance()
        result = source.build_source_snapshot(request((file_entry(),), provenance=caller))
        original = result.metadata()
        caller.source_revision = "changed"
        copy = result.metadata()
        copy["provenance"]["source_revision"] = "changed-again"
        copy["files"].clear()
        dto = result.provenance.to_model()
        dto.source_id = "changed"
        artifacts = result.artifact_models()
        artifacts[0].bytes = 0
        self.assertEqual(result.metadata(), original)
        with self.assertRaises(FrozenInstanceError):
            result.files[0].path = "changed"
        with self.assertRaises(FrozenInstanceError):
            result.provenance.source_revision = "changed"
        with self.assertRaises(FrozenInstanceError):
            result.id = None

    def test_uuid_collision_refuses_and_no_external_io_is_needed(self):
        constant = source.uuid5(source.NAMESPACE_URL, "synthetic collision")
        with patch.object(source, "uuid5", return_value=constant):
            self.rejects("identity_collision", request((file_entry(),)))
        with patch("builtins.open", side_effect=AssertionError("unexpected file I/O")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
             patch("socket.socket", side_effect=AssertionError("unexpected network")):
            result = source.build_source_snapshot(request((file_entry(),)))
            self.assertEqual(result.content_for("src/a.py"), b"hello\r\n")


if __name__ == "__main__":
    unittest.main()
