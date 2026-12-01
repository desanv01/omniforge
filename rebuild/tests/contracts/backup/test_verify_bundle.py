"""Synthetic stdin framing, integrity, command and pipe settlement cases only."""
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

from infra.backup import verify_bundle as command
from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance


ROOT = Path(__file__).resolve().parents[3]
COMMAND = [sys.executable, "-B", str(ROOT / "infra/backup/verify_bundle.py")]


def fixture():
    contents = {"artifact": b"\x00\xff\r\n\x80\x1a", "database": b"synthetic\x00dump\xff", "empty": b""}
    members = tuple(backup.BackupMember(name, "database_dump" if name == "database" else "artifact",
                                        name, len(data), hashlib.sha256(data).hexdigest())
                    for name, data in contents.items())
    manifest = backup.build_manifest(
        backup_id="synthetic-backup", snapshot_id="synthetic-snapshot",
        provenance=Provenance(source_system="synthetic", source_entity="backup",
                              source_id="fixture", migration_version="v1"), members=members)
    header = {"schema_version": 1, "kind": "backup_integrity_bundle", "manifest": manifest.metadata()}
    return header, b"".join(contents[member.member_id] for member in manifest.members)


def wire(header, payload):
    return command._canonical(header) + b"\n" + payload


class VerifyBundleTests(unittest.TestCase):
    def invoke(self, raw, argv=()):
        stdout, stderr = io.BytesIO(), io.BytesIO()
        status = command.main(argv, stdin=io.BytesIO(raw), stdout=stdout, stderr=stderr)
        return status, stdout.getvalue(), stderr.getvalue()

    def refuses(self, raw):
        self.assertEqual(self.invoke(raw), (2, b"", command.INVALID_INPUT))

    def test_binary_receipt_and_no_supplied_path_opens(self):
        header, payload = fixture()
        with patch("builtins.open", side_effect=AssertionError("No supplied path opens")):
            status, output, error = self.invoke(wire(header, payload))
        self.assertEqual((status, error), (0, b""))
        receipt = json.loads(output)
        self.assertEqual(receipt, {
            "schema_version": 1, "manifest_sha256": header["manifest"]["manifest_sha256"],
            "verified_members": 3, "verified_bytes": len(payload), "byte_integrity": "matched",
            "snapshot_consistency": "unverified", "credentials": "unverified", "restore": "unverified"})
        self.assertLess(len(output), command.MAX_RESULT_BYTES)
        self.assertNotIn(b"synthetic", output)

    def test_incomplete_changed_trailing_and_reordered_payload(self):
        header, payload = fixture()
        for changed in (b"", payload[:-1], payload + b"\x00", b"!" + payload[1:], payload[::-1]):
            with self.subTest(length=len(changed)):
                self.refuses(wire(header, changed))

    def test_manifest_closed_shapes_digest_order_types_and_limits(self):
        header, payload = fixture()
        cases = []
        for field, value in (("schema_version", True), ("kind", "other"), ("extra", "private-sentinel")):
            changed = copy.deepcopy(header)
            changed[field] = value
            cases.append(changed)
        for field, value in (("manifest_sha256", "0" * 64), ("schema_version", True),
                             ("snapshot_consistency", "verified"), ("extra", 1)):
            changed = copy.deepcopy(header)
            changed["manifest"][field] = value
            cases.append(changed)
        changed = copy.deepcopy(header)
        changed["manifest"]["members"].reverse()
        cases.append(changed)
        for field, value in (("bytes", True), ("bytes", backup.MAX_MEMBER_BYTES + 1),
                             ("member_id", "../private-sentinel"), ("extra", "x")):
            changed = copy.deepcopy(header)
            changed["manifest"]["members"][0][field] = value
            cases.append(changed)
        changed = copy.deepcopy(header)
        changed["manifest"]["members"] *= 22
        cases.append(changed)
        changed = copy.deepcopy(header)
        changed["manifest"]["members"][1]["member_id"] = "ARTIFACT"
        cases.append(changed)
        changed = copy.deepcopy(header)
        changed["manifest"]["provenance"]["source_id"] = "authorization: private-sentinel"
        cases.append(changed)
        for index, changed in enumerate(cases):
            with self.subTest(index=index):
                self.refuses(wire(changed, payload))

    def test_bounded_header_duplicate_keys_depth_encoding_numbers_and_framing(self):
        header, payload = fixture()
        valid = command._canonical(header)
        cases = (valid, b"\xff\n", valid + b"\r\n" + payload, b"[]\n",
                 b" " * command.MAX_HEADER_BYTES + b"\n", b"[" * 9 + b"]" * 9 + b"\n",
                 valid.replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1', 1) + b"\n",
                 valid.replace(b'"bytes":6', b'"bytes":6.0', 1) + b"\n",
                 valid.replace(b'"schema_version":1', b'"schema_version":NaN', 1) + b"\n",
                 valid.replace(b'"schema_version":1', b'"schema_version":123456789', 1) + b"\n")
        for index, raw in enumerate(cases):
            with self.subTest(index=index):
                self.refuses(raw)

    def test_chunk_bounds_short_reads_empty_member_and_no_payload_before_admission(self):
        header, payload = fixture()
        class ShortReads(io.BytesIO):
            def read(self, size=-1):
                self.assert_size(size)
                return super().read(min(size, 2))

            def assert_size(self, size):
                if not 0 < size <= backup.MAX_CHUNK_BYTES:
                    raise AssertionError("Unbounded payload read")
        result = command.verify_bundle(ShortReads(wire(header, payload)))
        self.assertEqual(result["verified_bytes"], len(payload))
        large = b"z" * (2 * backup.MAX_CHUNK_BYTES + 5)
        manifest = backup.build_manifest(
            backup_id="large", snapshot_id="large", provenance=Provenance.model_validate(
                header["manifest"]["provenance"]), members=(backup.BackupMember(
                    "database", "database_dump", "db", len(large), hashlib.sha256(large).hexdigest()),))
        large_header = {"schema_version": 1, "kind": "backup_integrity_bundle", "manifest": manifest.metadata()}
        class Bounded(io.BytesIO):
            requests = []

            def read(self, size=-1):
                if not 0 < size <= backup.MAX_CHUNK_BYTES:
                    raise AssertionError("Unbounded read")
                self.requests.append(size)
                return super().read(size)
        bounded = Bounded(wire(large_header, large))
        self.assertEqual(command.verify_bundle(bounded)["verified_bytes"], len(large))
        self.assertEqual(bounded.requests, [backup.MAX_CHUNK_BYTES, backup.MAX_CHUNK_BYTES, 5, 1])
        header["manifest"]["manifest_sha256"] = "0" * 64
        class Untouched(io.BytesIO):
            def read(self, size=-1):
                raise AssertionError("Malformed metadata must precede payload consumption")
        with self.assertRaises(ValueError):
            command.verify_bundle(Untouched(wire(header, payload)))

    def test_read_and_write_failures_and_partial_writes(self):
        header, payload = fixture()
        class BrokenRead(io.BytesIO):
            def read(self, size=-1):
                raise OSError("private-sentinel")
        stdout, stderr = io.BytesIO(), io.BytesIO()
        self.assertEqual(command.main((), stdin=BrokenRead(wire(header, payload)),
                                      stdout=stdout, stderr=stderr), 74)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), (b"", command.IO_FAILURE))
        class Partial(io.BytesIO):
            def write(self, value):
                return super().write(value[:3])
        stdout, stderr = Partial(), io.BytesIO()
        self.assertEqual(command.main((), stdin=io.BytesIO(wire(header, payload)),
                                      stdout=stdout, stderr=stderr), 0)
        self.assertEqual(stdout.getvalue(), self.invoke(wire(header, payload))[1])
        class BrokenWrite:
            def write(self, value):
                raise OSError("private-sentinel")
        self.assertEqual(command.main((), stdin=io.BytesIO(b"{}\n"), stdout=io.BytesIO(),
                                      stderr=BrokenWrite()), 74)

    def test_actual_command_valid_binary_incomplete_trailing_and_argv(self):
        header, payload = fixture()
        raw = wire(header, payload)
        for data, arguments, expected in ((raw, [], 0), (raw[:-1], [], 2),
                                           (raw + b"x", [], 2), (raw, ["private-sentinel"], 2)):
            with self.subTest(expected=expected, arguments=arguments):
                result = subprocess.run(COMMAND + arguments, input=data, capture_output=True,
                                        cwd=ROOT, timeout=15)
                self.assertEqual(result.returncode, expected)
                if expected:
                    self.assertEqual((result.stdout, result.stderr), (b"", command.INVALID_INPUT))
                else:
                    self.assertEqual(result.stderr, b"")
                    self.assertEqual(json.loads(result.stdout)["verified_bytes"], len(payload))

    def test_actual_closed_stdout_and_stderr_settle_74(self):
        header, payload = fixture()
        for closed in ("stdout", "stderr"):
            child = subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, cwd=ROOT)
            try:
                getattr(child, closed).close()
                child.stdin.write(wire(header, payload) if closed == "stdout" else b"{}\n")
                child.stdin.close()
                self.assertEqual(child.wait(timeout=15), 74)
                other = child.stderr if closed == "stdout" else child.stdout
                self.assertEqual(other.read(1024), command.IO_FAILURE if closed == "stdout" else b"")
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
                for stream in (child.stdin, child.stdout, child.stderr):
                    if not stream.closed:
                        stream.close()


if __name__ == "__main__":
    unittest.main()
