"""Synthetic stores, profile locks and protection. Never run a binary or access a daemon."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch
from uuid import uuid4

from infra.core import install_profile as profile, workbench_backup as recovery, workbench_update as update
from infra.core import workbench_backup_db as stores, workbench_backup_stream as stream
from tests.contracts.workbench.test_backup import AESGCM, SyntheticPorts, prepare


@skipUnless(AESGCM, "Protected Workbench backup requires the cryptography extra")
class UpdateTests(TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.a, self.b = self.parent / "previous", self.parent / "candidate"
        self.ports = SyntheticPorts()
        self.now = datetime.now(timezone.utc) - timedelta(hours=1)
        self.ended, self.seals, self.probes = {}, {}, []
        self.enterContext(patch.object(recovery, "_now", side_effect=self.tick))
        self.enterContext(patch.object(stream, "_dpapi", side_effect=self.seal))
        self.enterContext(patch.object(profile, "checked", side_effect=self.checked))
        self.enterContext(patch.object(profile, "owned", side_effect=self.owned))
        self.enterContext(patch.object(recovery.personal, "prepare", side_effect=prepare))
        self.enterContext(patch.object(stores, "quiet"))
        self.enterContext(patch.object(stores, "dump", side_effect=self.dump))
        self.enterContext(patch.object(stores, "load", side_effect=self.load))
        self.data = b"synthetic case with two citations"
        self.ids = prepare(self.a, self.ports, workbench=True)
        self.blob = b"synthetic cited bytes"
        self.manifest = {sha256(self.blob).hexdigest(): len(self.blob)}
        self.relative = Path("core/artifacts/blobs") / next(iter(self.manifest))
        (self.a / self.relative).write_bytes(self.blob)
        self.original = self.build(self.a, 12)
        self.source = self.archive(self.a, self.b)
        self.candidate = self.build(self.b, 13)
        self.first = self.snapshot(self.a)
        self.options = dict(previous=self.original, proposed=self.candidate, backup=self.source, check=self.probe)

    def tick(self):
        self.now += timedelta(seconds=1)
        return self.now.isoformat()

    def seal(self, raw, protect):
        if protect:
            identifier = uuid4().bytes
            self.seals[identifier] = raw
            return identifier
        return self.seals[raw]

    def checked(self, path, ports, *, lock_handle):
        self.assertTrue({path.parent, path} <= ports.held)
        identifier = recovery._profile(path.parent, ports)[path.name]
        return dict(installation_id=identifier, image_id=profile.IMAGE,
                    container_id=profile.digest(identifier), volume_pin=profile.digest(["volume", identifier]))

    def owned(self, path, receipt, ports):
        end = self.ended.setdefault(path.parent, self.now.isoformat())
        return dict(Running=False, Status="exited", Pid=0, ExitCode=0, OOMKilled=False,
                    StartedAt=end, FinishedAt=end)

    def dump(self, root, name, ids, ports, frames):
        self.ended[root] = self.tick()
        frames.put(self.data)
        frames.put(b"")
        if name == "history":
            frames.put(profile.encoded([]))
        frames.put(sha256(self.data).hexdigest().encode())
        return self.manifest if name == "core" else {}

    def load(self, root, name, ids, ports, frames):
        self.ended[root] = self.tick()
        self.assertEqual(b"".join(frames.section()), self.data)
        if name == "history":
            self.assertEqual(profile.decode(frames.take()), [])
        self.assertEqual(frames.take(), sha256(self.data).hexdigest().encode())
        return self.manifest if name == "core" else {}

    def archive(self, root, destination):
        path = self.parent / (destination.name + ".ofb")
        result = recovery.create(root, path, self.ports)
        recovery.restore(path, destination, self.ports, expected_sha256=result["sha256"], source_root=root)
        return update.Archive(path, result["sha256"])

    @staticmethod
    def build(root, sequence):
        raw = f"synthetic release {sequence}".encode()
        (root / "omniforge.exe").write_bytes(raw)
        return update.Build(sequence, sha256(raw).hexdigest())

    @staticmethod
    def snapshot(root):
        return {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}

    def probe(self, root, build, archive):
        self.assertFalse(self.ports.held)
        self.probes.append(root)
        self.ended[root] = self.tick()
        return update.evidence(root, self.ports, build, archive, authenticated=True,
                               case_reopened=True, citation_verified=True)

    def accept(self, **options):
        return update.accept(self.a, self.b, self.ports, **{**self.options, **options})

    def rollback(self, newer, **options):
        return update.rollback(self.a, self.b, self.ports, newer=newer, **{**self.options, **options})

    def test_rehearsal_returns_only_explicit_guidance_and_keeps_newer_copy(self):
        result = self.accept()
        self.assertEqual(result, dict(status="accepted", sequence=13, sha256=self.candidate.sha256,
                                     automatic_cutover=False, backup_sha256=self.source.sha256, newer_sha256=None))
        self.assertEqual(self.first, self.snapshot(self.a))
        self.assertNotIn(str(self.parent), str(result))
        self.data += b" plus newer case work"
        newer = self.archive(self.b, self.parent / "newer-verification")
        newer_files = self.snapshot(self.b)
        result = self.rollback(newer)
        self.assertEqual(self.probes, [self.b, self.a])
        self.assertEqual(result, dict(status="rollback_ready", sequence=12, sha256=self.original.sha256,
                                     automatic_cutover=False, backup_sha256=self.source.sha256,
                                     newer_sha256=newer.sha256))
        self.assertEqual(self.first, self.snapshot(self.a))
        self.assertEqual(newer_files, self.snapshot(self.b))
        self.assertEqual(sha256(newer.path.read_bytes()).hexdigest(), newer.sha256)

    def test_no_migration_on_wrong_build_or_unknown_schema(self):
        for fields in (dict(sequence=True), dict(sequence=11), dict(sequence=12),
                       dict(sha256=self.original.sha256), dict(sha256="f"*64),
                       dict(schema="0015_review_journal"), dict(schema="9000_future"),
                       dict(edition="other-edition")):
            with self.subTest(fields=fields), self.assertRaises(profile.ProfileError):
                self.accept(proposed=replace(self.candidate, **fields))
        self.assertFalse(self.probes)
        self.assertEqual(self.first, self.snapshot(self.a))

    def test_wrong_copy_pending_active_or_wrong_owner(self):
        with self.assertRaises(profile.ProfileError):
            update.accept(self.a, self.a, self.ports, **self.options)
        with self.ports.lock(self.a), self.assertRaises(profile.ProfileError):
            self.accept()
        with patch.object(profile, "owned", return_value={"Running": True}), self.assertRaises(profile.ProfileError):
            self.accept()
        pending = self.b / "restore.pending"
        pending.write_bytes(b"incomplete")
        with self.assertRaises(profile.ProfileError):
            self.accept()
        pending.unlink()
        ids = recovery._profile(self.b, self.ports)
        for wrong in (dict(ids, principal_id=str(uuid4())), dict(ids, core=self.ids["core"]),
                      dict(ids, edition="personal-review-v1")):
            (self.b / "personal.json").write_bytes(profile.encoded(wrong))
            with self.assertRaises(profile.ProfileError):
                self.accept()
        self.assertFalse(self.probes)

    def test_unverified_or_substituted_or_corrupt_backup(self):
        fresh = self.parent / "unverified.ofb"
        result = recovery.create(self.a, fresh, self.ports)
        with self.assertRaises(profile.ProfileError):
            self.accept(backup=update.Archive(fresh, result["sha256"]))
        with self.assertRaises(profile.ProfileError):
            self.accept(backup=replace(self.source, sha256="a"*64))
        self.source.path.write_bytes(self.source.path.read_bytes()[:-1])
        with self.assertRaises(profile.ProfileError):
            self.accept()
        self.assertFalse(self.probes)

    def test_independent_receipt_cannot_be_rebound_to_another_copy(self):
        replacement = self.parent / "other"
        recovery.restore(self.source.path, replacement, self.ports, expected_sha256=self.source.sha256)
        self.build(replacement, 13)
        with self.assertRaises(profile.ProfileError):
            update.accept(self.a, replacement, self.ports, **self.options)
        (replacement / recovery.PROOF).write_bytes((self.b / recovery.PROOF).read_bytes())
        with self.assertRaises(profile.ProfileError):
            update.accept(self.a, replacement, self.ports, **self.options)
        self.assertFalse(self.probes)

    def test_refuse_fabricated_health_incomplete_citation_and_stale_stop_evidence(self):
        for bad in (True, None, {"ok": True}):
            with self.assertRaises(profile.ProfileError):
                self.accept(check=Mock(return_value=bad))
        for key in ("authenticated", "case_reopened", "citation_verified"):
            fields = dict(authenticated=True, case_reopened=True, citation_verified=True)
            fields[key] = 1
            with self.assertRaises(profile.ProfileError):
                update.evidence(self.b, self.ports, self.candidate, self.source, **fields)
        wrong = self.probe(self.a, self.original, self.source)
        with self.assertRaises(profile.ProfileError):
            self.accept(check=Mock(return_value=wrong))
        old = self.probe(self.b, self.candidate, self.source)
        self.ended[self.b] = self.tick()
        with self.assertRaises(profile.ProfileError):
            self.accept(check=Mock(return_value=old))
        self.assertFalse((self.b / update.PROOF).exists())

    def test_failed_migration_and_interrupted_commit_never_touch_original(self):
        for failure in (ValueError("synthetic migration failed"), KeyboardInterrupt()):
            with self.assertRaises((profile.ProfileError, KeyboardInterrupt)):
                self.accept(check=Mock(side_effect=failure))
            self.assertFalse((self.b / update.PROOF).exists())
            self.assertEqual(self.first, self.snapshot(self.a))
        with patch.object(update.os, "rename", side_effect=KeyboardInterrupt()), self.assertRaises(KeyboardInterrupt):
            self.accept()
        self.assertFalse((self.b / update.PROOF).exists())
        self.assertEqual(self.first, self.snapshot(self.a))
        self.assertEqual(self.accept()["status"], "accepted")
        with self.assertRaises(profile.ProfileError):
            self.accept()

    def test_binary_or_non_target_activity_during_probe_invalidates_decision(self):
        def changed(*args):
            receipt = self.probe(*args)
            self.ended[self.a] = self.tick()
            return receipt

        end = self.ended[self.a]
        with self.assertRaises(profile.ProfileError):
            self.accept(check=changed)
        self.ended[self.a] = end

        def replaced(*args):
            receipt = self.probe(*args)
            self.build(self.b, 14)
            return receipt

        with self.assertRaises(profile.ProfileError):
            self.accept(check=replaced)
        self.assertEqual(self.probes, [self.b, self.b])
        self.assertFalse((self.b / update.PROOF).exists())
        self.assertEqual(self.first, self.snapshot(self.a))

    def test_proof_predating_restore_or_original_backup_with_later_activity(self):
        unchecked = update.evidence(self.b, self.ports, self.candidate, self.source,
                                    authenticated=True, case_reopened=True, citation_verified=True)
        with self.assertRaises(profile.ProfileError):
            self.accept(check=Mock(return_value=unchecked))
        self.ended[self.a] = self.tick()
        with self.assertRaises(profile.ProfileError):
            self.accept()
        self.assertFalse(self.probes)

    def test_same_size_changed_artifact_is_not_a_verified_copy(self):
        (self.b / self.relative).write_bytes(b"x" * len(self.blob))
        with self.assertRaises(profile.ProfileError):
            self.accept()
        self.assertEqual((self.a / self.relative).read_bytes(), self.blob)
        self.assertFalse(self.probes)

    def test_return_requires_newly_verified_candidate_backup_and_valid_acceptance(self):
        self.accept()
        for newer in (None, self.source, replace(self.source, sha256="0"*64)):
            with self.assertRaises(profile.ProfileError):
                self.rollback(newer)
        raw = self.parent / "only-created.ofb"
        saved = recovery.create(self.b, raw, self.ports)
        with self.assertRaises(profile.ProfileError):
            self.rollback(update.Archive(raw, saved["sha256"]))
        fresh = self.archive(self.b, self.parent / "independent")
        with self.assertRaises(profile.ProfileError):
            self.rollback(fresh, previous=replace(self.original, sequence=10))
        (self.b / update.PROOF).write_bytes(b"changed")
        with self.assertRaises(profile.ProfileError):
            self.rollback(fresh)
        self.assertEqual(self.probes, [self.b])

    def test_return_blocks_newer_activity_and_requires_previous_build_check(self):
        self.accept()
        fresh = self.archive(self.b, self.parent / "independent")
        with self.assertRaises(profile.ProfileError):
            self.rollback(fresh, check=Mock(return_value=True))
        self.ended[self.b] = self.tick()
        with self.assertRaises(profile.ProfileError):
            self.rollback(fresh)
        self.assertEqual(self.probes, [self.b])
        self.assertEqual(self.first, self.snapshot(self.a))
