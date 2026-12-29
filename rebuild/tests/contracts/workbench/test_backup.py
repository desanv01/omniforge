"""In-memory identity and store adapters. No OS identity, database or container operations."""
from contextlib import contextmanager, redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from infra.core import install_profile as profile, workbench_backup as backup
from infra.core import workbench_backup_db as stores, workbench_backup_stream as stream

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM = None


class SyntheticPorts:
    def __init__(self):
        self.held = set()
        self.absent = Mock(return_value=None)

    def private(self, path, protected=False):
        if not path.exists():
            raise AssertionError("Expected synthetic path")

    @contextmanager
    def lock(self, path):
        if path in self.held:
            raise profile.ProfileError("operation_busy")
        self.held.add(path)
        try:
            yield object()
        finally:
            self.held.remove(path)


def prepare(root, ports, *, workbench, restore_pending=False):
    root.mkdir()
    for name in stores.STORES:
        for subdir in ("blobs", "staging"):
            (root / name / "artifacts" / subdir).mkdir(parents=True)
    ids = dict(core=str(uuid4()), history=str(uuid4()), principal_id=str(uuid4()), edition=backup.EDITION)
    profile.write(root, "restore.pending" if restore_pending else "personal.json",
                  profile.encoded(ids), ports, fresh=True)
    return ids


@skipUnless(AESGCM, "Workbench requires the e5-oidc cryptography extra")
class ProtectedBackupTests(TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root, self.dest = self.parent / "original", self.parent / "restored"
        self.target = self.parent / "synthetic.ofb"
        self.ports = SyntheticPorts()
        self.ids = prepare(self.root, self.ports, workbench=True)
        self.body = b"Second training citation" + b"x" * stream.CHUNK
        self.key = sha256(self.body).hexdigest()
        self.blob = Path("core/artifacts/blobs") / self.key
        (self.root / self.blob).write_bytes(self.body)
        (self.root / "setup-code.txt").write_bytes(b"excluded setup material")
        self.stores = {"history": b"synthetic history", "core": b"synthetic draft and cases"}
        self.observed = []
        self.enterContext(patch.object(backup.personal, "prepare", side_effect=prepare))
        self.enterContext(patch.object(stores, "quiet", side_effect=self.quiet))
        self.enterContext(patch.object(stores, "dump", side_effect=self.dump))
        self.enterContext(patch.object(stores, "load", side_effect=self.load))
        self.enterContext(patch.object(stream, "_dpapi", side_effect=self.protection))
        self.custody = AESGCM(AESGCM.generate_key(bit_length=256))

    def test_independent_material_and_unrelated_account(self):
        key = AESGCM.generate_key(bit_length=256)
        item = backup.create(self.root, self.target, self.ports, recovery_key=key)
        self.assertFalse(item["verified"])
        self.assertNotIn(key, self.target.read_bytes())
        self.assertNotIn(b"Second training citation", self.target.read_bytes())
        self.custody = AESGCM(AESGCM.generate_key(bit_length=256))
        for invalid in (None, b"", AESGCM.generate_key(bit_length=256)):
            with self.assertRaises(profile.ProfileError):
                backup.restore(self.target, self.dest, self.ports, expected_sha256=item["sha256"],
                               recovery_key=invalid)
            self.assertFalse(self.dest.exists())
        receipt = backup.restore(self.target, self.dest, self.ports, expected_sha256=item["sha256"],
                                 recovery_key=key)
        self.assertTrue(receipt["verified"])
        self.assertEqual((self.dest / self.blob).read_bytes(), self.body)
        self.assertTrue(backup.status(self.dest, self.ports)["verified"])

    def protection(self, raw, protect):
        if protect:
            nonce = uuid4().bytes[:12]
            return nonce + self.custody.encrypt(nonce, raw, None)
        return self.custody.decrypt(raw[:12], raw[12:], None)

    def quiet(self, root, ids, ports, *, new=False):
        self.assertIn(root, ports.held)
        self.observed.append((root, new))

    def dump(self, root, name, ids, ports, frames):
        self.assertIn(root, ports.held)
        frames.put(self.stores[name])
        frames.put(b"")
        if name == "history":
            frames.put(profile.encoded(["intercept_default_rules_v1"]))
        frames.put(sha256(self.stores[name]).hexdigest().encode())
        return {self.key: len(self.body)} if name == "core" else {}

    def load(self, root, name, ids, ports, frames):
        self.assertIn(root, ports.held)
        self.assertFalse((root / "personal.json").exists())
        self.assertEqual(profile.decode((root / "restore.pending").read_bytes()), ids)
        self.assertNotEqual(ids[name], self.ids[name])
        self.assertEqual(ids["principal_id"], self.ids["principal_id"])
        saved = b"".join(frames.section())
        self.assertEqual(saved, self.stores[name])
        if name == "history":
            self.assertEqual(stores.seed_flags(profile.decode(frames.take())),
                             [{"key": "intercept_default_rules_v1", "value": "done"}])
        self.assertEqual(frames.take(), sha256(saved).hexdigest().encode())
        return {self.key: len(self.body)} if name == "core" else {}

    def restore(self, expected, **options):
        return backup.restore(self.target, self.dest, self.ports, expected_sha256=expected, **options)

    def test_lost_source_requires_exact_absence_after_preflight_and_before_publication(self):
        result = backup.create(self.root, self.target, self.ports)
        before_write = Mock()
        expected = []
        for store in ("history", "core"):
            name = "omniforge-core-" + UUID(self.ids[store]).hex
            expected.extend([("container", name), ("volume", name + "-data")])

        with self.assertRaises(profile.ProfileError):
            self.restore("0" * 64)
        self.ports.absent.assert_not_called()
        for index, resource in enumerate(expected):
            for code in ("resource_exists", "tool_unavailable"):
                with self.subTest(resource=resource, code=code):
                    self.dest = self.parent / f"lost-{index}-{code}"
                    self.ports.absent.reset_mock()
                    self.ports.absent.side_effect = [None] * index + [profile.ProfileError(code)]
                    with self.assertRaises(profile.ProfileError) as failure:
                        self.restore(result["sha256"], before_write=before_write)
                    self.assertEqual(failure.exception.code, code)
                    self.assertEqual([c.args for c in self.ports.absent.call_args_list], expected[:index + 1])
                    before_write.assert_not_called()
                    self.assertFalse(self.dest.exists())
        self.dest = self.parent / "reappeared"
        self.ports.absent.reset_mock()
        self.ports.absent.side_effect = [None] * 7 + [profile.ProfileError("resource_exists")]
        with self.assertRaises(profile.ProfileError) as failure:
            self.restore(result["sha256"], before_write=before_write)
        self.assertEqual(failure.exception.code, "resource_exists")
        self.assertEqual([c.args for c in self.ports.absent.call_args_list], expected * 2)
        before_write.assert_called_once()
        self.assertTrue((self.dest / "restore.pending").is_file())
        self.assertFalse((self.dest / "personal.json").exists())
        self.assertFalse(backup.status(self.dest, self.ports)["verified"])

    def test_final_source_stop_and_proof_failure_keep_destination_unpublished(self):
        result = backup.create(self.root, self.target, self.ports)
        stage = backup._stage_proof
        for fault in ("stop_unconfirmed", "proof_unconfirmed"):
            with self.subTest(fault=fault):
                self.dest = self.parent / fault

                def fail_if_requested(code):
                    if fault == code:
                        self.assertIn(self.root, self.ports.held)
                        self.assertIn(self.dest, self.ports.held)
                        self.assertTrue((self.dest / "restore.pending").is_file())
                        self.assertFalse((self.dest / "personal.json").exists())
                        raise profile.ProfileError(code)

                def quiet(root, ids, ports, *, new=False):
                    self.quiet(root, ids, ports, new=new)
                    if root == self.root and self.dest.exists():
                        fail_if_requested("stop_unconfirmed")

                def write_proof(root, ports, ids, receipt):
                    if root == self.root:
                        fail_if_requested("proof_unconfirmed")
                    return stage(root, ports, ids, receipt)

                with patch.object(stores, "quiet", side_effect=quiet), \
                        patch.object(backup, "_stage_proof", side_effect=write_proof), \
                        self.assertRaises(profile.ProfileError) as failure:
                    self.restore(result["sha256"], source_root=self.root)
                self.assertEqual(failure.exception.code, fault)
                self.assertTrue((self.dest / "restore.pending").is_file())
                self.assertFalse((self.dest / "personal.json").exists())
                self.assertFalse(backup.status(self.dest, self.ports)["verified"])
                self.assertFalse(backup.status(self.root, self.ports)["verified"])

    def test_last_space_check_inside_lock_before_any_new_data(self):
        def blocked():
            self.assertIn(self.root, self.ports.held)
            raise profile.ProfileError("insufficient_space")

        with self.assertRaises(profile.ProfileError) as failure:
            backup.create(self.root, self.target, self.ports, before_write=blocked)
        self.assertEqual(failure.exception.code, "insufficient_space")
        self.assertFalse(self.target.exists())
        result = backup.create(self.root, self.target, self.ports)
        for source in (self.root, None):
            def reject():
                if source:
                    self.assertIn(source, self.ports.held)
                raise profile.ProfileError("insufficient_space")
            with self.assertRaises(profile.ProfileError) as failure:
                self.restore(result["sha256"], source_root=source, before_write=reject)
            self.assertEqual(failure.exception.code, "insufficient_space")
            self.assertFalse(self.dest.exists())

    def test_verified_only_after_independent_recovery_and_proof_binding(self):
        (self.root / "core/artifacts/staging/copy.stage").write_bytes(self.body)
        result = backup.create(self.root, self.target, self.ports)
        raw = self.target.read_bytes()
        self.assertEqual((result["sha256"], result["bytes"]), (sha256(raw).hexdigest(), len(raw)))
        self.assertFalse(result["verified"])
        self.assertFalse(backup.status(self.root, self.ports)["verified"])
        for secret in (b"excluded setup material", self.key.encode(), self.body[:24], *self.stores.values()):
            self.assertNotIn(secret, raw)
        proof = self.restore(result["sha256"], source_root=self.root)
        self.assertTrue(proof["verified"])
        self.assertEqual(proof, backup.status(self.root, self.ports))
        self.assertEqual(proof, backup.status(self.dest, self.ports))
        restored = profile.decode((self.dest / "personal.json").read_bytes())
        self.assertEqual(restored["principal_id"], self.ids["principal_id"])
        self.assertFalse((self.dest / "restore.pending").exists())
        self.assertEqual((self.dest / self.blob).read_bytes(), self.body)
        self.assertFalse((self.dest / "setup-code.txt").exists())
        self.assertIn((self.dest, True), self.observed)
        self.assertIn((self.dest, False), self.observed)
        (self.root / backup.PROOF).write_bytes((self.dest / backup.PROOF).read_bytes())
        self.assertFalse(backup.status(self.root, self.ports)["verified"])
        (self.dest / backup.PROOF).write_bytes(b"verified")
        self.assertFalse(backup.status(self.dest, self.ports)["verified"])

    def test_failed_destination_publication_preserves_previous_source_proof(self):
        first = backup.create(self.root, self.target, self.ports)
        previous = self.restore(first["sha256"], source_root=self.root)
        saved = (self.root / backup.PROOF).read_bytes()
        self.target = self.parent / "second.ofb"
        second = backup.create(self.root, self.target, self.ports)
        for failure in (OSError, KeyboardInterrupt):
            with self.subTest(failure=failure):
                self.dest = self.parent / failure.__name__
                with patch.object(backup.os, "rename", side_effect=failure) as rename:
                    with self.assertRaises(KeyboardInterrupt if failure is KeyboardInterrupt else profile.ProfileError):
                        self.restore(second["sha256"], source_root=self.root)
                    rename.assert_called_once_with(self.dest / "restore.pending", self.dest / "personal.json")
                self.assertEqual((self.root / backup.PROOF).read_bytes(), saved)
                self.assertEqual(backup.status(self.root, self.ports), previous)
                self.assertFalse(backup.status(self.dest, self.ports)["verified"])
                self.assertTrue((self.dest / "restore.pending").is_file())
                self.assertFalse((self.dest / "personal.json").exists())

    def test_late_source_proof_failure_reports_already_published_destination(self):
        result = backup.create(self.root, self.target, self.ports)
        replace, read = backup.os.replace, profile.read

        def promote(staged, target):
            if target == self.root / backup.PROOF and fault == "promote":
                raise OSError("private path")
            return replace(staged, target)

        def readback(root, name, ports):
            if root == self.root and name == backup.PROOF and fault == "readback":
                raise OSError("private path")
            return read(root, name, ports)

        for fault in ("promote", "readback"):
            with self.subTest(fault=fault):
                self.dest = self.parent / fault
                output = StringIO()
                with patch.object(backup.os, "replace", side_effect=promote), \
                        patch.object(profile, "read", side_effect=readback), redirect_stdout(output):
                    code = backup.main(["restore", str(self.target), str(self.dest), result["sha256"],
                                        "--source-root", str(self.root)], ports=self.ports)
                self.assertEqual(code, 1)
                self.assertEqual(json.loads(output.getvalue()), {
                    "status": "destination_published", "code": "destination_published_source_proof_unconfirmed"})
                self.assertTrue((self.dest / "personal.json").is_file())
                self.assertFalse((self.dest / "restore.pending").exists())
                restored = backup.status(self.dest, self.ports)
                self.assertTrue(restored["verified"])
                self.assertEqual(restored["sha256"], result["sha256"])
                if fault == "promote":
                    self.assertFalse(backup.status(self.root, self.ports)["verified"])

    def test_active_partial_wrong_profile_or_occupied_target(self):
        with self.ports.lock(self.root), self.assertRaises(profile.ProfileError):
            backup.create(self.root, self.target, self.ports)
        self.assertFalse(self.target.exists())
        with patch.object(stores, "quiet", side_effect=profile.ProfileError("stop_unconfirmed")):
            with self.assertRaises(profile.ProfileError):
                backup.create(self.root, self.target, self.ports)
        self.assertFalse(self.target.exists())
        result = backup.create(self.root, self.target, self.ports)
        with self.assertRaises(profile.ProfileError):
            backup.create(self.root, self.target, self.ports)
        wrong = self.parent / "other"
        prepare(wrong, self.ports, workbench=True)
        with self.assertRaises(profile.ProfileError):
            self.restore(result["sha256"], source_root=wrong)
        self.assertFalse(self.dest.exists())
        self.dest.mkdir()
        with self.assertRaises(profile.ProfileError):
            self.restore(result["sha256"])
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_cli_and_incompatible_version_fail_closed_before_any_reservation(self):
        def run(*args):
            output = StringIO()
            with redirect_stdout(output):
                result = backup.main([str(arg) for arg in args], ports=self.ports)
            self.assertNotIn(str(self.root), output.getvalue())
            return result, json.loads(output.getvalue())

        code, saved = run("create", self.root, self.target)
        self.assertEqual((code, saved["status"]), (0, "created"))
        with patch.object(stores, "SCHEMA", "synthetic-future-migration"):
            code, failure = run("restore", self.target, self.dest, saved["sha256"])
            self.assertEqual((code, failure["code"]), (1, "unsupported_backup"))
            self.assertFalse(self.dest.exists())
        code, proof = run("restore", self.target, self.dest, saved["sha256"], "--source-root", self.root)
        self.assertEqual((code, proof["verified"]), (0, True))
        self.assertEqual(run("status", self.root), (0, proof))

    def test_corrupt_unverified_or_other_identity_precedes_preparation(self):
        result = backup.create(self.root, self.target, self.ports)
        raw = self.target.read_bytes()
        with self.assertRaises(profile.ProfileError):
            self.restore("0" * 64)
        for changed in (raw[:-1], raw[:500] + bytes([raw[500] ^ 1]) + raw[501:], raw + b"tail"):
            self.target.write_bytes(changed)
            with self.assertRaises(profile.ProfileError):
                self.restore(sha256(changed).hexdigest())
            self.assertFalse(self.dest.exists())
        self.target.write_bytes(raw)
        self.custody = AESGCM(AESGCM.generate_key(bit_length=256))
        with self.assertRaises(profile.ProfileError):
            self.restore(result["sha256"])
        self.assertFalse(self.dest.exists())

    def test_interruption_immediately_after_preparation_has_no_launch_pointer(self):
        result = backup.create(self.root, self.target, self.ports)

        def interrupted(*args, **kwargs):
            self.assertEqual(kwargs, {"workbench": True, "restore_pending": True})
            prepare(*args, **kwargs)
            raise KeyboardInterrupt

        with patch.object(backup.personal, "prepare", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.restore(result["sha256"], source_root=self.root)
        self.assertTrue((self.dest / "restore.pending").is_file())
        self.assertFalse((self.dest / "personal.json").exists())
        self.assertFalse(backup.status(self.dest, self.ports)["verified"])
        self.assertFalse(backup.status(self.root, self.ports)["verified"])
        stores.load.assert_not_called()

    def test_interrupted_restore_never_activates_retry_uses_new_root(self):
        result = backup.create(self.root, self.target, self.ports)
        with patch.object(stores, "load", side_effect=OSError("synthetic failure")):
            with self.assertRaises(profile.ProfileError) as caught:
                self.restore(result["sha256"], source_root=self.root)
        self.assertNotIn("synthetic failure", str(caught.exception))
        self.assertFalse((self.dest / "personal.json").exists())
        pending = profile.decode((self.dest / "restore.pending").read_bytes())
        self.assertEqual(pending["principal_id"], self.ids["principal_id"])
        self.assertFalse(backup.status(self.root, self.ports)["verified"])
        with self.assertRaises(profile.ProfileError):
            self.restore(result["sha256"])
        self.dest = self.parent / "new"
        self.assertTrue(self.restore(result["sha256"])["verified"])
        self.assertFalse(backup.status(self.root, self.ports)["verified"])

    def test_proof_failure_keeps_launch_pointer_unpublished(self):
        result = backup.create(self.root, self.target, self.ports)
        with patch.object(stream, "protect", side_effect=OSError("synthetic protection failure")):
            with self.assertRaises(profile.ProfileError):
                self.restore(result["sha256"], source_root=self.root)
        self.assertFalse((self.dest / "personal.json").exists())
        self.assertFalse(backup.status(self.dest, self.ports)["verified"])
        self.assertFalse(backup.status(self.root, self.ports)["verified"])

    def test_unverified_blob_or_unsettled_staging_blocks_capture(self):
        (self.root / self.blob).write_bytes(b"!" * len(self.body))
        with self.assertRaises(profile.ProfileError):
            backup.create(self.root, self.target, self.ports)
        (self.root / self.blob).write_bytes(self.body)
        (self.root / "core/artifacts/staging/partial").touch()
        with self.assertRaises(profile.ProfileError):
            backup.create(self.root, self.parent / "second.ofb", self.ports)

    def test_transfer_size_and_protocol_limits(self):
        file = BytesIO()
        writer = stream.Frames(file, writing=True)
        with self.assertRaises(profile.ProfileError):
            writer.put(b"x" * (stream.CHUNK + 1))
        writer.put(b"complete")
        raw = file.getvalue()
        for delta in (-1, 0, 1):
            with patch.object(stream, "LIMIT", len(raw) + delta):
                reader = stream.Frames(BytesIO(raw), writing=False)
                if delta >= 0:
                    reader.finish(sha256(raw).hexdigest())
                else:
                    with self.assertRaises(profile.ProfileError):
                        reader.finish(sha256(raw).hexdigest())


class StoreGuardTests(TestCase):
    def setUp(self):
        self.owner = uuid4()
        self.space = SimpleNamespace(id=uuid4(), owner_id=self.owner, generation=uuid4(), enabled=True)
        self.scope = stores.access.Scope(self.space.id, self.owner, self.space.generation)
        self.conn = Mock()
        self.conn.exec_driver_sql.return_value.scalar_one.return_value = False
        self.conn.exec_driver_sql.return_value.scalars.return_value.all.return_value = [self.owner]
        self.conn.execute.return_value.all.return_value = [self.space]
        self.enterContext(patch.object(stores.db, "migration_at", return_value=stores.SCHEMA))

    def test_source_and_destination_require_exactly_one_enabled_owner_space(self):
        for restored in (False, True):
            for rows in ([], [self.space, self.space], [SimpleNamespace(owner_id=uuid4(), enabled=True)],
                         [SimpleNamespace(owner_id=self.owner, enabled=False)]):
                self.conn.execute.return_value.all.return_value = rows
                with self.assertRaises(stores.access.Problem):
                    stores._check(self.conn, "core", self.owner, restored=restored)
            self.conn.execute.return_value.all.return_value = [self.space]
            self.assertEqual(stores._check(self.conn, "core", self.owner, restored=restored), self.scope)

    def test_rotation_matches_previous_generation_and_rechecks_current_scope(self):
        generation = uuid4()
        returned = self.conn.execute.return_value.scalars.return_value.all
        for generations in ([], [generation, generation], [self.space.generation], [None]):
            returned.return_value = generations
            with self.assertRaises(profile.ProfileError):
                stores._rotate_space(self.conn, self.scope)
        returned.return_value = [generation]
        with self.assertRaises(profile.ProfileError):
            stores._rotate_space(self.conn, self.scope)
        self.space.generation = generation
        stores._rotate_space(self.conn, self.scope)
        update, check = self.conn.execute.call_args_list[-2:]
        self.assertEqual(update.args[1], {"space": self.scope.id, "owner": self.owner,
                                         "previous": self.scope.generation})
        self.assertIn("RETURNING generation", str(update.args[0]))
        self.assertIn("FROM workbench_spaces", str(check.args[0]))

    def test_restore_and_unsettled_review_guards_apply_to_both_directions(self):
        for restored in (False, True):
            for table in ("case_restore", "review_actions"):
                def query(sql):
                    result = Mock()
                    result.scalars.return_value.all.return_value = [self.owner]
                    result.scalar_one.return_value = f"FROM {table} " in sql
                    return result

                self.conn.exec_driver_sql.side_effect = query
                with self.assertRaises(profile.ProfileError):
                    stores._check(self.conn, "core", self.owner, restored=restored)
                guard = self.conn.exec_driver_sql.call_args.args[0]
                if table == "case_restore":
                    self.assertIn("state IN ('pending','reviewed')", guard)
                else:
                    self.assertIn("status IN ('cleanup_pending','running','cancel_requested') OR ", guard)
                    self.assertIn("(status='planned' AND (deadline IS NULL OR deadline > clock_timestamp()))", guard)

    def test_fixed_binding_revoke_only_on_restore_and_no_other_grants(self):
        for restored in (False, True):
            self.conn.reset_mock()
            stores._binding_privileges(self.conn, restored=restored)
            statements = [call.args[0] for call in self.conn.exec_driver_sql.call_args_list]
            self.assertEqual(len(statements), 3 if restored else 1)
            if restored:
                self.assertIn("REVOKE ALL ON TABLE public.owner_oidc_state", statements[0])
                self.assertIn("public.owner_oidc_history FROM PUBLIC", statements[0])
                self.assertIn("REVOKE ALL ON FUNCTION public.guard_owner_oidc_state()", statements[1])
                self.assertIn("public.record_owner_oidc_state()", statements[1])
                self.assertIn("public.retain_owner_oidc_history() FROM PUBLIC", statements[1])
            self.assertIn("acldefault('f',p.proowner)", statements[-1])
            self.assertIn("a.grantee<>p.proowner", statements[-1])
            self.assertIn("a.grantee<>c.relowner", statements[-1])
            self.assertIn("aclexplode(col.attacl)", statements[-1])
            self.conn.exec_driver_sql.return_value.scalar_one.return_value = True
            with self.assertRaises(profile.ProfileError):
                stores._binding_privileges(self.conn, restored=restored)
            self.conn.exec_driver_sql.return_value.scalar_one.return_value = False

    def test_container_transfer_uses_pinned_id_local_tool_and_omits_history_settings(self):
        receipt = dict(container_id="a" * 64, role="synthetic", database="training")
        ports = Mock(docker="synthetic-docker.exe")
        for loading in (False, True):
            process = Mock()
            process.wait.return_value = 0
            process.poll.return_value = 0
            with patch.object(stores.subprocess, "CREATE_NO_WINDOW", 0, create=True), \
                    patch.object(stores.subprocess, "Popen", return_value=process) as spawn:
                with stores._transfer(ports, receipt, "history", loading=loading):
                    pass
                args = spawn.call_args.args[0]
                self.assertIn(receipt["container_id"], args)
                self.assertIn("--no-password", args)
                self.assertIn("--no-owner", args)
                self.assertIn("--no-acl", args)
                if loading:
                    self.assertIn("--single-transaction", args)
                    self.assertIn("pg_restore", args)
                else:
                    self.assertIn("--exclude-table-data=public.settings", args)
                    self.assertIn("pg_dump", args)

    def test_authentication_and_changed_seed_markers_cannot_be_restored(self):
        for names in (["auth.password_hash"], ["auth.workbench_recovery_v1"], ["unrecognized"],
                      ["interactive_shell_default_v1"] * 2, {"intercept_default_rules_v1": "changed"}):
            with self.assertRaises(profile.ProfileError):
                stores.seed_flags(names)

    def test_clean_stop_requires_positive_evidence_for_both_stores(self):
        ids = {"history": "a", "core": "b"}
        clean = dict(Running=False, Status="exited", Pid=0, ExitCode=0, OOMKilled=False)
        ports = Mock()
        ports.lock = lambda path: SyntheticPorts().lock(path)
        root = Path("synthetic")
        with patch.object(profile, "checked", side_effect=lambda path, ports, lock_handle:
                          dict(installation_id=ids[path.name], image_id=profile.IMAGE)):
            with patch.object(profile, "owned", return_value=clean):
                stores.quiet(root, ids, ports)
            for delta in (dict(Running=True), dict(Pid=7), dict(ExitCode=1),
                          dict(OOMKilled=True), dict(Status="created")):
                with patch.object(profile, "owned", side_effect=[clean, clean | delta]):
                    with self.assertRaises(profile.ProfileError):
                        stores.quiet(root, ids, ports)
