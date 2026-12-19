"""Pure/mocked managed-import boundaries; no event loop, database or service."""
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4

from infra.core.import_recover import parse_input
from infra.core import import_recover
from services.api import import_activation as activation, evidence_import as imports
from services.api.errors import Problem
from services.api.settings import Settings, import_config
from services.api.streams import PrincipalContext


URL = "postgresql+psycopg://managed:public-synthetic@127.0.0.1:5432/omniforge_rebuild_app_ci"


class ApplicationContracts(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd().parent / "analysis" / "contract-managed-root"
        self.manifest = self.root / "import-application.json"
        self.settings = SimpleNamespace(artifact_root=self.root, imports=self.manifest, database_url=URL)
        self.active = activation.ApplicationActivation(self.settings, self.root, self.manifest, "123", "a" * 64, uuid4())

    def test_closed_opt_in_raw_paths_and_routing(self):
        block = {"profile": "local-managed-v1", "manifest": str(self.manifest)}
        with patch.dict(activation.os.environ, {}, clear=True):
            self.assertEqual(import_config(block, str(self.root), URL), self.manifest)
            for changed in ({**block, "extra": 1}, {**block, "profile": "unknown"}, {**block, "manifest": "relative"}):
                with self.assertRaises(ValueError):
                    import_config(changed, str(self.root), URL)
            for suffix in ("?host=remote", "?hostaddr=10.0.0.1", "?service=other"):
                with self.assertRaises(ValueError):
                    import_config(block, self.root, URL + suffix)
            with self.assertRaises(ValueError):
                import_config(block, str(self.root) + "/./", URL)
            with patch.dict(activation.os.environ, {"PGHOSTADDR": "10.0.0.1"}):
                with self.assertRaises(ValueError):
                    import_config(block, self.root, URL)

    def test_duplicate_opt_in_rejected_legacy_duplicate_behavior_retained(self):
        base = {"database_url": URL, "artifact_root": str(self.root)}
        raw = json.dumps({**base, "imports": {"profile": "local-managed-v1", "manifest": str(self.manifest)}})
        duplicate = raw[:-1] + ',"imports":{"profile":"local-managed-v1","manifest":' + json.dumps(str(self.manifest)) + "}}"
        with patch.dict(activation.os.environ, {"OMNIFORGE_CONFIG": "supplied-test-config"}, clear=True), \
                patch.object(Path, "read_text", return_value=duplicate):
            with self.assertRaises(ValueError):
                Settings.from_env()
        legacy = json.dumps(base)[:-1] + ',"unused":1,"unused":2}'
        with patch.dict(activation.os.environ, {"OMNIFORGE_CONFIG": "supplied-test-config"}, clear=True), \
                patch.object(Path, "read_text", return_value=legacy):
            self.assertIsNone(Settings.from_env().imports)

    def test_unsupported_platform_refuses_without_database(self):
        with patch.object(activation.sys, "platform", "win32"), patch.object(activation, "read_record") as read:
            with self.assertRaises(Problem):
                activation.ApplicationActivation.load(self.settings)
            read.assert_not_called()

    def test_durable_record_fsync_precedes_directory_and_failure_refuses(self):
        class Supplied(io.BytesIO):
            def fileno(self):
                return 123
        info = SimpleNamespace(st_mode=0o100600, st_uid=1, st_size=2)
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "resolve", return_value=self.manifest), \
                patch.object(activation, "open_flags", return_value=1), patch.object(activation.os, "open", return_value=123), \
                patch.object(activation.os, "fdopen", side_effect=lambda *a, **k: Supplied(b"{}")), \
                patch.object(activation, "storage_paths"), \
                patch.object(activation.os, "getuid", return_value=1, create=True), \
                patch.object(activation.os, "fstat", return_value=info), \
                patch.object(activation.os, "fsync", side_effect=OSError("supplied fsync failure")), \
                patch.object(activation, "sync_directory") as directory:
            with self.assertRaises(OSError):
                activation.read_record(self.manifest, durable=True)
            directory.assert_not_called()

    def test_partial_initialization_never_mints_new_uuid(self):
        engine = MagicMock()
        with patch.object(activation, "platform"), patch.object(activation, "private_directory"), \
                patch.object(activation, "storage_paths"), \
                patch.object(activation, "import_config"), patch.object(activation, "connection_identity", return_value="123"), \
                patch.object(Path, "stat", return_value=SimpleNamespace(st_dev=1)), \
                patch.object(Path, "exists", return_value=True), patch.object(activation, "installation_lock") as lock, \
                patch.object(activation, "uuid4") as mint:
            with self.assertRaises(Problem):
                activation.setup(self.settings, engine)
            mint.assert_not_called()
            lock.assert_not_called()
            engine.begin.assert_not_called()

    def test_stable_initialization_lock_ignores_minted_identity(self):
        other = activation.ApplicationActivation(self.settings, self.root, self.manifest, "123", "b" * 64, uuid4())
        self.assertEqual(activation.context_key(self.active.settings), activation.context_key(other.settings))
        self.assertNotEqual(self.active.installation, other.installation)
        forwarded = SimpleNamespace(artifact_root=self.root, database_url=URL.replace(":5432/", ":6543/"))
        self.assertEqual(activation.context_key(self.settings), activation.context_key(forwarded))

    def test_grant_reader_requires_durability_and_closed_contiguous_records(self):
        entries = [SimpleNamespace(name="ready"), SimpleNamespace(name="01.grant")]
        scan = MagicMock()
        scan.__enter__.return_value = iter(entries)
        calls = []
        def record(path, *, durable=False, root=None):
            calls.append((path.name, durable))
            if path == self.manifest:
                return {}, b"manifest"
            if path.name == "ready":
                return {"manifest_sha256": self.active.identity}, b"seal"
            raise OSError("grant durability not established")
        with patch.object(activation.ApplicationActivation, "check_root"), patch.object(activation, "installation_lock"), \
                patch.object(activation, "read_record", side_effect=record), \
                patch.object(activation.hashlib, "sha256", return_value=SimpleNamespace(hexdigest=lambda: self.active.identity)), \
                patch.object(activation.os, "scandir", return_value=scan):
            with self.assertRaises(OSError):
                self.active.slots(Mock())
        self.assertEqual(calls, [(self.manifest.name, True), ("ready", True), ("01.grant", True)])

    def test_database_cluster_role_schema_checked_on_each_connection(self):
        good = ("omniforge_rebuild_app_ci", "managed", "managed", "public", "managed", "123", False)
        for values in (good, (*good[:5], "999", False), (*good[:6], True)):
            conn = Mock()
            conn.execute.return_value.one.return_value = values
            with patch.object(activation, "import_config"), patch.object(activation, "migration_at", return_value=activation.MIGRATION):
                if values == good:
                    self.assertEqual(activation.connection_identity(conn, self.settings, "123"), "123")
                else:
                    with self.assertRaises(Problem):
                        activation.connection_identity(conn, self.settings, "123")
            conn.execute.assert_called_once()

    def test_capacity_growth_keeps_identity_and_rejects_gapped_grants(self):
        identity = self.active.identity
        def scan(names):
            context = MagicMock()
            context.__enter__.return_value = iter(SimpleNamespace(name=name, is_symlink=lambda: False,
                is_dir=lambda **kw: True) for name in names)
            return context
        def read(path, *, durable=False, root=None):
            self.assertTrue(durable)
            if path == self.manifest:
                return {}, b"manifest"
            if path.name == "ready":
                return {"manifest_sha256": identity}, b"seal"
            return activation.grant(self.active.installation, int(path.stem)), b"grant"
        with patch.object(activation.ApplicationActivation, "check_root"), patch.object(activation, "installation_lock"), \
                patch.object(activation, "storage_paths"), \
                patch.object(activation, "read_record", side_effect=read), \
                patch.object(activation.hashlib, "sha256", return_value=SimpleNamespace(hexdigest=lambda: identity)), \
                patch.object(activation.os, "scandir", side_effect=[scan(["ready", "01.grant", "02.grant"]), scan(["00", "16"])]):
            self.assertEqual(self.active.slots(Mock()), tuple(f"{i:02}" for i in range(32)))
        self.assertEqual(self.active.identity, identity)
        with patch.object(activation.ApplicationActivation, "check_root"), patch.object(activation, "installation_lock"), \
                patch.object(activation, "storage_paths"), \
                patch.object(activation, "read_record", side_effect=read), \
                patch.object(activation.hashlib, "sha256", return_value=SimpleNamespace(hexdigest=lambda: identity)), \
                patch.object(activation.os, "scandir", return_value=scan(["ready", "02.grant"])):
            with self.assertRaises(Problem):
                self.active.slots(Mock())

    def test_normal_publisher_requires_matching_current_principal_before_lookup(self):
        context = PrincipalContext(uuid4(), "a" * 64)
        engine = Mock()
        for supplied in (None, context):
            with self.assertRaises(Problem):
                imports.complete_import(engine, self.active, uuid4(), uuid4(), "key", context=supplied)
        engine.begin.assert_not_called()

    def test_application_receipt_requires_verified_granted_slot_before_disclosure(self):
        receipt = SimpleNamespace(original=SimpleNamespace(id=uuid4()), extracted=None, status="pending")
        envelope = SimpleNamespace(receipt=receipt, activation=self.active.identity, slot="16", members=[])
        with patch.object(imports.ImportEnvelope, "model_validate", return_value=envelope):
            for allowed in (None, tuple(f"{i:02}" for i in range(16))):
                with self.assertRaises(Problem):
                    imports.read_envelope({"response": {}}, self.active, uuid4(), slots=allowed)
            with patch.object(activation.ApplicationActivation, "check_reserved_slot", side_effect=activation.unavailable()) as reserved:
                with self.assertRaises(Problem):
                    imports.read_envelope({"response": {}}, self.active, uuid4(), slots=("16",))
                reserved.assert_called_once_with("16")

    def test_recovery_closed_bounded_input(self):
        self.assertEqual(parse_input(b'{"token":"public-synthetic","key":"one"}'), ("public-synthetic", "one"))
        for raw in (b'{}', b'{"token":"a","key":"x","role":"writer"}', b'{"token":"a","token":"b","key":"x"}',
                    b'{"token":"a","key":"bad key"}', b"x" * 2049):
            with self.assertRaises(ValueError):
                parse_input(raw)

    def test_record_descriptor_refuses_nonregular_before_read(self):
        source = MagicMock()
        source.__enter__.return_value = source
        source.fileno.return_value = 123
        flags = {"O_NOFOLLOW": 0x20000, "O_NONBLOCK": 0x800, "O_CLOEXEC": 0x80000}
        with patch.object(activation, "platform"), patch.dict(activation.os.__dict__, flags), \
                patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "resolve", return_value=self.manifest), \
                patch.object(activation.os, "open", return_value=123) as opened, \
                patch.object(activation.os, "fdopen", return_value=source), \
                patch.object(activation.os, "fstat", return_value=SimpleNamespace(st_mode=0o010600)), \
                patch.object(activation, "storage_paths") as storage:
            with self.assertRaises(Problem):
                activation.read_record(self.manifest)
            self.assertEqual(opened.call_args.args[1] & (flags["O_NOFOLLOW"] | flags["O_NONBLOCK"]),
                             flags["O_NOFOLLOW"] | flags["O_NONBLOCK"])
            source.read.assert_not_called()
            storage.assert_not_called()

    def test_supported_mounts_refuse_unknown_volatile_aliases_and_unsafe_options(self):
        line = b"10 1 8:1 / / rw,relatime - ext4 /dev/root rw\n"
        records = activation.parse_mounts(line)
        for changed in (None, {"type": "nfs"}, {"type": "tmpfs"}, {"type": "overlay"}, {"root": "/bind"},
                        {"options": {"rw", "nobarrier"}}, {"source": "/dev/loop0"}):
            candidate = [{**records[0], **(changed or {})}]
            with patch.object(Path, "open", side_effect=lambda *a, **k: io.BytesIO(b"mnt_id:\t10\n")), \
                    patch.object(activation, "kernel_device") as kernel, \
                    patch.object(activation.os, "fstat", return_value=SimpleNamespace(st_dev=1)), \
                    patch.object(activation.os, "major", return_value=8, create=True), \
                    patch.object(activation.os, "minor", return_value=1, create=True):
                if changed is None:
                    self.assertEqual(activation.descriptor_mount(123, candidate), 10)
                    kernel.assert_called_once_with(8, 1)
                else:
                    with self.assertRaises(Problem):
                        activation.descriptor_mount(123, candidate)
                    kernel.assert_not_called()
        duplicate_device = records + [{**records[0], "id": 11}]
        with patch.object(Path, "open", side_effect=lambda *a, **k: io.BytesIO(b"mnt_id:\t10\n")):
            with self.assertRaises(Problem):
                activation.descriptor_mount(123, duplicate_device)

    def test_storage_mount_crossing_refused(self):
        with patch.object(activation, "mount_metadata", return_value=[]), \
                patch.object(activation, "open_flags", return_value=1), \
                patch.object(activation.os, "open", side_effect=[100, 101]), \
                patch.object(activation.os, "close") as closed, \
                patch.object(activation.os, "readlink", return_value=str(self.root)), \
                patch.object(activation.os, "fstat", return_value=SimpleNamespace(st_mode=0o040700)), \
                patch.object(activation, "descriptor_mount", side_effect=[10, 11]):
            with self.assertRaises(Problem):
                activation.storage_paths(self.root, (self.root / "staging",))
            self.assertEqual(closed.call_count, 2)

    def test_structural_seal_failure_precedes_database_identity(self):
        flags = []
        def read(path, *, durable=False, root=None):
            flags.append(durable)
            return ({}, b"manifest") if path == self.manifest else ({"wrong": "seal"}, b"seal")
        engine = Mock()
        with patch.object(activation.ApplicationActivation, "check_root"), \
                patch.object(activation, "read_record", side_effect=read), \
                patch.object(activation.hashlib, "sha256", return_value=SimpleNamespace(hexdigest=lambda: self.active.identity)), \
                patch.object(activation, "connection_identity") as identity:
            with self.assertRaises(Problem):
                self.active.check_database(engine)
            identity.assert_not_called()
            engine.begin.assert_not_called()
        self.assertEqual(flags, [False, False])

    def test_recovery_usage_does_not_reflect_arguments(self):
        sentinel = "WRONG_ARGUMENT_SENTINEL_SECRET"
        stream = io.StringIO()
        with patch.object(import_recover.sys, "stderr", stream), patch.object(import_recover.Settings, "from_env") as settings:
            with self.assertRaises(SystemExit) as error:
                import_recover.main(["--case", sentinel, "--input-stdin"])
            self.assertEqual(error.exception.code, 2)
            settings.assert_not_called()
        self.assertEqual(stream.getvalue(), "Invalid managed import recovery arguments\n")
        self.assertNotIn(sentinel, stream.getvalue())

    def test_kernel_device_identity_refuses_alias_hidden_volatile_devices(self):
        for major, minor in ((1, 0), (7, 8)):
            with patch.object(Path, "resolve") as resolve, patch.object(activation.os, "open") as opened:
                with self.assertRaises(Problem):
                    activation.kernel_device(major, minor)
                resolve.assert_not_called()
                opened.assert_not_called()
        for device in ("/sys/devices/virtual/block/zram0", "/sys/devices/virtual/block/loop0/loop0p1"):
            with patch.object(Path, "resolve", return_value=Path(device)), patch.object(activation.os, "open") as opened:
                with self.assertRaises(Problem):
                    activation.kernel_device(254, 0)
                opened.assert_not_called()
        class Supplied(io.BytesIO):
            def fileno(self):
                return 123
        for name, major in (("sda1", "8"), ("loop0", "8"), ("sda1", "9")):
            raw = f"MAJOR={major}\nMINOR=1\nDEVNAME={name}\nDEVTYPE=partition\n".encode()
            with patch.object(Path, "resolve", return_value=Path("/sys/devices/pci/block/sda/sda1")), \
                    patch.object(activation, "open_flags", return_value=1), \
                    patch.object(activation.os, "open", return_value=123), \
                    patch.object(activation.os, "fdopen", side_effect=lambda *a, **kw: Supplied(raw)), \
                    patch.object(activation.os, "fstat", return_value=SimpleNamespace(st_mode=0o100444)):
                if name == "sda1" and major == "8":
                    self.assertIsNone(activation.kernel_device(8, 1))
                else:
                    with self.assertRaises(Problem):
                        activation.kernel_device(8, 1)

    def test_managed_event_loop_acquire_has_no_filesystem_inventory(self):
        service = imports.ImportService(self.settings, Mock())
        service.activation = self.active
        with patch.object(service, "require_activation", side_effect=AssertionError("synchronous guard repeated on event loop")), \
                patch.object(activation.ApplicationActivation, "read_slots", side_effect=AssertionError("event-loop filesystem read")):
            service.acquire()
            self.assertEqual(service.slots, 1)
            service.release(None)
            self.assertEqual(service.slots, 0)
            service.slots = 2
            with self.assertRaises(Problem) as capacity:
                service.acquire()
            self.assertEqual(capacity.exception.code, "import_capacity")
            service.closed = True
            with self.assertRaises(Problem):
                service.acquire()


if __name__ == "__main__":
    unittest.main(failfast=True)
