"""Disposable personal profiles and in-memory credentials. No WinCred calls."""
from contextlib import contextmanager
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapters.secrets.flash import CredentialUnavailable, FlashKeys, KeyStatus
from adapters.secrets.store import SecretStoreError, SecretValue
from infra.core import flash_key


class Ports:
    locked = False
    denied = False

    def private(self, path, protected=False):
        if self.denied or not path.exists():
            raise PermissionError()

    protect = private

    @contextmanager
    def lock(self, root):
        if self.locked:
            raise PermissionError()
        self.locked = True
        try:
            yield
        finally:
            self.locked = False


class Store:
    def __init__(self):
        self.entries = {}
        self.reads = []
        self.lose_write = self.lose_delete = False

    def get(self, ref):
        self.reads.append(ref.value)
        if ref.value not in self.entries:
            raise SecretStoreError("missing")
        return SecretValue(self.entries[ref.value])

    def put(self, ref, value):
        self.entries[ref.value] = value.reveal()
        if self.lose_write:
            raise RuntimeError("private error")

    def delete(self, ref):
        del self.entries[ref.value]
        if self.lose_delete:
            raise RuntimeError("private error")
        return True


class TestFlashKeys(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        ids = {name: str(uuid4()) for name in ("core", "principal_id", "history")}
        ids["edition"] = "personal-ai-v1"
        (self.root / "personal.json").write_text(json.dumps(ids), encoding="ascii")
        self.ports, self.store = Ports(), Store()
        self.keys = self.reopen()

    def reopen(self):
        return FlashKeys(self.root, ports=self.ports, store=self.store)

    def change(self, action, raw=b"synthetic-secret"):
        value = SecretValue(raw)
        result = self.keys.change(action, hidden_input=lambda: value)
        with self.assertRaises(SecretStoreError):
            value.reveal()
        return result

    def test_rotation_uses_new_name_generation_and_excludes_in_flight_sends(self):
        self.assertEqual(self.keys.status(), KeyStatus("unconfigured", 0))
        self.assertEqual(self.change("enroll"), KeyStatus("ready", 1))
        old = next(iter(self.store.entries))
        with self.reopen().lease(1) as key:
            self.assertEqual(key.reveal(), b"synthetic-secret")
            with self.assertRaises(CredentialUnavailable):
                self.change("rotate")
            self.assertEqual(self.keys.status(), KeyStatus("ready", 1))
        with self.assertRaises(SecretStoreError):
            key.reveal()
        self.assertEqual(self.change("rotate", b"second-secret"), KeyStatus("ready", 2))
        self.assertNotIn(old, self.store.entries)
        self.store.reads.clear()
        with self.assertRaises(CredentialUnavailable), self.keys.lease(1):
            self.fail()
        self.assertEqual(self.store.reads, [])
        with self.reopen().lease(2) as key:
            self.assertEqual(key.reveal(), b"second-secret")
        self.assertEqual(self.keys.change("remove"), KeyStatus("unconfigured", 3))
        self.assertFalse(self.store.entries)
        self.assertEqual(self.change("enroll"), KeyStatus("ready", 4))
        for path in (self.root / "flash").iterdir():
            self.assertNotIn(b"secret", path.read_bytes())

    def test_lost_write_keeps_old_key_and_requires_explicit_recovery(self):
        self.change("enroll")
        old = dict(self.store.entries)
        self.store.lose_write = True
        with self.assertRaises(CredentialUnavailable) as caught:
            self.change("rotate", b"new")
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(len(self.store.entries), 2)
        self.assertEqual(self.reopen().status(), KeyStatus("needs_reconciliation", 1))
        with self.assertRaises(CredentialUnavailable), self.keys.lease(1):
            self.fail()
        with self.assertRaises(CredentialUnavailable):
            self.change("rotate")
        self.assertEqual(self.reopen().change("recover"), KeyStatus("ready", 1))
        self.assertEqual(self.store.entries, old)

    def test_lost_delete_cannot_reactivate_prior_key(self):
        self.change("enroll")
        self.store.lose_delete = True
        with self.assertRaises(CredentialUnavailable):
            self.change("rotate", b"changed")
        self.assertEqual(self.reopen().status(), KeyStatus("needs_reconciliation", 2))
        self.assertEqual(self.reopen().change("recover"), KeyStatus("ready", 2))
        with self.keys.lease(2) as key:
            self.assertEqual(key.reveal(), b"changed")

    def test_refuse_corrupt_profile_wrong_owner_and_absent_key(self):
        self.change("enroll")
        self.store.entries.clear()
        self.assertEqual(self.keys.status(), KeyStatus("missing", 1))
        self.assertEqual(self.change("rotate"), KeyStatus("ready", 2))
        ref = next(iter(self.store.entries))
        self.store.entries[ref] = b"foreign"
        self.assertEqual(self.keys.status().state, "unavailable")
        self.store.reads.clear()
        self.ports.denied = True
        self.assertEqual(self.keys.status().state, "unavailable")
        self.ports.denied = False
        (self.root / "personal.json").write_text(
            json.dumps({name: str(uuid4()) for name in ("core", "principal_id", "history")}))
        self.assertEqual(self.keys.status().state, "unavailable")
        self.assertEqual(self.store.reads, [])

    def test_header_injection_and_corrupt_generation_refuse_before_vault_access(self):
        with self.assertRaises(CredentialUnavailable):
            self.change("enroll", b"x\r\nAuthorization: other")
        path = self.root / "flash" / "binding.json"
        data = json.loads(path.read_text())
        data["generation"] = False
        path.write_text(json.dumps(data))
        self.assertEqual(self.keys.status().state, "unavailable")
        self.assertEqual(self.store.reads, [])

    def test_changed_binding_during_send_invalidates_release(self):
        self.change("enroll")
        with self.assertRaises(CredentialUnavailable):
            with self.keys.lease(1) as key:
                path = self.root / "flash" / "binding.json"
                data = json.loads(path.read_text())
                data["generation"] += 1
                path.write_text(json.dumps(data))
        with self.assertRaises(SecretStoreError):
            key.reveal()
        self.assertFalse(self.ports.locked)
        self.assertEqual(self.keys.status().state, "unavailable")

    def test_console_never_accepts_argument_key_non_terminal_or_echo_fallback(self):
        args = ["--profile", str(self.root), "enroll"]
        out, err = StringIO(), StringIO()
        with (patch("sys.stdin") as stdin, patch("sys.stdout", out), patch("sys.stderr", err),
              patch.object(err, "isatty", return_value=True),
              patch.object(flash_key.getpass, "getpass") as prompt):
            factory = lambda _: self.keys
            self.assertEqual(flash_key.main(args + ["secret-input"], key_factory=factory), 2)
            stdin.isatty.return_value = False
            self.assertEqual(flash_key.main(args, key_factory=factory), 2)
            prompt.assert_not_called()
            stdin.isatty.return_value = True
            prompt.side_effect = flash_key.getpass.GetPassWarning("secret-input")
            self.assertEqual(flash_key.main(args, key_factory=factory), 1)
            self.assertFalse(self.store.entries)
            prompt.side_effect = None
            prompt.return_value = "secret-input"
            self.assertEqual(flash_key.main(args, key_factory=factory), 0)
        self.assertEqual(json.loads(out.getvalue()), {"state": "ready", "generation": 1})
        self.assertNotIn("secret-input", out.getvalue() + err.getvalue())
        self.assertNotIn("wincred", out.getvalue() + err.getvalue())
