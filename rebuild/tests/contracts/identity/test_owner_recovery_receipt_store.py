"""Synthetic temporary SQLite custody; no authenticator, proof or authority."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from services.api.identity.owner_recovery import RecoveryRequest, LocalRecoveryReceipt
from services.api.identity import owner_recovery_receipt_store as custody


class ReceiptStoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="of-recovery-spend-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.now = 1000.25
        self.clock = lambda: self.now
        self.scope = custody.RecoveryReceiptScope(UUID(int=1), "https://issuer.invalid", "opaque-owner", "synthetic-client", 5, 4, UUID(int=2))
        self.request = RecoveryRequest(UUID(int=3), UUID(int=2), UUID(int=1), self.scope.issuer, self.scope.subject,
            self.scope.client_id, 5, 4, 1000.0, 1030.0)
        self.presentation_marker = b"PRIVATE-PRESENTATION-NOT-STORED"
        self.proof_marker = b"PRIVATE-PROOF-NOT-STORED"
        self.receipt = LocalRecoveryReceipt(UUID(int=4), hashlib.sha256(self.presentation_marker).hexdigest(), self.request, 1000.1, 1020.0)
        self.path = self.root / "owner-recovery-receipts.sqlite3"
        self.guard = self.root / "owner-recovery-receipts.pending"

    def open(self, **options):
        return custody.DurableRecoveryReceiptSpend(self.root, scope=options.pop("scope", self.scope),
            enabled=options.pop("enabled", True), clock=options.pop("clock", self.clock), **options)

    def spend(self, store, receipt=None, request=None):
        return store.spend(receipt or self.receipt, expected_request=request or self.request).metadata()

    def count(self):
        with closing(sqlite3.connect(self.path)) as connection:
            return connection.execute("SELECT count(*) FROM receipt_spends").fetchone()[0]

    def different(self, *, request_id=6, receipt_id=7, start=1000.0):
        request = replace(self.request, request_id=UUID(int=request_id), issued_at_utc=start, expires_at_utc=start + 30)
        receipt = replace(self.receipt, receipt_id=UUID(int=receipt_id), presentation_digest="f" * 64,
                          request=request, issued_at_utc=start + 0.1, expires_at_utc=start + 20)
        return request, receipt

    def test_default_off_no_file_database_or_clock_access(self):
        clock = Mock(side_effect=AssertionError("Unused clock"))
        with patch.object(custody.sqlite3, "connect", side_effect=AssertionError("No DB")):
            store = self.open(enabled=False, clock=clock)
            with self.assertRaises(custody.ReceiptStoreError) as caught:
                store.spend(True, expected_request=True)
        self.assertEqual(caught.exception.code, "disabled")
        self.assertFalse(list(self.root.iterdir()))
        clock.assert_not_called()

    def test_exact_metadata_spend_reopen_replay_and_no_private_bytes(self):
        store = self.open()
        result = self.spend(store)
        self.assertEqual((result["status"], result["reason_code"]), ("spent", "recorded"))
        self.assertFalse(result["authenticated"] or result["authorization_granted"])
        self.assertFalse(self.guard.exists())
        self.assertEqual(self.spend(self.open())["reason_code"], "replayed")
        with closing(sqlite3.connect(self.path)) as connection:
            raw = connection.execute("SELECT metadata FROM receipt_spends").fetchone()[0]
        decoded = json.loads(raw)
        self.assertEqual(raw, json.dumps(decoded, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode())
        self.assertLessEqual(len(raw), 4096)
        for path in self.root.iterdir():
            if path.is_file():
                data = path.read_bytes()
                self.assertTrue(self.presentation_marker not in data and self.proof_marker not in data)

    def test_each_receipt_digest_and_request_identity_spent_once(self):
        store = self.open()
        self.spend(store)
        request, receipt = self.different()
        for candidate in (replace(receipt, receipt_id=self.receipt.receipt_id),
                          replace(receipt, presentation_digest=self.receipt.presentation_digest)):
            self.assertEqual(self.spend(store, candidate, request)["reason_code"], "replayed")
        same_request = replace(receipt, request=self.request)
        self.assertEqual(self.spend(store, same_request)["reason_code"], "replayed")
        self.assertEqual(self.count(), 1)

    def test_scope_generation_client_owner_epoch_operation_pins(self):
        store = self.open()
        for change in ({"owner_principal_id": UUID(int=9)}, {"client_id": "foreign-client"}, {"epoch": 5},
                       {"revision": 6}, {"process_generation": UUID(int=9)}, {"purpose": "issue_session"},
                       {"issuer": "https://foreign.invalid"}):
            request = replace(self.request, **change)
            self.assertEqual(self.spend(store, replace(self.receipt, request=request), request)["reason_code"], "invalid_receipt")
        self.assertEqual(self.count(), 0)
        original = self.path.read_bytes()
        for change in ({"owner_principal_id": UUID(int=9)}, {"client_id": "foreign-client"}, {"epoch": 5}, {"process_generation": UUID(int=9)}):
            with self.assertRaises(custody.ReceiptStoreError):
                self.open(scope=replace(self.scope, **change))
        self.assertEqual(self.path.read_bytes(), original)

    def test_malformed_claims_digest_ttl_and_expiry_refused(self):
        store = self.open()
        for receipt in (True, {"verified": True}, replace(self.receipt, presentation_digest=self.proof_marker),
                        replace(self.receipt, presentation_digest="F" * 64), replace(self.receipt, issued_at_utc=True),
                        replace(self.receipt, expires_at_utc=1031), replace(self.receipt, request=replace(self.request, revision=True))):
            self.assertEqual(self.spend(store, receipt)["reason_code"], "invalid_receipt")
        self.now = 1020.0
        self.assertEqual(self.spend(store)["reason_code"], "expired")
        self.assertEqual(self.count(), 0)

    def test_capacity_does_not_drop_expired_replay_evidence(self):
        store = self.open(capacity=1)
        self.spend(store)
        self.now = 1100.25
        request, receipt = self.different(start=1100.0)
        self.assertEqual(self.spend(self.open(capacity=1), receipt, request)["reason_code"], "capacity")
        self.assertEqual(self.count(), 1)

    def test_two_real_handles_concurrent_spend_have_one_winner(self):
        one, two = self.open(), self.open()
        def attempt(store):
            try:
                return self.spend(store)["reason_code"]
            except custody.ReceiptStoreError as error:
                return error.code
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(attempt, store) for store in (one, two)]
            results = [future.result(timeout=5) for future in futures]
        self.assertEqual(results.count("recorded"), 1)
        self.assertTrue(all(result in {"recorded", "replayed", "uncertain_or_busy"} for result in results))
        self.assertEqual(self.spend(self.open())["reason_code"], "replayed")
        self.assertEqual(self.count(), 1)

    def test_unknown_commit_before_and_after_commit_blocks_reopen(self):
        for committed in (False, True):
            with tempfile.TemporaryDirectory(prefix="of-recovery-uncertain-") as temporary:
                root = Path(temporary).resolve()
                store = custody.DurableRecoveryReceiptSpend(root, scope=self.scope, enabled=True, clock=self.clock)
                original = store._commit
                def uncertain(connection):
                    if committed:
                        original(connection)
                    raise OSError("PRIVATE-PROOF-NOT-STORED")
                with patch.object(store, "_commit", side_effect=uncertain):
                    result = self.spend(store)
                self.assertEqual((result["status"], result["reason_code"]), ("uncertain", "commit_unconfirmed"))
                with self.assertRaises(custody.ReceiptStoreError) as caught:
                    self.spend(store)
                self.assertEqual(caught.exception.code, "uncertain_or_busy")
                with self.assertRaises(custody.ReceiptStoreError) as caught:
                    custody.DurableRecoveryReceiptSpend(root, scope=self.scope, enabled=True, clock=self.clock)
                self.assertEqual(caught.exception.code, "uncertain_or_busy")
                self.assertEqual((root / self.guard.name).read_bytes(), custody._MARKER)
                with closing(sqlite3.connect(root / self.path.name)) as connection:
                    self.assertEqual(connection.execute("SELECT count(*) FROM receipt_spends").fetchone()[0], int(committed))

    def test_pending_guard_refuses_without_opening_or_repairing_database(self):
        self.guard.write_bytes(custody._MARKER)
        with self.assertRaises(custody.ReceiptStoreError) as caught:
            self.open()
        self.assertEqual(caught.exception.code, "uncertain_or_busy")
        self.assertFalse(self.path.exists())
        self.assertEqual(self.guard.read_bytes(), custody._MARKER)

    def test_unrelated_database_readonly_refusal_preserves_bytes(self):
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TABLE unrelated (value TEXT)")
            connection.execute("INSERT INTO unrelated VALUES ('preserve')")
            connection.commit()
        before = self.path.read_bytes()
        with self.assertRaises(custody.ReceiptStoreError) as caught:
            self.open()
        self.assertEqual(caught.exception.code, "unavailable")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.guard.exists())

    def test_extra_trigger_is_refused_without_mutation(self):
        self.open()
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("CREATE TRIGGER extra AFTER INSERT ON receipt_spends BEGIN SELECT 1; END")
        before = self.path.read_bytes()
        with self.assertRaises(custody.ReceiptStoreError):
            self.open()
        self.assertEqual(self.path.read_bytes(), before)

    def test_time_regression_survives_reopen(self):
        self.spend(self.open())
        self.now = 1000.15
        request, receipt = self.different()
        self.assertEqual(self.spend(self.open(), receipt, request)["reason_code"], "clock_rejected")
        self.assertEqual(self.count(), 1)

    def test_precommit_expiry_rolls_back_postcommit_expiry_is_uncertain(self):
        store = self.open(clock=Mock(side_effect=[1000.25, 1020.0]))
        self.assertEqual(self.spend(store)["reason_code"], "expired")
        self.assertFalse(self.guard.exists())
        self.assertEqual(self.count(), 0)
        late = self.open(clock=Mock(side_effect=[1000.25, 1000.3, 1020.0]))
        self.assertEqual(self.spend(late)["reason_code"], "commit_unconfirmed")
        self.assertTrue(self.guard.exists())
        self.assertEqual(self.count(), 1)

    def test_closed_redaction_and_no_proof_or_authenticator_api(self):
        store = self.open()
        decision = store.spend(self.receipt, expected_request=self.request)
        for value in (self.scope, store, decision):
            self.assertEqual(repr(value), type(value).__name__ + "(<redacted>)")
        self.assertFalse(hasattr(store, "verify_local_and_consume"))
        with self.assertRaises(TypeError):
            store.spend(self.receipt, expected_request=self.request, proof=self.proof_marker)
        self.assertFalse(decision.metadata()["authorization_granted"])

    def test_preexisting_valid_hardlinked_alias_refused_before_sqlite_access(self):
        original = self.open()
        before = self.path.read_bytes()
        alias_root = self.root / "alias"
        alias_root.mkdir()
        alias = alias_root / self.path.name
        os.link(self.path, alias)
        self.assertGreater(self.path.stat().st_nlink, 1)
        with patch.object(custody.sqlite3, "connect", side_effect=AssertionError("No SQLite access allowed")) as connect:
            with self.assertRaises(custody.ReceiptStoreError) as caught:
                custody.DurableRecoveryReceiptSpend(alias_root, scope=self.scope, enabled=True, clock=self.clock)
            self.assertEqual(caught.exception.code, "unavailable")
            with self.assertRaises(custody.ReceiptStoreError) as caught:
                self.spend(original)
            self.assertEqual(caught.exception.code, "unavailable")
            connect.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(alias.read_bytes(), before)
        self.assertFalse(self.guard.exists() or (alias_root / self.guard.name).exists())

    def test_replaced_valid_inode_refused_before_sqlite_access(self):
        store = self.open()
        before = self.path.read_bytes()
        held = self.root / "held-owned-database.sqlite3"
        self.path.rename(held)
        self.path.write_bytes(before)  # Another exact valid file, different inode.
        self.assertNotEqual(held.stat().st_ino, self.path.stat().st_ino)
        with patch.object(custody.sqlite3, "connect", side_effect=AssertionError("No SQLite access allowed")) as connect:
            with self.assertRaises(custody.ReceiptStoreError) as caught:
                self.spend(store)
            self.assertEqual(caught.exception.code, "unavailable")
            connect.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(held.read_bytes(), before)
        self.assertFalse(self.guard.exists())

    def test_metadata_requires_regular_single_link_nonreparse_known_identity(self):
        base = dict(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_dev=1, st_ino=2, st_file_attributes=0)
        for change in ({"st_mode": stat.S_IFIFO}, {"st_mode": stat.S_IFDIR}, {"st_nlink": 2},
                       {"st_file_attributes": 0x400}, {"st_ino": 0}):
            with self.assertRaises(custody.ReceiptStoreError):
                custody.DurableRecoveryReceiptSpend._regular(SimpleNamespace(**{**base, **change}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
