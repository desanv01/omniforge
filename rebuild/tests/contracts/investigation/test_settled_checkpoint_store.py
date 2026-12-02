"""Genuine stdlib SQLite, new private synthetic bytes only; no product database."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapters.models.contracts import Budget, Measurement, Usage
from infra.investigation import settled_checkpoint_store as s
from services.api.providers import settled_investigator_checkpoint as e1
from services.api.streams import PrincipalContext


def measurement(value): return Measurement(value=value, state="known", provenance="new synthetic receipt")


def fixture(body=b"synthetic-private-state\x00"):
    principal = PrincipalContext(uuid4(), "e" * 64)
    binding = e1.InvestigatorCheckpointBinding(uuid4(), principal.principal_id, uuid4(), 1, (), uuid4(), 1,
        Budget(calls=3, input_tokens=100, output_tokens=100, wall_seconds=10, tool_bytes=1000),
        1000, 11000, "1" * 64, "2" * 64, "3" * 64, "4" * 64)
    usage = Usage(1, measurement(2), measurement(3), reserved_input=10, reserved_output=10,
                  known_input_subtotal=2, known_output_subtotal=3, charged_input=10, charged_output=10)
    receipt = e1.SettledCheckpointReceipt(uuid4(), binding.operation_id, 1, 1, e1.binding_digest(binding),
        uuid4(), hashlib.sha256(body).hexdigest(), "settled", usage)
    return principal, binding, receipt, body


class CheckpointStoreProof(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.connection.close)
        self.store = s.SettledCheckpointStore(self.connection)
        self.principal, self.binding, self.receipt, self.body = fixture()

    def record(self): return self.store.record_settled(self.receipt, self.body)

    def refused(self, callback):
        with self.assertRaises(s.CheckpointStoreError) as caught: callback()
        self.assertEqual(caught.exception.code, "checkpoint_store_refused")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertFalse(self.connection.in_transaction)

    def test_actual_persistence_public_admission_and_once_only_commit(self):
        query = self.record()
        envelope, body = self.connection.execute("SELECT envelope,body FROM checkpoints").fetchone()
        self.assertEqual(body, self.body)
        self.assertEqual(json.loads(envelope)["receipt_sha256"], e1.receipt_digest(self.receipt))
        admitted = e1.admit_settled_checkpoint(self.principal, self.binding, self.receipt,
            current_authority=lambda *args: True, observe_state=self.store.observe, now_ms=lambda:2000)
        self.assertEqual(admitted.query, query)
        # Earlier metadata admission cannot serve as a consume grant.
        self.refused(lambda: self.store.consume(query, current_authority=lambda actual: False))
        self.assertEqual(self.connection.execute("SELECT consumed FROM checkpoints").fetchone()[0], 0)
        calls = []
        def authority(actual):
            calls.append(actual)
            self.assertTrue(self.connection.in_transaction)
            self.assertEqual(actual, query)
            self.assertIsNot(actual, query)
            return True
        result = self.store.consume(query, current_authority=authority)
        self.assertEqual(result.state_bytes, self.body)
        self.assertEqual(result.query, query)
        self.assertEqual(result.execution, "not_performed")
        self.assertEqual(self.connection.execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)
        self.assertFalse(self.connection.in_transaction)
        self.refused(lambda: self.store.consume(query, current_authority=authority))
        self.refused(lambda: self.store.observe(query))
        self.assertEqual(len(calls), 1)

    def test_changed_head_generation_revision_and_cumulative_ledger(self):
        old = self.record()
        body = b"second synthetic state"
        newer = replace(self.receipt, checkpoint_id=uuid4(), generation=2, step=2, state_reference=uuid4(),
            state_sha256=hashlib.sha256(body).hexdigest(), usage=replace(self.receipt.usage, calls=2))
        current = self.store.record_settled(newer, body)
        observed = self.store.observe(old)
        self.assertEqual((observed.head_checkpoint_id, observed.head_generation), (newer.checkpoint_id, 2))
        self.assertNotEqual(observed.head_checkpoint_id, old.checkpoint_id)
        self.refused(lambda: self.store.consume(old, current_authority=lambda actual:True))
        self.refused(lambda: self.store.record_settled(newer, body))
        self.refused(lambda: self.store.record_settled(replace(newer, checkpoint_id=uuid4(), generation=4), body))
        lowered = replace(newer, checkpoint_id=uuid4(), generation=3, step=3,
                          usage=replace(newer.usage, calls=3, reserved_input=9))
        self.refused(lambda: self.store.record_settled(lowered, body))
        self.assertEqual(self.store.consume(current, current_authority=lambda actual:True).state_bytes, body)

    def test_wrong_selector_missing_or_corrupt_private_bytes_never_echo(self):
        query = self.record()
        for change in ({"checkpoint_id": uuid4()}, {"operation_id": uuid4()}, {"generation": 2},
                       {"step": 2}, {"receipt_sha256": "0" * 64}, {"state_reference": uuid4()}):
            self.refused(lambda change=change: self.store.observe(replace(query, **change)))
        self.connection.execute("UPDATE checkpoints SET body=?", (b"wrong bytes",))
        self.refused(lambda: self.store.observe(query))
        self.refused(lambda: self.store.consume(query, current_authority=lambda actual:True))
        self.connection.execute("DELETE FROM checkpoints")
        self.refused(lambda: self.store.observe(query))

    def test_envelope_checksum_schema_and_generation_are_reassessed(self):
        query = self.record()
        raw = self.connection.execute("SELECT envelope FROM checkpoints").fetchone()[0]
        changed = json.loads(raw)
        changed["schema_version"] = 2
        encoded = json.dumps(changed, sort_keys=True, separators=(",", ":")).encode()
        self.connection.execute("UPDATE checkpoints SET envelope=?,envelope_sha256=?",
                                (encoded, hashlib.sha256(encoded).hexdigest()))
        self.refused(lambda: self.store.observe(query))
        self.connection.execute("UPDATE checkpoints SET envelope=?,envelope_sha256=?,generation=2",
                                (raw, hashlib.sha256(raw).hexdigest()))
        self.refused(lambda: self.store.observe(query))

    def test_unknown_settlement_and_body_row_limits_preserve_state(self):
        for state in ("unknown", "in_flight", "unresolved", "canceled"):
            self.refused(lambda state=state: self.store.record_settled(replace(self.receipt, settlement=state), self.body))
        for body in (b"", b"x" * (s.MAX_BODY_BYTES + 1), bytearray(self.body), b"wrong"):
            self.refused(lambda body=body: self.store.record_settled(self.receipt, body))
        full = b"s" * s.MAX_BODY_BYTES
        query = self.store.record_settled(replace(self.receipt, state_sha256=hashlib.sha256(full).hexdigest()), full)
        self.assertEqual(self.store.consume(query, current_authority=lambda actual:True).state_bytes, full)
        with patch.object(s, "MAX_ROWS", 1):
            _, _, other, body = fixture()
            self.refused(lambda: self.store.record_settled(other, body))
        self.assertLessEqual(self.connection.execute("PRAGMA page_count").fetchone()[0] *
                             self.connection.execute("PRAGMA page_size").fetchone()[0], s.MAX_DATABASE_BYTES)

    def test_authority_errors_interrupt_and_commit_failure_settle_transactions(self):
        query = self.record()
        def failure(actual): raise RuntimeError("PRIVATE_AUTHORITY")
        self.refused(lambda: self.store.consume(query, current_authority=failure))
        self.refused(lambda: self.store.consume(query, current_authority=lambda actual:1))
        def interrupted(actual): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.store.consume(query, current_authority=interrupted)
        self.assertFalse(self.connection.in_transaction)
        def deny_commit(action, first, second, database, trigger):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_TRANSACTION and first == "COMMIT" else sqlite3.SQLITE_OK
        self.connection.set_authorizer(deny_commit)
        try:
            self.refused(lambda: self.store.consume(query, current_authority=lambda actual:True))
        finally: self.connection.set_authorizer(None)
        self.assertEqual(self.connection.execute("SELECT consumed FROM checkpoints").fetchone()[0], 0)
        self.refused(lambda: self.store.observe(query))  # Conservative per-handle latch.
        reopened = s.SettledCheckpointStore(self.connection)
        self.assertEqual(reopened.consume(query, current_authority=lambda actual:True).state_bytes, self.body)

    def test_unknown_usage_remains_unknown_and_store_close_preserves_caller_connection(self):
        usage = replace(self.receipt.usage, input_tokens=Measurement(provenance="unknown synthetic tokens"))
        query = self.store.record_settled(replace(self.receipt, usage=usage), self.body)
        envelope = json.loads(self.connection.execute("SELECT envelope FROM checkpoints").fetchone()[0])
        self.assertEqual(envelope["receipt"]["usage"]["input_tokens"]["state"], "unknown")
        self.assertIsNone(envelope["receipt"]["usage"]["input_tokens"]["value"])
        self.store.close()
        self.refused(lambda: self.store.observe(query))
        self.assertEqual(self.connection.execute("SELECT count(*) FROM checkpoints").fetchone()[0], 1)

    def test_unowned_schema_or_caller_transaction_is_never_adopted(self):
        for name in ("retained", "sqliteXretained"):
            connection = sqlite3.connect(":memory:", isolation_level=None)
            try:
                # Fixed fixture names only; sqliteX must not match an internal
                # sqlite_ prefix through SQL LIKE underscore wildcard behavior.
                connection.execute("CREATE TABLE " + name + "(value TEXT)")
                with self.assertRaises(s.CheckpointStoreError): s.SettledCheckpointStore(connection)
                self.assertEqual(connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(), [(name,)])
                self.assertEqual(connection.execute("PRAGMA application_id").fetchone()[0], 0)
                connection.execute("BEGIN")
                with self.assertRaises(s.CheckpointStoreError): s.SettledCheckpointStore(connection)
                self.assertTrue(connection.in_transaction)
                connection.rollback()
            finally: connection.close()

    def test_real_two_connection_competing_consumer_and_file_cleanup(self):
        file = tempfile.NamedTemporaryFile(prefix="omniforge-synthetic-checkpoint-", suffix=".sqlite3", delete=False)
        path = Path(file.name).resolve()
        file.close()
        self.assertEqual(path.parent, Path(tempfile.gettempdir()).resolve())
        first = second = None
        try:
            first = sqlite3.connect(str(path), isolation_level=None)
            a = s.SettledCheckpointStore(first)
            second = sqlite3.connect(str(path), isolation_level=None)
            b = s.SettledCheckpointStore(second)
            query = a.record_settled(self.receipt, self.body)
            attempts = []
            def competing(actual):
                with self.assertRaises(s.CheckpointStoreError): b.consume(query, current_authority=lambda value:True)
                self.assertFalse(second.in_transaction)
                attempts.append("blocked")
                return True
            self.assertEqual(a.consume(query, current_authority=competing).state_bytes, self.body)
            with self.assertRaises(s.CheckpointStoreError): b.consume(query, current_authority=lambda value:True)
            self.assertEqual(attempts, ["blocked"])
            self.assertEqual(first.execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)
            self.assertFalse(first.in_transaction or second.in_transaction)
        finally:
            if first is not None: first.close()
            if second is not None: second.close()
            os.unlink(path)
        self.assertFalse(path.exists())


if __name__ == "__main__": unittest.main()
