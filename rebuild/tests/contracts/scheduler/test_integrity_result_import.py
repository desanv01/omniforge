"""Actual in-memory worker exchange and an owned synthetic SQLite publisher."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

from infra.scheduler import integrity_result_import as imported, remote_integrity_worker as remote
from packages.contracts.capabilities.manifest import CapabilityManifest, FixtureLimits, IntegrityParameters
from services.worker.hatchet_contracts import Binding, DispatchSpec


ASSOCIATION = UUID(int=42)
INPUT = b"invented integrity input"


class Fixture:
    def __init__(self, *, generation=0, request_number=8):
        digest = sha256(INPUT).hexdigest()
        manifest = CapabilityManifest(IntegrityParameters(digest, len(INPUT)), FixtureLimits(64, 4096, 1000, 1, 1048576))
        worker_identity = remote.WorkerIdentity(Binding(UUID(int=1), UUID(int=2), UUID(int=3), "fixed-integrity", "test"),
                                                UUID(int=4), UUID(int=5), 1)
        self.pin = remote.identity_digest(worker_identity)
        spec = DispatchSpec(UUID(int=7), "invented-dispatch", digest, generation, datetime(2026, 12, 10, tzinfo=timezone.utc))
        self.lease = remote.AttemptLease(spec, UUID(int=6 + generation * 10), generation + 1,
                                         2_000_000_000, manifest.manifest_sha256)
        declaration = json.dumps({"schema_version": 1, "manifest": manifest.metadata(), "supplied_bytes": len(INPUT)},
                                 sort_keys=True, separators=(",", ":")).encode("ascii")
        self.request = remote.Request(UUID(int=request_number), self.pin, remote.lease_digest(self.lease), declaration, INPUT)
        clock = lambda: 1000
        worker = remote.RemoteIntegrityWorker(worker_identity, self.lease, expected_identity_sha256=self.pin, clock=clock)
        channel = remote.BoundInMemoryChannel(worker, expected_identity_sha256=self.pin)
        self.exchange = remote.exchange_integrity(channel, self.request, self.lease,
                                                  expected_identity_sha256=self.pin, clock=clock)
        self.arguments = dict(request=self.request, lease=self.lease, expected_worker_sha256=self.pin)

    def prepare(self):
        return imported.prepare_integrity_result(self.exchange, **self.arguments)

    def publish(self, publisher):
        return imported.import_integrity_result(self.exchange, publisher=publisher, **self.arguments)


def attempt_fields(binding):
    return (str(binding.run_id), str(binding.attempt_id), binding.fence, binding.dispatch_sha256,
            binding.lease_sha256, binding.worker_sha256, binding.manifest_sha256)


class SyntheticPublisher:
    def __init__(self, root, *, interrupt=None):
        self.path = Path(root) / "synthetic-integrity.sqlite3"
        self.interrupt = interrupt
        with closing(sqlite3.connect(self.path)) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS current_attempt (
                    run TEXT PRIMARY KEY, attempt TEXT, fence INTEGER, dispatch TEXT, lease TEXT, worker TEXT, manifest TEXT
                );
                CREATE TABLE IF NOT EXISTS result_slots (
                    slot TEXT PRIMARY KEY, result TEXT, state TEXT, association TEXT, raw BLOB
                );
            """)

    def current(self, fixture):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT OR REPLACE INTO current_attempt VALUES (?, ?, ?, ?, ?, ?, ?)", attempt_fields(fixture.prepare().binding))

    def publish_if_current(self, result):
        binding = result.binding
        key = imported.publication_key(binding)
        if self.interrupt == "before":
            raise InterruptedError("invented private diagnostic")
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT result, state, association FROM result_slots WHERE slot=?", (key.slot_sha256,)).fetchone()
            if existing:
                if existing[0] != key.result_sha256:
                    return imported.PublicationObservation(key, "conflict")
                if existing[1] == "pending":
                    return imported.PublicationObservation(key, "pending")
                return imported.PublicationObservation(key, "replayed", UUID(existing[2]))
            current = conn.execute("SELECT * FROM current_attempt WHERE run=?", (str(binding.run_id),)).fetchone()
            if current != attempt_fields(binding):
                return imported.PublicationObservation(key, "stale_attempt")
            pending = self.interrupt == "pending"
            state, association = ("pending", None) if pending else ("published", str(ASSOCIATION))
            conn.execute("INSERT INTO result_slots VALUES (?, ?, ?, ?, ?)",
                         (key.slot_sha256, key.result_sha256, state, association, result.raw_receipt))
        if self.interrupt in {"pending", "after_commit"}:
            raise InterruptedError("invented private diagnostic")
        return imported.PublicationObservation(key, "published", ASSOCIATION)

    def observe(self, key):
        with closing(sqlite3.connect(self.path)) as conn:
            row = conn.execute("SELECT result, state, association FROM result_slots WHERE slot=?", (key.slot_sha256,)).fetchone()
        if row is None:
            return imported.PublicationObservation(key, "absent")
        if row[0] != key.result_sha256:
            return imported.PublicationObservation(key, "conflict")
        return imported.PublicationObservation(key, row[1], UUID(row[2]) if row[2] else None)

    def raw_rows(self):
        with closing(sqlite3.connect(self.path)) as conn:
            return conn.execute("SELECT raw FROM result_slots").fetchall()


class IntegrityResultImportTests(unittest.TestCase):
    def setUp(self):
        self.root = self.enterContext(TemporaryDirectory())
        self.fixture = Fixture()
        self.publisher = SyntheticPublisher(self.root)
        self.publisher.current(self.fixture)

    def test_verified_exchange_yields_detached_exact_byte_and_lease_binding(self):
        result = self.fixture.prepare()
        self.assertEqual(result.raw_receipt, self.fixture.exchange.receipt)
        self.assertEqual(result.binding.receipt_sha256, sha256(result.raw_receipt).hexdigest())
        self.assertEqual(result.binding.receipt_bytes, len(result.raw_receipt))
        self.assertEqual(result.binding.lease_sha256, remote.lease_digest(self.fixture.lease))
        self.assertEqual(result.binding.attempt_id, self.fixture.lease.attempt_id)
        self.assertEqual(result.binding.metadata()["receipt_schema_version"], 1)
        self.assertNotIn("raw_receipt", repr(result))
        self.assertNotIn("raw_receipt", result.binding.metadata())

    def test_refuses_altered_and_unsettled_receipts_before_calling_publisher(self):
        exchange = self.fixture.exchange
        attempts = (replace(exchange, cleanup_resolved=False), replace(exchange, delivery="uncertain"),
                    replace(exchange, receipt=exchange.receipt + b"\n"), replace(exchange, receipt=b"x" * 8193))
        for altered in attempts:
            with self.assertRaisesRegex(imported.IntegrityResultImportError, "^result_refused$") as caught:
                imported.import_integrity_result(altered, publisher=self.publisher, **self.fixture.arguments)
            self.assertIsNone(caught.exception.__context__)
        wrong_lease = replace(self.fixture.lease, attempt_id=UUID(int=88))
        for changed in ({"lease": wrong_lease}, {"expected_worker_sha256": "f" * 64},
                        {"request": replace(self.fixture.request, artifact=b"different bytes")},
                        {"request": replace(self.fixture.request, request_id=UUID(int=88))}):
            with self.assertRaisesRegex(imported.IntegrityResultImportError, "^result_refused$"):
                imported.import_integrity_result(exchange, publisher=self.publisher, **dict(self.fixture.arguments, **changed))
        self.assertEqual(self.publisher.raw_rows(), [])

    def test_concurrent_exact_replay_writes_once_and_conflict_keeps_original(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(self.fixture.publish, (self.publisher, self.publisher)))
        self.assertEqual({outcome.state for outcome in outcomes}, {"replayed", "published"})
        self.assertEqual({outcome.association_id for outcome in outcomes}, {ASSOCIATION})
        alternative = Fixture(request_number=81).publish(self.publisher)
        self.assertEqual(alternative.state, "conflict")
        self.assertEqual(alternative.key.slot_sha256, outcomes[0].key.slot_sha256)
        self.assertNotEqual(alternative.key.result_sha256, outcomes[0].key.result_sha256)
        self.assertEqual(self.publisher.raw_rows(), [(self.fixture.exchange.receipt,)])

    def test_stale_attempt_cannot_write_after_current_attempt_advances(self):
        newer = Fixture(generation=1)
        self.publisher.current(newer)
        self.assertEqual(self.fixture.publish(self.publisher).state, "stale_attempt")
        self.assertEqual(self.publisher.raw_rows(), [])
        self.assertEqual(newer.publish(self.publisher).state, "published")
        self.assertEqual(self.publisher.raw_rows(), [(newer.exchange.receipt,)])

    def test_after_commit_interruption_is_unknown_then_reconciles_on_reopen(self):
        self.publisher.interrupt = "after_commit"
        outcome = self.fixture.publish(self.publisher)
        self.assertEqual((outcome.state, outcome.association_id), ("unknown", None))
        reopened = SyntheticPublisher(self.root)
        observed = imported.reconcile_integrity_result(outcome.key, publisher=reopened)
        self.assertEqual((observed.state, observed.association_id), ("published", ASSOCIATION))
        self.assertEqual(self.fixture.publish(reopened).state, "replayed")
        self.assertEqual(reopened.raw_rows(), [(self.fixture.exchange.receipt,)])

    def test_pending_stays_unknown_and_empty_lookup_is_explicit(self):
        self.publisher.interrupt = "before"
        before = self.fixture.publish(self.publisher)
        self.assertEqual(before.state, "unknown")
        self.assertEqual(imported.reconcile_integrity_result(before.key, publisher=self.publisher).state, "absent")
        self.publisher.interrupt = "pending"
        pending = self.fixture.publish(self.publisher)
        self.assertEqual(pending.state, "unknown")
        reopened = SyntheticPublisher(self.root)
        self.assertEqual(imported.reconcile_integrity_result(pending.key, publisher=reopened).state, "unknown")
        self.assertEqual(self.fixture.publish(reopened).state, "unknown")
        self.assertEqual(reopened.raw_rows(), [(self.fixture.exchange.receipt,)])

    def test_mismatched_or_incomplete_publisher_observation_is_unknown(self):
        key = imported.publication_key(self.fixture.prepare().binding)

        class MalformedPublisher:
            def publish_if_current(self, _result):
                return imported.PublicationObservation(replace(key, result_sha256="f" * 64), "published", ASSOCIATION)

            def observe(self, _key):
                return imported.PublicationObservation(key, "published")

        broken = MalformedPublisher()
        self.assertEqual(self.fixture.publish(broken).state, "unknown")
        self.assertEqual(imported.reconcile_integrity_result(key, publisher=broken).state, "unknown")
        with self.assertRaisesRegex(imported.IntegrityResultImportError, "^publication_key_refused$"):
            imported.reconcile_integrity_result(replace(key, slot_sha256="f" * 64), publisher=broken)

    def test_observer_mutating_and_echoing_its_key_cannot_move_reconciliation(self):
        key = imported.publication_key(self.fixture.prepare().binding)
        expected = (key.run_id.int, key.slot_sha256, key.result_sha256)

        class MutatingObserver:
            calls = 0

            def observe(self, received):
                self.calls += 1
                object.__setattr__(received.run_id, "int", 99)
                object.__setattr__(received, "slot_sha256", "a" * 64)
                object.__setattr__(received, "result_sha256", "b" * 64)
                return imported.PublicationObservation(received, "published", ASSOCIATION)

        observer = MutatingObserver()
        outcome = imported.reconcile_integrity_result(key, publisher=observer)
        self.assertEqual((outcome.state, outcome.association_id), ("unknown", None))
        self.assertEqual((outcome.key.run_id.int, outcome.key.slot_sha256, outcome.key.result_sha256), expected)
        self.assertEqual((key.run_id.int, key.slot_sha256, key.result_sha256), expected)
        self.assertIsNot(outcome.key.run_id, key.run_id)
        self.assertEqual(observer.calls, 1)

    def test_publisher_nested_uuid_mutation_preserves_input_and_original_lookup(self):
        expected_key = imported.publication_key(self.fixture.prepare().binding)

        class MutatingPublisher:
            calls = 0

            def publish_if_current(self, result):
                self.calls += 1
                for identity, bits in ((result.binding.run_id, 89), (result.binding.attempt_id, 90),
                                       (result.binding.request_id, 91)):
                    object.__setattr__(identity, "int", bits)
                return imported.PublicationObservation(imported.publication_key(result.binding), "published", ASSOCIATION)

        publisher = MutatingPublisher()
        outcome = self.fixture.publish(publisher)
        self.assertEqual((outcome.key, outcome.state, outcome.association_id), (expected_key, "unknown", None))
        self.assertEqual(imported.publication_key(self.fixture.prepare().binding), expected_key)
        self.assertEqual(self.fixture.lease.dispatch.run_id.int, 7)
        self.assertEqual(self.fixture.lease.attempt_id.int, 6)
        self.assertEqual(self.fixture.request.request_id.int, 8)
        self.assertEqual(publisher.calls, 1)

    def test_ack_scalar_hooks_are_inert_and_valid_uuid_is_detached(self):
        key = imported.publication_key(self.fixture.prepare().binding)
        touched = []

        def hook(*_arguments):
            touched.append(True)
            raise AssertionError("unexpected scalar hook")

        class HostileText(str):
            __eq__ = __hash__ = __len__ = __bool__ = __str__ = hook

        class HostileInt(int):
            __eq__ = __lt__ = __gt__ = __bool__ = __str__ = hook

        forged_uuid = UUID(int=42)
        object.__setattr__(forged_uuid, "int", HostileInt(42))
        responses = (
            imported.PublicationObservation(key, HostileText("published"), ASSOCIATION),
            imported.PublicationObservation(replace(key, slot_sha256=HostileText(key.slot_sha256)), "published", ASSOCIATION),
            imported.PublicationObservation(replace(key, result_sha256=HostileText(key.result_sha256)), "published", ASSOCIATION),
            imported.PublicationObservation(replace(key, run_id=forged_uuid), "published", ASSOCIATION),
            imported.PublicationObservation(key, "published", forged_uuid),
        )

        class Reply:
            def __init__(self, response):
                self.response = response

            def observe(self, _key):
                return self.response

            def publish_if_current(self, _result):
                return self.response

        for response in responses:
            publisher = Reply(response)
            self.assertEqual(self.fixture.publish(publisher).state, "unknown")
            self.assertEqual(imported.reconcile_integrity_result(key, publisher=publisher).state, "unknown")
        self.assertEqual(touched, [])
        association = UUID(int=42)
        response = imported.PublicationObservation(key, "published", association)
        disposition = imported.reconcile_integrity_result(key, publisher=Reply(response))
        object.__setattr__(association, "int", 999)
        self.assertEqual((disposition.state, disposition.association_id), ("published", ASSOCIATION))


if __name__ == "__main__":
    unittest.main()
