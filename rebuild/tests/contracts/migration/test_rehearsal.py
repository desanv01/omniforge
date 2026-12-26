"""Generated hosts only. No launcher, service, session or real storage callbacks."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from infra.migration import rehearsal as r


def digest(label):
    return sha256(label.encode()).hexdigest()


class Crash(Exception):
    pass


class Host:
    def __init__(self):
        self.pins = r.Pins(str(uuid4()), str(uuid4()), str(uuid4()), digest("old"),
                           digest("new"), digest("revision"), digest("baseline"), digest("map"), 10, 100)
        self.state = r.State(False, True, dict.fromkeys(r.WRITERS, 0),
                             self.pins.source_revision, digest("recaptured"),
                             self.pins.source_profile, self.pins.source_release)
        self.evidence = {"inventory": self.state.source_inventory, "candidate": digest("imported"),
                         "archive": digest("source copy"), "ledger": digest("ledger"),
                         "newer": digest("case+note+file+retest+draft"), "export": digest("export")}
        self.actual = {}
        self.now = 10
        self.samples = 0

    def observe(self):
        self.samples += 1
        return self.state

    def effect(self, step, receipts):
        if step in self.actual or list(receipts) != list(self.actual):
            raise AssertionError("unexpected replay")
        pins = self.pins
        if step == "freeze":
            self.state = replace(self.state, source_locked=True, pending=dict.fromkeys(r.WRITERS, 0))
        elif step == "trial":
            self.state = replace(self.state, active_profile=pins.candidate_profile,
                                 active_release=pins.candidate_release)
        elif step == "settle":
            self.state = replace(self.state, active_profile=None, active_release=None)
        elif step == "newer_backup":
            self.evidence["archive"] = digest("full backup")
        elif step == "return":
            self.state = replace(self.state, active_profile=pins.source_profile,
                                 active_release=pins.source_release)
        self.actual[step] = {key: self.evidence[key] for key in r.FIELDS[step]}
        return dict(self.actual[step])

    def inspect(self, step, receipts):
        return self.actual.get(step, r.ABSENT)

    def advance(self, root, **overrides):
        step = r.status(root, self.pins)["next"]
        selection = {"trial": self.pins.candidate_profile, "return": self.pins.source_profile}.get(step)
        args = dict(effect=self.effect, observe=self.observe, clock=lambda: self.now, selection=selection)
        return r.advance(root, self.pins, **(args | overrides))

    def recover(self, root, **overrides):
        args = dict(inspect=self.inspect, observe=self.observe, clock=lambda: self.now)
        return r.reconcile(root, self.pins, **(args | overrides))


class RehearsalTests(unittest.TestCase):
    def setUp(self):
        storage = tempfile.TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.base = Path(storage.name).resolve()

    def until(self, target):
        host = Host()
        root = self.base / host.pins.operation
        r.create(root, host.pins)
        for step in r.STEPS:
            if step == target:
                break
            host.advance(root)
        return host, root

    def test_no_dispatch_without_recovery_space(self):
        host, root = self.until("snapshot")
        count = r.status(root, host.pins)["seq"]
        with patch.object(r, "_MAX_EVENTS", count + 2):
            with self.assertRaisesRegex(r.RehearsalError, "journal_limit"):
                host.advance(root)
        self.assertNotIn("snapshot", host.actual)
        self.assertIsNone(r.status(root, host.pins)["pending"])

    def test_complete_clean_rehearsal(self):
        host, root = self.until(None)
        log = r.status(root, host.pins)
        self.assertTrue(log["complete"])
        self.assertTrue(log["baseline_changed"])
        self.assertFalse(log["expired"])
        self.assertEqual(tuple(log["receipts"]), r.STEPS)
        self.assertIsNone(log["next"])
        self.assertEqual(log["receipts"], host.actual)
        self.assertEqual(host.state.active_profile, host.pins.source_profile)
        self.assertEqual(host.state.source_inventory, log["receipts"]["recapture"]["inventory"])
        with self.assertRaisesRegex(r.RehearsalError, "no_dispatch"):
            host.advance(root)

    def test_before_and_after_every_effect(self):
        host, root = self.until("freeze")
        for stopped in r.STEPS:
            for phase in ("before", "after"):
                with self.subTest(phase=phase, stopped=stopped):

                    def inject(boundary, step):
                        if (boundary, step) == (phase, stopped):
                            raise Crash()

                    with self.assertRaises(Crash):
                        host.advance(root, fault=inject)
                    log = r.status(root, host.pins)
                    self.assertEqual(log["pending"], stopped)
                    self.assertIsNone(log["next"])
                    with self.assertRaisesRegex(r.RehearsalError, "no_dispatch"):
                        host.advance(root)
                    with self.assertRaisesRegex(r.RehearsalError, "unknown"):
                        host.recover(root, inspect=lambda *_: None)
                    self.assertEqual(log, r.status(root, host.pins))
                    recovered = host.recover(root)
                    self.assertIsNone(recovered["pending"])
                    self.assertEqual(stopped in recovered["receipts"], phase == "after")
                    if phase == "before":
                        self.assertEqual(stopped, recovered["next"])
                    self.assertEqual(host.actual, recovered["receipts"])
        self.assertTrue(recovered["complete"])
        self.assertEqual(tuple(host.actual), r.STEPS)

    @unittest.skipUnless(r.os.name == "nt", "Windows drive API")
    def test_mapped_drive_is_rejected(self):
        host, root = self.until("freeze")
        with patch.object(r.ctypes.windll.kernel32, "GetDriveTypeW", return_value=4):
            with self.assertRaisesRegex(r.RehearsalError, "unsafe_journal"):
                r.status(root, host.pins)

    def test_missing_tail_blocks_dispatch(self):
        host, root = self.until("snapshot")
        db = sqlite3.connect(root / r._FILE)
        try:
            db.execute("DELETE FROM events WHERE seq=3")
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(r.RehearsalError, "journal_tail"):
            host.advance(root)

    def test_missing_quiescence_and_drift(self):
        host, root = self.until("freeze")
        host.state.pending["jobs"] = 1
        host.advance(root)
        self.assertGreaterEqual(host.samples, 4)
        settled = host.state
        for changed in (
            {"source_locked": False}, {"candidate_locked": False}, {"pending": {}},
            {"pending": settled.pending | {"jobs": True}}, {"pending": settled.pending | {"leases": 1}},
            {"source_revision": digest("changed")}, {"source_inventory": digest("new bytes")},
        ):
            host.state = replace(settled, **changed)
            with self.assertRaises(r.RehearsalError):
                host.advance(root)
            self.assertNotIn("snapshot", host.actual)
        host.state = settled
        host.advance(root)

    def test_second_quiescence_failure(self):
        host, root = self.until("freeze")
        def observe():
            sample = host.observe()
            if host.samples == 4:
                return replace(sample, pending=sample.pending | {"files": 1})
            return sample
        with self.assertRaisesRegex(r.RehearsalError, "unsettled"):
            host.advance(root, observe=observe)
        self.assertEqual(r.status(root, host.pins)["pending"], "freeze")
        self.assertEqual(host.recover(root)["next"], "snapshot")

    def test_pins_journal_and_concurrent_attempt(self):
        host, root = self.until("snapshot")
        with self.assertRaises(r.RehearsalError):
            r.create(root, host.pins)
        for alternate in (dict(mapping=digest("changed")), dict(candidate_profile=str(uuid4())),
                          dict(deadline=200), dict(operation=str(uuid4()))):
            with self.assertRaises(r.RehearsalError):
                r.status(root, replace(host.pins, **alternate))

        def nested(step, receipts):
            with self.assertRaisesRegex(r.RehearsalError, "journal_unconfirmed"):
                host.recover(root)
            return host.effect(step, receipts)

        host.advance(root, effect=nested)
        db = sqlite3.connect(root / r._FILE)
        try:
            db.execute("UPDATE events SET data='{}' WHERE seq=3")
            db.commit()
        finally:
            db.close()
        with self.assertRaisesRegex(r.RehearsalError, "drift"):
            r.status(root, host.pins)

    def test_expiry_before_and_after_write(self):
        host, root = self.until("snapshot")
        host.now = 100
        with self.assertRaisesRegex(r.RehearsalError, "expired"):
            host.advance(root)
        self.assertTrue(r.status(root, host.pins)["expired"])
        host.now = 11
        with self.assertRaisesRegex(r.RehearsalError, "no_dispatch"):
            host.advance(root)
        self.assertNotIn("snapshot", host.actual)
        host, root = self.until("first_write")

        def slow(step, receipts):
            data = host.effect(step, receipts)
            host.now = 101
            return data

        with self.assertRaisesRegex(r.RehearsalError, "expired"):
            host.advance(root, effect=slow)
        self.assertEqual(r.status(root, host.pins)["pending"], "first_write")
        resolved = host.recover(root)
        self.assertIn("first_write", resolved["receipts"])
        self.assertTrue(resolved["expired"])
        self.assertIsNone(resolved["next"])

    def test_explicit_selection_and_wrong_release(self):
        for step in ("trial", "return"):
            host, root = self.until(step)
            with self.assertRaisesRegex(r.RehearsalError, "explicit_selection"):
                host.advance(root, selection=None)
            def wrong_pair(stage, receipts):
                data = host.effect(stage, receipts)
                host.state = replace(host.state, active_release=digest("wrong"))
                return data
            with self.assertRaisesRegex(r.RehearsalError, "launcher"):
                host.advance(root, effect=wrong_pair)
            with self.assertRaisesRegex(r.RehearsalError, "launcher"):
                host.recover(root)
            self.assertEqual(r.status(root, host.pins)["pending"], step)

    def test_no_stale_or_partial_evidence(self):
        for step, change in (
            ("restore", {"inventory": digest("wrong")}), ("import", {"inventory": digest("delta")}),
            ("compare", {"candidate": digest("other")}), ("first_write", {"newer": digest("imported")}),
            ("newer_backup", {"archive": digest("source copy")}),
            ("newer_export", {"export": digest("full backup")}),
            ("verify_newer", {"archive": digest("wrong")}), ("return", {"unexpected": digest("extra")}),
        ):
            host, root = self.until(step)
            with self.assertRaises(r.RehearsalError):
                host.advance(root, effect=lambda stage, receipts: host.effect(stage, receipts) | change)
            self.assertEqual(r.status(root, host.pins)["pending"], step)
