"""Actual private synthetic SQLite; no production metadata or transport."""
from dataclasses import replace
import sqlite3
import tempfile
from pathlib import Path
import unittest
from infra.scheduler import remote_integrity_registry as r
from infra.scheduler import remote_integrity_observer as o
from infra.scheduler import remote_integrity_enrollment as e
import test_remote_integrity_observer as observer_fixtures


class Tests(unittest.TestCase):
    def record(self):return observer_fixtures.Tests().setup_record()[:2]
    def connect(self,path=':memory:'):
        db=sqlite3.connect(path,timeout=0);self.addCleanup(db.close);return db

    def test_persistent_revocation_is_terminal_after_reopen(self):
        root=self.enterContext(tempfile.TemporaryDirectory())
        if True:
            path=str(Path(root)/'synthetic.sqlite')
            s,record=self.record();db=self.connect(path)
            store=r.SQLiteTrustedPeerRegistry(db,initialize=True)
            store.replace(record,expected_revision=0)
            store.replace(replace(record,revision=2,active=False),expected_revision=1)
            db.close();other=r.SQLiteTrustedPeerRegistry(self.connect(path))
            self.assertFalse(other.read().active)
            with self.assertRaises(r.RegistryRefused):other.replace(replace(record,revision=3),expected_revision=2)
            fresh=r.SQLiteTrustedPeerRegistry(self.connect(path))
            self.assertEqual(fresh.read().revision,2)

    def test_competing_cas_retains_winner(self):
        root=self.enterContext(tempfile.TemporaryDirectory())
        if True:
            path=str(Path(root)/'synthetic.sqlite');s,record=self.record()
            a=r.SQLiteTrustedPeerRegistry(self.connect(path),initialize=True)
            b=r.SQLiteTrustedPeerRegistry(self.connect(path));a.replace(record,expected_revision=0)
            a.replace(replace(record,revision=2,principal_generation=2),expected_revision=1)
            with self.assertRaises(r.RegistryRefused):b.replace(replace(record,revision=2),expected_revision=1)
            self.assertEqual(a.read().principal_generation,2)

    def test_shipped_observer_expiry_and_replacement(self):
        s,record=self.record();db=self.connect();store=r.SQLiteTrustedPeerRegistry(db,initialize=True)
        store.replace(record,expected_revision=0)
        adapter=o.TrustedEnrollmentObserver(store,expected=record)
        s.registry._authority=adapter;s.registry._observer=adapter
        p=s.enroll();s.project(p)
        s.fixture.clock.ns=record.expires_ns
        with self.assertRaises(e.EnrollmentRefused):s.project(p)
        store.replace(replace(record,revision=2),expected_revision=1)
        with self.assertRaises(o.ObserverRefused):adapter.current(connection_id=s.peer.connection_id)
        self.assertFalse(db.in_transaction)

    def test_detachment_and_fixed_corruption_refusal(self):
        s,record=self.record();db=self.connect();store=r.SQLiteTrustedPeerRegistry(db,initialize=True)
        store.replace(record,expected_revision=0)
        object.__setattr__(record.peer.identity.binding,'namespace','changed')
        self.assertEqual(store.read().peer.identity.binding.namespace,'e4')
        out=store.read();object.__setattr__(out.peer.identity.binding,'namespace','changed')
        self.assertEqual(store.read().peer.identity.binding.namespace,'e4')
        db.execute('UPDATE integrity_peer SET body=?',(b'private malformed',));db.commit()
        with self.assertRaises(r.RegistryRefused) as caught:store.read()
        self.assertIsNone(caught.exception.__context__);self.assertIsNone(caught.exception.__cause__)
        self.assertFalse(db.in_transaction)

    def test_missing_reinitialize_generation_and_shape_refusals(self):
        s,record=self.record();db=self.connect();store=r.SQLiteTrustedPeerRegistry(db,initialize=True)
        with self.assertRaises(r.RegistryRefused):store.read()
        store=r.SQLiteTrustedPeerRegistry(db);store.replace(record,expected_revision=0)
        with self.assertRaises(r.RegistryRefused):r.SQLiteTrustedPeerRegistry(db,initialize=True)
        store=r.SQLiteTrustedPeerRegistry(db)
        with self.assertRaises(r.RegistryRefused):store.replace(replace(record,revision=True),expected_revision=0)
        store.replace(replace(record,revision=2,principal_generation=2),expected_revision=1)
        with self.assertRaises(r.RegistryRefused):store.replace(replace(record,revision=3),expected_revision=2)
        self.assertFalse(db.in_transaction)

    def test_busy_failure_rolls_back_and_preserves_head(self):
        root=self.enterContext(tempfile.TemporaryDirectory())
        if True:
            path=str(Path(root)/'synthetic.sqlite');s,record=self.record()
            db=self.connect(path);store=r.SQLiteTrustedPeerRegistry(db,initialize=True)
            store.replace(record,expected_revision=0)
            blocker=self.connect(path);blocker.execute('BEGIN IMMEDIATE')
            try:
                with self.assertRaises(r.RegistryRefused):store.replace(replace(record,revision=2),expected_revision=1)
            finally:blocker.rollback()
            self.assertFalse(db.in_transaction)
            self.assertEqual(r.SQLiteTrustedPeerRegistry(db).read().revision,1)


if __name__=='__main__':unittest.main()
