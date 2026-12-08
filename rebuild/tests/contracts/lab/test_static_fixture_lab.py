"""Own inert bytes and actual temporary metadata files; no target/program runs."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from infra.lab import static_fixture_lab as lab
from packages.contracts.native import pe_sections


class StaticFixtureLabTests(unittest.TestCase):
    def setUp(self):
        self.sessions = []
        self.raw = lab.fixture_bytes()

    def tearDown(self):
        for session in self.sessions:
            # Negative foreign-directory tests remove their own injected entry.
            # An already-latched owner is never repaired to obtain a pass.
            settled = session.close()
            if not settled and session.root is not None and session.root.exists():
                info = session.root.lstat()
                self.assertEqual((info.st_dev, info.st_ino), session._root_identity)
                self.assertEqual(list(session.root.iterdir()), [])
                session.root.rmdir()  # Independent test owner, empty own root only.

    def session(self):
        value = lab.StaticFixtureLab(lab.FixtureManifest(), self.raw)
        self.sessions.append(value)
        value.prepare()
        return value

    def test_created_root_spelling_changes_only_with_same_native_identity(self):
        # Synthetic Windows short/long spelling model; no symlink is blessed.
        from unittest.mock import Mock
        original, canonical = Mock(), Mock()
        original.resolve.return_value = canonical
        info = SimpleNamespace(st_dev=1, st_ino=37)
        with patch.object(lab, '_node', side_effect=[info, info, info]) as node:
            self.assertEqual(lab._canonical_created_root(original), (canonical, (1, 37)))
            self.assertEqual([call.args for call in node.call_args_list],
                [(original, True), (canonical, True), (original, True)])
        changed = SimpleNamespace(st_dev=1, st_ino=38)
        for observations in ([info, changed, info], [info, info, changed]):
            with patch.object(lab, '_node', side_effect=observations), self.assertRaises(lab.LabError):
                lab._canonical_created_root(original)
        with patch.object(lab, '_node', side_effect=lab.LabError()), self.assertRaises(lab.LabError):
            lab._canonical_created_root(original)
        # Actual no-reparse/type boundary remains mandatory before resolution.
        for mode, attributes in ((0o040700, 0x400), (0o100600, 0)):
            original.lstat.return_value = SimpleNamespace(st_mode=mode, st_file_attributes=attributes,
                st_ino=37, st_nlink=1, st_size=0)
            with self.assertRaises(lab.LabError): lab._canonical_created_root(original)

    def test_manifest_fixed_digest_and_rejection_before_resource_creation(self):
        self.assertEqual(len(self.raw), 1024)
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), lab.FIXTURE_SHA256)
        self.assertEqual(pe_sections.inventory(self.raw).image_sha256, lab.FIXTURE_SHA256)
        with patch.object(lab.tempfile, 'mkdtemp', side_effect=AssertionError('no create')):
            for manifest, raw in ((replace(lab.FixtureManifest(), sha256='0'*64), self.raw),
                    (replace(lab.FixtureManifest(), size=True), self.raw),
                    (lab.FixtureManifest(), self.raw[:-1]), (lab.FixtureManifest(), bytearray(self.raw)),
                    (lab.FixtureManifest(), b'foreign'), (object(), self.raw)):
                with self.subTest(size=len(raw)), self.assertRaises(lab.LabError):
                    lab.StaticFixtureLab(manifest, raw)

    def test_real_owned_file_readback_receipt_and_input_unchanged(self):
        session = self.session(); lease = session.begin()
        receipt = session.analyze(lease)
        wire = session._path.read_bytes()  # Only this test's new output, never input files.
        metadata = json.loads(wire)
        self.assertEqual(metadata['inventory']['image_sha256'], lab.FIXTURE_SHA256)
        self.assertEqual((metadata['session'], metadata['generation'], metadata['lease_nonce']),
            (session.session, lease.generation, lease.nonce))
        self.assertEqual(metadata['execution'], 'not_performed')
        self.assertEqual(metadata['safety_verdict'], 'not_established')
        self.assertNotIn('.fixture', wire.decode('ascii'))
        self.assertEqual((receipt.output_bytes, receipt.output_sha256),
            (len(wire), hashlib.sha256(wire).hexdigest()))
        self.assertEqual(self.raw, lab.fixture_bytes())
        self.assertTrue(session._output.closed)
        self.assertIs(session.result(lease), receipt)
        with self.assertRaises(FrozenInstanceError): receipt.generation = 99
        self.assertTrue(session.close())
        self.assertFalse(session.root.exists())

    def test_sessions_unique_and_reset_invalidates_stale_and_copied_tokens(self):
        first, second = self.session(), self.session()
        self.assertNotEqual(first.root, second.root)
        lease = first.begin(); first.analyze(lease)
        with self.assertRaises(lab.LabError): first.result(replace(lease))
        with self.assertRaises(lab.LabError): second.analyze(lease)
        old_path = first._path
        self.assertTrue(first.reset(lease)['output_absent'])
        self.assertFalse(old_path.exists())
        self.assertEqual(list(first.root.iterdir()), [])
        for action in (lambda: first.result(lease), lambda: first.analyze(lease), lambda: first.reset(lease)):
            with self.assertRaises(lab.LabError): action()
        new = first.begin(); result = first.analyze(new)
        self.assertEqual(new.generation, 2)
        self.assertNotEqual(new.nonce, lease.nonce)
        self.assertEqual(first._path.name, 'inventory-' + new.nonce + '.json')
        self.assertEqual(result.lease_nonce, new.nonce)

    def test_cancel_before_analysis_and_recovery_never_releases_old_output(self):
        session = self.session(); lease = session.begin(); session.cancel(lease)
        with self.assertRaises(lab.LabCancelled): session.analyze(lease)
        self.assertEqual(session.phase, 'cancelled')
        self.assertIsNone(session._output)
        with self.assertRaises(lab.LabError): session.result(lease)
        self.assertTrue(session.recover(lease)['input_unchanged'])
        new = session.begin(); session.analyze(new)
        with self.assertRaises(lab.LabError): session.result(lease)

    def test_cancel_during_owned_write_closes_then_recovery_removes_partial(self):
        session = self.session(); lease = session.begin()
        def cancelled():
            if session._output is not None: session.cancel(lease)
            return False
        with self.assertRaises(lab.LabCancelled): session.analyze(lease, cancelled=cancelled)
        self.assertTrue(session._output.closed)
        self.assertEqual(session._path.stat().st_size, 0)
        self.assertTrue(session.recover(lease)['output_absent'])
        self.assertEqual(list(session.root.iterdir()), [])

    def test_control_interruption_after_write_still_closes_and_recovers(self):
        session = self.session(); lease = session.begin(); calls = []
        def control():
            calls.append(True)
            if len(calls) == 5: raise KeyboardInterrupt()
            return False
        with self.assertRaises(KeyboardInterrupt): session.analyze(lease, cancelled=control)
        self.assertTrue(session._output.closed)
        self.assertIsNone(session._receipt)
        self.assertTrue(session.recover(lease)['output_absent'])

    def test_absolute_expiry_no_refresh_and_strict_control_boolean(self):
        session = self.session()
        with patch.object(lab.time, 'monotonic', return_value=0.0): lease = session.begin()
        with patch.object(lab.time, 'monotonic', return_value=5.0), self.assertRaises(lab.LabError):
            session.analyze(lease)
        self.assertIsNone(session._output)
        session.recover(lease)
        lease = session.begin()
        with self.assertRaises(lab.LabError): session.analyze(lease, cancelled=lambda: 1)
        self.assertIsNone(session._output)
        session.recover(lease)

    def test_parser_and_partial_write_failure_publish_no_receipt(self):
        for mode in ('parser', 'write'):
            session = self.session(); lease = session.begin()
            original_write = os.write
            calls = []
            def write(fd, data):
                calls.append(True)
                if len(calls) > 1: raise OSError('PRIVATE_DIAGNOSTIC')
                return original_write(fd, data[:7])
            target, replacement = (('inventory', lambda raw: (_ for _ in ()).throw(ValueError('PRIVATE_DIAGNOSTIC')))
                if mode == 'parser' else ('write', write))
            owner = lab.pe_sections if mode == 'parser' else lab.os
            with patch.object(owner, target, side_effect=replacement), self.assertRaises(lab.LabError) as caught:
                session.analyze(lease)
            self.assertEqual(str(caught.exception), 'Benign static lab operation refused.')
            self.assertIsNone(session._receipt)
            if mode == 'write':
                self.assertTrue(session._output.closed)
                self.assertEqual(session._path.stat().st_size, 7)
            session.recover(lease)
            self.assertEqual(list(session.root.iterdir()), [])

    def test_failed_stamp_does_not_skip_close_or_delete_unknown_file(self):
        session = self.session(); lease = session.begin()
        original = lab.os.fstat
        calls = []
        def observed(fd):
            calls.append(True)
            if len(calls) >= 2: raise OSError('PRIVATE_STAMP')
            return original(fd)
        with patch.object(lab.os, 'fstat', side_effect=observed), self.assertRaises(lab.LabError):
            session.analyze(lease)
        self.assertTrue(session._output.closed)
        with self.assertRaises(lab.LabError): session.recover(lease)
        self.assertTrue(session._path.exists())
        # Test owns the injected observation failure and this exact test artifact.
        session._path.unlink()

    def test_uncertain_close_is_recorded_and_never_retried(self):
        session = lab.StaticFixtureLab(lab.FixtureManifest(), self.raw)  # No files allocated.
        session._output = lab._Output(fd=71)
        with patch.object(lab.os, 'close', side_effect=OSError('PRIVATE_CLOSE')) as close:
            with self.assertRaises(OSError): session._close_output()
            self.assertTrue(session._output.close_attempted)
            self.assertFalse(session._output.closed)
            with self.assertRaises(lab.LabError): session._close_output()
            close.assert_called_once_with(71)

    def test_reentry_refused_and_busy_close_requests_cancellation(self):
        session = self.session(); lease = session.begin(); seen = []
        def control():
            for action in (session.begin, lambda: session.reset(lease), lambda: session.analyze(lease)):
                with self.assertRaises(lab.LabError): action()
            if not seen:
                seen.append(True)
                self.assertFalse(session.close())
            return False
        with self.assertRaises(lab.LabCancelled): session.analyze(lease, cancelled=control)
        self.assertFalse(session.close_attempted)
        self.assertTrue(session.close())

    def test_foreign_entry_or_changed_output_refuses_cleanup_without_adoption(self):
        session = self.session(); lease = session.begin()
        foreign = session.root / 'test-owner-only.txt'; foreign.write_bytes(b'not lab output')
        with self.assertRaises(lab.LabError): session.reset(lease)
        self.assertEqual(foreign.read_bytes(), b'not lab output')
        self.assertEqual(session.phase, 'held')
        foreign.unlink()  # Independent test owner only.
        session = self.session(); lease = session.begin(); session.analyze(lease)
        session._path.write_bytes(b'changed by test owner')
        with self.assertRaises(lab.LabError): session.result(lease)
        with self.assertRaises(lab.LabError): session.reset(lease)
        self.assertTrue(session._path.exists())
        session._path.unlink()  # Independent test owner, never product adoption.

    def test_session_resource_cap_and_profile_limits_are_honest(self):
        session = self.session()
        for generation in range(1, lab.MAX_LEASES + 1):
            lease = session.begin(); self.assertEqual(lease.generation, generation)
            receipt = session.analyze(lease)
            self.assertLessEqual(receipt.output_bytes, lab.MAX_OUTPUT_BYTES)
            session.reset(lease)
        with self.assertRaises(lab.LabError): session.begin()
        profile = lab.resource_profile()
        self.assertEqual(profile['child_processes'], 'not_created')
        self.assertEqual(profile['os_network_isolation'], 'unqualified')
        self.assertEqual(profile['hard_deadline'], 'unqualified')
        self.assertEqual(profile['hostile_input_isolation'], 'unqualified')


if __name__ == '__main__': unittest.main()
