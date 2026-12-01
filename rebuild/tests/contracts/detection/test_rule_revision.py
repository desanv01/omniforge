"""Supplied synthetic declarative text only; no YAML parser or rule backend."""
from dataclasses import FrozenInstanceError, replace
import hashlib
from pathlib import Path
import sys
import traceback
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.detection import rule_revision as r
finally:
    sys.path.pop(0)


def revision(**changes):
    value = dict(rule_id='synthetic-rule-1', version='revision-1', declared_format=r.FORMAT,
                 source_bytes=b'title: synthetic\r\ndetection: {}\r\n', ownership=r.OWNERSHIP)
    value.update(changes)
    return r.RuleRevision(**value)


def child(parent, **changes):
    return revision(**dict(dict(version='revision-2', parent=parent,
        parent_version=parent.version, parent_identity=parent.identity), **changes))


class RuleRevisionProof(unittest.TestCase):
    def test_exact_bytes_domain_identity_and_repeat_determinism(self):
        value = revision()
        self.assertEqual(value.source_bytes, b'title: synthetic\r\ndetection: {}\r\n')
        self.assertEqual(value.source_sha256, hashlib.sha256(value.source_bytes).hexdigest())
        self.assertEqual(value.identity, revision().identity)
        self.assertEqual(value.canonical_metadata(), revision().canonical_metadata())
        for change in ({'source_bytes': value.source_bytes.replace(b'\r\n', b'\n')},
                       {'rule_id': 'other-rule'}, {'version': 'revision-2'}):
            self.assertNotEqual(value.identity, revision(**change).identity)

    def test_child_references_exact_parent_under_same_logical_rule(self):
        parent = revision()
        value = child(parent)
        self.assertEqual(value.parent_version, parent.version)
        self.assertEqual(value.parent_identity, parent.identity)
        self.assertEqual(value.rule_id, parent.rule_id)
        self.assertNotEqual(value.identity, revision(version='revision-2').identity)
        for change, reason in (({'parent_version': 'wrong'}, 'parent_reference_mismatch'),
                               ({'parent_identity': '0' * 64}, 'parent_reference_mismatch'),
                               ({'rule_id': 'other-rule'}, 'wrong_parent_rule'),
                               ({'version': parent.version}, 'reused_lineage_version')):
            with self.assertRaisesRegex(r.RuleRevisionError, '^' + reason + '$'):
                child(parent, **change)
        with self.assertRaisesRegex(r.RuleRevisionError, '^parent_not_admitted$'):
            revision(parent_version=parent.version, parent_identity=parent.identity)

    def test_equal_version_parent_with_different_content_is_not_substitutable(self):
        parent = revision()
        other = revision(source_bytes=b'title: other\n')
        value = child(parent)
        with self.assertRaisesRegex(r.RuleRevisionError, '^parent_reference_mismatch$'):
            replace(value, parent=other)
        self.assertNotEqual(child(parent).identity, child(other).identity)

    def test_fresh_metadata_no_body_parent_body_or_parser_claim(self):
        supplied = b'title: PRIVATE_SOURCE\n'
        parent = revision(source_bytes=supplied)
        value = child(parent, source_bytes=b'title: PRIVATE_CHILD\n')
        text = value.canonical_metadata()
        self.assertNotIn('PRIVATE', text + repr(value))
        self.assertEqual(value.metadata()['parsing'], 'not_performed')
        self.assertEqual(value.metadata()['behavior'], 'unverified')
        projected = value.metadata(); projected['rule_id'] = 'mutated'
        self.assertEqual(value.metadata()['rule_id'], 'synthetic-rule-1')
        with self.assertRaises(FrozenInstanceError): value.source_bytes = b'changed'

    def test_format_and_owned_assertion_are_closed_not_semantic_attestation(self):
        for change in ({'declared_format': 'shell'}, {'declared_format': None}, {'ownership': 'unknown'}, {'ownership': True}):
            with self.assertRaises(r.RuleRevisionError): revision(**change)
        # Deliberately uninterpreted text: declared format is not YAML/Sigma validity.
        self.assertEqual(revision(source_bytes=b'not parsed as yaml: [').metadata()['compilation'], 'not_performed')

    def test_utf8_byte_bounds_and_scalar_identifiers(self):
        self.assertEqual(len(revision(source_bytes=b'x' * r.MAX_SOURCE_BYTES).source_bytes), r.MAX_SOURCE_BYTES)
        for source in (b'', b'x' * (r.MAX_SOURCE_BYTES + 1), bytearray(b'x'), 'text', b'\xff', b'x\x00y', b' \r\n'):
            with self.assertRaises(r.RuleRevisionError): revision(source_bytes=source)
        self.assertEqual(revision(source_bytes=b'\xef\xbb\xbftitle: synthetic\n').source_bytes[:3], b'\xef\xbb\xbf')
        for name in ('rule_id', 'version'):
            for value in ('', ' padded', 'bad\n', '\ud83d\ude80', True):
                with self.assertRaises(r.RuleRevisionError): revision(**{name: value})
            self.assertEqual(getattr(revision(**{name: '\U0001f680'}), name), '\U0001f680')

    def test_bounded_lineage_and_readmission_of_malformed_parent(self):
        value = revision()
        for index in range(2, r.MAX_LINEAGE + 1):
            value = child(value, version='revision-' + str(index))
        with self.assertRaisesRegex(r.RuleRevisionError, '^lineage_limit$'):
            child(value, version='too-deep')
        with self.assertRaisesRegex(r.RuleRevisionError, '^reused_lineage_version$'):
            child(child(revision()), version='revision-1')
        malformed = object.__new__(r.RuleRevision)
        with self.assertRaisesRegex(r.RuleRevisionError, '^invalid_parent$'):
            revision(version='v2', parent=malformed, parent_version='v1', parent_identity='0' * 64)

    def test_fixed_error_does_not_reflect_supplied_source(self):
        supplied = b'PRIVATE_SOURCE\xff'
        try:
            revision(source_bytes=supplied)
        except r.RuleRevisionError as error:
            self.assertEqual(str(error), 'invalid_utf8')
            self.assertIsNone(error.__context__)
            self.assertIsNone(error.__cause__)
            self.assertNotIn('PRIVATE_SOURCE', str(error) + repr(error) + ''.join(traceback.format_exception(error)))
        else:
            self.fail('Invalid source admitted')

    def test_populated_forged_parent_references_refuse_before_any_hash(self):
        admitted = revision()
        nested = 'PRIVATE_PARENT'
        for _ in range(100): nested = [nested]
        cases = ((None, 'a' * 64), ('v1', None), (object(), 'a' * 64),
                 ('v1', object()), ('v1', float('nan')), (nested, 'a' * 64),
                 ('v1', nested), ('x' * 201, 'a' * 64), ('v1', 'a' * 65),
                 ('v1', 'A' * 64), ('\ud83d\ude80', 'a' * 64))
        for parent_version, parent_identity in cases:
            forged = object.__new__(r.RuleRevision)
            for name, value in admitted.__dict__.items(): object.__setattr__(forged, name, value)
            object.__setattr__(forged, 'parent_version', parent_version)
            object.__setattr__(forged, 'parent_identity', parent_identity)
            # Computing this parent's identity must not occur before local checks.
            with patch.object(r, '_canonical', side_effect=AssertionError('premature hash')):
                try:
                    revision(version='child-v2', parent=forged,
                             parent_version=admitted.version, parent_identity='0' * 64)
                except r.RuleRevisionError as error:
                    self.assertIsNone(error.__context__)
                    self.assertNotIn('PRIVATE_PARENT', str(error) + repr(error) + ''.join(traceback.format_exception(error)))
                else:
                    self.fail('Malformed populated parent admitted')


if __name__ == '__main__':
    unittest.main()
