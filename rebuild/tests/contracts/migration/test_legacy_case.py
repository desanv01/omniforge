"""Focused supplied-byte migration projection, with no legacy acquisition."""
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import hashlib
import json
import unittest

from packages.contracts.migration import legacy_case as mapping


def export(**changes):
    value = {"id": "42", "title": "Independent case", "question": "What was observed?",
             "created_at": "2026-10-23T09:10:11+08:00", "state": "current",
             "source_kind": "file", "source_id": "0", "source_revision": 0,
             "scope": {}, "mapping": {}, "plan": {}, "collection": {}, "analysis": {}}
    value.update(changes)
    return json.dumps(value, ensure_ascii=False).encode()


def project(raw=None, **changes):
    arguments = {"source_system": "legacy-fixture-a", "source_id": "42",
                 "created_at": "2026-10-23T01:10:11Z"}
    arguments.update(changes)
    return mapping.project_legacy_case(export() if raw is None else raw, **arguments)


class LegacyCaseTests(unittest.TestCase):
    def refuses(self, code, raw=None, **changes):
        with self.assertRaises(mapping.LegacyCaseError) as caught:
            project(raw, **changes)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), mapping.MESSAGES[code])

    def test_candidate_preserves_original_and_unconverted_state(self):
        raw = export(finding_id="9", finding_snapshot={"context": "synthetic"},
                     grants=["synthetic"], credentials={"synthetic": True}, runs=[])
        result = project(raw)
        self.assertEqual(result.original_bytes, raw)
        self.assertEqual(result.original_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(result.candidate.title, "Independent case")
        self.assertEqual(result.candidate.objective, "What was observed?")
        self.assertEqual(result.candidate.created_at, datetime(2026, 10, 23, 1, 10, 11, tzinfo=timezone.utc))
        self.assertEqual(result.created_at_original, "2026-10-23T09:10:11+08:00")
        self.assertEqual(result.source.source_entity, "defensive_cases")
        self.assertEqual(result.disposition, "candidate_requires_archival_and_mapping")
        self.assertFalse(result.complete)
        self.assertEqual(set(result.unmapped_fields), set(json.loads(raw)) - mapping.MAPPED_FIELDS)
        self.assertIn("finding_links", result.unassessed_state)
        with self.assertRaises(FrozenInstanceError):
            result.complete = True

    def test_determinism_formatting_and_instance_separation(self):
        first = project()
        same = project(export(title="Updated title"))
        reformatted = json.dumps(json.loads(export()), sort_keys=True, indent=2).encode()
        self.assertEqual(first.candidate.id, project(reformatted).candidate.id)
        self.assertNotEqual(first.original_sha256, project(reformatted).original_sha256)
        self.assertEqual(first.candidate.id, same.candidate.id)
        self.assertNotEqual(first.candidate.id, project(source_system="legacy-fixture-b").candidate.id)
        self.assertEqual(project().candidate.id, first.candidate.id)

    def test_disagreeing_and_noncanonical_identifiers(self):
        for value in ("0", "-1", "042", "9223372036854775808", 42, True):
            with self.subTest(value=value):
                self.refuses("invalid_identity", export(id=value))
        self.refuses("invalid_identity", source_id="43")
        self.refuses("invalid_identity", source_system="bad/system")

    def test_supported_and_disagreeing_timestamps(self):
        self.refuses("invalid_time", created_at="2026-10-23T01:10:12Z")
        for value in (None, "2026-10-23", "2026-10-23T01:10:11", "2026-02-30T01:10:11Z",
                      "2026-10-23T01:10:11.123456789Z", "9999-12-31T23:59:59-01:00"):
            with self.subTest(value=value):
                self.refuses("invalid_time", export(created_at=value))

    def test_duplicate_keys_and_invalid_json_are_fixed_errors(self):
        for raw in (b'{"id":"42","id":"43"}', b'{"nested":{"a":1,"a":2}}',
                    b'[]', b'null', b'{}', b'\xff', b'{"a":NaN}', b'{"a":1e999}',
                    b'{"a":"\\ud800"}', b'{} trailing'):
            with self.subTest(raw=raw):
                self.refuses("invalid_export", raw)

    def test_size_depth_and_case_field_limits(self):
        self.refuses("invalid_export", b' ' * (mapping.MAX_EXPORT_BYTES + 1))
        self.refuses("invalid_export", bytearray(export()))
        self.refuses("invalid_export", b'[' * 20 + b'0' + b']' * 20)
        self.refuses("invalid_export", export(extra=list(range(4097))))
        for changes in ({"title": " "}, {"title": "x" * 201}, {"question": "x" * 4001},
                        {"title": False}, {"question": None}):
            self.refuses("invalid_case", export(**changes))


if __name__ == "__main__":
    unittest.main()
