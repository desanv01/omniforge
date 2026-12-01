"""Windows-compatible supplied synthetic text, integrity and cursor cases."""
import base64
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from pathlib import Path
import sys
import traceback
import unittest
from uuid import UUID


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.investigation import exact_search as s
finally:
    sys.path.pop(0)


CASE = str(UUID(int=1))


def evidence(data, number=2, **changes):
    fields = dict(case_id=CASE, association_id=str(UUID(int=number)), revision=1,
                  sha256=hashlib.sha256(data).hexdigest(), declared_bytes=len(data), original_bytes=data)
    fields.update(changes)
    return s.SuppliedEvidence(**fields)


def snapshot(*items):
    return s.Snapshot(CASE, tuple(items))


class ExactSearchProof(unittest.TestCase):
    def test_multibyte_positions_are_exact_original_half_open_utf8_ranges(self):
        raw = 'α🚀x🚀α\r\n'.encode('utf-8')
        item = evidence(raw)
        result = s.search(snapshot(item), '🚀')
        self.assertEqual([(m.start, m.end) for m in result.matches], [(2, 6), (7, 11)])
        for match in result.matches:
            self.assertEqual(raw[match.start:match.end], '🚀'.encode('utf-8'))
            self.assertEqual((match.association_id, match.revision, match.sha256),
                             (item.association_id, 1, item.sha256))
        adjacent = s.search(snapshot(item), 'α')
        self.assertEqual((adjacent.matches[-1].start, adjacent.matches[-1].end), (11, 13))
        self.assertEqual(raw[adjacent.matches[-1].end:], b'\r\n')
        self.assertEqual(result.coverage, 'supplied_snapshot_only')

    def test_literal_case_normalization_regex_and_overlapping_semantics(self):
        data = snapshot(evidence('aaaa A e\u0301 é .*'.encode()))
        self.assertEqual([(m.start, m.end) for m in s.search(data, 'aaa').matches], [(0, 3), (1, 4)])
        self.assertEqual(s.search(data, '.*').total_matches, 1)
        self.assertEqual(s.search(data, 'A').total_matches, 1)
        self.assertEqual(s.search(data, 'é').total_matches, 1)
        self.assertEqual(s.search(data, 'e\u0301').total_matches, 1)
        self.assertEqual(s.search(data, 'É').total_matches, 0)

    def test_capped_pages_are_deterministic_and_cover_admitted_matches(self):
        first, second = evidence(b'x x x', 2), evidence(b'xx', 3)
        data = snapshot(second, first)
        page1 = s.search(data, 'x', limit=2)
        self.assertEqual(page1.total_matches, 5)
        self.assertTrue(page1.has_more)
        self.assertEqual(len(page1.next_cursor), 68)
        admitted = s.parse_tool_arguments('search_case', {'query': 'x', 'limit': 2, 'cursor': page1.next_cursor})
        self.assertEqual(admitted.cursor, page1.next_cursor)
        page2 = s.search(data, 'x', limit=2, cursor=page1.next_cursor)
        page3 = s.search(data, 'x', limit=2, cursor=page2.next_cursor)
        self.assertFalse(page3.has_more)
        self.assertIsNone(page3.next_cursor)
        joined = page1.matches + page2.matches + page3.matches
        self.assertEqual(len({m.location_id for m in joined}), 5)
        self.assertEqual(joined, s.search(data, 'x', limit=100).matches)
        self.assertEqual(page1.canonical_json(), s.search(snapshot(first, second), 'x', limit=2).canonical_json())
        with self.assertRaises(FrozenInstanceError): page1.matches[0].start = 99

    def test_stale_cursor_query_case_revision_content_and_anchor_refuse(self):
        data = snapshot(evidence(b'x x'))
        cursor = s.search(data, 'x', limit=1).next_cursor
        other_case = str(UUID(int=9))
        alternatives = ((data, 'x '), (snapshot(evidence(b'x x', revision=2)), 'x'),
                        (snapshot(evidence(b'x y')), 'x'),
                        (s.Snapshot(other_case, (evidence(b'x x', case_id=other_case),)), 'x'))
        for changed, query in alternatives:
            with self.assertRaisesRegex(s.ExactSearchError, '^stale_cursor$'):
                s.search(changed, query, cursor=cursor)
        raw = base64.urlsafe_b64decode(cursor)
        self.assertEqual(len(raw), 49)
        for changed in (b'\x02' + raw[1:], raw[:33] + UUID(int=99).bytes,
                        raw[:1] + b'\x00' * 32 + raw[33:], raw + b'\x00'):
            token = base64.urlsafe_b64encode(changed).decode()
            with self.assertRaisesRegex(s.ExactSearchError, '^stale_cursor$'):
                s.search(data, 'x', cursor=token)
        for token in ('!', cursor.rstrip('='), 'PRIVATE_BAD_CURSOR', ''):
            if token == cursor: continue
            with self.assertRaisesRegex(s.ExactSearchError, '^stale_cursor$'):
                s.search(data, 'x', cursor=token)

    def test_case_duplicate_integrity_utf8_and_closed_data_types_refuse(self):
        first = evidence(b'synthetic')
        with self.assertRaisesRegex(s.ExactSearchError, '^foreign_case$'):
            snapshot(evidence(b'x', case_id=str(UUID(int=5))))
        with self.assertRaisesRegex(s.ExactSearchError, '^duplicate_association$'):
            snapshot(first, first)
        for changes, error in (({'declared_bytes': 1}, 'size_mismatch'),
                               ({'sha256': 'b' * 64}, 'hash_mismatch'),
                               ({'revision': True}, 'invalid_revision'),
                               ({'original_bytes': bytearray(b'synthetic')}, 'invalid_bytes')):
            with self.assertRaisesRegex(s.ExactSearchError, '^' + error + '$'):
                evidence(b'synthetic', **changes)
        with self.assertRaisesRegex(s.ExactSearchError, '^invalid_utf8$'): evidence(b'\xff')
        with self.assertRaisesRegex(s.ExactSearchError, '^unsupported_text$'): evidence(b'x\x00y')
        self.assertEqual(s.search(snapshot(evidence(b'')), 'x').total_matches, 0)

    def test_item_aggregate_page_query_and_match_bounds_refuse(self):
        with self.assertRaises(s.ExactSearchError): evidence(b'x' * (s.MAX_ITEM_BYTES + 1))
        with self.assertRaises(s.ExactSearchError):
            snapshot(*(evidence(b'', n + 2) for n in range(s.MAX_ITEMS + 1)))
        with self.assertRaisesRegex(s.ExactSearchError, '^aggregate_size_limit$'):
            snapshot(*(evidence(b'x' * s.MAX_ITEM_BYTES, n + 2) for n in range(9)))
        data = snapshot(evidence(b'a' * (s.MAX_MATCHES + 1)))
        with self.assertRaisesRegex(s.ExactSearchError, '^match_limit$'):
            s.search(data, 'a', limit=1)  # Refuse the whole query; no truncated first page.
        for limit in (True, 0, 101):
            with self.assertRaises(s.ExactSearchError): s.search(snapshot(), 'x', limit=limit)
        for query in ('', '\ud83d\ude80', '🚀' * 65, b'x', '\x00'):
            with self.assertRaises(s.ExactSearchError): s.search(snapshot(), query)

    def test_metadata_results_never_include_query_payload_or_excerpt(self):
        secret = 'PRIVATE_QUERY'
        supplied = evidence(('prefix ' + secret + ' suffix').encode())
        result = s.search(snapshot(supplied), secret)
        encoded = result.canonical_json()
        self.assertNotIn(secret, encoded)
        self.assertNotIn('prefix', encoded)
        self.assertNotIn('original_bytes', encoded)
        self.assertNotIn(secret, repr(supplied))
        bad = secret + '\x00'
        try:
            s.search(snapshot(supplied), bad)
        except s.ExactSearchError as error:
            self.assertIsNone(error.__context__)
            self.assertNotIn(secret, str(error) + repr(error) + ''.join(traceback.format_exception(error)))
        else:
            self.fail('Unsupported query yielded a result')

    def test_shipped_typed_search_query_policy_and_tighter_utf8_limit(self):
        for query in (' ', '\t', '\r\n', 'x\x7f', 'x\n', 'x\x00'):
            with self.subTest(query=repr(query)):
                with self.assertRaises(s.InvalidToolArguments):
                    s.parse_tool_arguments('search_case', {'query': query})
                with self.assertRaisesRegex(s.ExactSearchError, '^invalid_search_arguments$'):
                    s.search(snapshot(), query)
        # Typed schema permits256characters; this profile still limits256bytes.
        query = '🚀' * 65
        self.assertEqual(s.parse_tool_arguments('search_case', {'query': query}).query, query)
        with self.assertRaisesRegex(s.ExactSearchError, '^invalid_query$'):
            s.search(snapshot(), query)


if __name__ == '__main__':
    unittest.main()
