"""Actual reads only of newly created owned temporary synthetic fixtures."""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra.detection import local_marker_feed as feed

START, END = '2026-12-02T00:00:00Z', '2026-12-02T00:01:00Z'


def fixture(marker='known'):
    return (json.dumps(dict(schema_version=1, source_id=feed.SOURCE, mapping_version=feed.MAPPING,
                           event_id=marker, event_timestamp=START, ingest_timestamp=START,
                           original_base64=base64.b64encode(b'SYNTHETIC_PRIVATE_BODY').decode())) + '\n').encode()


def read(selected, **changes):
    args = dict(start=START, end=END, expected_marker_ids=('known',))
    args.update(changes)
    return feed.snapshot(selected, **args)


class FeedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.leaf = self.root / feed.FILENAME
        self.leaf.write_bytes(fixture())

    def refuses(self, operation):
        with self.assertRaisesRegex(feed.FeedError, '^local_marker_feed_refused$') as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)

    def test_actual_selected_file_known_and_missing_marker_safe_receipt(self):
        (self.root / 'decoy.ndjson').write_bytes(fixture('decoy'))
        selected = feed.select(str(self.root))
        result = read(selected, expected_marker_ids=('known', 'decoy'))
        self.assertEqual(result['input_sha256'], sha256(fixture()).hexdigest())
        self.assertEqual(result['coverage']['counts']['observed'], 1)
        self.assertEqual(result['coverage']['counts']['unresolved'], 1)
        self.assertEqual(result['active_alert'], 'not_established')
        self.assertEqual(result['coverage']['source_completeness'], 'unverified')
        self.assertNotIn('SYNTHETIC_PRIVATE', json.dumps(result))
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(read(selected), read(selected))

    def test_later_append_and_rotation_refuse_old_selection(self):
        selected = feed.select(str(self.root))
        with self.leaf.open('ab') as stream:
            stream.write(fixture('later'))
        self.refuses(lambda: read(selected))
        refreshed = feed.select(str(self.root))
        self.assertEqual(read(refreshed)['coverage']['counts']['observed'], 1)
        replacement = self.root / 'replacement'
        replacement.write_bytes(self.leaf.read_bytes())
        os.replace(replacement, self.leaf)
        self.refuses(lambda: read(refreshed))

    def test_append_during_read_and_rotation_during_coverage_refuse(self):
        selected = feed.select(str(self.root))
        actual_read = os.read
        changed = False
        def append(fd, size):
            nonlocal changed
            result = actual_read(fd, size)
            if not changed:
                changed = True
                with self.leaf.open('ab') as stream:
                    stream.write(b'\n')
            return result
        with patch.object(feed.os, 'read', side_effect=append):
            self.refuses(lambda: read(selected))
        self.leaf.write_bytes(fixture())
        selected = feed.select(str(self.root))
        actual_report = feed.marker_coverage.report
        def rotate(raw):
            result = actual_report(raw)
            replacement = self.root / 'replacement'
            replacement.write_bytes(fixture())
            os.replace(replacement, self.leaf)
            return result
        with patch.object(feed.marker_coverage, 'report', side_effect=rotate):
            self.refuses(lambda: read(selected))

    def test_link_size_and_nonregular_refusals(self):
        selected = feed.select(str(self.root))
        target = self.root / 'target'
        target.write_bytes(fixture())
        self.leaf.unlink()
        symlink_denied = False
        try:
            self.leaf.symlink_to(target)
        except OSError:
            symlink_denied = True
        if symlink_denied:
            # Windows may deny symlink creation without Developer Mode. Verify
            # lstat reparse admission separately and retain the actual limitation.
            self.leaf.write_bytes(fixture())
            info = self.leaf.stat()
            from types import SimpleNamespace
            attrs = {key: getattr(info, key) for key in
                     ('st_mode', 'st_ino', 'st_dev', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_nlink')}
            attrs['st_file_attributes'] = 0x400
            self.refuses(lambda: feed._stamp(SimpleNamespace(**attrs)))
        else:
            self.refuses(lambda: feed.select(str(self.root)))
            self.refuses(lambda: read(selected))
        self.leaf.unlink()
        self.leaf.write_bytes(bytes(feed.MAX_BYTES + 1))
        self.refuses(lambda: feed.select(str(self.root)))
        self.leaf.unlink()
        self.leaf.mkdir()
        self.refuses(lambda: feed.select(str(self.root)))

    def test_invalid_window_selection_and_malformed_batch_unknown(self):
        selected = feed.select(str(self.root))
        self.refuses(lambda: read(selected, end='2026-12-04T00:00:00Z'))
        self.refuses(lambda: read(selected, expected_marker_ids=('known', 'known')))
        self.refuses(lambda: read(object.__new__(feed.Selection)))
        self.refuses(lambda: feed.select('relative'))
        self.leaf.write_bytes(b'{malformed synthetic}\n')
        result = read(feed.select(str(self.root)))
        self.assertTrue(result['coverage']['has_unresolved'])
        self.assertFalse(result['coverage']['selected_fixture_complete'])
        self.assertEqual(result['coverage']['alert_verdict'], 'not_evaluated')


if __name__ == '__main__':
    unittest.main()
