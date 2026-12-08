"""Inert container/zero-body Ethernet fixtures only, never transmitted."""
from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
from struct import pack
import unittest
from unittest.mock import patch

from packages.contracts.detection import pcap_observation as pcap


def header(endian='<', nano=False, **changes):
    values = dict(major=2, minor=4, reserved1=0, reserved2=0, snaplen=65535, link=1)
    values.update(changes)
    return pack(endian + 'IHHIIII', 0xA1B23C4D if nano else 0xA1B2C3D4, *values.values())


def frame(ether_type=0x0800):
    return bytes(12) + pack('>H', ether_type) + b'SYNTHETIC_PRIVATE_BODY'


def record(endian='<', data=None, **changes):
    data = frame() if data is None else data
    values = dict(seconds=1700000000, fraction=123, captured=len(data), original=len(data))
    values.update(changes)
    return pack(endian + 'IIII', *values.values()) + data


class PcapTests(unittest.TestCase):
    def test_four_magic_variants_offsets_indices_exact_time_and_hash(self):
        for endian in ('<', '>'):
            for nano in (False, True):
                raw = header(endian, nano) + record(endian) + record(endian, data=bytes(14))
                result = pcap.observe(raw)
                self.assertEqual((result.outcome, len(result.packets)), ('parsed', 2))
                self.assertEqual(result.input_sha256, sha256(raw).hexdigest())
                self.assertEqual(result.input_size, len(raw))
                first = result.packets[0]
                self.assertEqual(first.header_range, (24, 40))
                self.assertEqual(first.data_range, (40, 40 + len(frame())))
                self.assertEqual(first.ether_type_range, (52, 54))
                self.assertEqual(first.ether_type, 0x0800)
                self.assertEqual(first.timestamp_nanoseconds, 1700000000 * 1000000000 + 123 * (1 if nano else 1000))
                self.assertEqual(result.packets[1].index, 1)
                self.assertEqual(result.stop_offset, len(raw))
                self.assertNotIn('SYNTHETIC_PRIVATE', json.dumps(result.metadata()))
                self.assertEqual(result.source_coverage, 'unknown')
                self.assertEqual(result.detection, 'not_evaluated')
                self.assertEqual(result, pcap.observe(raw))
                with self.assertRaises(FrozenInstanceError):
                    first.index = 3

    def test_all_truncated_prefixes_and_complete_prefix_retention(self):
        first = header() + record()
        for length in range(len(first)):
            self.assertEqual(pcap.observe(first[:length]).outcome, 'parsed' if length == 24 else 'truncated')
        for suffix in (b'x', record()[:15], record()[:-1]):
            result = pcap.observe(first + suffix)
            self.assertEqual((result.outcome, len(result.packets), result.stop_offset), ('truncated', 1, len(first)))

    def test_capture_shortened_vs_file_truncated_and_unknown_ethernet(self):
        raw = header() + record(data=bytes(8), original=64)
        result = pcap.observe(raw)
        self.assertEqual(result.outcome, 'parsed')
        self.assertEqual(result.packets[0].capture_status, 'capture_truncated')
        self.assertEqual(result.packets[0].ethernet_metadata, 'unknown_short_ethernet_header')
        self.assertIsNone(result.packets[0].ether_type_range)
        self.assertEqual(pcap.observe(raw[:-1]).outcome, 'truncated')
        zero = pcap.observe(header() + record(data=b'', original=0))
        self.assertEqual(zero.packets[0].data_range, (40, 40))
        self.assertEqual(zero.packets[0].ethernet_metadata, 'unknown_short_ethernet_header')
        for code, status in ((100, 'unsupported_802_3_length_frame'), (1501, 'unknown_type_length_gap')):
            self.assertEqual(pcap.observe(header() + record(data=frame(code))).packets[0].ethernet_metadata, status)

    def test_unsupported_and_invalid_header_and_record_gates(self):
        for raw in (b'\x0a\x0d\x0d\x0a', b'NOPE', header(major=3), header(link=101),
                    header(link=0x04000001), header(snaplen=65536)):
            self.assertEqual(pcap.observe(raw).outcome, 'unsupported')
        self.assertEqual(pcap.observe(header(snaplen=0)).outcome, 'invalid')
        for changes in (dict(fraction=1000000), dict(captured=65536), dict(original=1)):
            self.assertEqual(pcap.observe(header() + record(**changes)).outcome, 'invalid')
        self.assertEqual(pcap.observe(header(nano=True) + record(fraction=1000000000)).outcome, 'invalid')
        # Reserved historical fields are preserved as declarations, never time corrections.
        value = pcap.observe(header(reserved1=0xFFFFFFFF, reserved2=5))
        self.assertEqual(value.outcome, 'parsed')
        self.assertEqual(value.header.reserved1, 0xFFFFFFFF)

    def test_bounds_empty_capture_and_no_operations(self):
        for value in (None, bytearray(header()), bytes(pcap.MAX_BYTES + 1)):
            with self.assertRaisesRegex(pcap.PcapError, '^pcap_input_refused$'):
                pcap.observe(value)
        self.assertEqual(pcap.observe(b'').outcome, 'truncated')
        self.assertEqual(pcap.observe(header()).packets, ())
        many = header() + record(data=b'') * pcap.MAX_PACKETS
        self.assertEqual(pcap.observe(many).outcome, 'parsed')
        capped = pcap.observe(many + record(data=b''))
        self.assertEqual((capped.outcome, capped.reason, len(capped.packets)),
                         ('unsupported', 'packet_count_limit', pcap.MAX_PACKETS))
        with patch('builtins.open', side_effect=AssertionError('no acquisition')), \
             patch('socket.socket', side_effect=AssertionError('no network')), \
             patch('subprocess.Popen', side_effect=AssertionError('no tools')):
            self.assertEqual(pcap.observe(header() + record()).outcome, 'parsed')


if __name__ == '__main__':
    unittest.main()
