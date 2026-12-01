"""Hand-built inert byte arrays only; never load or execute an image."""

from dataclasses import FrozenInstanceError, asdict
from hashlib import sha256
import json
from struct import pack_into
import unittest

from packages.contracts.native.pe_sections import (
    MAX_IMAGE_BYTES, PeInventoryError, inventory,
)


def fixture(plus=False, count=2):
    optional_size = 240 if plus else 224
    table = 0x80 + 24 + optional_size
    headers = ((table + count * 40 + 511) // 512) * 512
    first_rva = ((headers + 4095) // 4096) * 4096
    image = bytearray(headers + count * 512)
    image[:2] = b"MZ"
    pack_into("<I", image, 0x3C, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    pack_into("<HHIIIHH", image, 0x84, 0x8664 if plus else 0x14C,
              count, 0, 0, 0, optional_size, 2)
    optional = 0x98
    pack_into("<H", image, optional, 0x20B if plus else 0x10B)
    pack_into("<II", image, optional + 32, 4096, 512)
    pack_into("<II", image, optional + 56, first_rva + count * 4096, headers)
    pack_into("<I", image, optional + (108 if plus else 92), 16)
    for index in range(count):
        section = table + index * 40
        image[section:section + 8] = b"PRIVATE!"
        pack_into("<IIII", image, section + 8, 128, first_rva + index * 4096,
                  512, headers + index * 512)
    return image, table


class PeSectionsTests(unittest.TestCase):
    def refuses(self, image, code=None):
        with self.assertRaises(PeInventoryError) as caught:
            inventory(image)
        self.assertIn(str(caught.exception), {
            "PE_INPUT", "PE_SIGNATURE", "PE_HEADER", "PE_RANGE", "PE_PROFILE",
            "PE_ALIGNMENT", "PE_OVERLAP"})
        if code:
            self.assertEqual(str(caught.exception), code)

    def test_both_profiles_exact_ranges_and_digest(self):
        for plus in (False, True):
            image, table = fixture(plus)
            original = bytes(image)
            report = inventory(original)
            self.assertEqual(report, inventory(original))
            self.assertEqual(report.image_sha256, sha256(original).hexdigest())
            self.assertEqual(report.image_size, len(original))
            self.assertEqual(report.machine, "x86_64" if plus else "x86")
            self.assertEqual(report.format, "PE32+" if plus else "PE32")
            self.assertEqual(report.section_table_range, (table, table + 80))
            self.assertEqual(report.sections[0].file_range, (512, 1024))
            self.assertEqual(report.sections[1].file_range, (1024, 1536))
            self.assertEqual(report.sections[0].declared_rva_extent, (4096, 4608))
            self.assertNotIn("PRIVATE", json.dumps(asdict(report)))
            with self.assertRaises(FrozenInstanceError):
                report.sections[0].index = 8
            self.assertEqual(original, bytes(image))

    def test_oversized_aligned_headers_refused_with_valid_extent_retained(self):
        for plus in (False, True):
            image, table = fixture(plus)
            image.extend(bytes(512))
            # Leave room so an enlarged header claim overlaps neither section.
            for index in range(2):
                pack_into("<I", image, table + index * 40 + 20, 1024 + index * 512)
            report = inventory(bytes(image))
            self.assertEqual(report.headers_range, (0, 512))
            self.assertEqual(report.sections[0].file_range, (1024, 1536))
            pack_into("<I", image, 0x98 + 60, 1024)
            self.refuses(bytes(image), "PE_HEADER")

    def test_unbacked_and_fully_empty_sections_have_no_file_range(self):
        image, table = fixture()
        pack_into("<II", image, table + 16, 0, 0xFFFFFFFF)
        report = inventory(bytes(image))
        self.assertIsNone(report.sections[0].file_range)
        self.assertEqual(report.sections[0].declared_rva_extent, (4096, 4224))
        pack_into("<I", image, table + 8, 0)
        self.assertIsNone(inventory(bytes(image)).sections[0].declared_rva_extent)

    def test_exact_bytes_and_input_bounds(self):
        image, _ = fixture()
        for value in (image, memoryview(image), None, b"", b"MZ" * 31,
                      bytes(MAX_IMAGE_BYTES + 1)):
            self.refuses(value, "PE_INPUT")

    def test_truncation_at_every_prefix(self):
        image, _ = fixture()
        for length in range(len(image)):
            self.refuses(bytes(image[:length]))

    def test_signatures_and_header_locations(self):
        for offset, value in ((0, b"NO"), (0x80, b"XX\0\0")):
            image, _ = fixture()
            image[offset:offset + len(value)] = value
            self.refuses(bytes(image), "PE_SIGNATURE")
        for pointer in (0, 63, 65, 0xFFFFFFF8):
            image, _ = fixture()
            pack_into("<I", image, 0x3C, pointer)
            self.refuses(bytes(image))

    def test_optional_geometry_machine_and_section_count(self):
        for offset, fmt, value in (
            (0x84, "H", 0xAA64), (0x86, "H", 0), (0x86, "H", 97),
            (0x94, "H", 95), (0x94, "H", 225), (0x98, "H", 0x20B),
            (0x98 + 92, "I", 17), (0x98 + 60, "I", 0),
            (0x98 + 56, "I", 0), (0x96, "H", 0), (0x8C, "I", 512)):
            image, _ = fixture()
            pack_into("<" + fmt, image, offset, value)
            self.refuses(bytes(image))
        image, _ = fixture(count=96)
        self.assertEqual(len(inventory(bytes(image)).sections), 96)

    def test_raw_ranges_overlap_overflow_and_adjacency(self):
        for pointer, size in ((0, 512), (512, 1024), (0xFFFFFE00, 512),
                              (1536, 512), (513, 512), (512, 1)):
            image, table = fixture()
            pack_into("<II", image, table + 16, size, pointer)
            self.refuses(bytes(image))
        image, table = fixture()
        pack_into("<I", image, table + 40 + 20, 512)
        self.refuses(bytes(image), "PE_OVERLAP")

    def test_virtual_ranges_and_alignments(self):
        for offset, value in ((32, 1024), (32, 6144), (36, 0), (36, 513)):
            image, _ = fixture()
            pack_into("<I", image, 0x98 + offset, value)
            self.refuses(bytes(image), "PE_ALIGNMENT")
        for rva, size in ((0, 128), (4097, 128), (8192, 4097),
                          (0xFFFFF000, 0x2000)):
            image, table = fixture()
            pack_into("<II", image, table + 8, size, rva)
            self.refuses(bytes(image))

    def test_directory_and_auxiliary_profile_refusals(self):
        for index, address, size in ((4, 1024, 8), (0, 0, 1),
                                     (0, 0xFFFFFFF0, 64), (0, 12288, 1)):
            image, _ = fixture()
            pack_into("<II", image, 0x98 + 96 + index * 8, address, size)
            self.refuses(bytes(image))
        image, table = fixture()
        pack_into("<I", image, table + 24, 512)
        self.refuses(bytes(image), "PE_PROFILE")

    def test_overlay_covered_by_hash_but_never_returned(self):
        image, _ = fixture()
        original = inventory(bytes(image))
        image.extend(b"SYNTHETIC_BODY_MUST_NOT_APPEAR")
        report = inventory(bytes(image))
        self.assertNotEqual(report.image_sha256, original.image_sha256)
        self.assertEqual(report.sections, original.sections)
        self.assertNotIn("SYNTHETIC_BODY", json.dumps(asdict(report)))


if __name__ == "__main__":
    unittest.main()
