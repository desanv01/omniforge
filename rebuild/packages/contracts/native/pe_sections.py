"""Bounded passive PE section provenance over caller-supplied immutable bytes.

This structural profile is not a Windows loader, signature verifier or safety test.
"""

from dataclasses import dataclass
from hashlib import sha256
from struct import unpack_from

MAX_IMAGE_BYTES = 16 * 1024 * 1024
MAX_SECTIONS = 96
_U32_MAX = (1 << 32) - 1


class PeInventoryError(ValueError):
    """Fixed refusal, never containing caller-supplied bytes."""


@dataclass(frozen=True, slots=True)
class Section:
    index: int
    header_start: int
    header_end: int
    raw_pointer: int
    raw_size: int
    file_range: tuple[int, int] | None
    rva: int
    virtual_size: int
    declared_rva_extent: tuple[int, int] | None


@dataclass(frozen=True, slots=True)
class PeInventory:
    schema: str
    image_sha256: str
    image_size: int
    machine: str
    format: str
    pe_offset: int
    optional_header_range: tuple[int, int]
    section_table_range: tuple[int, int]
    headers_range: tuple[int, int]
    file_alignment: int
    section_alignment: int
    declared_image_size: int
    sections: tuple[Section, ...]


def _refuse(code: str) -> None:
    raise PeInventoryError(code)


def _end(start: int, size: int, limit: int) -> int:
    end = start + size
    if end > _U32_MAX or end > limit:
        _refuse("PE_RANGE")
    return end


def _power_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


def _no_overlap(ranges: list[tuple[int, int]]) -> None:
    ordered = sorted(ranges)
    if any(left[1] > right[0] for left, right in zip(ordered, ordered[1:])):
        _refuse("PE_OVERLAP")


def inventory(image: bytes) -> PeInventory:
    """Admit the supported profile and return immutable, content-free metadata.

    All ranges are half-open. An RVA extent is declared geometry, not a loaded
    mapping or a verified correspondence between virtual and original bytes.
    """
    if type(image) is not bytes or not 64 <= len(image) <= MAX_IMAGE_BYTES:
        _refuse("PE_INPUT")
    u16 = lambda offset: unpack_from("<H", image, offset)[0]
    u32 = lambda offset: unpack_from("<I", image, offset)[0]
    if image[:2] != b"MZ":
        _refuse("PE_SIGNATURE")
    pe = u32(0x3C)
    if pe < 64 or pe % 8:
        _refuse("PE_HEADER")
    _end(pe, 24, len(image))
    if image[pe:pe + 4] != b"PE\0\0":
        _refuse("PE_SIGNATURE")
    machine, count = u16(pe + 4), u16(pe + 6)
    if machine not in (0x14C, 0x8664) or not 1 <= count <= MAX_SECTIONS:
        _refuse("PE_PROFILE")
    if not u16(pe + 22) & 2 or u32(pe + 12) or u32(pe + 16):
        _refuse("PE_PROFILE")
    optional = pe + 24
    optional_size = u16(pe + 20)
    table = _end(optional, optional_size, len(image))
    base = 96 if machine == 0x14C else 112
    if optional_size < base:
        _refuse("PE_HEADER")
    magic = 0x10B if machine == 0x14C else 0x20B
    if u16(optional) != magic:
        _refuse("PE_PROFILE")
    directories = u32(optional + base - 4)
    if directories > 16 or optional_size != base + directories * 8:
        _refuse("PE_HEADER")
    table_end = _end(table, count * 40, len(image))
    section_alignment, file_alignment = u32(optional + 32), u32(optional + 36)
    image_size, headers = u32(optional + 56), u32(optional + 60)
    if (not _power_two(file_alignment) or not 512 <= file_alignment <= 65536
            or not _power_two(section_alignment) or section_alignment < 4096
            or section_alignment < file_alignment):
        _refuse("PE_ALIGNMENT")
    expected_headers = ((table_end + file_alignment - 1) // file_alignment) * file_alignment
    if (headers != expected_headers or headers > len(image)
            or not image_size or image_size % section_alignment
            or image_size < headers):
        _refuse("PE_HEADER")
    # Directories are bounded declarations only; their contents are not parsed.
    for index in range(directories):
        address, size = unpack_from("<II", image, optional + base + index * 8)
        if index == 4 and (address or size):
            _refuse("PE_PROFILE")  # Security directory uses file offsets.
        if bool(address) != bool(size):
            _refuse("PE_HEADER")
        if size:
            _end(address, size, image_size)
    file_ranges = [(0, headers)]
    rva_ranges = [(0, ((headers + section_alignment - 1) // section_alignment)
                   * section_alignment)]
    sections = []
    # Only after the complete table and optional header geometry are admitted.
    for index in range(count):
        start = table + index * 40
        virtual_size, rva, raw_size, pointer, reloc, lines, nreloc, nlines = (
            unpack_from("<IIIIIIHH", image, start + 8))
        if reloc or lines or nreloc or nlines:
            _refuse("PE_PROFILE")
        file_range = None
        if raw_size:
            if pointer % file_alignment or raw_size % file_alignment:
                _refuse("PE_ALIGNMENT")
            file_range = (pointer, _end(pointer, raw_size, len(image)))
            file_ranges.append(file_range)
        extent = max(virtual_size, raw_size)
        rva_range = None
        if rva % section_alignment:
            _refuse("PE_ALIGNMENT")
        if extent:
            rva_range = (rva, _end(rva, extent, image_size))
            rva_ranges.append(rva_range)
        sections.append(Section(index, start, start + 40, pointer, raw_size,
                                file_range, rva, virtual_size, rva_range))
    _no_overlap(file_ranges)
    _no_overlap(rva_ranges)
    return PeInventory("omniforge.pe-sections.v1", sha256(image).hexdigest(),
                       len(image), "x86" if machine == 0x14C else "x86_64",
                       "PE32" if machine == 0x14C else "PE32+", pe,
                       (optional, table), (table, table_end), (0, headers),
                       file_alignment, section_alignment, image_size,
                       tuple(sections))
