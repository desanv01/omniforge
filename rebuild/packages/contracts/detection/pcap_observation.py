"""Passive bounded classic PCAP metadata over explicitly supplied bytes only."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from struct import unpack_from

MAX_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 4096
MAX_PACKET_BYTES = 65535
_MAGIC = {
    b'\xd4\xc3\xb2\xa1': ('<', 'little', 'microseconds', 1000000),
    b'\xa1\xb2\xc3\xd4': ('>', 'big', 'microseconds', 1000000),
    b'\x4d\x3c\xb2\xa1': ('<', 'little', 'nanoseconds', 1000000000),
    b'\xa1\xb2\x3c\x4d': ('>', 'big', 'nanoseconds', 1000000000),
}


class PcapError(ValueError):
    """Only input type/size refusal; no supplied bytes or native diagnostics."""


@dataclass(frozen=True, slots=True)
class Header:
    byte_order: str
    timestamp_resolution: str
    major: int
    minor: int
    reserved1: int
    reserved2: int
    snaplen: int
    link_type: int


@dataclass(frozen=True, slots=True)
class Packet:
    index: int
    header_range: tuple[int, int]
    data_range: tuple[int, int]
    seconds: int
    fraction: int
    timestamp_nanoseconds: int
    captured_length: int
    original_length: int
    capture_status: str
    ethernet_metadata: str
    ether_type: int | None
    ether_type_range: tuple[int, int] | None


@dataclass(frozen=True, slots=True)
class Observation:
    schema: str
    input_sha256: str
    input_size: int
    outcome: str
    reason: str
    stop_offset: int
    next_packet_index: int
    header: Header | None
    packets: tuple[Packet, ...]
    source_coverage: str = 'unknown'
    timestamp_provenance: str = 'supplied_capture_header_unverified'
    detection: str = 'not_evaluated'
    authority: str = 'not_established'

    def metadata(self):
        return asdict(self)


def observe(raw):
    """Return explicit structural status and only the complete verified prefix.

    All file ranges are exact half-open positions. This does not authenticate
    capture contents, infer packet arrival, decode payloads or evaluate rules.
    """
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise PcapError('pcap_input_refused')
    digest = sha256(raw).hexdigest()
    packets = []
    header = None
    def result(outcome, reason, offset):
        return Observation('omniforge.classic-pcap-observation.v1', digest, len(raw),
                           outcome, reason, offset, len(packets), header, tuple(packets))
    if len(raw) < 4:
        return result('truncated', 'file_magic_truncated', 0)
    profile = _MAGIC.get(raw[:4])
    if profile is None:
        return result('unsupported', 'pcapng_or_unknown_magic', 0)
    if len(raw) < 24:
        return result('truncated', 'file_header_truncated', 0)
    endian, order, resolution, scale = profile
    major, minor, reserved1, reserved2, snaplen, link = unpack_from(endian + 'HHIIII', raw, 4)
    header = Header(order, resolution, major, minor, reserved1, reserved2, snaplen, link)
    if (major, minor) != (2, 4):
        return result('unsupported', 'version_unsupported', 24)
    if link != 1:
        return result('unsupported', 'link_profile_unsupported', 24)
    if snaplen == 0:
        return result('invalid', 'zero_snaplen', 24)
    if snaplen > MAX_PACKET_BYTES:
        return result('unsupported', 'snaplen_profile_limit', 24)
    offset = 24
    while offset < len(raw):
        if len(packets) >= MAX_PACKETS:
            return result('unsupported', 'packet_count_limit', offset)
        if len(raw) - offset < 16:
            return result('truncated', 'packet_header_truncated', offset)
        seconds, fraction, captured, original = unpack_from(endian + 'IIII', raw, offset)
        if fraction >= scale:
            return result('invalid', 'timestamp_fraction_invalid', offset)
        if captured > snaplen or captured > original or captured > MAX_PACKET_BYTES:
            return result('invalid', 'packet_lengths_invalid', offset)
        start, end = offset + 16, offset + 16 + captured
        if end > len(raw):
            return result('truncated', 'packet_data_truncated', offset)
        ether_type = ether_range = None
        if captured < 14:
            metadata = 'unknown_short_ethernet_header'
        else:
            declared = unpack_from('>H', raw, start + 12)[0]
            if declared <= 1500:
                metadata = 'unsupported_802_3_length_frame'
            elif declared < 1536:
                metadata = 'unknown_type_length_gap'
            else:
                metadata = 'ether_type_observed'
                ether_type, ether_range = declared, (start + 12, start + 14)
        packets.append(Packet(len(packets), (offset, start), (start, end), seconds, fraction,
            seconds * 1000000000 + fraction * (1000 if scale == 1000000 else 1), captured, original,
            'capture_truncated' if captured < original else 'declared_length_complete',
            metadata, ether_type, ether_range))
        offset = end
    return result('parsed', 'supplied_records_exhausted', offset)
