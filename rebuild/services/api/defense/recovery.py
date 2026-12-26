"""V3 portable case framing, independent of grants, storage and restore.

The first (bounded) line seals the identity, size and digest of both sections.
The base value is the complete unchanged v1/v2 wire, including its final LF.
The appendix is canonical JSON. Never decode the whole envelope as a tree.
A public checksum detects changes, not provenance. The caller independently
pins the whole package reviewed by the owner and checks current authority.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from packages.contracts.export.portable import strict_json
from services.api import case_package
from . import archive
from .structure_budget import check as _check_metadata
from .engine_inputs import encoded


MAX_PACKAGE = 128 << 20
MAX_HEADER = 1024
FORMAT = "omniforge-case-v3"
PREFIX = b'{"format":"omniforge-case-v3","header":'
_SEAL = b',"header_sha256":"'
_BASE = b'","base":\n'
_NEXT = b',"appendix":'
_END = b'}\n'
_V1, _V2 = "omniforge-case-v1", "omniforge-case-v2"
_INVALID = "Invalid v3 case package"
_ERRORS = (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError)


class Preview(case_package.Preview):
    format: Literal["omniforge-case-v3"] = FORMAT
    base_format: Literal["omniforge-case-v1", "omniforge-case-v2"]
    package_bytes: int
    base_bytes: int
    appendix_bytes: int
    appendix_sha256: str
    defense_entries: int
    defense_exposures: int
    defense_operations: int
    contains_investigation_history: bool


@dataclass(frozen=True, slots=True)
class Recovery:
    """Consume as read-only. The standard Package contains mutable nested data."""
    package: case_package.Package = field(repr=False)
    appendix: archive.Validated = field(repr=False)
    sha256: str
    size: int
    base_format: str
    base_size: int
    base_sha256: str

    def preview(self) -> Preview:
        return Preview(**self.package.preview(self.sha256).model_dump(),
                       base_format=self.base_format, package_bytes=self.size, base_bytes=self.base_size,
                       appendix_bytes=len(self.appendix.raw), appendix_sha256=self.appendix.sha256,
                       defense_entries=self.appendix.entry_count, defense_exposures=self.appendix.exposure_count,
                       defense_operations=self.appendix.operation_count,
                       contains_investigation_history=self.package.history is not None)


def _require(value):
    if not value:
        raise ValueError(_INVALID)


def _line(header):
    raw = encoded(header)
    return PREFIX + raw + _SEAL + sha256(raw).hexdigest().encode("ascii") + _BASE


def _header(package, base, checked):
    case = package.snapshot.case
    return {"case_id": str(case.id), "case_revision": case.revision,
            "base_format": _V1 if package.history is None else _V2,
            "base_size": len(base), "base_sha256": sha256(base).hexdigest(),
            "appendix_size": len(checked.raw), "appendix_sha256": checked.sha256}


def _pack(package, base, appendix):
    _require(0 < len(base) <= case_package.MAX_PACKAGE)
    checked = archive.validate(appendix, package.snapshot, package.blobs)
    _check_metadata(checked.raw)
    line = _line(_header(package, base, checked))
    _require(len(line) <= MAX_HEADER and len(checked.raw) <= archive.MAX_APPENDIX)
    chunks = (line, base, _NEXT, checked.raw, _END)
    _require(sum(map(len, chunks)) <= MAX_PACKAGE)
    raw = b"".join(chunks)
    reviewed = Recovery(package, checked, sha256(raw).hexdigest(), len(raw),
                        _V1 if package.history is None else _V2, len(base), sha256(base).hexdigest())
    return raw, reviewed.preview()


def prepare(package: case_package.Package, appendix: dict) -> tuple[bytes, Preview]:
    """Export the already authorized package, retaining its explicit history choice."""
    try:
        _require(type(package) is case_package.Package and package.snapshot.manifest() == package.manifest)
        return _pack(package, package.verify().encode(), appendix)
    except _ERRORS:
        pass
    raise ValueError(_INVALID)


def encode(package: case_package.Package, appendix: dict) -> bytes:
    return prepare(package, appendix)[0]


def encode_bytes(base: bytes, appendix: dict, *, allow_history=False) -> bytes:
    """Wrap canonical base bytes without reserializing either older package format."""
    try:
        _require(type(base) is bytes and type(allow_history) is bool)
        package = case_package.decode(base, allow_history=allow_history)
        return _pack(package, base, appendix)[0]
    except _ERRORS:
        pass
    raise ValueError(_INVALID)


def _sections(data, allow_history):
    _require(data.startswith(PREFIX))
    end = data.find(b"\n", len(PREFIX), MAX_HEADER)
    seal = data.find(_SEAL, len(PREFIX), end) if end >= 0 else -1
    _require(seal > len(PREFIX))
    header = strict_json(data[len(PREFIX):seal])
    _require(type(header) is dict and header.keys() == {
        "case_id", "case_revision", "base_format", "base_size", "base_sha256", "appendix_size", "appendix_sha256"}
        and _line(header) == data[:end + 1])
    size, extra = header["base_size"], header["appendix_size"]
    _require(type(size) is int and 0 < size <= case_package.MAX_PACKAGE
             and type(extra) is int and 0 < extra <= archive.MAX_APPENDIX
             and (header["base_format"] == _V1 or allow_history and header["base_format"] == _V2))
    split = end + 1 + size
    appendix_start = split + len(_NEXT)
    _require(appendix_start + extra + len(_END) == len(data)
             and data.startswith(_NEXT, split) and data.endswith(_END))
    # Check both digests before allocating decoded evidence or history.
    view = memoryview(data)
    base = view[end + 1:split]
    appendix = view[appendix_start:-len(_END)]
    _require(sha256(base).hexdigest() == header["base_sha256"]
             and sha256(appendix).hexdigest() == header["appendix_sha256"])
    return header, base, appendix


def decode(data: bytes | bytearray, *, allow_history=False) -> Recovery:
    """Admit exactly one v3 envelope. Older formats keep their existing entry point."""
    try:
        _require(type(data) in (bytes, bytearray) and len(data) <= MAX_PACKAGE and type(allow_history) is bool)
        wire = bytes(data)
        header, base, appendix = _sections(wire, allow_history)
        package = case_package.decode(bytes(base), allow_history=allow_history)
        case = package.snapshot.case
        _require(type(header["case_revision"]) is int and header["case_revision"] == case.revision
                 and header["case_id"] == str(case.id)
                 and header["base_format"] == (_V1 if package.history is None else _V2))
        _check_metadata(appendix)
        checked = archive.validate(strict_json(bytes(appendix)), package.snapshot, package.blobs)
        _require(checked.raw == appendix)
        return Recovery(package, checked, sha256(wire).hexdigest(), len(wire),
                        header["base_format"], len(base), header["base_sha256"])
    except _ERRORS:
        pass
    raise ValueError(_INVALID)
