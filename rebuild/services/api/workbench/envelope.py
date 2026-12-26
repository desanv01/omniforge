"""v5 carries an unchanged v4 package and a canonical committed Workbench appendix.

The checksums protect package integrity. Caller-owned confirmation and access
checks bind the complete file to the current owner and destination.
"""
from hashlib import sha256
from typing import Literal

from packages.contracts.export.portable import strict_json
from services.api.defense import recovery, structure_budget
from services.api.defense.engine_inputs import encoded
from services.api.errors import Problem
from services.api.review import envelope as v4
from . import portable

PREFIX = b'{"format":"omniforge-case-v5","header":'
BASE = b',"review":\n'
NEXT = b',"workbench":'
END = b'}\n'
_INVALID = "Invalid v5 case package"


class Preview(v4.Preview):
    format: Literal["omniforge-case-v5"] = "omniforge-case-v5"
    workbench_entries: int
    workbench_generation: int
    workbench_bytes: int
    workbench_sha256: str
    workbench_excluded_drafts: int


def _require(ok):
    if not ok:
        raise ValueError(_INVALID)


def _header(base_bytes, workbench_bytes, base_hash, workbench_hash):
    return encoded(dict(base_bytes=base_bytes, base_sha256=base_hash,
                        workbench_bytes=workbench_bytes, workbench_sha256=workbench_hash))


def encoded_size(base_bytes, workbench_bytes):
    """Calculate exact v5 storage including both section boundaries and fixed-width hashes."""
    _require(type(base_bytes) is int and 0 < base_bytes <= recovery.MAX_PACKAGE
             and type(workbench_bytes) is int and 0 < workbench_bytes <= portable.MAX_BYTES)
    header = _header(base_bytes, workbench_bytes, "0" * 64, "0" * 64)
    size = sum(map(len, (PREFIX, header, BASE, NEXT, END))) + base_bytes + workbench_bytes
    _require(size <= recovery.MAX_PACKAGE)
    return size


def frame(base, raw):
    encoded_size(len(base), len(raw))
    structure_budget.check(raw)
    header = _header(len(base), len(raw), sha256(base).hexdigest(), sha256(raw).hexdigest())
    return b"".join((PREFIX, header, BASE, base, NEXT, raw, END))


def _describe(summary, data, appendix, raw):
    fingerprint = sha256(data).hexdigest()
    return Preview(**summary.model_dump(exclude={"format", "confirmation", "sha256", "package_bytes"}),
                   confirmation=fingerprint, sha256=fingerprint, package_bytes=len(data),
                   workbench_entries=len(appendix["records"]), workbench_generation=appendix["generation"],
                   workbench_bytes=len(raw), workbench_sha256=sha256(raw).hexdigest(),
                   workbench_excluded_drafts=appendix["excluded_drafts"])


def prepare(package, defense, review, workbench, *, validators=None):
    base, summary = v4.prepare(package, defense, review)
    portable.validate(workbench, package, defense, review, validators=validators)
    raw = encoded(workbench)
    encoded_size(len(base), len(raw) + portable.reversals(workbench["records"]) * portable.REVERSAL_BYTES)
    data = frame(base, raw)
    return data, _describe(summary, data, workbench, raw)


def _sections(data):
    _require(data.startswith(PREFIX) and data.endswith(END))
    boundary = data.find(BASE, len(PREFIX), recovery.MAX_HEADER)
    _require(boundary > len(PREFIX))
    header = strict_json(data[len(PREFIX):boundary])
    _require(type(header) is dict)
    size, extra = header["base_bytes"], header["workbench_bytes"]
    _require(encoded_size(size, extra) == len(data))
    start = boundary + len(BASE)
    split = start + size
    _require(data.startswith(NEXT, split) and split + len(NEXT) + extra + len(END) == len(data))
    view = memoryview(data)
    base, raw = view[start:split], view[split + len(NEXT):-len(END)]
    _require(_header(size, extra, sha256(base).hexdigest(), sha256(raw).hexdigest())
             == view[len(PREFIX):boundary])
    structure_budget.check(raw)
    return base, raw


def decode(data, *, validators=None):
    """Accept v5 only. Earlier packages keep their edition-specific verified readers."""
    try:
        _require(type(data) in (bytes, bytearray) and len(data) <= recovery.MAX_PACKAGE)
        wire = bytes(data)
        base, raw = _sections(wire)
        workbench = strict_json(bytes(raw))
        _require(encoded(workbench) == raw)
        package, defense, summary, review = v4.decode(bytes(base))
        portable.validate(workbench, package, strict_json(defense.raw) if validators else None,
                          review, validators=validators)
        encoded_size(len(base), len(raw) + portable.reversals(workbench["records"]) * portable.REVERSAL_BYTES)
        return package, defense, _describe(summary, wire, workbench, raw), review, workbench
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, OverflowError, Problem):
        pass
    raise ValueError(_INVALID)
