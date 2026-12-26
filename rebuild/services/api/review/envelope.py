"""A bounded, deterministic v4 wrapper over the exact v3 recovery bytes."""
from hashlib import sha256
from typing import Literal

from packages.contracts.export.portable import strict_json
from services.api.defense import recovery, structure_budget
from services.api.defense.engine_inputs import encoded
from . import portable

PREFIX = b'{"format":"omniforge-case-v4","header":'
BASE = b',"defense":\n'
NEXT = b',"review":'
END = b'}\n'


class Preview(recovery.Preview):
    format: Literal["omniforge-case-v4"] = "omniforge-case-v4"
    review_entries: int
    review_links: int
    review_bytes: int
    review_activity: int
    review_sha256: str
    excluded_drafts: int


def require(ok):
    if not ok:
        raise ValueError("Invalid Review recovery package")


def frame(base, appendix):
    require(0 < len(base) <= recovery.MAX_PACKAGE and 0 < len(appendix) <= portable.MAX_BYTES)
    structure_budget.check(appendix)
    header = encoded({"base_bytes": len(base), "base_sha256": sha256(base).hexdigest(),
                      "review_bytes": len(appendix), "review_sha256": sha256(appendix).hexdigest()})
    parts = PREFIX, header, BASE, base, NEXT, appendix, END
    require(sum(map(len, parts)) <= recovery.MAX_PACKAGE)
    return b"".join(parts)


def describe(summary, package, appendix, raw):
    digest = sha256(package).hexdigest()
    return Preview(**summary.model_dump(exclude={"format", "confirmation", "sha256", "package_bytes"}),
                   confirmation=digest, sha256=digest, package_bytes=len(package),
                   review_entries=len(appendix["records"]), review_links=len(appendix["links"]),
                   review_bytes=len(raw), review_activity=len(appendix["activity"]),
                   excluded_drafts=appendix["excluded_drafts"], review_sha256=sha256(raw).hexdigest())


def prepare(package, defense, appendix):
    base, summary = recovery.prepare(package, defense)
    portable.validate(appendix, summary.case_id, summary.revision)
    raw = encoded(appendix)
    data = frame(base, raw)
    return data, describe(summary, data, appendix, raw)


def decode(data):
    require(type(data) in (bytes, bytearray) and len(data) <= recovery.MAX_PACKAGE and data.startswith(PREFIX))
    boundary = data.find(BASE, len(PREFIX), 1024)
    require(boundary > len(PREFIX) and data.endswith(END))
    header = strict_json(bytes(data[len(PREFIX):boundary]))
    require(type(header) is dict and type(header.get("base_bytes")) is int
            and 0 < header["base_bytes"] <= recovery.MAX_PACKAGE)
    start = boundary + len(BASE)
    split = start + header["base_bytes"]
    base = bytes(data[start:split])
    raw = bytes(data[split+len(NEXT):-len(END)])
    require(frame(base, raw) == data)
    checked = recovery.decode(base, allow_history=True)
    summary = checked.preview()
    appendix = portable.validate(strict_json(raw), summary.case_id, summary.revision)
    require(encoded(appendix) == raw)
    return checked.package, checked.appendix, describe(summary, data, appendix, raw), appendix
