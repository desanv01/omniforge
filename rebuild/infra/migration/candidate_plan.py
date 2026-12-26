"""Closed v1 protocol for the isolated synthetic candidate.

Manifest fields are version (1), source_id, inventory_sha256, mapping_sha256
and ordered items. Each item has scope, kind, key, revision, ordinal, at,
refs and data. Refs contain kind/key/revision in the same scope. Positions
are one-based per scope/kind (associations per case). See FIELDS for the
closed projection, and tests.contracts.migration.test_candidate.training for
the complete example. The caller supplies a reconciled, nonsecret inventory.
"""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import UUID, uuid5

from services.api.ai_disclosure import SECRET

MIB = 1 << 20
MAX_ITEMS = 1024
IDENTIFIER = re.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,95}")
HEX = re.compile("[a-f0-9]{64}")
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00))")
FIELDS = {
    "case": "id finding_id payload created_at", "original": "name bytes sha256", "association": "",
    "note": "text start_byte end_byte passage_sha256", "finding": "text", "retest": "text",
    "provider": "label", "investigation": "text", "detection": "text", "edge": "predicate",
    "report": "name bytes sha256", "archive": "name bytes sha256 reason", "excluded": "reason",
}
FILES = {"original", "report", "archive"}
EXCLUSIONS = {"credential", "session", "grant", "trigger", "job", "provider_access", "unsupported_authority"}
REFERENCES = {
    "case": [[], ["finding"]], "original": [[]], "association": [["case", "original"]],
    "note": [["association"]], "finding": [[], ["association"]], "retest": [["finding"]],
    "provider": [[]], "investigation": [["case", "note"]], "detection": [["finding", "retest"]],
    "excluded": [[]],
}


class CandidateError(ValueError):
    def __init__(self, code, index=0):
        super().__init__(code)
        self.code, self.index = code, index


def require(ok, code, index=0):
    if not ok:
        raise CandidateError(code, index)


def permit(check, scope, index=0):
    try:
        allowed = check(scope) is True
    except Exception:
        allowed = False
    require(allowed, "access_denied", index)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def identifier(value):
    return type(value) is str and IDENTIFIER.fullmatch(value) and not SECRET.search(value)


def hexdigest(value):
    return type(value) is str and HEX.fullmatch(value)


def identity(value):
    try:
        return type(value) is str and str(UUID(value)) == value and UUID(value).int != 0
    except ValueError:
        return False


def key(scope, item):
    return scope, item["kind"], item["key"], item["revision"]


def target(source, scope, item):
    return str(uuid5(UUID("cd2ff7e1-7f08-4bf4-ba02-25c5852bfcc2"),
                     encode([source, *key(scope, item)]).decode()))


def disposition(kind):
    if kind == "excluded":
        return "excluded"
    return "archived" if kind in {"archive", "provider", "investigation", "detection"} else "converted"


def _instant(value, index):
    require(type(value) is str and TIME.fullmatch(value) and not value.endswith("-00:00"), "timestamp", index)
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CandidateError("timestamp", index) from None


def _case(item, index):
    from .source6 import validate_case_data
    data = item["data"]
    require(str(data["id"]) == item["key"] and item["revision"] == 1
            and data["created_at"] == item["at"], "case_identity", index)
    require(type(data["payload"]) is str and len(data["payload"].encode()) <= 256 * 1024, "case_limit", index)
    try:
        payload = validate_case_data(data)
    except (TypeError, ValueError, KeyError, OverflowError, RecursionError):
        raise CandidateError("unknown_case_field", index) from None
    require(type(payload) is dict and not SECRET.search(data["payload"]), "sensitive_case", index)
    finding = data["finding_id"]
    expected = [] if finding is None else [dict(kind="finding", key=str(finding), revision=1)]
    require(item["refs"] == expected, "finding_link", index)


def _file(data, kind, blobs, index):
    name = data["name"]
    require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_. -]{0,110}\.(txt|md|csv|json)", name)
            and ".." not in name and not SECRET.search(name), "unsupported_artifact", index)
    pin = data["sha256"]
    require(hexdigest(pin) and pin in blobs, "missing_attachment", index)
    raw = blobs[pin]
    require(type(raw) is bytes and type(data["bytes"]) is int and 0 < len(raw) == data["bytes"] <= 25 * MIB,
            "artifact_size", index)
    require(digest(raw) == pin, "mismatched_digest", index)
    try:
        text = raw.decode("utf8")
    except UnicodeError:
        raise CandidateError("unsupported_artifact", index) from None
    require("\0" not in text and not SECRET.search(text), "sensitive_artifact", index)
    if kind == "archive":
        require(identifier(data["reason"]), "archive_reason", index)


def _note(data, raw, index):
    start, end = data["start_byte"], data["end_byte"]
    require(type(start) is type(end) is int and 0 <= start < end <= len(raw)
            and end - start <= 4096 and hexdigest(data["passage_sha256"]), "citation_range", index)
    require(not 128 <= raw[start] < 192 and (end == len(raw) or not 128 <= raw[end] < 192)
            and digest(raw[start:end]) == data["passage_sha256"], "citation_mismatch", index)


@dataclass(frozen=True)
class Plan:
    manifest: dict
    blobs: dict
    order: tuple
    pin: dict
    required: int


def prepare(manifest, blobs, owner, workspace, operation, check):
    require(all(identity(v) for v in (owner, workspace, operation)) and len({owner, workspace, operation}) == 3,
            "invalid_destination")
    require(type(manifest) is dict and manifest.keys() == {"version", "source_id", "inventory_sha256",
            "mapping_sha256", "items"} and type(manifest["version"]) is int and manifest["version"] == 1
            and identifier(manifest["source_id"]) and hexdigest(manifest["inventory_sha256"])
            and hexdigest(manifest["mapping_sha256"]), "manifest")
    items = manifest["items"]
    require(type(items) is list and 0 < len(items) <= MAX_ITEMS and type(blobs) is dict
            and len(blobs) <= 64, "inventory_limit")
    require(all(hexdigest(k) and type(v) is bytes for k, v in blobs.items()), "artifact_type")
    size = sum(map(len, blobs.values()))
    require(size <= 64 * MIB, "artifact_limit")
    try:
        # Refuse a single oversized value before serializing the entire tree.
        budget = MIB
        stack = [(manifest, 0)]
        while stack:
            value, depth = stack.pop()
            require(depth <= 8 and type(value) in (dict, list, str, int, bool, type(None)), "manifest_type")
            budget -= len(value) if type(value) is str else 1
            require(budget >= 0, "metadata_limit")
            if type(value) in (dict, list):
                require(len(value) <= MAX_ITEMS, "metadata_limit")
                if type(value) is dict:
                    require(all(type(k) is str and len(k) <= 64 for k in value), "manifest_type")
                    value = value.values()
                stack.extend((child, depth+1) for child in value)
        raw = encode(manifest)
        require(len(raw) <= MIB, "metadata_limit")
        # Detach from mutable caller containers before any access/fault callback.
        frozen = json.loads(raw)
        require(frozen == manifest, "manifest_type")
    except (TypeError, ValueError, RecursionError, OverflowError) as error:
        if isinstance(error, CandidateError):
            raise
        raise CandidateError("manifest_type") from None
    items, blobs = frozen["items"], dict(blobs)
    lookup, labels, file_keys, revisions, ordinals = {}, {}, set(), {}, Counter()
    materialized, file_count = 0, 0
    prior_revision = {}
    for n, item in enumerate(items, 1):
        require(type(item) is dict and item.keys() == {"scope", "kind", "key", "revision", "ordinal",
                "at", "refs", "data"} and identifier(item["scope"]) and identifier(item["key"])
                and type(item["kind"]) is str and item["kind"] in FIELDS, "unsupported_item", n)
        scope, kind, data, refs = item["scope"], item["kind"], item["data"], item["refs"]
        permit(check, scope, n)
        require(type(item["revision"]) is int and 1 <= item["revision"] < 2**31, "changed_revision", n)
        identity_key = key(scope, item)
        require(identity_key not in lookup, "duplicate_identity", n)
        stamp = _instant(item["at"], n)
        previous = revisions.get(identity_key[:3])
        if previous:
            require(item["revision"] > previous[0] and stamp >= previous[1], "changed_revision", n)
            prior_revision[n] = previous[2]
        revisions[identity_key[:3]] = item["revision"], stamp, n
        lookup[identity_key] = n
        require(type(data) is dict and data.keys() == set(FIELDS[kind].split()),
                "unknown_case_field" if kind == "case" else "unknown_field", n)
        require(type(refs) is list and len(refs) <= 64 and all(type(r) is dict and
                r.keys() == {"kind", "key", "revision"} and identifier(r["key"]) and type(r["kind"]) is str
                and r["kind"] in FIELDS and r["kind"] != "excluded" and type(r["revision"]) is int
                and 0 < r["revision"] < 2**31 for r in refs), "invalid_reference", n)
        require(len({key(scope, r) for r in refs}) == len(refs), "duplicate_reference", n)
        if kind in REFERENCES:
            require([r["kind"] for r in refs] in REFERENCES[kind], "reference_type", n)
        group = (scope, kind, key(scope, refs[0]) if kind == "association" else None)
        ordinals[group] += 1
        require(type(item["ordinal"]) is int and item["ordinal"] == ordinals[group],
                "reordered_association" if kind == "association" else "order", n)
        if kind == "case":
            _case(item, n)
        elif kind in FILES:
            require(kind != "report" or refs, "report_order", n)
            require(type(data["bytes"]) is int and data["bytes"] > 0, "artifact_size", n)
            file_count += 1
            materialized += data["bytes"]
            require(file_count <= 64 and materialized <= 64*MIB, "artifact_limit", n)
            _file(data, kind, blobs, n)
            file_keys.add(data["sha256"])
        elif kind == "excluded":
            require(type(data["reason"]) is str and data["reason"] in EXCLUSIONS, "exclusion_reason", n)
        elif kind == "edge":
            require(len(refs) == 2 and identifier(data["predicate"]), "graph_endpoints", n)
        for field in ("text", "label"):
            if field in data:
                value = data[field]
                require(type(value) is str and value.strip() and len(value) <= 4096 and "\0" not in value
                        and not SECRET.search(value), "sensitive_content", n)
        if kind == "provider":
            label = (scope, data["label"].strip().casefold())
            require(labels.setdefault(label, item["key"]) == item["key"], "duplicate_label", n)
    require(file_keys == blobs.keys(), "extra_attachment")
    dependencies = {}
    for n, item in enumerate(items, 1):
        scope, kind, refs = item["scope"], item["kind"], item["refs"]
        links = [lookup.get(key(scope, r)) for r in refs]
        require(all(links), "broken_link", n)
        dependencies[n] = set(links)
        if n in prior_revision:
            dependencies[n].add(prior_revision[n])
        if kind == "note":
            original = items[links[0]-1]["refs"][1]
            src = lookup.get(key(scope, original))
            require(src, "broken_link", n)
            _note(item["data"], blobs[items[src-1]["data"]["sha256"]], n)
        if kind in {"investigation", "detection"}:
            parent = items[links[1]-1]["refs"][0]
            if kind == "investigation":
                association = lookup.get(key(scope, parent))
                require(association, "broken_link", n)
                parent = items[association-1]["refs"][0]
            require(parent == refs[0], "cross_link", n)
        if kind == "retest":
            require(_instant(item["at"], n) >= _instant(items[links[0]-1]["at"], n), "chronology", n)
    order, complete = [], set()
    while dependencies:
        ready = [n for n, required in dependencies.items() if required <= complete]
        require(ready, "reference_cycle", min(dependencies))
        for n in ready:
            order.append(n)
            complete.add(n)
            del dependencies[n]
    pin = dict(version=1, source_id=frozen["source_id"], inventory_sha256=frozen["inventory_sha256"],
               mapping_sha256=frozen["mapping_sha256"], manifest_sha256=digest(raw), owner=owner,
               workspace=workspace, operation=operation)
    return Plan(frozen, blobs, tuple(order), pin, (materialized * 2 + len(raw) * 10 + 8 * MIB) * 5 // 4)
