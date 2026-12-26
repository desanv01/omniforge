"""Supplied evidence and an append-only, owner-reviewed finding history."""
from datetime import datetime
from hashlib import sha256
from uuid import UUID

from services.api.contracts import ArtifactAssociation
from services.api.defense import portable_metadata
from services.api.defense.engine_inputs import digest, encoded
from .passive_readers import (EVENTS, KINDS, MAX_BYTES, MAX_LABEL, MAX_ROWS, PassiveError,
                              choice, fields, read, require, window)

VERSION = "workbench-passive-v1"
MAX_JOURNAL = 256
SEVERITIES = ("unknown", "info", "low", "medium", "high", "critical")
_EVIDENCE = "association_id kind observation_id"
_PARENT = "finding_id previous_id"
_FIELDS = {
    "finding": _EVIDENCE + " title severity reason",
    "finding_review": _PARENT + " decision severity reason",
    "finding_retest": _PARENT + " " + _EVIDENCE + " outcome reason",
}
_BAD = (ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError, OverflowError)
_UNVERIFIED = {
    "android": ["signature_validity", "effective_permissions", "backup_behavior"],
    "cloud": ["effective_access"], "dependencies": ["installed_version"],
    "pcap": ["packet_delivery", "payload"], "digest_rules": ["file_contents"],
    "indicators": ["presence"], "exchange": ["current_response", "body"],
}


def inspect(origin, raw: bytes, kind: str) -> dict:
    """Return one complete closed projection, or a fixed refusal without supplied content."""
    try:
        require(isinstance(origin, ArtifactAssociation) and origin.publication_status == "committed"
                and origin.id.int and origin.case_id.int and origin.source_id.int
                and 1 <= origin.revision <= 2147483647 and type(raw) is bytes, "invalid_source")
        require(len(raw) <= MAX_BYTES, "limit")
        require(origin.bytes == len(raw) and origin.sha256 == sha256(raw).hexdigest(), "invalid_source")
        pin = dict(case_id=str(origin.case_id), association_id=str(origin.id),
                   association_revision=origin.revision, source_id=str(origin.source_id),
                   sha256=origin.sha256, bytes=origin.bytes)
        items = []
        for ordinal, (label, values) in enumerate(read(raw, kind), 1):
            unknowns = sorted(k for k, value in values.items() if value is None or value == "unknown")
            item = dict(label=label, ordinal=ordinal, fields=values, unknowns=unknowns)
            items.append(dict(item, id=digest([VERSION, pin, kind, item])))
        report = dict(kind=kind, version=VERSION, origin=pin, observations=items,
            summary=f"{len(items)} supplied record{'s' if len(items) != 1 else ''} · {kind.replace('_', ' ')}",
            limits=dict(bytes=MAX_BYTES, records=MAX_ROWS, label=MAX_LABEL),
            confidence="supplied_only", unknowns=["source_coverage", "authenticity", *_UNVERIFIED.get(kind, [])])
        if kind in EVENTS:
            report["window"] = window(items)
        portable_metadata.validate(report)
        return dict(report, sha256=digest(report))
    except PassiveError:
        raise
    except _BAD:
        pass
    raise PassiveError("malformed")


def _uuid(value):
    require(type(value) is str and len(value) == 36 and UUID(value).int and str(UUID(value)) == value,
            "invalid_payload")


def _text(value, maximum):
    require(type(value) is str and 1 <= len(value) <= maximum and value == value.strip()
            and value.isprintable() and not any(c in value for c in "<>$|;&\x60\\"), "invalid_payload")


def _origin(package, association):
    _uuid(association)
    origin = next((a for a in package.snapshot.origins if str(a.id) == association), None)
    require(origin is not None and origin.case_id == package.snapshot.case.id, "invalid_source")
    return origin


def _evidence(payload, package):
    origin = _origin(package, payload["association_id"])
    report = inspect(origin, package.blobs[origin.sha256], payload["kind"])
    item = next((o for o in report["observations"] if o["id"] == payload["observation_id"]), None)
    require(item is not None, "invalid_source")
    return dict(observation=item, **{k: report[k] for k in ("origin", "version", "sha256", "confidence", "unknowns")})


def _subject(data):
    item = data["evidence"]["observation"]
    values = item["fields"]
    if data["kind"] == "exchange":
        return values["entity"], values["method"]
    if data["kind"] in EVENTS:
        return values["entity"], values["event_type"]
    if data["kind"] == "cloud":
        return values["service"], values["resource"], values["region"]
    if data["kind"] == "indicators":
        return values["type"], values["value"]
    if data["kind"] == "inventory":
        return values["category"], values["entity"]
    if data["kind"] == "dependencies":
        return values["ecosystem"], values["name"]
    return item["label"]


def _retest(chain, original, data):
    require(_subject(original) == _subject(data), "invalid_retest")
    last = max((r for r in chain if "evidence" in r["data"]), key=lambda r: r["generation"])
    earlier = last["data"]["evidence"]["observation"]["fields"]
    later = data["evidence"]["observation"]["fields"]
    if data["kind"] == "exchange":
        # A redaction of the same attempt is another view, never a retest.
        require(later["attempt"] > earlier["attempt"], "invalid_retest")
    if later.get("utc_timestamp"):
        stamp = datetime.fromisoformat(later["utc_timestamp"])
        for row in chain:
            if "evidence" in row["data"]:
                previous = row["data"]["evidence"]["observation"]["fields"].get("utc_timestamp")
                require(not previous or stamp >= datetime.fromisoformat(previous), "invalid_retest")
    if data["kind"] == "pcap" or (data["kind"] in EVENTS and any(
            value in (None, "unknown") for value in _subject(data))):
        require(data["outcome"] == "unknown", "invalid_retest")


def _propose(action, payload, prior, package):
    choice(action, tuple(_FIELDS))
    fields(payload, _FIELDS[action])
    _text(payload["reason"], 1000)
    portable_metadata.validate(payload)
    journal = [row for row in prior.values() if row["kind"] in _FIELDS]
    require(len(journal) < MAX_JOURNAL, "limit")
    if action == "finding":
        _text(payload["title"], 160)
        choice(payload["severity"], SEVERITIES)
        evidence = _evidence(payload, package)
        key = digest([VERSION, "finding", str(package.snapshot.case.id), payload["observation_id"]])
        require(not any(row["data"]["finding_key"] == key for row in journal), "duplicate_finding")
        return action, dict(payload, finding_key=key, revision=1, evidence=evidence), []

    root_id, previous_id = payload["finding_id"], payload["previous_id"]
    _uuid(root_id)
    _uuid(previous_id)
    record = prior.get(root_id)
    require(record and record["id"] == root_id and record["kind"] == "finding", "stale_finding")
    original = record["data"]
    require(original["evidence"]["origin"]["case_id"] == str(package.snapshot.case.id), "stale_finding")
    key = original["finding_key"]
    chain = [row for row in journal if row["data"]["finding_key"] == key]
    last = max(chain, key=lambda row: row["generation"])
    require(last["id"] == previous_id, "stale_finding")
    previous = last["data"]["severity"]
    data = dict(payload, title=original["title"], finding_key=key, revision=len(chain) + 1,
                previous_severity=previous)
    if action == "finding_review":
        choice(payload["decision"], ("agrees", "contradicts", "uncertain"))
        choice(payload["severity"], SEVERITIES)
    else:
        choice(payload["outcome"], ("observed", "not_observed", "unknown"))
        require(original["kind"] == payload["kind"] and not any(
            r["data"].get("observation_id") == payload["observation_id"] for r in chain), "invalid_retest")
        data.update(evidence=_evidence(payload, package), severity=previous)
        _retest(chain, original, data)
    return action, data, [root_id] if root_id == previous_id else [root_id, previous_id]


def propose(action, payload, prior, package, defense, review):
    """Construct a record from a verified package and the complete ordered history of this case."""
    try:
        return _propose(action, payload, prior, package)
    except PassiveError:
        raise
    except _BAD:
        pass
    raise PassiveError("invalid_payload")


def _validate(row, prior, package, defense, review):
    payload = {k: row["data"][k] for k in _FIELDS[row["kind"]].split()}
    _, expected, references = propose(row["kind"], payload, prior, package, defense, review)
    require(encoded(row["data"]) == encoded(expected) and row["references"] == references, "invalid_history")
    if "association_id" in payload:
        origin = _origin(package, payload["association_id"])
        require(row["case_revision"] >= 2 and origin.imported_at <= datetime.fromisoformat(row["created_at"]),
                "invalid_history")


VALIDATORS = {kind: _validate for kind in _FIELDS}
