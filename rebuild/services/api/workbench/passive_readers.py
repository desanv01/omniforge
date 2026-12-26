"""Closed projections of supplied metadata. No paths, URLs, commands or device interfaces."""
from datetime import datetime, timedelta
import re

from packages.contracts.detection import file_digest_rules, pcap_observation
from packages.contracts.evidence.capture import parse_capture
from packages.contracts.export.portable import strict_json
from services.api.defense import portable_metadata, structure_budget

MAX_BYTES = 256 << 10
MAX_ROWS = 128
MAX_LABEL = 96
EVENTS = ("windows_events", "json_logs", "endpoint")
KINDS = (*EVENTS, "inventory", "dependencies", "cloud", "pcap", "digest_rules", "indicators",
         "android", "exchange")


class PassiveError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__("The supplied observation could not be verified.")


def require(ok, code="malformed"):
    if not ok:
        raise PassiveError(code)


def fields(value, required, optional=""):
    require(type(value) is dict and set(required.split()) <= value.keys())
    require(value.keys() <= set(required.split() + optional.split()), "unsupported")


def choice(value, options):
    require(type(value) is str and value in options, "unsupported")
    return value


def label(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}", value))
    return value


def _number(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def _flag(value):
    require(type(value) is bool)
    return value


def _sha(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value))
    return value


def _optional(value, parser, *args):
    return None if value is None else parser(value, *args)


def _list(value, limit, parser):
    require(type(value) is list)
    require(len(value) <= limit, "limit")
    items = [parser(item) for item in value]
    require(len(items) == len(set(items)))
    return items


def _stamp(value):
    require(value is None or type(value) is str and value.isascii() and not value.endswith("-00:00"))
    point = parse_capture(value)
    utc = point["captured_at"]
    return (utc.isoformat().replace("+00:00", "Z") if utc else None), point["captured_at_offset"]


def _time(value):
    stamp, zone = _stamp(value)
    return dict(utc_timestamp=stamp, supplied_timestamp=value, zone=zone,
                time_basis="supplied_offset" if stamp else "unknown")


def _event(kind, item):
    if kind == "windows_events":
        fields(item, "RecordID", "SystemTime EventID Computer Outcome Arrival GroundTruth")
        code = _optional(item.get("EventID"), _number, 0, 65535)
        event = dict(event_id=item["RecordID"], timestamp=item.get("SystemTime"),
                     event_type=str(code) if code is not None else None, entity=item.get("Computer"),
                     outcome=item.get("Outcome"), arrival=item.get("Arrival"), ground_truth=item.get("GroundTruth"))
    else:
        fields(item, "event_id", "timestamp event_type entity outcome arrival ground_truth")
        event = item
    key = label(event["event_id"])
    info = _time(event.get("timestamp"))
    arrival, _ = _stamp(event.get("arrival"))
    delay = None
    if info["utc_timestamp"] and arrival:
        difference = datetime.fromisoformat(arrival) - datetime.fromisoformat(info["utc_timestamp"])
        if difference >= timedelta():
            delay = difference // timedelta(milliseconds=1)
    return key, dict(info, event_id=key, event_type=_optional(event.get("event_type"), label),
                     entity=_optional(event.get("entity"), label), arrival=arrival,
                     supplied_arrival=event.get("arrival"), ingestion_delay_ms=delay,
                     outcome=_optional(event.get("outcome"), choice, ("success", "failure", "unknown")) or "unknown",
                     ground_truth=_optional(event.get("ground_truth"), choice,
                                            ("positive", "negative", "unknown")) or "unknown")


def window(observations):
    events = [o["fields"] for o in observations]
    times = [e["utc_timestamp"] for e in events if e["utc_timestamp"]]
    return dict(first_utc=min(times, key=datetime.fromisoformat, default=None),
                last_utc=max(times, key=datetime.fromisoformat, default=None),
                zones=sorted({e["zone"] for e in events if e["zone"]}),
                missing_timestamp=len(events) - len(times), missing_arrival=sum(not e["arrival"] for e in events),
                unknown_truth=sum(e["ground_truth"] == "unknown" for e in events), coverage="unknown")


def _identity(item):
    return dict(aliases=_optional(item.get("aliases"), _list, 16, label),
                freshness=_optional(item.get("freshness"), choice, ("current", "stale", "unknown")) or "unknown")


def _inventory(item):
    fields(item, "entity category", "version aliases freshness observed_at")
    return label(item["entity"]), dict(_time(item.get("observed_at")), **_identity(item),
        entity=item["entity"], category=label(item["category"]), version=_optional(item.get("version"), label))


def _dependency(item):
    fields(item, "name ecosystem", "version scope")
    ecosystem = choice(item["ecosystem"], ("npm", "pypi", "maven", "go", "other"))
    return label(item["name"]), dict(name=item["name"], ecosystem=ecosystem,
        version=_optional(item.get("version"), label),
        scope=_optional(item.get("scope"), choice, ("runtime", "build", "development", "unknown")))


def _cloud(item):
    fields(item, "resource service", "region public_access encrypted")
    return label(item["resource"]), dict(resource=item["resource"], service=label(item["service"]),
        region=_optional(item.get("region"), label), public_access=_optional(item.get("public_access"), _flag),
        encrypted=_optional(item.get("encrypted"), _flag))


def _rule(item):
    fields(item, "rule_id version algorithm indicators", "observed_sha256")
    indicators = _list(item["indicators"], 64, _sha)
    require(indicators)
    rule = file_digest_rules.FileDigestRule(label(item["rule_id"]), label(item["version"]),
        tuple(indicators), choice(item["algorithm"], ("sha256",)))
    value = _optional(item.get("observed_sha256"), _sha)
    return rule.rule_id, dict(rule_id=rule.rule_id, version=rule.version, algorithm=rule.algorithm,
        indicator_count=len(indicators), rule_sha256=rule.identity, observed_sha256=value,
        supplied_match=value in indicators if value else None)


def _indicator(item):
    fields(item, "type value", "observed_at")
    kind = choice(item["type"], ("sha256", "label"))
    value = _sha(item["value"]) if kind == "sha256" else label(item["value"])
    return value, dict(_time(item.get("observed_at")), type=kind, value=value)


def _android(item):
    fields(item, "package", "version_code min_sdk target_sdk permissions allow_backup backup_rules signing")
    package = label(item["package"])
    require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+", package))
    minimum = _optional(item.get("min_sdk"), _number, 1, 1000)
    target = _optional(item.get("target_sdk"), _number, 1, 1000)
    require(minimum is None or target is None or minimum <= target)
    signing = item.get("signing")
    if signing is not None:
        fields(signing, "certificate_sha256 schemes")
        signing = dict(certificate_sha256=_sha(signing["certificate_sha256"]),
            schemes=_list(signing["schemes"], 4, lambda v: choice(v, ("v1", "v2", "v3", "v4"))))
    return package, dict(package=package, version_code=_optional(item.get("version_code"), _number, 1, 2147483647),
        min_sdk=minimum, target_sdk=target, permissions=_optional(item.get("permissions"), _list, 64, label),
        allow_backup=_optional(item.get("allow_backup"), _flag), signing=signing,
        backup_rules=_optional(item.get("backup_rules"), choice, ("declared", "absent", "unknown")))


def _exchange(item, previous):
    fields(item, "id entity method attempt omissions variant",
           "recorded_at status original_id aliases freshness body_sha256")
    key = label(item["id"])
    variant = choice(item["variant"], ("original", "redacted"))
    omissions = _list(item["omissions"], 7, lambda v: choice(v,
        ("body", "headers", "cookies", "query", "fragment", "form", "timing")))
    original = _optional(item.get("original_id"), label)
    result = dict(_time(item.get("recorded_at")), **_identity(item), id=key, entity=label(item["entity"]),
        method=choice(item["method"], ("GET", "HEAD", "POST")), status=_optional(item.get("status"), _number, 100, 599),
        attempt=_number(item["attempt"], 1, 1000000), omissions=omissions, variant=variant,
        original_id=original, body_sha256=_optional(item.get("body_sha256"), _sha))
    if variant == "original":
        require(original is None)
    else:
        parent = previous.get(original)
        require(parent and parent["variant"] == "original" and omissions
                and set(parent["omissions"]) <= set(omissions)
                and all(parent[k] == result[k] for k in ("entity", "method", "attempt", "status", "utc_timestamp")))
    return key, result


def _packets(raw):
    result = pcap_observation.observe(raw)
    require(result.reason != "packet_count_limit", "limit")
    require(result.outcome != "unsupported", "unsupported")
    require(result.outcome == "parsed" and result.packets)
    require(len(result.packets) <= MAX_ROWS, "limit")
    for row in result.packets:
        # Never expose packet bodies or coerce nanosecond timestamps to JS numbers.
        yield f"packet-{row.index + 1}", dict(time_basis=result.timestamp_provenance,
            timestamp_nanoseconds=str(row.timestamp_nanoseconds), timestamp_resolution=result.header.timestamp_resolution,
            header_start=row.header_range[0], data_start=row.data_range[0], data_end=row.data_range[1],
            captured_bytes=row.captured_length, original_bytes=row.original_length, capture_status=row.capture_status,
            ether_type=row.ether_type, ethernet_metadata=row.ethernet_metadata)


_READERS = {"inventory": _inventory, "dependencies": _dependency, "cloud": _cloud, "digest_rules": _rule,
            "indicators": _indicator, "android": _android}


def read(raw, kind):
    choice(kind, KINDS)
    require(type(raw) is bytes and raw)
    require(len(raw) <= MAX_BYTES, "limit")
    if kind == "pcap":
        yield from _packets(raw)
        return
    containers, separators = structure_budget.check(raw)
    require(containers <= 4096 and separators <= 32768, "limit")
    require(b"\x00" not in raw)
    raw.decode("utf-8", "strict")
    body = strict_json(raw)
    fields(body, "version kind records")
    require(type(body["version"]) is int and body["version"] == 1 and body["kind"] == kind, "unsupported")
    require(type(body["records"]) is list and body["records"])
    require(len(body["records"]) <= MAX_ROWS, "limit")
    portable_metadata.validate(body)
    previous = {}
    for item in body["records"]:
        if kind in EVENTS:
            key, data = _event(kind, item)
        elif kind == "exchange":
            key, data = _exchange(item, previous)
        else:
            key, data = _READERS[kind](item)
        require(key not in previous)
        previous[key] = data
        yield key, data
