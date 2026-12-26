"""Closed synthetic identities and scripted pages. No transport or account adapter."""
from dataclasses import dataclass
import hmac
import secrets
from types import MappingProxyType

from services.api import db
from services.api.defense.engine_inputs import encoded
from . import passive_readers

SCENARIOS = ("success", "missing", "denied", "expired", "late", "partial", "unknown_cost", "duplicate")
VERSION = "offline-integrations-v1"
WINDOW = "2026-01-02 09:00–09:15 UTC · training data"
LIMITS = {"records": 1, "bytes": 4096, "seconds": 30}


@dataclass(frozen=True)
class Policy:
    label: str
    direction: str
    permission: str
    fields: tuple
    kind: str | None = None


POLICIES = MappingProxyType({
    "splunk": Policy("Splunk read-only", "sync", "logs.splunk.read",
                     ("event_id", "event_type", "timestamp", "outcome"), "json_logs"),
    "windows": Policy("Windows events", "sync", "logs.windows.read",
                      ("RecordID", "EventID", "SystemTime", "Outcome"), "windows_events"),
    "search": Policy("Hosted search", "sync", "search.read", ("redacted_query", "matches")),
    "advisory": Policy("Advisory sync", "sync", "advisory.read", ("advisory_id", "severity")),
    "inventory": Policy("Inventory sync", "sync", "inventory.read",
                        ("entity", "category", "observed_at", "freshness"), "inventory"),
    "outbound": Policy("Outbound notifications", "outbound", "notifications.send", ("category", "count")),
    "inbound": Policy("Inbound status", "inbound", "status.receive", ("status",)),
    "telemetry": Policy("Telemetry export", "outbound", "telemetry.send", ("counter", "count")),
    "local": Policy("Local inbox", "local", "inbox.subscribe", ("status",)),
})
_AT = "2026-01-02T09:10:00Z"


def page(connector):
    samples = {
        "splunk": dict(event_id="training-01", event_type="4624", timestamp=_AT, outcome="success"),
        "windows": dict(RecordID="training-02", EventID=4624, SystemTime=_AT, Outcome="success"),
        "search": dict(redacted_query="training [redacted]", matches=1),
        "advisory": dict(advisory_id="training-03", severity="info"),
        "inventory": dict(entity="training-04", category="training", observed_at=_AT, freshness="stale"),
        "outbound": dict(category="exercise", count=1),
        "inbound": dict(status="ready"),
        "telemetry": dict(counter="exercise_count", count=1),
        "local": dict(status="ready"),
    }
    return samples[connector]


def observation(connector):
    """Use the same closed mappings as supplied observations, without acquiring any source."""
    kind = POLICIES[connector].kind
    sample = page(connector)
    if kind:
        raw = encoded(dict(version=1, kind=kind, records=[sample]))
        key, fields = next(passive_readers.read(raw, kind))
        return dict(kind=kind, label=key, fields=fields)
    return sample


def identity(connector):
    return "training-" + POLICIES[connector].direction + "-" + connector


@dataclass(frozen=True)
class Reply:
    actor: str
    data: dict
    signature: bytes


class ScriptedPeer:
    """Synthetic verification only. One ephemeral signing identity per fixed policy."""

    def __init__(self):
        self._keys = {key: secrets.token_bytes(32) for key in POLICIES}

    def _seal(self, connector, data):
        return hmac.digest(self._keys[connector], encoded(data), "sha256")

    def respond(self, preview, position):
        connector, scenario = preview["connection_id"], preview["scenario"]
        if scenario == "missing":
            return None
        data = dict(request=preview["approval_digest"], policy=POLICIES[connector].permission,
                    sequence=position if scenario == "duplicate" else position + 1,
                    status="denied" if scenario == "denied" else "ok",
                    elapsed=31 if scenario == "late" else 1, expired=scenario == "expired",
                    complete=scenario != "partial", cost=None if scenario == "unknown_cost" else 0,
                    records=[page(connector)])
        return Reply(identity(connector), data, self._seal(connector, data))

    def verify(self, preview, position, reply):
        """Authenticate before reading any status. No free-form messages or commands."""
        if reply is None:
            return "missing"
        connector = preview["connection_id"]
        if (type(reply) is not Reply or reply.actor != identity(connector)
                or type(reply.data) is not dict or type(reply.signature) is not bytes):
            return "denied"
        data = reply.data
        try:
            if (len(encoded(data)) > LIMITS["bytes"]
                    or not hmac.compare_digest(reply.signature, self._seal(connector, data))
                    or set(data) != {"request", "policy", "sequence", "status", "elapsed", "expired",
                                     "complete", "cost", "records"}
                    or data["request"] != preview["approval_digest"]
                    or data["policy"] != POLICIES[connector].permission or data["status"] != "ok"
                    or type(data["sequence"]) is not int or encoded(data["records"]) != encoded([page(connector)])):
                return "denied"
        except (ValueError, TypeError, RecursionError, OverflowError):
            return "denied"
        if data["expired"] is not False:
            return "expired"
        if type(data["elapsed"]) is not int or not 0 <= data["elapsed"] < LIMITS["seconds"]:
            return "late"
        if type(data["cost"]) is not int or data["cost"] != 0:
            return "unknown_cost"
        if data["complete"] is not True:
            return "partial"
        if data["sequence"] <= position:
            return "duplicate"
        if data["sequence"] != position + 1:
            return "denied"
        return "success"


def event_hash(connector, scope_hash, position):
    return db.digest([VERSION, identity(connector), scope_hash, position])
