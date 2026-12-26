"""One fixed Splunk identity check or one approved historical channel read.

No configuration discovery or transport by default. Only the server supplies
Profile, the single-use lifecycle claim, credential lease and transport. The
owner approves the entire disclosure before claim, including identity probes.
The selected account's index restrictions require independent operator review.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from time import monotonic
from typing import Literal
from urllib.parse import urlencode
from uuid import UUID

from pydantic import Field, model_validator

from adapters.secrets.store import SecretValue
from .contracts import Hash, Revision, Strict
from .engine_inputs import EngineError, digest, encoded
from .lifecycle_models import Draft, Status
from .source_evidence import MAX_BYTES, MAX_ROWS, Read, SourceID, _FIELDS, instant


TIMEOUT = 20
IDENTITY_BYTES = 65536
INFO = "/services/server/info?output_mode=json"
SELF = "/services/authentication/current-context?output_mode=json"
EXPORT = "/services/search/v2/jobs/export"
FIELDS = ("event_id", "_time", "_raw")


class Check(Strict):
    """Empty request. The caller cannot choose a target or a profile."""


class Profile(Strict):
    """Private operator configuration. Do not mount as a request or response."""
    source_id: SourceID
    revision: Revision
    host: str = Field(min_length=3, max_length=253)
    port: int = Field(ge=1, le=65535)
    leaf_sha256: Hash
    server_guid: UUID
    product_version: str = Field(pattern=r"^10\.6\.[0-9]{1,4}$")
    account: SourceID
    readonly_role: SourceID
    index: SourceID
    audit_sourcetype: SourceID
    alert_sourcetype: SourceID
    credential_generation: Revision

    @model_validator(mode="after")
    def pinned_server(self):
        labels = self.host.split(".")
        if (len(labels) < 2 or not labels[-1].isalpha() or any(
                not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", k) for k in labels)
                or self.audit_sourcetype.casefold() == self.alert_sourcetype.casefold()
                or self.readonly_role.casefold() in {"admin", "power", "user"}
                or not self.server_guid.int or self.leaf_sha256 == "0" * 64):
            raise ValueError("Review the fixed server, certificate and read-only profile")
        return self

    @property
    def source_pin(self):
        return digest(["defense-splunk-profile-v1", self.model_dump(mode="json",
                                                                   exclude={"credential_generation"})])


class Disclosure(Strict):
    destination: str
    source_id: SourceID
    source_revision: Revision
    server_guid: UUID
    product_version: str
    leaf_sha256: Hash
    identity_checks: tuple[str, str]
    method: Literal["GET", "POST"]
    path: str
    filters: dict[str, str]
    channel: Literal["audit", "alert"] | None
    max_rows: int
    max_bytes: int
    max_identity_bytes_each: int
    timeout_seconds: int
    leaving: str
    cost: str
    retention: str
    qualified: Literal[False] = False


class Preview(Strict):
    draft: Draft
    disclosure: Disclosure


def _epoch(stamp):
    delta = instant(stamp) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return f"{delta.days * 86400 + delta.seconds}.{delta.microseconds:06d}"


def preview(profile: Profile, request: Check | Read, case_revision: int, now: datetime) -> Preview:
    if type(profile) is not Profile or type(request) not in (Read, Check):
        raise EngineError("source_unconfigured", 409)
    # Revalidate even if the server built a model using an unchecked copy.
    profile = Profile.model_validate_json(profile.model_dump_json())
    request = type(request).model_validate_json(request.model_dump_json())
    reading = type(request) is Read
    form = {}
    if reading:
        if (now.tzinfo is None or instant(request.start).year < 1970 or instant(request.end) > now):
            raise EngineError("historical_window_required")
        st = profile.audit_sourcetype if request.channel == "audit" else profile.alert_sourcetype
        # A single extra row is an overflow witness. It can never be promoted
        # to an admitted partial result or silently truncated to the first 200.
        form = {
            "search": (f'search index="{profile.index}" sourcetype="{st}" '
                       f'| fields event_id _time _raw | head {MAX_ROWS + 1}'),
            "earliest_time": _epoch(request.start), "latest_time": _epoch(request.end),
            "preview": "false", "output_mode": "json", "output_time_format": "%Y-%m-%dT%H:%M:%S.%6N%z",
        }
    disclosure = Disclosure(
        destination=f"https://{profile.host}:{profile.port}", source_id=profile.source_id,
        source_revision=profile.revision, server_guid=profile.server_guid,
        product_version=profile.product_version, leaf_sha256=profile.leaf_sha256,
        identity_checks=(INFO, SELF), method="POST" if reading else "GET",
        path=EXPORT if reading else SELF, filters=form, channel=request.channel if reading else None,
        max_rows=MAX_ROWS if reading else 0, max_bytes=MAX_BYTES if reading else 0,
        max_identity_bytes_each=IDENTITY_BYTES, timeout_seconds=TIMEOUT,
        leaving="Source credential and two identity checks." + (
            " Fixed index, source type, fields and UTC window. One extra row detects overflow." if reading else ""),
        cost="One historical search may consume service quota." if reading else "Two service requests may be metered.",
        retention="Retain the response as private case evidence." if reading else "Retain only the identity receipt.")
    draft = Draft(action="splunk_read" if reading else "splunk_check", case_revision=case_revision,
                  request_sha256=digest(["splunk-request-v1", request.model_dump(mode="json"), form]),
                  source_sha256=profile.source_pin, source_revision=profile.revision,
                  credential_generation=profile.credential_generation,
                  disclosure_sha256=digest(["splunk-disclosure-v1", disclosure.model_dump(mode="json")]))
    return Preview(draft=draft, disclosure=disclosure)


@dataclass(frozen=True)
class Peer:
    host: str
    port: int
    leaf_sha256: str
    verified_tls: bool


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes = field(repr=False)
    complete: bool


@dataclass(frozen=True)
class Capture:
    """Trusted server only. Persist only through the case owner's evidence flow."""
    operation_id: UUID
    attempt_id: UUID
    draft: Draft
    observed_at: str
    identity_sha256: str
    response_sha256: str | None
    original: bytes | None = field(repr=False)


def _need(condition):
    if not condition:
        raise ValueError()


def _unique(pairs):
    result = dict(pairs)
    _need(len(result) == len(pairs))
    return result


def _content(raw):
    doc = json.loads(raw.decode(), object_pairs_hook=_unique)
    _need(type(doc) is dict and type(doc.get("entry")) is list and len(doc["entry"]) == 1
          and doc.get("messages", []) == [] and not doc.get("error"))
    content = doc["entry"][0]["content"]
    _need(type(content) is dict)
    return content


def _check_export(raw, token):
    """Refuse reflection at both JSON decoding boundaries before releasing bytes."""
    _need(token not in raw)
    # With no escapes all string values are already visible in the bytes.
    # Leave ordinary incomplete-export diagnostics to the evidence parser.
    if b"\\" not in raw:
        return
    _need(raw.count(b"\n") <= MAX_ROWS + 2)
    secret = token.decode("ascii")

    def inspect(value, *, envelope):
        if type(value) is str:
            _need(secret not in value)
        elif type(value) is list:
            for child in value:
                inspect(child, envelope=envelope)
        elif type(value) is dict:
            for name, child in value.items():
                _need(secret not in name)
                inspect(child, envelope=envelope)
                # Audit projection parses this field a second time. Preserve
                # plain log text but require structured payloads to be safe
                # both decoded and serialized with the projection's encoder.
                if (envelope and name == "_raw" and type(child) is str and "\\" in child
                        and child.lstrip().startswith(("{", "[", '"'))):
                    fields = _FIELDS.decode(child)
                    inspect(fields, envelope=False)
                    _need(token not in encoded(fields))

    for line in raw.split(b"\n"):
        if line.strip():
            inspect(_FIELDS.decode(line.decode()), envelope=True)


def _identity(profile, send):
    server = _content(send("GET", INFO, None, IDENTITY_BYTES))
    _need(server.get("guid") == str(profile.server_guid) and server.get("version") == profile.product_version)
    context = _content(send("GET", SELF, None, IDENTITY_BYTES))
    _need(context.get("username") == profile.account and context.get("roles") == [profile.readonly_role]
          and context.get("capabilities") == ["search"])
    return digest(["splunk-peer-v1", profile.source_pin, server["guid"], server["version"],
                   context["username"], context["roles"], context["capabilities"]])


def _utc():
    return datetime.now(timezone.utc)


def perform(profile: Profile, request: Check | Read, approved: Preview, *, claim, current, keys,
            transport=None, now=_utc, clock=monotonic) -> Capture:
    """claim(draft) must atomically consume a reserved attempt and return Status.

    current(status) rechecks the same running operation, owner, active profile
    and cancellation. An ambiguous exception consumes this attempt. The caller
    owns durable uncertainty and must never dispatch it again.
    """
    if transport is None:
        raise EngineError("source_disabled", 409)
    try:
        return _perform(profile, request, approved, claim, current, keys, transport, now, clock)
    except Exception:
        pass
    raise EngineError("source_attempt_unconfirmed", 409)


def _perform(profile, request, approved, claim, current, keys, transport, now, clock):
    start = clock()
    deadline = start + TIMEOUT
    plan = preview(profile, request, approved.draft.case_revision, now())
    _need(type(approved) is Preview and plan == approved and keys.source_pin == profile.source_pin)
    draft = plan.draft
    owned = claim(draft.model_copy(deep=True))
    _need(type(owned) is Status and owned.state == "running" and owned.draft == draft and owned.current_session
          and owned.external and owned.outstanding and not owned.abandoned and owned.expires_at is not None)
    owned = owned.model_copy(deep=True)
    pin = encoded(owned.model_dump(mode="json"))
    last = start

    def check():
        nonlocal last
        actual = current(owned.model_copy(deep=True))
        _need(type(actual) is Status and encoded(actual.model_dump(mode="json")) == pin)
        stamp = now()
        tick = clock()
        _need(last <= tick < deadline and owned.updated_at <= stamp < owned.expires_at
              and profile.source_pin == draft.source_sha256 == keys.source_pin
              and profile.credential_generation == draft.credential_generation)
        last = tick
        return stamp

    current_time = check()
    deadline = min(deadline, last + (owned.expires_at - current_time).total_seconds())
    raw = None
    identity = observed = None
    finished = False
    with keys.lease(profile.credential_generation) as key:
        _need(type(key) is SecretValue)
        check()
        with transport.open(profile, request, deadline) as channel:
            def send(method, path, data, limit):
                check()
                peer = channel.peer
                _need(type(peer) is Peer and peer.verified_tls is True and peer.host == profile.host
                      and peer.port == profile.port and peer.leaf_sha256 == profile.leaf_sha256)
                reply = channel.exchange(method, path, data, key, limit, deadline)
                check()
                _need(type(reply) is Reply and type(reply.status) is int and reply.status == 200
                      and reply.complete is True and type(reply.body) is bytes and len(reply.body) <= limit)
                return reply.body

            identity = _identity(profile, send)
            if type(request) is Read:
                raw = send("POST", EXPORT, urlencode(plan.disclosure.filters).encode("ascii"), MAX_BYTES)
                _check_export(raw, key.reveal())
            observed = check()
        _need(observed is not None)
        finished = True
    check()
    _need(finished)
    return Capture(owned.id, owned.attempt_id, draft, observed.astimezone(timezone.utc).isoformat(),
                   identity, sha256(raw).hexdigest() if raw is not None else None, raw)
