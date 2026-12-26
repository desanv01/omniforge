"""Offline adapter for a bounded, nonsecret synthetic defensive_cases capture."""
from datetime import datetime
import json
import re

from packages.contracts.migration.legacy_case import MAX_EXPORT_BYTES


_ZERO_TIME = "0001-01-01T00:00:00Z"
_ENGINE = "cert-investigation-v1"
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                   r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
_RESTRICTED = re.compile(
    r"(?i)\b(?:bearer\s|authorization\b|cookie\b|password\b|api[-_ ]?key\b|token\b|"
    r"secret\b|session[-_ ]?id\b|proof[-_ ]?code\b|private[-_ ]?key\b)"
)


def _fixture_payload(title, question, finding_id):
    # SaveDefensiveCase marshals BEFORE INSERT ... RETURNING id,created_at.
    scope = dict(target="synthetic.invalid", path_prefix="/", start="2026-01-01T00:00:00Z",
                 end="2026-01-01T01:00:00Z")
    mapping = {key: key for key in "timestamp target path source_ip user session action status "
               "bytes event_kind response_complete".split()}
    mapping.update(event_id="id", verification_id="artex_verification_id")
    stats = dict.fromkeys(("total_rows selected outside_window unrelated_target unrelated_path "
                           "invalid_events missing_target known_artex unrecognized_markers truncated").split(), 0)
    data = dict(
        id="0", created_at=_ZERO_TIME, title=title, question=question, state="current",
        source_kind="file", source_id="0", source_revision=0, source_snapshot={},
        scope=scope, mapping=mapping,
        plan=dict(engine_version=_ENGINE, family="defensive", method="Synthetic", summary="",
                  hypotheses=[], limitations=[]),
        collection=dict(source_kind="file", scope=scope, mapping=mapping, stats=stats,
                        coverage_confirmed=False, target_scope_confirmed=False,
                        collected_at=scope["end"], events=[], files=[], complete=False, warnings=[]),
        analysis=dict(engine_version=_ENGINE, summary="", hypotheses=[], timeline=[], signals=[],
                      limitations=[], next_steps=[], observed_count=0, known_artex_count=0),
    )
    if finding_id is not None:
        data.update(finding_id=str(finding_id), evidence_version=1,
                    source_fingerprint="a" * 64,
                    finding_snapshot=dict(name="Synthetic", vuln_class="", summary="", evidence="", assets=[]))
    return data


def synthetic_case_row(case_id: int, *, title="G6 – Handoff", question="Review this case",
                       created_at="2026-12-27T01:02:03.123456+05:00", finding_id=None):
    """Invented history row with empty observations. Never consults a source."""
    return dict(id=case_id, created_at=created_at, finding_id=finding_id,
                payload=json.dumps(_fixture_payload(title, question, finding_id), ensure_ascii=False))


def _pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_field")
    return result


def _positive(value):
    return type(value) is int and 0 < value < 2**63


def validate_case_data(data: dict) -> dict:
    """Accept the known synthetic shape only. Never rewrite the captured payload."""
    if type(data) is not dict or set(data) != {"id", "finding_id", "created_at", "payload"}:
        raise ValueError("unknown_case_field")
    finding = data["finding_id"]
    if not _positive(data["id"]) or (finding is not None and not _positive(finding)):
        raise ValueError("case_identity")
    at = data["created_at"]
    if type(at) is not str or not _TIME.fullmatch(at) or at.endswith("-00:00"):
        raise ValueError("case_time")
    try:
        datetime.fromisoformat(at)
    except ValueError:
        raise ValueError("case_time") from None
    raw = data["payload"]
    try:
        if type(raw) is not str or len(raw) > MAX_EXPORT_BYTES or len(raw.encode()) > MAX_EXPORT_BYTES:
            raise ValueError()
        payload = json.loads(raw, object_pairs_hook=_pairs)
        if type(payload) is not dict:
            raise ValueError()
        for field, limit in (("title", 200), ("question", 4000)):
            value = payload[field]
            if (type(value) is not str or len(value) > limit or "\x00" in value
                    or _RESTRICTED.search(value) or not value.isprintable() and field == "title"):
                raise ValueError()
            value.encode()
        if not payload["title"].strip():
            raise ValueError()
        expected = _fixture_payload(payload["title"], payload["question"], finding)
        # JSON canonicalization also distinguishes booleans from integers.
        encoded = json.dumps(payload, sort_keys=True, allow_nan=False)
    except (KeyError, ValueError, RecursionError):
        raise ValueError("invalid_case_payload") from None
    if payload.keys() != expected.keys():
        raise ValueError("unknown_case_field")
    if payload["id"] != "0" or payload["created_at"] != _ZERO_TIME:
        raise ValueError("conflicting_case_provenance")
    if encoded != json.dumps(expected, sort_keys=True):
        raise ValueError("unsupported_case_content")
    return payload


def case_item(row: dict, *, scope: str, ordinal: int) -> dict:
    """Adapt SELECT id,finding_id,payload::text,created_at to a migration item."""
    if (type(scope) is not str or not re.fullmatch(r"[a-zA-Z0-9._:-]{1,100}", scope)
            or not _positive(ordinal) or type(row) is not dict):
        raise ValueError("case_scope")
    data = row.copy()
    if type(data.get("created_at")) is datetime:
        data["created_at"] = data["created_at"].isoformat()
    if type(data.get("payload")) is bytes:
        try:
            data["payload"] = data["payload"].decode("utf-8")
        except UnicodeError:
            raise ValueError("invalid_case_payload") from None
    validate_case_data(data)
    refs = [] if data["finding_id"] is None else [
        dict(kind="finding", key=str(data["finding_id"]), revision=1)]
    return dict(scope=scope, kind="case", key=str(data["id"]), revision=1, ordinal=ordinal,
                at=data["created_at"], refs=refs, data=data)
