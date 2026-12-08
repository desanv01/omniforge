"""Metadata projection of caller-supplied Terraform JSON plan evidence."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Literal


PROFILE = "terraform-plan-evidence-v1"
SUPPORTED_FORMAT_VERSIONS = frozenset({"1.0", "1.1", "1.2"})
MAX_PLAN_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_RESOURCE_CHANGES = 10_000
MAX_ADDRESS_CHARACTERS = 2_048

_ACTION_KINDS = {
    ("no-op",): "no_op",
    ("create",): "create",
    ("read",): "read",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "replace_delete_first",
    ("create", "delete"): "replace_create_first",
    ("forget",): "forget",
    ("create", "forget"): "replace_forget",
}

# Possessive repetition keeps long strings from backtracking on malformed input.
_JSON_STRING = r'"(?:[^"\\\x00-\x1f]++|\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4}))*+"'
_TOKEN = re.compile(
    rf'{_JSON_STRING}|[{{}}\[\],:]|true|false|null|-?(?:0|[1-9][0-9]*)'
    r'(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?'
)
_WHITESPACE = re.compile(r'[ \t\r\n]*')
_ADDRESS_PART = r'(?:[\w-]|[^\x00-\x7f])++'
_INDEX = rf'\[(?:[0-9]+|{_JSON_STRING})\]'
_ADDRESS = re.compile(rf'(?:{_ADDRESS_PART}(?:{_INDEX})?\.)+{_ADDRESS_PART}(?:{_INDEX})?')
_STRING_INDEX = re.compile(rf'\[{_JSON_STRING}\]')
_DEPOSED = re.compile(r'[0-9a-f]{8}')

_SCALAR, _OBJECT, _ARRAY_PRESENT, _INVALID = (object() for _ in range(4))
_RESOURCE = {
    "address": _SCALAR,
    "previous_address": _SCALAR,
    "deposed": _SCALAR,
    "mode": _SCALAR,
    "change": {"actions": (_SCALAR, 16), "importing": _OBJECT},
}
_PLAN = {
    "format_version": _SCALAR,
    "resource_changes": (_RESOURCE, MAX_RESOURCE_CHANGES),
    "configuration": _OBJECT,
    "planned_values": _OBJECT,
    "values": _OBJECT,
    "applyable": _SCALAR,
    "complete": _SCALAR,
    "errored": _SCALAR,
    "deferred_changes": _ARRAY_PRESENT,
    "action_invocations": _ARRAY_PRESENT,
    "deferred_action_invocations": _ARRAY_PRESENT,
}


class _Malformed(ValueError):
    pass


class _LimitExceeded(ValueError):
    pass


@dataclass(frozen=True)
class ResourceAddress:
    display: str
    sha256: str


@dataclass(frozen=True)
class TerraformResourceChange:
    json_pointer: str
    address: ResourceAddress
    previous_address: ResourceAddress | None
    deposed: str | None
    mode: Literal["managed", "data", "unsupported"]
    kind: str
    actions: tuple[str, ...] | None
    importing: bool


@dataclass(frozen=True)
class TerraformPlanEvidence:
    source_id: str
    source_sha256: str | None
    byte_count: int
    status: Literal["supported", "unsupported", "malformed", "limit_exceeded"]
    format_version: str | None = None
    coverage: Literal["complete", "incomplete", "errored", "unknown"] = "unknown"
    applyable: bool | None = None
    changes: tuple[TerraformResourceChange, ...] = ()
    deferred_resource_changes: bool | None = None
    action_invocations_present: bool | None = None
    profile: str = PROFILE


class _Projection:
    """Scan JSON syntax and decode only allowlisted metadata tokens."""

    def __init__(self, source: str):
        self.source = source
        self.offset = 0

    def _token(self):
        start = _WHITESPACE.match(self.source, self.offset).end()
        match = _TOKEN.match(self.source, start)
        if match is None:
            raise _Malformed
        self.offset = match.end()
        return match

    def _take(self, char: str) -> bool:
        start = _WHITESPACE.match(self.source, self.offset).end()
        if self.source.startswith(char, start):
            self.offset = start + 1
            return True
        return False

    def _expect(self, char: str) -> None:
        if not self._take(char):
            raise _Malformed

    def read(self, schema, depth=0):
        if depth > MAX_JSON_DEPTH:
            raise _LimitExceeded
        token = self._token()
        first = self.source[token.start()]
        if first == "{":
            fields = schema if isinstance(schema, dict) else None
            result = self._object(fields, depth)
            if fields is not None:
                return result
            return True if schema is _OBJECT else _INVALID
        if first == "[":
            return self._array(schema, depth)
        if first in "}],:":
            raise _Malformed
        if schema is _SCALAR:
            if first == '"' and token.end() - token.start() <= MAX_ADDRESS_CHARACTERS * 12 + 2:
                return json.loads(token.group())
            if first in "tf":
                return first == "t"
        return _INVALID

    def _object(self, fields, depth):
        result = {}
        if self._take("}"):
            return result
        while True:
            key_token = self._token()
            if self.source[key_token.start()] != '"':
                raise _Malformed
            key = None
            if fields is not None and key_token.end() - key_token.start() <= 256:
                key = json.loads(key_token.group())
            self._expect(":")
            if fields is not None and key in fields:
                if key in result:
                    raise _Malformed
                result[key] = self.read(fields[key], depth + 1)
            else:
                self.read(None, depth + 1)
            if self._take("}"):
                return result
            self._expect(",")

    def _array(self, schema, depth):
        item_schema, limit = schema if isinstance(schema, tuple) else (None, None)
        items = []
        present = not self._take("]")
        if present:
            while True:
                if limit is not None:
                    if len(items) >= limit:
                        raise _LimitExceeded
                    items.append(self.read(item_schema, depth + 1))
                else:
                    self.read(None, depth + 1)
                if self._take("]"):
                    break
                self._expect(",")
        if limit is not None:
            return items
        return present if schema is _ARRAY_PRESENT else _INVALID

    def plan(self):
        result = self.read(_PLAN)
        if not isinstance(result, dict) or _WHITESPACE.match(self.source, self.offset).end() != len(self.source):
            raise _Malformed
        return result


def _address(value) -> ResourceAddress:
    if (not isinstance(value, str) or not 1 <= len(value) <= MAX_ADDRESS_CHARACTERS
            or not value.isprintable() or not _ADDRESS.fullmatch(value)):
        raise _Malformed
    return ResourceAddress(_STRING_INDEX.sub('["<redacted>"]', value), sha256(value.encode()).hexdigest())


def _change(row, index: int) -> TerraformResourceChange:
    if not isinstance(row, dict) or not isinstance(row.get("change"), dict):
        raise _Malformed
    address = _address(row.get("address"))
    previous = _address(row["previous_address"]) if "previous_address" in row else None
    deposed = row.get("deposed")
    if deposed is not None and (not isinstance(deposed, str) or not _DEPOSED.fullmatch(deposed)):
        raise _Malformed
    change = row["change"]
    actions = change.get("actions")
    importing = change.get("importing", False)
    mode = row.get("mode")
    if (importing is _INVALID or not isinstance(mode, str) or not isinstance(actions, list) or not actions
            or any(not isinstance(action, str) for action in actions)):
        raise _Malformed
    action_sequence = tuple(actions)
    kind = _ACTION_KINDS.get(action_sequence, "unsupported")
    return TerraformResourceChange(
        json_pointer=f"/resource_changes/{index}", address=address, previous_address=previous,
        deposed=deposed, mode=mode if mode in {"managed", "data"} else "unsupported",
        kind=kind, actions=action_sequence if kind != "unsupported" else None, importing=importing,
    )


def _status_flag(plan, key: str) -> bool | None:
    if key not in plan:
        return None
    value = plan[key]
    if type(value) is not bool:
        raise _Malformed
    return value


def parse_terraform_plan_evidence(original_bytes: bytes, *, source_id: str) -> TerraformPlanEvidence:
    """Project a supplied plan without retaining its bytes or decoding attribute values.

    Source IDs are caller-provided, non-secret labels. The SHA-256 binds exact
    accepted-size input bytes, including malformed and unsupported input.
    """
    if (not isinstance(source_id, str) or not 1 <= len(source_id) <= 200
            or not source_id.isprintable() or source_id != source_id.strip()):
        raise ValueError("invalid_source_id")
    if type(original_bytes) is not bytes:
        raise TypeError("original_must_be_bytes")
    byte_count = len(original_bytes)
    if byte_count > MAX_PLAN_BYTES:
        return TerraformPlanEvidence(source_id, None, byte_count, "limit_exceeded")

    digest = sha256(original_bytes).hexdigest()
    try:
        plan = _Projection(original_bytes.decode("utf-8")).plan()
        version = plan.get("format_version")
        if not isinstance(version, str) or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}', version):
            raise _Malformed
        if version not in SUPPORTED_FORMAT_VERSIONS:
            return TerraformPlanEvidence(source_id, digest, byte_count, "unsupported")
        if "values" in plan or not {"resource_changes", "configuration", "planned_values", "deferred_changes"} & plan.keys():
            return TerraformPlanEvidence(source_id, digest, byte_count, "unsupported", version)
        if any(plan[key] is _INVALID for key in plan):
            raise _Malformed
        complete = _status_flag(plan, "complete")
        errored = _status_flag(plan, "errored")
        applyable = _status_flag(plan, "applyable")
        deferred = plan.get("deferred_changes", False)
        deferred_actions = plan.get("deferred_action_invocations", False)
        action_invocations = plan.get("action_invocations", False) or deferred_actions
        coverage = "unknown"
        if errored:
            coverage = "errored"
        elif complete is False or deferred or deferred_actions:
            coverage = "incomplete"
        elif complete is True:
            coverage = "complete"

        changes = tuple(_change(row, index) for index, row in enumerate(plan.get("resource_changes", [])))
        if len({(row.address.sha256, row.deposed) for row in changes}) != len(changes):
            raise _Malformed
        return TerraformPlanEvidence(
            source_id, digest, byte_count, "supported", version, coverage, applyable,
            changes, deferred, action_invocations,
        )
    except _LimitExceeded:
        return TerraformPlanEvidence(source_id, digest, byte_count, "limit_exceeded")
    except (UnicodeDecodeError, _Malformed):
        return TerraformPlanEvidence(source_id, digest, byte_count, "malformed")
