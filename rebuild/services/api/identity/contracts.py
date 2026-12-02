"""Pure snapshot comparison, never authentication or persisted owner enrollment.

An application-owned observation port is a trust boundary to implement later.
All decisions here retain unverified provenance, including matching snapshots.
"""

from dataclasses import dataclass, field
import re
from typing import Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID


_REASONS = {
    "policy_disabled": "disabled",
    "unpaired": "rejected",
    "revoked": "rejected",
    "foreign_owner": "rejected",
    "issuer_mismatch": "rejected",
    "subject_mismatch": "rejected",
    "stale_revision": "rejected",
    "stale_epoch": "rejected",
    "observation_unavailable": "rejected",
    "invalid_observation": "rejected",
    "invalid_snapshot": "rejected",
    "snapshot_match_requires_verification": "candidate",
}


class IdentityContractError(ValueError):
    def __init__(self):
        super().__init__("Supply bounded explicit owner identity snapshots.")


def _owner(value):
    if type(value) is not UUID or type(value.int) is not int or not 0 < value.int < (1 << 128):
        raise IdentityContractError()
    return value.int


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise IdentityContractError()
    return value


def _issuer(value):
    if (type(value) is not str or not 1 <= len(value) <= 512 or not value.isascii()
            or any(ord(char) <= 32 or ord(char) >= 127 for char in value)
            or any(char in value for char in "\\?#%")):
        raise IdentityContractError()
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise IdentityContractError() from None
    if (parts.scheme != "https" or not host or not re.fullmatch(r"[a-z0-9.-]+", host)
            or host.startswith((".", "-")) or host.endswith((".", "-")) or ".." in host
            or port is not None and not 1 <= port <= 65535
            or parts.netloc != host + (":" + str(port) if port is not None else "")
            or any(segment in (".", "..") for segment in parts.path.split("/"))):
        raise IdentityContractError()
    return value  # Exact identifier: never normalize paths, trailing slash or case.


def _subject(value):
    if (type(value) is not str or not 1 <= len(value) <= 255 or not value.isascii()
            or any(not 33 <= ord(char) <= 126 for char in value)):
        raise IdentityContractError()
    return value  # Opaque and case-sensitive; no email/UUID/group interpretation.


class _Redacted:
    __slots__ = ()

    def __repr__(self):
        return type(self).__name__ + "(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True, slots=True, repr=False)
class OwnerIdentityPolicy(_Redacted):
    owner_principal_id: UUID = field(repr=False)
    issuer: str = field(repr=False)
    expected_revision: int = 1
    expected_epoch: int = 0
    enabled: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class OwnerBindingSnapshot(_Redacted):
    owner_principal_id: UUID = field(repr=False)
    issuer: str = field(repr=False)
    subject: str = field(repr=False)
    revision: int = 1
    epoch: int = 0
    state: Literal["active", "revoked"] = "active"


@dataclass(frozen=True, slots=True, repr=False)
class AdapterObservation(_Redacted):
    """Claimed adapter observation, NOT evidence of verification at this layer."""

    owner_principal_id: UUID = field(repr=False)
    issuer: str = field(repr=False)
    subject: str = field(repr=False)
    binding_revision: int = 1
    binding_epoch: int = 0


class OwnerObservationPort(Protocol):
    def observe_owner_identity(self) -> AdapterObservation | None:
        """Future trusted adapter must verify tokens and load current owner state.

        Pure comparison cannot validate that promise; never bind this port from
        an HTTP header/body, model output or a caller's verified Boolean.
        """
        ...


@dataclass(frozen=True, slots=True, repr=False)
class BindingDecision(_Redacted):
    reason_code: str

    def metadata(self):
        code = self.reason_code
        if type(code) is not str or code not in _REASONS:
            code = "invalid_snapshot"
        return {"schema_version": 1, "status": _REASONS[code], "reason_code": code,
                "authenticated": False, "provenance": "unverified",
                "requires_trusted_adapter": True}


def _policy_key(policy):
    if type(policy) is not OwnerIdentityPolicy or type(policy.enabled) is not bool:
        raise IdentityContractError()
    return (_owner(policy.owner_principal_id), _issuer(policy.issuer),
            _integer(policy.expected_revision, 1, 2147483647),
            _integer(policy.expected_epoch, 0, 9223372036854775807), policy.enabled)


def _binding_key(binding):
    if type(binding) is not OwnerBindingSnapshot or type(binding.state) is not str or binding.state not in ("active", "revoked"):
        raise IdentityContractError()
    return (_owner(binding.owner_principal_id), _issuer(binding.issuer), _subject(binding.subject),
            _integer(binding.revision, 1, 2147483647),
            _integer(binding.epoch, 0, 9223372036854775807), binding.state)


def _observation_key(observation):
    if type(observation) is not AdapterObservation:
        raise IdentityContractError()
    return (_owner(observation.owner_principal_id), _issuer(observation.issuer),
            _subject(observation.subject), _integer(observation.binding_revision, 1, 2147483647),
            _integer(observation.binding_epoch, 0, 9223372036854775807))


def assess_owner_binding(policy: OwnerIdentityPolicy, binding: OwnerBindingSnapshot | None,
                         *, observation_port: OwnerObservationPort) -> BindingDecision:
    """Compare one explicit owner mapping; never return a principal or grant.

    The application must load fresh current persisted policy/binding snapshots.
    No snapshot or matching port response here proves principal existence, token
    verification, authentication, pairing, persistence or authorization.
    """
    try:
        pinned_policy = _policy_key(policy)
        if not pinned_policy[-1]:
            return BindingDecision("policy_disabled")
        if binding is None:
            return BindingDecision("unpaired")
        pinned_binding = _binding_key(binding)
        if pinned_binding[-1] == "revoked":
            return BindingDecision("revoked")
        for actual, expected, reason in (
            (pinned_binding[0], pinned_policy[0], "foreign_owner"),
            (pinned_binding[1], pinned_policy[1], "issuer_mismatch"),
            (pinned_binding[3], pinned_policy[2], "stale_revision"),
            (pinned_binding[4], pinned_policy[3], "stale_epoch"),
        ):
            if actual != expected:
                return BindingDecision(reason)
    except Exception:
        return BindingDecision("invalid_snapshot")
    try:
        observed = observation_port.observe_owner_identity()
    except (Exception, KeyboardInterrupt):
        return BindingDecision("observation_unavailable")
    try:
        if _policy_key(policy) != pinned_policy or _binding_key(binding) != pinned_binding:
            return BindingDecision("invalid_snapshot")
        if observed is None:
            return BindingDecision("observation_unavailable")
        observed_key = _observation_key(observed)
        for actual, expected, reason in zip(observed_key, pinned_binding[:5],
                ("foreign_owner", "issuer_mismatch", "subject_mismatch", "stale_revision", "stale_epoch")):
            if actual != expected:
                return BindingDecision(reason)
        return BindingDecision("snapshot_match_requires_verification")
    except Exception:
        return BindingDecision("invalid_observation")
