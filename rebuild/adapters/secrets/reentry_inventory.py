"""Pure inventory of supplied nonsecret identities; never inspect a secret store."""

from dataclasses import dataclass, field
import hashlib
from typing import Literal
from uuid import UUID

from adapters.secrets.store import CredentialRef
from services.api.profiles.contracts import ENDPOINT


MAX_PROFILES = 1024
_MESSAGES = {
    "invalid_metadata": "Supply only bounded nonsecret profile metadata.",
    "invalid_version": "Credential inventory requires schema version 1.",
    "profile_limit": "Supply at most 1024 profiles per inventory.",
    "duplicate_profile": "A profile identity appears more than once.",
    "profile_conflict": "A profile has conflicting expected identity metadata.",
    "reference_conflict": "An expected credential reference is shared across profiles.",
}


class ReentryInventoryError(ValueError):
    def __init__(self, code):
        self.code = code if type(code) is str and code in _MESSAGES else "invalid_metadata"
        super().__init__(_MESSAGES[self.code])


@dataclass(frozen=True, slots=True)
class ProfileMetadata:
    case_id: UUID
    profile_id: UUID
    expected_revision: int
    endpoint: Literal["https://api.deepseek.com/chat/completions", "unsupported"] = ENDPOINT
    expected_credential_ref: CredentialRef | None = field(default=None, repr=False)


def _uuid(value):
    if type(value) is not UUID or not 0 < value.int < (1 << 128):
        raise ReentryInventoryError("invalid_metadata")
    return UUID(int=value.int)


def _profile(value):
    if type(value) is not ProfileMetadata:
        raise ReentryInventoryError("invalid_metadata")
    case_id, profile_id = _uuid(value.case_id), _uuid(value.profile_id)
    if type(value.expected_revision) is not int or not 1 <= value.expected_revision <= 2147483646:
        raise ReentryInventoryError("invalid_metadata")
    if type(value.endpoint) is not str or value.endpoint not in (ENDPOINT, "unsupported"):
        raise ReentryInventoryError("invalid_metadata")
    ref = value.expected_credential_ref
    if ref is not None:
        if type(ref) is not CredentialRef or type(ref.value) is not str or len(ref.value) > 100:
            raise ReentryInventoryError("invalid_metadata")
        ref = CredentialRef(ref.value)  # Validate and detach caller-owned reference.
    return ProfileMetadata(case_id, profile_id, value.expected_revision, value.endpoint, ref)


def _profiles(values):
    if type(values) is not tuple:
        raise ReentryInventoryError("invalid_metadata")
    if len(values) > MAX_PROFILES:
        raise ReentryInventoryError("profile_limit")
    result, by_profile, by_ref = [], {}, {}
    for item in values:
        profile = _profile(item)
        old = by_profile.get(profile.profile_id)
        if old is not None:
            raise ReentryInventoryError("duplicate_profile" if old == profile else "profile_conflict")
        by_profile[profile.profile_id] = profile
        ref = profile.expected_credential_ref
        if ref is not None:
            if ref.value in by_ref:
                raise ReentryInventoryError("reference_conflict")
            by_ref[ref.value] = profile.profile_id
        result.append(profile)
    return tuple(sorted(result, key=lambda item: (item.case_id.int, item.profile_id.int)))


@dataclass(frozen=True, slots=True)
class ReentryInventory:
    profiles: tuple[ProfileMetadata, ...] = field(repr=False)
    schema_version: int = 1

    def metadata(self):
        """Fresh allowlisted export; no raw references, values, labels or paths."""
        try:
            if type(self.schema_version) is not int or self.schema_version != 1:
                raise ReentryInventoryError("invalid_version")
            profiles = _profiles(self.profiles)
            entries = []
            for profile in profiles:
                ref = profile.expected_credential_ref
                if profile.endpoint == "unsupported":
                    status, reason = "unsupported", "provider_unsupported"
                elif ref is not None and ":test:" in ref.value:
                    status, reason = "unsupported", "test_reference_unsupported"
                else:
                    status, reason = "reentry_required", "fresh_enrollment_required"
                entries.append({
                    "case_id": str(profile.case_id), "profile_id": str(profile.profile_id),
                    "expected_revision": profile.expected_revision,
                    "expected_reference_sha256": None if ref is None else hashlib.sha256(ref.value.encode("ascii")).hexdigest(),
                    "status": status, "reason_code": reason,
                })
            return {"schema_version": 1, "complete": False,
                    "provenance": "supplied nonsecret metadata only; no credential-store verification",
                    "entries": entries}
        except ReentryInventoryError:
            raise
        except Exception:
            raise ReentryInventoryError("invalid_metadata") from None


def build_inventory(profiles: tuple[ProfileMetadata, ...], *, schema_version: int = 1) -> ReentryInventory:
    """Validate bounded metadata and preserve expectations without migrating keys.

    Does not generate refs, authorize profiles or claim a key exists. Fresh real
    enrollment must use the reviewed binding flow and a NEW internally owned ref.
    """
    try:
        if type(schema_version) is not int or schema_version != 1:
            raise ReentryInventoryError("invalid_version")
        return ReentryInventory(_profiles(profiles))
    except ReentryInventoryError:
        raise
    except Exception:
        raise ReentryInventoryError("invalid_metadata") from None
