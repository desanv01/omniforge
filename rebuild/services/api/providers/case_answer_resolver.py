"""Explicit per-case investigator admission; no mounts or runtime discovery."""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
from pathlib import Path
import re
from uuid import UUID

from sqlalchemy import text

from adapters.models.contracts import Budget, ReadOnlyContext
from packages.contracts.investigation.exact_search import MAX_ITEM_BYTES, MAX_TOTAL_BYTES
from services.api.contracts import Case
from services.api.errors import Problem
from services.api.evidence_access import bind_read_range
from services.api.investigator_search import SELECTION_SQL
from services.api.profiles.authority import BoundProfile, Purpose, load_profile_conn
from services.api.providers.case_answer_route import AnswerRequest, CaseAnswerAdmission
from services.api.providers.evidence_search import SelectedEvidence
from services.api.streams import PrincipalContext

CASE_SQL = "SELECT * FROM cases WHERE id=:id"


@dataclass(frozen=True)
class InvestigatorProfilePin:
    """Trusted server-side policy for exactly one case; never HTTP input."""
    case_id: UUID
    profile_id: UUID
    expected_revision: int
    budget: Budget


@dataclass(frozen=True, slots=True)
class InvestigatorApplicationSources:
    """Backend owner identities only; not a public response or credential DTO."""
    engine: object = field(repr=False)
    evidence_root: Path = field(repr=False)


@dataclass(repr=False)
class _RequestState:
    bearer: str | None = field(repr=False)
    active: bool = True


def _deny():
    raise Problem(404, "not_found", "not_found", "Resource not found") from None


def _unavailable():
    raise Problem(503, "investigator_unavailable", "storage", "Investigator is unavailable", True) from None


def _uuid(value):
    if type(value) is not UUID or type(value.int) is not int or value.int == 0:
        raise ValueError()
    return UUID(int=value.int)


class InvestigatorResolver:
    """Use resolve_authorized only inside the authenticated request lifetime.

    Raw bearer is explicit, not recovered from a digest or globally cached. An
    adapter must pass it per request. No ordinary resolve(principal,case,body)
    fallback exists. This object never retains a request bearer after exit.
    """
    def __init__(self, *, enabled=False, engine=None, evidence_root=None, profile_pin=None, store=None, transport=None):
        if type(enabled) is not bool:
            raise ValueError("Explicit investigator enablement required")
        self._enabled = enabled
        if not enabled:
            return
        try:
            if type(profile_pin) is not InvestigatorProfilePin:
                raise ValueError()
            fields = vars(profile_pin).copy()
            revision = fields["expected_revision"]
            if type(revision) is not int or not 1 <= revision <= 2147483647 or type(fields["budget"]) is not Budget:
                raise ValueError()
            self._pin = InvestigatorProfilePin(_uuid(fields["case_id"]), _uuid(fields["profile_id"]), revision,
                Budget.model_validate(fields["budget"].model_dump()))
            if (not isinstance(evidence_root, Path) or not evidence_root.is_absolute()
                    or not callable(engine.begin) or not callable(engine.connect)
                    or not callable(store.get) or not callable(transport.complete)):
                raise ValueError()
            self._root = Path(str(evidence_root))
            self._engine, self._store, self._transport = engine, store, transport
        except Exception:
            raise ValueError("Explicit trusted investigator dependencies required") from None

    def application_sources(self):
        """No I/O; enabled sources are borrowed by an explicitly mounted app."""
        if self._enabled is False:
            return None
        invalid = False
        try:
            if (self._enabled is not True or not isinstance(self._root, Path) or not self._root.is_absolute()
                    or not callable(self._engine.begin) or not callable(self._engine.connect)):
                raise ValueError()
            sources = InvestigatorApplicationSources(self._engine, Path(str(self._root)))
        except Exception:
            invalid = True
        if invalid:
            raise ValueError("Explicit trusted investigator application sources required")
        return sources

    def _observe(self, principal, case_id, identifiers, bearer):
        # Every observation releases its transaction/locks/checkout before return.
        with self._engine.begin() as conn:
            if (conn.closed is not False or conn.invalidated is not False
                    or conn.get_isolation_level() != "READ COMMITTED"
                    or conn.closed is not False or conn.invalidated is not False):
                _deny()
            bound = load_profile_conn(conn, principal.principal_id, case_id, self._pin.profile_id,
                self._pin.expected_revision, Purpose.EXECUTE_INVESTIGATOR,
                bearer_token=bearer, requested_budget=self._pin.budget)
            if type(bound) is not BoundProfile or bound.purpose is not Purpose.EXECUTE_INVESTIGATOR:
                _deny()
            if conn.closed is not False or conn.invalidated is not False:
                _deny()
            result = conn.execute(text(CASE_SQL), {"id": case_id})
            try:
                row = result.mappings().one_or_none()
                persisted = None if row is None else Case.model_validate(dict(row), strict=True)
            finally:
                result.close()
            if persisted is None or persisted.id != case_id:
                _deny()
            if conn.closed is not False or conn.invalidated is not False:
                _deny()
            result = conn.execute(text(SELECTION_SQL), {"principal": principal.principal_id,
                "token": principal.token_digest, "case": case_id, "selected": list(identifiers),
                "take": max(1, len(identifiers))})
            try:
                rows = tuple(dict(row) for row in result.mappings().fetchmany(max(1, len(identifiers)) + 1))
            finally:
                result.close()
            columns = {"case_id", "association_id", "revision", "publication_status", "sha256", "bytes"}
            if not rows or any(set(row) != columns or type(row["case_id"]) is not UUID or row["case_id"] != case_id for row in rows):
                _deny()
            selected = []
            if not identifiers:
                if len(rows) != 1 or any(rows[0][key] is not None for key in columns - {"case_id"}):
                    _deny()
            else:
                if len(rows) != len(identifiers):
                    _deny()
                for row in rows:
                    revision, sha, size = row["revision"], row["sha256"], row["bytes"]
                    if (type(row["publication_status"]) is not str or row["publication_status"] != "committed"
                            or type(revision) is not int or not 1 <= revision <= 2**63 - 1
                            or type(sha) is not str or re.fullmatch("[0-9a-f]{64}", sha) is None
                            or type(size) is not int or not 1 <= size <= MAX_ITEM_BYTES):
                        _deny()
                    selected.append(SelectedEvidence(_uuid(row["association_id"]), revision, sha, size))
                if (tuple(item.association_id for item in selected) != identifiers
                        or sum(item.declared_bytes for item in selected) > MAX_TOTAL_BYTES):
                    _deny()
            if conn.closed is not False or conn.invalidated is not False:
                _deny()
        return persisted, tuple(selected), bound

    @contextmanager
    def resolve_authorized(self, principal, case_id, body, *, raw_bearer):
        """Yield admission with no outstanding transaction or checkout.

        Listing is explicitly unavailable until its checkout scope is separately
        adapted. With no current production range provenance, locations is empty.
        The existing scoped verified reader is bound, never called or promoted by
        candidate discovery. Escaped callbacks deny after this context exits.
        """
        state = _RequestState(None)
        try:
            if not self._enabled:
                _unavailable()
            # Token/digest consistency precedes all request policy/DB checks.
            if (type(principal) is not PrincipalContext or type(raw_bearer) is not str
                    or not 1 <= len(raw_bearer) <= 256):
                _deny()
            values = vars(principal).copy()
            digest = values["token_digest"]
            if (type(digest) is not str or re.fullmatch("[0-9a-f]{64}", digest) is None
                    or not hmac.compare_digest(hashlib.sha256(raw_bearer.encode("utf-8")).hexdigest(), digest)):
                _deny()
            current = PrincipalContext(_uuid(values["principal_id"]), digest)
            fixed_case = _uuid(case_id)
            if fixed_case != self._pin.case_id or type(body) is not AnswerRequest:
                _deny()
            request = AnswerRequest.model_validate(body.model_dump())
            if request.include_artifacts:
                raise Problem(503, "investigator_listing_unavailable", "unsupported", "Investigator listing is unavailable")
            identifiers = tuple(sorted(_uuid(value) for value in request.association_ids))
            state.bearer = raw_bearer
            original = self._observe(current, fixed_case, identifiers, state.bearer)
            persisted, selection, profile = original
            if persisted.revision != request.expected_case_revision:
                raise Problem(409, "stale_revision", "conflict", "Case revision is stale")
            def authorize():
                if not state.active or state.bearer is None:
                    return False
                try:
                    return self._observe(current, fixed_case, identifiers, state.bearer) == original
                except Exception:
                    return False
            def authorize_profile(candidate):
                return candidate == profile.profile and authorize() is True
            scoped_reader = bind_read_range(self._engine, self._root, current.principal_id, fixed_case)
            def read_range(*args):
                if not authorize():
                    _deny()
                result = scoped_reader(*args)
                if not authorize():
                    _deny()
                return result
            context = ReadOnlyContext(fixed_case, persisted.policy_profile_ref, persisted.objective, (),
                read_range, authorize_profile, lambda: not state.active)
            # Case is an existing mutable DTO. Never expose the object used as
            # the fresh-observation comparison pin to the admission consumer.
            case_view = Case.model_validate(persisted.model_dump(), strict=True)
            yield CaseAnswerAdmission(current, case_view, selection, context, profile.profile, profile.budget,
                self._store, self._transport, authorize, search_engine=self._engine, evidence_root=self._root)
        except Problem:
            raise
        except Exception:
            _unavailable()
        finally:
            state.active = False
            state.bearer = None
            raw_bearer = None
