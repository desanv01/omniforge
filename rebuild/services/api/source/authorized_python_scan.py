"""Read-only observation of one authorized, committed Python source member."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from uuid import UUID

from packages.contracts.source import python_wildcard_import_scan as scanner, snapshot as source
from services.api.errors import Problem
from services.api.evidence_access import bind_read_range
from services.api.source.authorized_preview import SourcePreviewSelection, _digest, _observe, _uuid
from services.api.source.preview_composition import compose_preview_bindings
from services.api.streams import PrincipalContext


@dataclass(frozen=True, slots=True)
class FindingReference:
    observation_sha256: str
    finding_sha256: str
    status: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class PythonScanReceipt:
    case_id: str
    case_revision: int
    association_id: str
    association_revision: int
    snapshot_sha256: str
    member_sha256: str
    member_bytes: int
    ruleset_version: str
    ruleset_sha256: str
    parser_version: str
    coverage_sha256: str
    outcome: str
    reason: str
    scanned_range: tuple[int, int] | None
    findings: tuple[FindingReference, ...]
    schema_version: int = 1
    kind: str = "authorized_python_source_observation"

    def canonical_json(self):
        return source._canonical(asdict(self))

    @property
    def receipt_sha256(self):
        return sha256(self.canonical_json()).hexdigest()


def _refuse(status, category):
    raise Problem(status, "python_source_observation_unavailable", category,
                  "Python source observation is unavailable") from None


def _admitted_context(principal, case_id, association_id):
    if type(principal) is not PrincipalContext:
        return False
    try:
        return (_uuid(principal.principal_id) and _digest(principal.token_digest)
                and _uuid(case_id) and _uuid(association_id))
    except AttributeError:
        return False


def _observe_member(bindings, principal, case_id, association_id):
    if not _admitted_context(principal, case_id, association_id):
        _refuse(404, "not_found")
    engine = bindings.engine
    failure = (503, "storage")
    try:
        selection = bindings.resolve_selection(principal, case_id, association_id)
        if (type(selection) is not SourcePreviewSelection or selection.case_id != case_id
                or selection.association_id != association_id):
            _refuse(404, "not_found")
        association = _observe(engine, principal, selection)
        snapshot = selection.snapshot
        original = snapshot.content_for(selection.member_path)
        reader = bind_read_range(engine, bindings.evidence_root, principal.principal_id, case_id)
        stored = reader(association_id, selection.member_sha256, 0, association.bytes)
        if _observe(engine, principal, selection) != association:
            _refuse(409, "conflict")
        if (type(stored) is not bytes or len(stored) != association.bytes
                or sha256(stored).hexdigest() != selection.member_sha256 or stored != original):
            _refuse(503, "storage")
        request = source.SourceTreeRequest(snapshot.provenance.to_model(), tuple(
            source.SourceFileInput(member.path, snapshot.content_for(member.path), member.sha256,
                                   member.bytes, kind=member.kind, executable=member.executable)
            for member in snapshot.files
        ), captured_at_original=snapshot.capture.captured_at_original, enumeration=snapshot.enumeration)
        result = scanner.scan_python_wildcard_imports(
            request, expected_snapshot_sha256=selection.snapshot_sha256, path=selection.member_path,
            member_sha256=selection.member_sha256, member_bytes=association.bytes,
            ruleset_version=scanner.RULESET_VERSION, expected_ruleset_sha256=scanner.RULESET_SHA256,
            case_id=str(case_id), scope_id=str(association_id),
        )
        receipt = PythonScanReceipt(str(case_id), selection.case_revision, str(association_id),
            association.revision, selection.snapshot_sha256, selection.member_sha256, association.bytes,
            result.ruleset_version, result.ruleset_sha256, result.parser_version, result.ledger.coverage_sha256,
            result.outcome, result.reason, result.scanned_range, tuple(
                FindingReference(item.identity, item.finding.identity, item.status,
                                 item.evidence[0].start, item.evidence[0].end)
                for item in result.observations
            ))
        if _observe(engine, principal, selection) != association:
            _refuse(409, "conflict")
        return receipt
    except Problem as error:
        metadata = vars(error) if type(error) is Problem else None
        status = None
        if type(metadata) is dict and len(metadata) <= 5 and all(type(key) is str for key in metadata):
            status = metadata.get("status")
        if type(status) is int and status in (401, 403, 404):
            failure = (404, "not_found")
        elif type(status) is int and status == 409:
            failure = (409, "conflict")
    except Exception:
        pass
    _refuse(*failure)


def compose_python_observer(*, enabled=False, engine=None, evidence_root=None, catalog_root=None):
    """Return an opt-in operation taking only an authenticated context and UUIDs."""
    bindings = compose_preview_bindings(enabled=enabled, engine=engine, evidence_root=evidence_root,
                                        catalog_root=catalog_root)
    if bindings is None:
        return None

    def observe(principal: PrincipalContext, case_id: UUID, association_id: UUID) -> PythonScanReceipt:
        return _observe_member(bindings, principal, case_id, association_id)

    return observe
