"""Materialize a reviewed source preview as detached bytes and an export manifest."""
from dataclasses import dataclass, field
from hashlib import sha256

from packages.contracts.source import remediation_preview as preview
from packages.contracts.source import snapshot as source


MAX_MANIFEST_BYTES = source.MAX_METADATA_BYTES + preview.MAX_PREVIEW_METADATA_BYTES
MESSAGES = {
    "stale_revision": "Supply the exact expected revision of the original source snapshot.",
    "stale_preview": "Supply the exact expected candidate snapshot digest from the reviewed preview.",
    "manifest_limit": "The detached candidate manifest exceeds the fixed metadata limit.",
}


class RemediationCandidateError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class DetachedRemediationCandidate:
    snapshot: source.SourceSnapshot = field(repr=False)
    manifest_json: bytes = field(repr=False)
    manifest_sha256: str


def _digest_pin(value):
    return type(value) is str and len(value) == 64 and source.HASH_PATTERN.fullmatch(value) is not None


def materialize_candidate(snapshot, *, expected_snapshot_sha256, expected_revision,
                          expected_candidate_snapshot_sha256, edits):
    """Rebuild exact reviewed bytes and return the candidate snapshot and manifest.

    The caller supplies pins for the original and reviewed candidate. The preview
    checks member paths, original bytes, edit ranges and projected size. Its
    rebuilt snapshot supplies immutable bytes, including unchanged members.
    """
    if not _digest_pin(expected_snapshot_sha256):
        raise preview.RemediationPreviewError("stale_snapshot")
    if type(expected_revision) is not str or not 1 <= len(expected_revision) <= 100:
        raise RemediationCandidateError("stale_revision")
    if not _digest_pin(expected_candidate_snapshot_sha256):
        raise RemediationCandidateError("stale_preview")

    result = preview.preview_remediation(snapshot, expected_snapshot_sha256=expected_snapshot_sha256, edits=edits)
    if result.original.provenance.source_revision != expected_revision:
        raise RemediationCandidateError("stale_revision")
    if result.candidate.snapshot_sha256 != expected_candidate_snapshot_sha256:
        raise RemediationCandidateError("stale_preview")

    review = result.metadata()
    manifest = source._canonical({
        "schema_version": 1,
        "kind": "source_remediation_candidate",
        "original": dict(review["before"], source_revision=expected_revision),
        "candidate": result.candidate.metadata(),
        "changed_members": review["changed_members"],
        "candidate_provenance": review["candidate_provenance"],
        "application": review["application"],
        "execution": review["execution"],
        "remediation_effectiveness": review["remediation_effectiveness"],
        "tree_completeness": review["tree_completeness"],
    })
    if len(manifest) > MAX_MANIFEST_BYTES:
        raise RemediationCandidateError("manifest_limit")
    return DetachedRemediationCandidate(result.candidate, manifest, sha256(manifest).hexdigest())
