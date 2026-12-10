"""Opt-in ranking by earliest already observed exact literal byte position."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re

from infra.investigation import retrieval_tuning as tuning


def _identity(domain, values):
    encoded = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return sha256(domain + b"\x00" + encoded).hexdigest()


VARIANT_SHA256 = _identity(b"omniforge-lexical-position-policy-v1", [
    "first_literal_start_byte_ascending", "stable_shipped_hit_count_order",
    "complete_only", "retain_all_supplied_matches",
])


class LexicalRankingError(ValueError):
    """Fixed refusal for invalid or unpinned ranking inputs."""

    def __init__(self):
        super().__init__("Supply a pinned reference ranking and the exact lexical ranking variant.")


@dataclass(frozen=True, slots=True)
class LexicalRanking:
    reference: tuning.AppliedRanking
    ranked_associations: tuple[str, ...]
    candidate_sha256: str
    status: str
    additional_match_visits: int
    sort_keys: int
    source_coverage: str = "supplied_snapshot_only"

    @property
    def identity(self):
        return _identity(b"omniforge-lexical-position-result-v1", [
            self.reference.identity, self.candidate_sha256, self.status, self.ranked_associations,
            self.additional_match_visits, self.sort_keys, self.source_coverage,
        ])


def _apply(query, reference_pin, variant_pin):
    if (type(reference_pin) is not str or re.fullmatch(r"[0-9a-f]{64}", reference_pin) is None
            or type(variant_pin) is not str or variant_pin != VARIANT_SHA256):
        raise LexicalRankingError()
    reference = tuning.apply_ranking(query, tuning.HIT_COUNT, expected_variant_sha256=tuning.HIT_COUNT.identity)
    if reference.identity != reference_pin:
        raise LexicalRankingError()
    order = reference.ranked_associations
    if reference.query.status != "complete":
        return LexicalRanking(reference, order, VARIANT_SHA256, reference.query.status, 0, 0)
    if len(order) < 2:
        return LexicalRanking(reference, order, VARIANT_SHA256, "complete", 0, 0)

    # Shipped admission sorts ranges by association, then source byte position.
    first_hit = {}
    for match in reference.query.matches:
        first_hit.setdefault(match.association_id, match.start)
    ranked = tuple(sorted(order, key=first_hit.__getitem__))
    return LexicalRanking(reference, ranked, VARIANT_SHA256, "complete",
                          len(reference.query.matches), len(order))


def apply_lexical_position(query, *, expected_reference_sha256, expected_variant_sha256):
    """Apply the fixed policy to one bounded detached query or exact page receipt.

    Callers pin the reference from their independently admitted receipt context.
    Rankings inherit the shipped receipt checks. Quality labels and acceptance
    policy are absent from the ranker's inputs and outputs.
    """
    try:
        return _apply(query, expected_reference_sha256, expected_variant_sha256)
    except (LexicalRankingError, tuning.RetrievalTuningError, AttributeError, TypeError):
        pass
    raise LexicalRankingError()
