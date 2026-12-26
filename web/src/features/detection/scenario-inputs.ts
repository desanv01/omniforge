import type { AdvisorySeed } from "./research-contracts";
import type { Definition, Review, Stage } from "./scenario-api";

export function blankStage(stages: Stage[]): Stage {
  let n = 1;
  while (stages.some((s) => s.id === "step-" + n)) n++;
  return {
    id: "step-" + n,
    question: "",
    alternative: "",
    source: null,
    data_type: null,
    required_fields: [],
    depends_on: [],
  };
}

export function newDefinition(seed?: AdvisorySeed): Definition {
  return {
    title: seed
      ? Array.from(seed.review.id + " · " + seed.title)
          .slice(0, 160)
          .join("")
      : "",
    question: seed ? "What evidence supports or contradicts the relevance of " + seed.review.id + "?" : "",
    basis: seed ? "advisory" : "case",
    basis_citation: seed ? { ...seed.citation } : null,
    ...(seed ? { advisory: { ...seed.review } } : {}),
    comparison_id: null,
    comparison_revision: null,
    equipment: null,
    sensors: null,
    stages: [blankStage([])],
  };
}
export function removeStage(stages: Stage[], id: string): Stage[] {
  return stages.filter((s) => s.id !== id).map((s) => ({ ...s, depends_on: s.depends_on.filter((d) => d !== id) }));
}
export function needsCitation(basis: Definition["basis"]) {
  return ["history", "advisory", "asset", "finding"].includes(basis);
}
export function canDefine(value: Definition) {
  return (
    !!value.title.trim() &&
    !!value.question.trim() &&
    needsCitation(value.basis) === !!value.basis_citation &&
    (!value.advisory || value.basis === "advisory") &&
    (!value.basis_citation || value.basis_citation.end <= (value.advisory ? 25 * 1024 * 1024 : 2097152)) &&
    (value.basis === "comparison") === !!value.comparison_id &&
    (value.basis === "comparison") === !!value.comparison_revision &&
    value.stages.length > 0 &&
    value.stages.length <= 4 &&
    value.stages.every((s, i) => {
      const earlier = value.stages.slice(0, i);
      return (
        !!s.question.trim() &&
        !!s.alternative.trim() &&
        !earlier.some((v) => v.id === s.id) &&
        new Set(s.depends_on).size === s.depends_on.length &&
        s.depends_on.every((d) => earlier.some((v) => v.id === d)) &&
        s.required_fields.length <= 16 &&
        s.required_fields.every((field) => !!field.trim() && field.trim().length <= 128) &&
        new Set(s.required_fields.map((f) => f.trim())).size === s.required_fields.length
      );
    })
  );
}
export function unresolved(outcome: Review["conclusion"]) {
  return outcome === "failed" || outcome === "insufficient";
}
export function judgmentsRestricted(review: Review) {
  return unresolved(review.conclusion) || review.evidence.some((e) => e.profile === "synthetic_auth_v1");
}
export function admissible(review: Review, blocked: boolean) {
  if (
    !review.reason.trim() ||
    review.gaps.length > 8 ||
    review.gaps.some((g) => !g.trim() || g.trim().length > 500) ||
    review.evidence.length > 8
  )
    return false;
  if (
    judgmentsRestricted(review) &&
    (!["untested", "inconclusive"].includes(review.detection) ||
      !["untested", "inconclusive"].includes(review.prevention))
  )
    return false;
  if (new Set(review.evidence.map((e) => [e.association_id, e.start, e.end].join("/"))).size !== review.evidence.length)
    return false;
  return unresolved(review.conclusion)
    ? review.gaps.length > 0
    : !blocked && review.evidence.some((e) => e.role === "supporting");
}
