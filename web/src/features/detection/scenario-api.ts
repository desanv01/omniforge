import { z } from "zod";

import { type Client, caseIdentifier as id } from "@/features/cases/client";

import { advisoryBasis, catalogCitation, citation, count, hash, rev, timestamp } from "./research-contracts";

const text = z.string();
const stageID = text.regex(/^[a-z][a-z0-9_-]{0,31}$/);
const basis = z.enum(["manual", "case", "finding", "history", "asset", "advisory", "comparison"]);
const role = z.enum(["supporting", "contradictory"]);
const evidence = citation.safeExtend({
  role,
  occurred_at: text.nullable(),
  note: text.nullable(),
  profile: z.enum(["original", "synthetic_auth_v1"]),
});
const stage = z.object({
  id: stageID,
  question: text,
  alternative: text,
  depends_on: z.array(stageID).max(3),
  source: text.nullable(),
  data_type: text.nullable(),
  required_fields: z.array(text).max(16),
});
const definition = z.object({
  title: text,
  question: text,
  basis,
  basis_citation: catalogCitation.nullable(),
  advisory: advisoryBasis.optional(),
  comparison_id: id.nullable(),
  comparison_revision: rev.nullable(),
  equipment: text.nullable(),
  sensors: text.nullable(),
  stages: z.array(stage).min(1).max(4),
});
const metadata = { revision: rev, created_at: timestamp, author: z.literal("Owner"), historical: z.boolean() };
function validBasis(d: Definition) {
  return d.advisory
    ? d.basis === "advisory" && !!d.basis_citation
    : !d.basis_citation || d.basis_citation.end <= 2097152;
}
const history = z
  .object({
    ...metadata,
    definition,
    reason: text.nullable(),
    basis_sha256: hash.nullable(),
    comparison_digest: hash.nullable(),
  })
  .refine(
    (h) =>
      validBasis(h.definition) && (!h.definition.advisory || h.definition.advisory.passage_sha256 === h.basis_sha256),
  );
const conclusion = z.enum(["observed", "inferred", "insufficient", "failed"]);
const review = z.object({
  expected_revision: rev,
  stage_id: stageID,
  conclusion,
  reason: text,
  evidence: z.array(evidence).max(8),
  gaps: z.array(text).max(8),
  follow_up: text.nullable(),
  detection: z.enum(["detected", "not_detected", "untested", "inconclusive"]),
  prevention: z.enum(["prevented", "not_prevented", "untested", "inconclusive"]),
});
const correlation = z.object({
  evidence_index: count,
  digest: hash,
  rule: z.literal("five-failed-logins-inclusive-60s-v1"),
  outcome: z.enum(["matched", "matched_with_unresolved", "not_observed_in_supplied_batch", "unresolved"]),
  witnesses: count,
  failures: count,
  source_completeness: z.literal("unverified"),
  actual_alert: z.literal("not_established"),
  negative_verdict: z.literal("not_established"),
});
const savedReview = review
  .extend({ ...metadata, definition_revision: rev, evidence_sha256: z.array(hash), correlations: z.array(correlation) })
  .refine((r) => r.evidence.length === r.evidence_sha256.length);
const status = stage.extend({
  state: z.enum([...conclusion.options, "pending", "blocked"]),
  blocked_by: z.array(stageID),
  review_revision: rev.nullable(),
});
const timeline = z.object({
  stage_id: stageID,
  review_revision: rev,
  evidence_index: count,
  association_id: id,
  role,
  occurred_at_utc: timestamp.nullable(),
  time_conflict: z.boolean(),
  historical: z.boolean(),
});
const counts = z.object({
  association_id: id,
  supporting: count,
  contradictory: count,
  historical: count,
  missing_time: count,
});
const scenario = definition
  .extend({
    id,
    case_id: id,
    revision: rev,
    definition_revision: rev,
    digest: hash,
    created_at: timestamp,
    stale: z.boolean(),
    stages: z.array(status).min(1).max(4),
    reviews: z.array(savedReview),
    history: z.array(history).min(1),
    failure_count: count,
    timeline: z.array(timeline),
    source_counts: z.array(counts),
  })
  .refine(
    (s) =>
      validBasis(s) &&
      JSON.stringify(s.advisory) === JSON.stringify(s.history.at(-1)?.definition.advisory) &&
      JSON.stringify(s.basis_citation) === JSON.stringify(s.history.at(-1)?.definition.basis_citation) &&
      s.history.at(-1)?.revision === s.definition_revision &&
      s.timeline.every((t) => {
        const r = s.reviews.find((r) => r.revision === t.review_revision);
        const e = r?.evidence[t.evidence_index];
        return (
          r?.stage_id === t.stage_id &&
          r.historical === t.historical &&
          e?.association_id === t.association_id &&
          e.role === t.role
        );
      }),
  );
const listing = z.object({
  case_id: id,
  scenarios: z.array(z.object({ id, title: text, created_at: timestamp, revision: rev, digest: hash })),
});
export type Definition = z.infer<typeof definition>;
export type Scenario = z.infer<typeof scenario>;
export type Stage = z.infer<typeof stage>;
export type Review = z.infer<typeof review>;
export type Evidence = z.infer<typeof evidence>;
export type ScenarioList = z.infer<typeof listing>;
export function scenarios(api: Client, caseId: string) {
  const service = api.defense(caseId);
  const scoped = scenario.refine((s) => s.case_id === caseId);
  const path = (key: string) => "scenarios/" + id.parse(key);
  const updated = (saved: Scenario) => scoped.refine((s) => s.id === saved.id && s.revision > saved.revision);
  const sameBasis = (value: Definition) => (s: Scenario) =>
    s.basis === value.basis &&
    JSON.stringify(s.advisory) === JSON.stringify(advisoryBasis.optional().parse(value.advisory)) &&
    JSON.stringify(s.basis_citation) === JSON.stringify(catalogCitation.nullable().parse(value.basis_citation));
  return {
    list: () =>
      service.get(
        "scenarios",
        listing.refine((l) => l.case_id === caseId),
      ),
    open: (key: string) =>
      service.get(
        path(key),
        scoped.refine((s) => s.id === key),
      ),
    create: (value: Definition, expected_case_revision: number) =>
      service.post("scenarios", { ...value, expected_case_revision }, scoped.refine(sameBasis(value))),
    revise: (s: Scenario, value: Definition, reason: string) =>
      service.post(
        path(s.id) + "/revisions",
        { ...value, reason, expected_revision: s.revision },
        updated(s).refine(sameBasis(value)),
      ),
    review: (s: Scenario, value: Review) => service.post(path(s.id) + "/reviews", value, updated(s)),
  };
}
