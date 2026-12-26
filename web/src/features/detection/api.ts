import { z } from "zod";

import { type Artifact, type Client, caseIdentifier as id, verify } from "@/features/cases/client";

const hash = z.string().regex(/^[0-9a-f]{64}$/);
const time = z.string().refine((s) => Number.isFinite(Date.parse(s)));
const count = z.int().nonnegative();
const revision = z.int().positive();
const condition = z.object({
  field: z.string(),
  op: z.enum(["equals", "contains"]),
  value: z.string(),
  case_sensitive: z.boolean(),
});
const rule = z.object({
  name: z.string(),
  any: z
    .array(z.object({ all: z.array(condition).min(1).max(12) }))
    .min(1)
    .max(24),
});
const options = z.object({
  format: z.enum(["jsonl", "json", "csv", "sysmon"]).optional(),
  field_map: z.record(z.string(), z.string()).optional(),
  start: time.optional(),
  end: time.optional(),
  ingested_at: time.optional(),
});
const rate = z.number().min(0).max(1).nullable();
const rates = z.object({ precision: rate, recall: rate, false_positive_rate: rate, accuracy: rate });
const metrics = rates.extend({
  tp: count,
  fp: count,
  tn: count,
  fn: count,
  unknown_attack: count,
  unknown_benign: count,
  unlabelled: count,
  scored: count,
  subset: rates,
});
const state = z.enum(["match", "no_match", "unknown"]);
const range = z.object({ event_id: z.string(), start: count, end: revision, sha256: hash });
const row = range
  .extend({
    event_id: z.string(),
    label: z.enum(["attack", "benign", "unknown", "disputed"]),
    baseline: state,
    candidate: state,
    changed: z.boolean(),
    baseline_missing: z.array(z.string()),
    candidate_missing: z.array(z.string()),
    start: count,
    end: revision,
    sha256: hash,
  })
  .refine((r) => r.start < r.end);
const quality = z.object({
  total: count,
  accepted: count,
  duplicates: count,
  missing_time: count,
  out_of_window: count,
  without_timestamp: count,
  unlabelled: count,
  disputed: count,
  clock_disagreement: count,
  late: count,
  rejected: count,
  conflicting: count,
});
const result = z.object({
  quality,
  excluded: z.array(range.extend({ reason: z.enum(["missing_time", "out_of_window", "duplicate"]) })),
  tuning: z.object({
    status: z.enum(["absent", "separate"]),
    total: count,
    source_sha256: hash.nullable(),
    quality: quality.nullable(),
    baseline: metrics.nullable(),
    candidate: metrics.nullable(),
  }),
  engine: z.string(),
  source_sha256: hash,
  mapping_sha256: hash,
  dataset_sha256: hash,
  label_revision_sha256: hash,
  same_eligibility: z.boolean(),
  baseline_rule_sha256: hash,
  candidate_rule_sha256: hash,
  total: count,
  paired: count,
  comparable: z.boolean(),
  baseline: metrics,
  candidate: metrics,
  intersection: z.object({ baseline: metrics, candidate: metrics }),
  rows: z.array(row),
  warnings: z.array(z.string()),
});
const summary = z.object({ id, created_at: time, title: z.string(), digest: hash, revision });
const overview = z.object({ case_id: id, can_write: z.boolean(), comparisons: z.array(summary) });
const selection = z.object({
  association_id: id,
  association_revision: revision,
  sha256: hash,
  tuning_association_id: id.nullish(),
  tuning_association_revision: revision.nullish(),
  tuning_sha256: hash.nullish(),
  title: z.string(),
  baseline: rule,
  candidate: rule,
  options,
});
const decision = z.enum(["keep_baseline", "accept_candidate", "needs_evidence"]);
const libraryPin = z.object({ id, revision, digest: hash });
const auditTrail = z.strictObject({
  window_id: id,
  source: z.strictObject({ association_id: id, association_revision: revision, sha256: hash }),
  evidence_sha256: hash,
  binding_sha256: hash,
  links: z
    .array(z.strictObject({ event_id: hash, projected: range, source: range }))
    .min(1)
    .max(200),
});
export const comparison = summary
  .extend({
    ...selection.shape,
    case_id: id,
    result,
    audit_trail: auditTrail.nullish(),
    library: z.object({ dataset: libraryPin, baseline: libraryPin, candidate: libraryPin }).nullish(),
    decisions: z.array(z.object({ decision, reason: z.string(), created_at: time, author: z.string() })),
  })
  .refine((c) => {
    if (c.result.source_sha256 !== c.sha256) return false;
    const trail = c.audit_trail;
    if (!trail) return true;
    const pins = [...c.result.rows, ...c.result.excluded];
    const byId = new Map(pins.map((row) => [row.event_id, row]));
    return (
      c.options.format === "jsonl" &&
      c.association_revision === 1 &&
      c.association_id !== trail.source.association_id &&
      pins.length === trail.links.length &&
      byId.size === pins.length &&
      trail.links.every(({ event_id, projected, source }) => {
        const row = byId.get(event_id);
        byId.delete(event_id);
        return (
          row &&
          row.event_id === projected.event_id &&
          row.event_id === source.event_id &&
          row.start === projected.start &&
          row.end === projected.end &&
          row.sha256 === projected.sha256 &&
          source.start < source.end &&
          source.end <= 1048576
        );
      })
    );
  });

export type Rule = z.infer<typeof rule>;
export type Condition = z.infer<typeof condition>;
export type Options = z.infer<typeof options>;
export type Selection = z.infer<typeof selection>;
export type Comparison = z.infer<typeof comparison>;
export type Overview = z.infer<typeof overview>;
export type Decision = z.infer<typeof decision>;
export type Result = z.infer<typeof result>;
export type Row = z.infer<typeof row>;
export type Range = z.infer<typeof range>;
export type Metrics = z.infer<typeof metrics>;

export function sourceRef(source: Selection) {
  return { id: source.association_id, revision: source.association_revision, sha256: source.sha256 };
}
export function matchesSource(source: Selection, file: Artifact) {
  const ref = sourceRef(source);
  return (
    file.id === ref.id &&
    file.revision === ref.revision &&
    file.sha256 === ref.sha256 &&
    file.publication_status === "committed"
  );
}

export function detection(api: Client, caseId: string, signal?: AbortSignal) {
  const http = api.defense(caseId, signal);
  const inCase = comparison.refine((c) => c.case_id === caseId);
  const detail = (key: string) => "comparisons/" + id.parse(key);
  return {
    overview: () =>
      http.get(
        "overview",
        overview.refine((o) => o.case_id === caseId),
      ),
    open: (key: string) =>
      http.get(
        detail(key),
        inCase.refine((c) => c.id === key),
      ),
    preview: (input: Selection, expected_case_revision: number) =>
      http.post(
        "selections/preview",
        { ...input, expected_case_revision },
        result.refine((r) => r.source_sha256 === input.sha256),
      ),
    async compare(input: Selection, expected_case_revision: number, acknowledge_exclusions: boolean) {
      const c = await http.post("comparisons", { ...input, expected_case_revision, acknowledge_exclusions }, inCase);
      verify(
        c.association_id === input.association_id &&
          c.sha256 === input.sha256 &&
          c.association_revision === input.association_revision,
      );
      return c;
    },
    rerun: (saved: Comparison) => http.post(detail(saved.id) + "/rerun", { expected_revision: saved.revision }, inCase),
    record: (saved: Comparison, choice: Decision, reason: string) =>
      http.post(
        detail(saved.id) + "/decisions",
        {
          expected_revision: saved.revision,
          decision: choice,
          reason,
        },
        inCase.refine((c) => c.id === saved.id && c.digest === saved.digest && c.revision > saved.revision),
      ),
    report: http.report,
  };
}
