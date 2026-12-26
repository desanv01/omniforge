import { z } from "zod";

import { type Client, digest, caseIdentifier as id, verify } from "@/features/cases/client";

import { comparison, type Selection } from "./api";
import { count, hash, type Origin, origin, rev, timestamp } from "./research-contracts";
import { sameData, sourceOf } from "./revisions-state";
import { sourceQuality } from "./source-quality";

const clause = z.object({
  field: z.string(),
  op: z.enum(["equals", "contains"]),
  value: z.string(),
  case_sensitive: z.boolean(),
});
const rule = z.object({ name: z.string(), any: z.array(z.object({ all: z.array(clause).min(1) })).min(1) });
const options = z.object({
  format: z.enum(["jsonl", "json", "csv", "sysmon"]).optional(),
  field_map: z.record(z.string(), z.string()).optional(),
  ingested_at: z.string().optional(),
  start: z.string().optional(),
  end: z.string().optional(),
});
export const version = z.object({ id, revision: rev, digest: hash });
const summary = version.extend({
  kind: z.enum(["rule", "dataset", "profile", "filter"]),
  title: z.string(),
  created_at: timestamp,
  historical: z.boolean(),
});
const history = z.object({ case_id: id, items: z.array(summary).max(512) });
export const labels = ["benign", "attack", "unknown", "disputed"] as const;
const fix = z.object({
  event_id: z.string(),
  sha256: hash,
  label: z.enum(labels),
  origin: z.enum(["owner", "supplied_review"]),
  reason: z.string(),
});
const query = z.object({
  filters: z.array(clause).max(12),
  group_by: z.string().nullable(),
  bucket: z.enum(["hour", "day"]).nullable(),
  sort_by: z.string(),
  descending: z.boolean(),
  limit: rev.max(100),
});
const spec = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("profile"), origin, options }),
  z.object({ kind: z.literal("filter"), profile: version, query }),
  z.object({ kind: z.literal("rule"), profile: version, rule, raw_source: z.string().nullish() }),
  z.object({
    kind: z.literal("dataset"),
    profile: version,
    corrections: z.array(fix).max(1000),
    tuning: origin.nullable(),
    acknowledge_exclusions: z.boolean(),
  }),
]);
const span = z.object({ start: count, end: rev, sha256: hash });
const omission = span
  .extend({
    event_id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/),
    split: z.enum(["evaluation", "tuning"]),
    reason: z.enum(["duplicate", "missing_time", "out_of_window"]),
  })
  .strict()
  .refine((r) => r.start < r.end && r.end <= 2097152);
const exclusionReview = z.strictObject({
  case_id: id,
  case_revision: rev,
  profile: version.strict(),
  origin: origin.strict(),
  tuning: origin.strict().nullable(),
  mapping_sha256: hash,
  split_sha256: hash,
  excluded: z.array(omission).max(1000),
  clock_disagreements: z
    .strictObject({ evaluation: count.max(1000), tuning: count.max(1000) })
    .refine((c) => c.evaluation + c.tuning > 0 && c.evaluation + c.tuning <= 1000)
    .optional(),
  review_sha256: hash,
});
export type ExclusionReview = z.infer<typeof exclusionReview>;

async function verifyReview({ review_sha256, ...body }: ExclusionReview) {
  // All wire keys and IDs here are ASCII. Match the canonical server digest
  // before displaying any rows or offering the acknowledgment.
  const domain = body.clock_disagreements ? "defense-exclusion-review-v2" : "defense-exclusion-review-v1";
  const canonical = JSON.stringify([domain, body], (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(
          Object.keys(value)
            .sort()
            .map((key) => [key, value[key]]),
        )
      : value,
  );
  verify((await digest(new TextEncoder().encode(canonical).buffer)) === review_sha256);
}
const quality = z.record(z.string(), count);
const member = span.extend({
  projection_sha256: hash,
  group_sha256: hash.nullable(),
  event_id: z.string(),
  split: z.enum(["evaluation", "tuning"]),
  exclusion: z.string().nullable(),
});
const snapshot = z.discriminatedUnion("kind", [
  z.object({
    kind: z.literal("rule"),
    evaluator: z.string(),
    backend: z.string(),
    source_format: z.enum(["supplied_json", "canonical_json"]),
    mapping_sha256: hash,
    normalized_sha256: hash,
    source_sha256: hash,
    approval: z.literal("not_approved"),
  }),
  z.object({
    kind: z.literal("dataset"),
    evaluation: count,
    scoring: z.literal("event"),
    label_origin: z.literal("attachment"),
    mapping_sha256: hash,
    tuning: count,
    excluded: count,
    split_sha256: hash,
    label_revision_sha256: hash,
    members: z.array(member).max(1000),
  }),
  z.object({
    kind: z.enum(["profile", "filter"]),
    quality,
    total: count,
    filtered: count,
    accepted: count,
    status: z.string(),
    returned: count,
    capped: z.boolean(),
    receipt: z.object({
      schema_version: z.string(),
      source_sha256: hash,
      mapping_sha256: hash,
      observation_sha256: hash,
      policy_sha256: hash,
      query_sha256: hash,
      result_sha256: hash,
    }),
  }),
]);
const entry = version
  .extend({
    case_id: id,
    title: z.string(),
    created_at: timestamp,
    reason: z.string(),
    historical: z.boolean(),
    stale_profile: z.boolean(),
    prior_exposure: z.boolean(),
    evaluation_reviewed: z.boolean(),
    blind_status: z.literal("not_established"),
    restored_from: version.nullable(),
    parent: version.nullable(),
    spec,
    snapshot,
  })
  .refine((e) => e.spec.kind === e.snapshot.kind);
const clock = z.object({ original: z.string(), offset: z.string(), utc: z.string() });
const originalPins = z.object({
  schema: z.literal("omniforge.local-source-preview.v1"),
  source_sha256: hash,
  mapping_sha256: hash,
  query_sha256: hash,
  observation_sha256: hash,
  policy_sha256: hash,
});
const analysis = z
  .object({
    ...originalPins.shape,
    total: count,
    accepted: count,
    filtered: count,
    no_match: count,
    unknown: count,
    returned: count,
    status: z.string(),
    source_coverage: z.literal("unknown"),
    quality,
    capped: z.boolean(),
    groups_capped: z.boolean(),
    buckets_capped: z.boolean(),
    group_count: count,
    bucket_count: count,
    groups: z.array(
      z.object({ group_sha256: hash.nullable(), value: z.string().nullable(), count, omitted: z.boolean() }),
    ),
    buckets: z.array(z.object({ utc: z.string().nullable(), count })),
    fields: z.array(z.object({ field: z.string(), present: count, missing: count })),
    excluded: z
      .array(span.extend({ reason: z.string(), code: z.string().optional(), event_id: z.string().optional() }))
      .max(1000),
    rows: z
      .array(
        span.extend({
          event_id: z.string(),
          times: z.record(z.string(), clock),
          flags: z.array(z.string()),
          supplied_lag_ns: z.string().nullable(),
        }),
      )
      .max(100),
    observed_at: z.string().nullable(),
    window_closed: z.boolean().nullable(),
    receipt: originalPins.extend({ result_sha256: hash }),
    reference_sha256: hash,
  })
  .refine(
    (v) =>
      sameData(originalPins.parse(v), originalPins.parse(v.receipt)) &&
      v.returned === v.rows.length &&
      v.filtered >= v.returned &&
      v.accepted === v.filtered + v.unknown + v.no_match &&
      v.accepted + v.excluded.length === v.total,
  );
const numeric = z.object({
  schema: z.literal("omniforge.supplied-numeric-preview.v1"),
  profile: z.literal("windows-sysmon-process-create-xml-v1"),
  start: z.literal(0),
  end: rev.max(2097152),
  mapping_sha256: hash,
  rule_identity: hash,
  evidence_sha256: hash,
  result_sha256: hash,
  source_coverage: z.literal("unknown"),
  actual_alert: z.literal("not_established"),
  deployed_rule: z.literal("not_established"),
  status: z.enum(["match", "no_match", "unknown"]),
  missing: z.array(z.string()),
  source_sha256: hash,
  compiled_sha256: hash,
  derivation: z.string(),
  level: z.string(),
  native_equivalence: z.string(),
  rule_sha256: hash,
});
const recommendation = z.object({
  baseline_rule_sha256: hash,
  split_sha256: hash,
  mapping_sha256: hash,
  source_sha256: hash,
  tuning_sha256: hash,
  status: z.enum(["proposed", "no_suggestion"]),
  candidate: rule.nullable(),
  added_conditions: z.array(clause),
  supports: z.array(count),
  tuning_total: count,
  unresolved: count,
  missed_or_unknown: count,
  benign_controls: count,
  result_sha256: hash,
});
export type Entry = z.infer<typeof entry>;
export type Summary = z.infer<typeof summary>;
export type Version = z.infer<typeof version>;
export type Spec = z.infer<typeof spec>;
export type Source = Extract<Spec, { kind: "profile" }>;
export type Fix = z.infer<typeof fix>;
export type Filters = z.infer<typeof query>;
const unknownRow = z.strictObject({
  start: count,
  end: rev.max(2097152),
  sha256: hash,
  event_id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/),
  missing: z.array(z.string().min(1).max(256)).min(1).max(12),
});
const unknownPage = z.strictObject({
  case_id: id,
  case_revision: rev,
  origin: origin.strict(),
  replay: version.strict().nullable(),
  result_sha256: hash,
  page: rev.max(10),
  total: count.max(1000),
  rows: z.array(unknownRow).max(100),
});
export type UnknownPage = z.infer<typeof unknownPage>;
// Client-local request context only. Never send the returned analysis itself.
export type Analysis = z.infer<typeof analysis> & {
  anchor: {
    caseId: string;
    revision: number;
    query: Filters;
    replay?: Version;
    source: Source;
    preview?: { profile: Source; query: Filters; expected_case_revision: number; observed_at?: string };
  };
};
export type Numeric = z.infer<typeof numeric>;
export type Recommendation = z.infer<typeof recommendation>;
export function same(a: Version, b: Version) {
  return a.id === b.id && a.digest === b.digest && a.revision === b.revision;
}
export function ref(value: Version) {
  return version.parse(value);
}
export function revisions(api: Client, caseId: string, revision: number) {
  const http = api.defense(caseId);
  const scoped = entry.refine((e) => e.case_id === caseId);
  const root = (key: string) => "library/" + id.parse(key);
  return {
    list: () =>
      http.get(
        "library",
        history.refine((h) => h.case_id === caseId),
      ),
    open: (p: Version) =>
      http.get(
        root(p.id) + "/versions/" + rev.max(256).parse(p.revision),
        scoped.refine((e) => same(p, e)),
      ),
    async exclusions(profile: Entry, tuning: Origin | null) {
      verify(
        profile.case_id === caseId &&
          profile.spec.kind === "profile" &&
          profile.snapshot.kind === "profile" &&
          profile.spec.origin.sha256 === profile.snapshot.receipt.source_sha256 &&
          sourceQuality(profile.snapshot),
      );
      const result = await http.post(
        "library/exclusions",
        { expected_case_revision: revision, profile: ref(profile), tuning },
        exclusionReview,
      );
      verify(
        result.case_id === caseId &&
          result.case_revision === revision &&
          same(profile, result.profile) &&
          sameData(result.origin, profile.spec.origin) &&
          sameData(result.tuning, tuning) &&
          result.mapping_sha256 === profile.snapshot.receipt.mapping_sha256 &&
          (result.clock_disagreements?.evaluation ?? 0) === profile.snapshot.quality.clock_disagreement &&
          (!!tuning || !result.clock_disagreements?.tuning) &&
          result.excluded.filter((r) => r.split === "evaluation").length ===
            profile.snapshot.total - profile.snapshot.accepted,
      );
      const last = { evaluation: 0, tuning: 0 };
      for (const r of result.excluded) {
        verify(r.start >= last[r.split] && (r.split === "evaluation" ? !last.tuning : !!tuning));
        last[r.split] = r.end;
      }
      await verifyReview(result);
      return result;
    },
    save: (name: string, reason: string, value: Spec, parent?: Version, review?: string) =>
      http.post(
        parent ? root(parent.id) + "/revisions" : "library",
        {
          title: name,
          reason,
          spec: value,
          ...(review ? { exclusion_review_sha256: review } : {}),
          ...(parent ? { expected_revision: parent.revision } : { expected_case_revision: revision }),
        },
        scoped.refine(
          (e) =>
            e.spec.kind === value.kind &&
            (parent
              ? e.id === parent.id && e.revision === parent.revision + 1 && e.parent !== null && same(parent, e.parent)
              : e.parent === null && e.revision === 1),
        ),
      ),
    restore: (from: Version, head: Version, reason: string) =>
      http.post(
        root(head.id) + "/restore",
        { expected_revision: head.revision, source: ref(from), reason },
        scoped.refine(
          (e) =>
            e.id === head.id &&
            e.revision === head.revision + 1 &&
            e.parent !== null &&
            same(e.parent, head) &&
            e.restored_from !== null &&
            same(e.restored_from, from),
        ),
      ),
    async replay(value: Entry, profile: Entry) {
      verify(
        value.spec.kind === "filter" &&
          value.snapshot.kind === "filter" &&
          value.case_id === caseId &&
          profile.case_id === caseId &&
          profile.spec.kind === "profile" &&
          profile.snapshot.kind === "profile" &&
          same(value.spec.profile, profile) &&
          value.snapshot.receipt.mapping_sha256 === profile.snapshot.receipt.mapping_sha256 &&
          value.snapshot.receipt.source_sha256 === profile.spec.origin.sha256,
      );
      const replay = ref(value);
      const source = structuredClone(profile.spec);
      const query = structuredClone(value.spec.query);
      const response = await http.post(
        root(value.id) + "/replay",
        { expected_revision: value.revision },
        z.object({ item: version, preview: analysis }).refine((r) => same(replay, r.item)),
      );
      const { schema_version, ...pins } = value.snapshot.receipt;
      verify(
        sameData(response.preview.receipt, { schema: schema_version, ...pins }) &&
          sameData(response.preview.quality, value.snapshot.quality) &&
          response.preview.observed_at === null,
      );
      const preview = { ...response.preview, anchor: { caseId, revision, replay, query, source } };
      verify(sourceQuality(preview));
      return { item: response.item, preview };
    },
    async inspect(profile: Source, query: Filters, observed_at?: string) {
      const preview = structuredClone({
        profile,
        query,
        expected_case_revision: revision,
        ...(observed_at ? { observed_at } : {}),
      });
      const result = await http.post(
        "analyses/preview",
        preview,
        analysis.refine(
          (v) => v.source_sha256 === preview.profile.origin.sha256 && v.observed_at === (preview.observed_at ?? null),
        ),
      );
      const anchor = { caseId, revision, preview, query: preview.query, source: preview.profile };
      const checked = { ...result, anchor };
      verify(sourceQuality(checked));
      return { engine: "aggregate" as const, caseId, preview, result: checked };
    },
    async unknowns(result: Analysis, source: Origin, page: number) {
      const { anchor } = result;
      const offset = (page - 1) * 100;
      verify(
        anchor.caseId === caseId &&
          anchor.revision === revision &&
          source.sha256 === result.source_sha256 &&
          (!anchor.preview || sameData(anchor.preview.profile.origin, source)) &&
          Number.isInteger(page) &&
          page >= 1 &&
          page <= 10 &&
          offset < result.unknown,
      );
      const result_sha256 = result.receipt.result_sha256;
      const target = anchor.replay ? { replay: anchor.replay } : { preview: anchor.preview };
      const response = await http.post(
        "analyses/unknowns",
        { ...target, result_sha256, expected_case_revision: revision, page },
        unknownPage,
      );
      verify(
        response.case_id === caseId &&
          response.case_revision === revision &&
          sameData(response.origin, source) &&
          sameData(response.replay, anchor.replay ?? null) &&
          response.result_sha256 === result_sha256 &&
          response.page === page &&
          response.total === result.unknown &&
          response.rows.length === Math.min(100, result.unknown - offset),
      );
      const fields = new Set(anchor.query.filters.map((c) => c.field));
      const seen = new Set(result.rows.map((row) => row.event_id));
      const offsets = new Set([...result.rows, ...result.excluded].map((row) => row.start));
      for (const row of response.rows) {
        verify(
          !seen.has(row.event_id) &&
            !offsets.has(row.start) &&
            row.start < row.end &&
            new Set(row.missing).size === row.missing.length &&
            row.missing.every((field) => fields.has(field)),
        );
        seen.add(row.event_id);
        offsets.add(row.start);
      }
      return response;
    },
    async numeric(profile: Source, rule_source: string) {
      verify(profile.options.ingested_at);
      const preview = structuredClone({
        expected_case_revision: revision,
        origin: profile.origin,
        ingested_at: profile.options.ingested_at,
        owner_supplied_rule: true as const,
        rule_source,
      });
      const result = await http.post(
        "analyses/numeric",
        preview,
        numeric.refine((v) => v.source_sha256 === preview.origin.sha256),
      );
      return { engine: "sigma" as const, caseId, preview, result };
    },
    suggest: (dataset: Entry, baseline: Entry, fields: string[], sha: string) =>
      http.post(
        "analyses/suggest",
        { expected_case_revision: revision, dataset: ref(dataset), baseline: ref(baseline), fields },
        recommendation.refine(
          (v) =>
            v.source_sha256 === sha &&
            baseline.snapshot.kind === "rule" &&
            baseline.snapshot.normalized_sha256 === v.baseline_rule_sha256 &&
            dataset.snapshot.kind === "dataset" &&
            dataset.snapshot.split_sha256 === v.split_sha256 &&
            dataset.snapshot.mapping_sha256 === v.mapping_sha256 &&
            v.supports.length === v.added_conditions.length &&
            dataset.spec.kind === "dataset" &&
            dataset.spec.tuning?.sha256 === v.tuning_sha256,
        ),
      ),
    async score(selection: Selection, cohort: Entry, left: Entry, right: Entry, ack: boolean) {
      const library = { dataset: ref(cohort), baseline: ref(left), candidate: ref(right) };
      const value = await http.post(
        "comparisons",
        { ...selection, expected_case_revision: revision, library, acknowledge_exclusions: ack },
        comparison,
      );
      verify(
        value.case_id === caseId &&
          value.association_id === selection.association_id &&
          value.association_revision === selection.association_revision &&
          sameData(sourceOf(value), sourceOf(selection)) &&
          sameData(value.baseline, selection.baseline) &&
          sameData(value.candidate, selection.candidate) &&
          value.tuning_association_id === selection.tuning_association_id &&
          value.tuning_association_revision === selection.tuning_association_revision &&
          value.tuning_sha256 === selection.tuning_sha256 &&
          value.sha256 === selection.sha256 &&
          cohort.snapshot.kind === "dataset" &&
          cohort.snapshot.mapping_sha256 === value.result.mapping_sha256 &&
          cohort.snapshot.label_revision_sha256 === value.result.label_revision_sha256 &&
          left.snapshot.kind === "rule" &&
          right.snapshot.kind === "rule" &&
          left.snapshot.normalized_sha256 === value.result.baseline_rule_sha256 &&
          right.snapshot.normalized_sha256 === value.result.candidate_rule_sha256 &&
          !!value.library &&
          same(value.library.dataset, cohort) &&
          same(value.library.baseline, left) &&
          same(value.library.candidate, right),
      );
      return value;
    },
  };
}
