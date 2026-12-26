import { z } from "zod";

const id = z.string().regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const count = z.int().nonnegative();
const positive = z.int().positive();
const instant = z.iso.datetime({ offset: true });
export const receipt = z.object({ id });
const origin = z.object({ id, name: z.string(), revision: positive, sha256: hash, bytes: count });
const record = z.object({
  id,
  kind: z.string(),
  generation: positive,
  case_revision: positive,
  created_at: instant,
  references: z.array(id),
  data: z.unknown(),
});
const state = z.object({ origins: z.array(origin), records: z.array(record), generation: count });
export type Snapshot = z.infer<typeof state>;
export type Row = Snapshot["records"][number];
export type Origin = Snapshot["origins"][number];
export type Saved<T> = Omit<Row, "data"> & { data: T };
function check(ok: unknown): asserts ok {
  if (!ok) throw new Error("Case snapshot changed.");
}

export function snapshot(value: unknown, revision: number, saved?: { id: string; kind: string; after: number }) {
  const result = state.parse(value);
  check(new Set(result.origins.map((o) => o.id)).size === result.origins.length);
  let generation = 0;
  const seen = new Set<string>();
  for (const row of result.records) {
    check(
      !seen.has(row.id) &&
        row.case_revision <= revision &&
        row.generation > generation &&
        row.generation <= result.generation,
    );
    generation = row.generation;
    seen.add(row.id);
  }
  if (saved)
    check(result.records.some((r) => r.id === saved.id && r.kind === saved.kind && result.generation >= saved.after));
  return result;
}

export const readers = {
  windows_events: "Windows event summaries",
  json_logs: "JSON logs",
  endpoint: "Endpoint events",
  inventory: "Inventory",
  dependencies: "Dependencies",
  cloud: "Cloud settings",
  pcap: "Classic PCAP",
  digest_rules: "Digest rules",
  indicators: "Indicators",
  android: "Android report",
  exchange: "Recorded exchanges",
};
export const severity = ["unknown", "info", "low", "medium", "high", "critical"] as const;
export const comparisons = ["event_type", "entity", "outcome"] as const;
const kind = z.enum(Object.keys(readers) as (keyof typeof readers)[]);
const pin = z.object({
  case_id: id,
  association_id: id,
  association_revision: positive,
  source_id: id,
  sha256: hash,
  bytes: count,
});
const fields = z.record(z.string(), z.json());
const observation = z.object({ id: hash, label: z.string(), ordinal: positive, unknowns: z.array(z.string()), fields });
const timeWindow = z.object({
  first_utc: instant.nullable(),
  last_utc: instant.nullable(),
  zones: z.array(z.string()),
  missing_timestamp: count,
  missing_arrival: count,
  unknown_truth: count,
  coverage: z.literal("unknown"),
});
const provenance = z.object({
  origin: pin,
  version: z.literal("workbench-passive-v1"),
  sha256: hash,
  confidence: z.literal("supplied_only"),
  unknowns: z.array(z.string()),
});
const report = provenance.extend({
  kind,
  observations: z.array(observation).max(128),
  summary: z.string(),
  window: timeWindow.optional(),
});
export type Report = z.infer<typeof report>;
export type Observation = z.infer<typeof observation>;
function validatePin(source: z.infer<typeof pin>, caseId: string, item?: Origin) {
  check(
    source.case_id === caseId &&
      item &&
      source.association_id === item.id &&
      source.association_revision === item.revision &&
      source.sha256 === item.sha256 &&
      source.bytes === item.bytes,
  );
}
export function inspect(value: unknown, caseId: string, item: Origin, reader: string) {
  const result = report.parse(value);
  validatePin(result.origin, caseId, item);
  check(
    result.kind === reader &&
      result.observations.every((o, i) => o.ordinal === i + 1) &&
      new Set(result.observations.map((o) => o.id)).size === result.observations.length,
  );
  return result;
}
const entry = z.object({
  title: z.string(),
  reason: z.string(),
  severity: z.enum(severity),
  revision: positive,
  finding_key: hash,
});
const link = { finding_id: id, previous_id: id, previous_severity: z.enum(severity) };
const evidence = { association_id: id, kind, observation_id: hash, evidence: provenance.extend({ observation }) };
const root = entry.extend(evidence);
const review = entry.extend({ ...link, decision: z.enum(["agrees", "contradicts", "uncertain"]) });
const retest = entry.extend({ ...link, ...evidence, outcome: z.enum(["observed", "not_observed", "unknown"]) });
export type Finding = Saved<z.infer<typeof root>>;
export type Step = Saved<z.infer<typeof root | typeof review | typeof retest>>;
export type History = { root: Finding; steps: Step[]; latest: Step };
const score = z.object({
  tp: count,
  fp: count,
  tn: count,
  fn: count,
  unknown: count,
  coverage: z.object({
    total: count,
    evaluated: count,
    known_labels: count,
    unknown_labels: count,
    unsupported: count,
    incomplete: count,
    missing_observations: count,
  }),
  comparison_sha256: hash,
});
const field = z.enum(comparisons);
const scenario = z.object({
  case_id: id,
  kind: z.enum(["windows_events", "json_logs"]),
  association_id: id,
  field,
  baseline: z.string(),
  candidate: z.string(),
  mode: z.enum(["replay", "shadow"]),
  previous_id: id.nullable(),
  filter_field: field.nullable(),
  filter_value: z.string().nullable(),
  scenario_key: hash,
  revision: positive,
  source: pin,
  reader: z.literal("workbench-passive-v1"),
  mapping: z.literal("workbench-supplied-fields-v1"),
  rule: z.literal("exact-field-v1"),
  filter_sha256: hash,
  window: timeWindow,
  available_fields: z.object({ event_type: count, entity: count, outcome: count }),
  observations: z
    .array(
      z.object({
        id: hash,
        fields,
        included: z.boolean().nullable(),
        missing: z.array(z.string()),
        baseline: z.boolean().nullable(),
        candidate: z.boolean().nullable(),
      }),
    )
    .max(128),
  dataset_sha256: hash,
  results: z.object({ baseline: score, candidate: score }),
  filtered_out: count,
  unknown_filter: count,
  provenance: z.object({
    method: z.enum(["replay", "shadow"]),
    source: z.literal("supplied_only"),
    native_output: z.literal("not_run"),
    actual_alerts: z.literal("unknown"),
    human_action: z.literal("none"),
  }),
});
export type Scenario = z.infer<typeof scenario>;
type Series = Record<"association_id" | "kind" | "field" | "baseline", string>;
export function latest(rows: Saved<Scenario>[], series: Series) {
  return rows.findLast(
    ({ data }) =>
      data.association_id === series.association_id &&
      data.kind === series.kind &&
      data.field === series.field &&
      data.baseline === series.baseline,
  );
}
export function comparison(
  value: unknown,
  caseId: string,
  origins: Origin[],
  rows: Saved<Scenario>[],
  expected?: Record<string, unknown>,
) {
  const data = scenario.parse(value);
  validatePin(
    data.source,
    caseId,
    origins.find((o) => o.id === data.association_id),
  );
  const prior = latest(rows, data);
  check(
    data.case_id === caseId &&
      data.mode === data.provenance.method &&
      data.previous_id === (prior?.id ?? null) &&
      data.revision === (prior?.data.revision ?? 0) + 1 &&
      (!prior || prior.data.scenario_key === data.scenario_key),
  );
  if (expected) check(Object.entries(expected).every(([key, item]) => data[key as keyof Scenario] === item));
  check(data.observations.every((o) => !("ground_truth" in o.fields)));
  for (const side of Object.values(data.results)) {
    check(
      side.tp + side.tn + side.fp + side.fn === side.coverage.evaluated &&
        side.coverage.evaluated + side.unknown === side.coverage.total &&
        side.coverage.total + data.filtered_out === data.observations.length,
    );
  }
  return data;
}

export function findings(state: Snapshot, caseId: string) {
  const histories = new Map<string, History>();
  const scenarios: Saved<Scenario>[] = [];
  for (const row of state.records) {
    if (row.kind === "scenario") {
      scenarios.push({ ...row, data: comparison(row.data, caseId, state.origins, scenarios) });
      continue;
    }
    if (!["finding", "finding_review", "finding_retest"].includes(row.kind)) continue;
    const changeSchema = row.kind === "finding_review" ? review : retest;
    const data = (row.kind === "finding" ? root : changeSchema).parse(row.data);
    if ("evidence" in data) {
      validatePin(
        data.evidence.origin,
        caseId,
        state.origins.find((o) => o.id === data.association_id),
      );
      check(data.observation_id === data.evidence.observation.id);
    }
    const history = histories.get(data.finding_key);
    if ("previous_id" in data) {
      check(
        history &&
          data.finding_id === history.root.id &&
          data.previous_id === history.latest.id &&
          data.revision === history.steps.length + 1 &&
          data.previous_severity === history.latest.data.severity &&
          data.title === history.root.data.title,
      );
      history.latest = { ...row, data };
      history.steps.push(history.latest);
    } else {
      check(!history && data.revision === 1);
      const first = { ...row, data };
      histories.set(data.finding_key, { root: first, steps: [first], latest: first });
    }
  }
  return { histories: [...histories.values()].reverse(), scenarios };
}
export function validText(text: string) {
  return !!text.trim() && !/[<>$|;&\x60\\\p{C}\p{Zl}\p{Zp}]/u.test(text) && !/[^\S ]/.test(text);
}
export function validValue(field: string, value: string) {
  return field === "outcome"
    ? ["success", "failure"].includes(value)
    : value !== "unknown" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$/.test(value);
}
