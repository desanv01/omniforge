import { z } from "zod";

import { type Client, caseIdentifier as id } from "@/features/cases/client";

import { count, hash, origin, rev, timestamp } from "./research-contracts";
import { follows, instant, intervalOK } from "./sources-policy";

export const channels = ["audit", "alert"] as const;
export const formats = ["results", "export", "csv", "jsonl"] as const;
const profiles = {
  results: ["splunk-results-json-v1", "splunk-enterprise-9.0-results-json"],
  export: ["splunk-v2-export-jsonl-v1", "splunk-enterprise-v2-export-unqualified"],
  csv: ["supplied-event-csv-v1", "owner-supplied-event-rows-v1"],
  jsonl: ["supplied-event-jsonl-v1", "owner-supplied-event-rows-v1"],
} as const;
export const sourceID = z.string().regex(/^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,99}$/);
const time = z.string().refine((v) => instant(v) !== null);
const windowFields = { channel: z.enum(channels), source_id: sourceID, start: time, end: time };
export const supplied = z
  .object({
    ...windowFields,
    origin,
    observed_at: time,
    transport_complete: z.boolean(),
    format: z.enum(formats),
  })
  .refine(intervalOK);
const status = z.enum(["observed_supplied_window", "verified_empty_supplied_window", "unresolved"]);
const code = z.string().regex(/^[a-z_]{1,64}$/);
const span = z.object({ start: count, end: rev.max(2097152), sha256: hash });
const locator = span.extend({ event_id: hash }).refine((r) => r.start < r.end);
const event = span.extend({
  stable_id: hash,
  receipt_identity: hash,
  content_sha256: hash,
  event_time_utc: timestamp.nullable(),
  disposition: code,
});
export const evidence = z
  .object({
    selection: supplied,
    profile: z.enum([profiles.results[0], profiles.export[0], profiles.csv[0], profiles.jsonl[0]]),
    source_version: z.enum([profiles.results[1], profiles.export[1], profiles.csv[1]]),
    mapping_version: z.literal("defense-splunk-export-v1"),
    size: count.max(1048576),
    digest: hash,
    receipt_sha256: hash.nullable(),
    status,
    reasons: z.array(code).max(32),
    terminal: z.boolean(),
    observation_delay_seconds: z.int(),
    source_coverage: z.literal("unknown"),
    actual_ingest: z.literal("unknown"),
    rule_attribution: z.literal("not_established"),
    events: z.array(event).max(200),
  })
  .refine((e) => {
    const [profile, version] = profiles[e.selection.format];
    return (
      e.profile === profile &&
      e.source_version === version &&
      new Set(e.events.map((r) => r.stable_id)).size === e.events.length &&
      e.events.every((r) => r.start < r.end && r.end <= e.size) &&
      (e.status === "unresolved"
        ? e.reasons.length > 0
        : !e.reasons.length &&
          e.terminal &&
          !!e.receipt_sha256 &&
          e.selection.transport_complete &&
          (e.status === "observed_supplied_window") === e.events.length > 0)
    );
  });
const record = { id, case_revision: rev, created_at: timestamp };
const summary = z
  .object({ ...record, ...windowFields, status, rows: count.max(200), projected: z.boolean() })
  .refine(intervalOK);
const windows = z
  .object({ windows: z.array(summary).max(512) })
  .refine((v) => new Set(v.windows.map((w) => w.id)).size === v.windows.length);
const detail = z
  .object({
    ...record,
    evidence,
    projection: origin.nullable(),
    links: z.array(z.object({ event_id: hash, source: locator, projected: locator })).max(200),
  })
  .refine((w) => {
    if (!w.projection) return w.links.length === 0;
    const events = [...w.evidence.events].sort((a, b) => a.start - b.start);
    return (
      w.evidence.status === "observed_supplied_window" &&
      w.evidence.selection.channel === "audit" &&
      w.projection.association_id !== w.evidence.selection.origin.association_id &&
      events.length === w.links.length &&
      w.links.every((link, i) => {
        const r = events[i];
        return (
          r.stable_id === link.event_id &&
          link.event_id === link.projected.event_id &&
          link.event_id === link.source.event_id &&
          r.start === link.source.start &&
          r.end === link.source.end &&
          r.sha256 === link.source.sha256 &&
          (i === 0 ? link.projected.start === 0 : link.projected.start >= w.links[i - 1].projected.end)
        );
      })
    );
  });
const observation = z.object({
  first_operation: id,
  later_operation: id,
  first_digest: hash,
  later_digest: hash,
  first_supplied_rows: count,
  later_supplied_rows: count,
  channel: z.enum(channels),
  interpretation: z.literal("separate_supplied_windows"),
  policy_effect: z.literal("not_established"),
});
export type Supplied = z.infer<typeof supplied>;
export type Summary = z.infer<typeof summary>;
export type WindowRecord = z.infer<typeof detail>;
export type Evidence = z.infer<typeof evidence>;
export type Observation = z.infer<typeof observation>;
export function summaryOf(w: WindowRecord): Summary {
  const { channel, source_id, start, end } = w.evidence.selection;
  return {
    id: w.id,
    case_revision: w.case_revision,
    created_at: w.created_at,
    channel,
    source_id,
    start,
    end,
    status: w.evidence.status,
    rows: w.evidence.events.length,
    projected: !!w.projection,
  };
}
export function validPair(first: WindowRecord, later: WindowRecord) {
  const l = first.evidence.selection,
    r = later.evidence.selection;
  const before = instant(l.observed_at),
    after = instant(r.observed_at);
  return (
    first.id !== later.id &&
    first.evidence.status !== "unresolved" &&
    later.evidence.status !== "unresolved" &&
    l.origin.association_id !== r.origin.association_id &&
    l.format === r.format &&
    follows(l, r) &&
    before !== null &&
    after !== null &&
    after > before
  );
}
export function sources(api: Client, caseID: string, revision: number) {
  const http = api.defense(caseID);
  return {
    list: () => http.get("windows", windows),
    open: (key: string) =>
      http.get(
        "windows/" + id.parse(key),
        detail.refine((w) => w.id === key),
      ),
    save: (selection: Supplied, project_audit: boolean) =>
      http.post(
        "windows",
        { expected_case_revision: revision, selection, project_audit },
        detail.refine(
          (w) =>
            JSON.stringify(w.evidence.selection) === JSON.stringify(supplied.parse(selection)) &&
            !!w.projection === project_audit &&
            w.case_revision >= revision + Number(project_audit),
        ),
      ),
    compare: (first: WindowRecord, later: WindowRecord) =>
      http.inspect(
        "windows/compare",
        { first_id: first.id, later_id: later.id },
        observation.refine(
          (o) =>
            validPair(first, later) &&
            o.first_operation === first.id &&
            o.later_operation === later.id &&
            o.first_digest === first.evidence.digest &&
            o.later_digest === later.evidence.digest &&
            o.channel === first.evidence.selection.channel &&
            o.first_supplied_rows === first.evidence.events.length &&
            o.later_supplied_rows === later.evidence.events.length,
        ),
      ),
  };
}
