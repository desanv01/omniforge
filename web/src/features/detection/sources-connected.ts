import { z } from "zod";

import { type Client, digest, caseIdentifier as id, verify } from "@/features/cases/client";

import { count, hash, origin, rev, timestamp } from "./research-contracts";
import { channels, evidence, sourceID } from "./sources-api";
import { epoch, type Interval } from "./sources-policy";

export const actions = ["splunk_check", "splunk_read", "kev_refresh"] as const;
export const names = {
  splunk_check: "Splunk identity",
  splunk_read: "Splunk historical window",
  kev_refresh: "CISA KEV mirror",
};
export type Start = { action: (typeof actions)[number]; expected_case_revision: number; read?: Interval };
const identity = { source_sha256: hash, source_revision: rev };
const availability = z.enum(["unavailable", "simulation_only"]);
const phase = z.enum([
  "previewed",
  "awaiting_confirmation",
  "reserved",
  "running",
  "staged",
  "committed",
  "stopping",
  "canceled",
  "failed",
  "stale",
  "blocked",
  "unknown",
]);
const activity = z
  .strictObject({
    availability,
    active_id: id.nullable(),
    active_state: phase.nullable(),
    last_attempt_id: id.nullable(),
    last_attempted_at: timestamp.nullable(),
    last_attempt_state: phase.nullable(),
    last_success_id: id.nullable(),
    last_successful_at: timestamp.nullable(),
    last_entry_id: id.nullable(),
  })
  .refine(
    (row) =>
      !!row.active_id === !!row.active_state &&
      !!row.last_attempt_id === !!row.last_attempted_at &&
      !!row.last_attempt_id === !!row.last_attempt_state &&
      !!row.last_success_id === !!row.last_successful_at &&
      !!row.last_success_id === !!row.last_entry_id &&
      (!row.last_success_id || !!row.last_attempt_id),
  );
export type Activity = z.infer<typeof activity>;
const status = z
  .object({
    id,
    draft: z.object({
      action: z.enum(actions),
      case_revision: rev,
      request_sha256: hash,
      ...identity,
      disclosure_sha256: hash,
      credential_generation: rev.nullable(),
      dataset_revision: rev.nullable(),
      dataset_sha256: hash.nullable(),
      comparison_id: z.null(),
      comparison_revision: z.null(),
      origins: z.array(origin).max(0),
    }),
    generation: rev,
    state: phase,
    attempt_id: id,
    entry_id: id.nullable(),
    result_sha256: hash.nullable(),
    outstanding: z.boolean(),
    abandoned: z.boolean(),
    external: z.literal(true),
    approval_digest: hash.nullable(),
    expires_at: timestamp,
    updated_at: timestamp,
    current_session: z.boolean(),
  })
  .refine(
    (s) =>
      (s.draft.action === "kev_refresh") === (s.draft.credential_generation === null) &&
      (!s.approval_digest || (s.state === "awaiting_confirmation" && s.current_session)) &&
      (s.state === "committed") === (!!s.entry_id && !!s.result_sha256),
  );
const text = z.string().min(1).max(512);
const scope = {
  qualified: z.literal(false),
  availability,
  timeout_seconds: z.literal(20),
  leaving: text,
  cost: text,
  retention: text,
};
const self = "/services/authentication/current-context?output_mode=json";
const splunk = z.strictObject({
  ...scope,
  destination: z.string().regex(/^https:\/\/[a-z0-9.-]+:\d{1,5}$/),
  source_id: sourceID,
  source_revision: rev,
  server_guid: id,
  product_version: text,
  leaf_sha256: hash,
  identity_checks: z.tuple([z.literal("/services/server/info?output_mode=json"), z.literal(self)]),
  method: z.enum(["GET", "POST"]),
  path: z.enum([self, "/services/search/v2/jobs/export"]),
  filters: z.record(z.string(), text),
  channel: z.enum(channels).nullable(),
  max_rows: z.int().min(0).max(200),
  max_bytes: z.int().min(0).max(1048576),
  max_identity_bytes_each: z.literal(65536),
});
const kev = z.strictObject({
  ...scope,
  publisher: text,
  method: z.literal("GET"),
  destination: z.literal(
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
  ),
  format: text,
  max_bytes: z.literal(26214400),
  max_advisories: z.literal(8192),
});
const preview = z
  .strictObject({ status, disclosure: z.union([splunk, kev]), available: z.boolean() })
  .refine((plan) => !plan.available || plan.disclosure.availability === "simulation_only");
export type Plan = z.infer<typeof preview>;
export type Status = z.infer<typeof status>;
export type Step = "stop" | "recover" | "abandon";
const result = z.object({
  status,
  snapshot: z
    .object({
      id,
      kind: z.literal("kev"),
      publisher: z.string(),
      title: z.string(),
      revision: rev,
      origin,
      digest: hash,
      source_version: z.union([z.string(), z.int()]),
      source_at: timestamp,
      retrieved_at: timestamp,
      age_days: z.int(),
      total: count,
      added: count,
      updated: count,
      withdrawn: count,
      reappeared: count,
    })
    .nullable(),
  splunk: z
    .object({
      operation_id: id,
      attempt_id: id,
      draft: z.object({ action: z.enum(["splunk_read", "splunk_check"]), ...identity }),
      observed_at: timestamp,
      identity_sha256: hash,
      evidence: evidence.nullable(),
    })
    .nullable(),
});
export type Receipt = z.infer<typeof result>;
function valid(p: Start, d: Plan["disclosure"]) {
  if ("publisher" in d) return p.action === "kev_refresh" && !p.read;
  if (!p.read)
    return (
      p.action === "splunk_check" &&
      d.channel === null &&
      d.method === "GET" &&
      d.path === self &&
      Object.keys(d.filters).length === 0 &&
      d.max_rows === 0 &&
      d.max_bytes === 0
    );
  const f = d.filters;
  return (
    p.action === "splunk_read" &&
    d.channel === p.read.channel &&
    d.method === "POST" &&
    d.path === "/services/search/v2/jobs/export" &&
    d.max_rows === 200 &&
    d.max_bytes === 1048576 &&
    Object.keys(f).length === 6 &&
    f.earliest_time === epoch(p.read.start) &&
    f.latest_time === epoch(p.read.end) &&
    f.preview === "false" &&
    f.output_mode === "json" &&
    f.output_time_format === "%Y-%m-%dT%H:%M:%S.%6N%z" &&
    /^search index="[A-Za-z0-9_.:-]+" sourcetype="[A-Za-z0-9_.:-]+" \| fields event_id _time _raw \| head 201$/.test(
      f.search,
    )
  );
}
function same(before: Status, after: Status) {
  return (
    before.id === after.id &&
    before.attempt_id === after.attempt_id &&
    JSON.stringify(before.draft) === JSON.stringify(after.draft) &&
    after.generation >= before.generation
  );
}
export function connected(api: Client, caseID: string) {
  const http = api.defense(caseID);
  const path = (key: string) => "sources/" + id.parse(key);
  return {
    activity: () => http.get("sources/activity", activity),
    async preview(request: Start) {
      const p = await http.post("sources/preview", request, preview);
      const d = p.disclosure,
        s = p.status;
      verify(
        s.draft.case_revision === request.expected_case_revision &&
          s.draft.action === request.action &&
          valid(request, d),
      );
      if ("source_id" in d) verify(s.draft.source_revision === d.source_revision);
      const profile = "publisher" in d ? "kev-disclosure-v1" : "splunk-disclosure-v1";
      const canonical = JSON.stringify([profile, d], (_, value) =>
        value && typeof value === "object" && !Array.isArray(value)
          ? Object.fromEntries(
              Object.keys(value)
                .sort()
                .map((key) => [key, value[key]]),
            )
          : value,
      );
      verify((await digest(new TextEncoder().encode(canonical).buffer)) === s.draft.disclosure_sha256);
      return p;
    },
    read: (key: string) =>
      http.get(
        path(key),
        status.refine((s) => s.id === key),
      ),
    approve: (s: Status, request: Start) =>
      http.post(
        path(s.id) + "/approve",
        { request, expected_generation: s.generation, approval: { confirm: true, digest: s.approval_digest } },
        status.refine((v) => same(s, v)),
      ),
    control: (s: Status, step: Step) =>
      http.post(
        path(s.id) + "/control",
        { step, expected_generation: s.generation },
        status.refine((v) => same(s, v)),
      ),
    result: (before: Status) =>
      http.get(
        path(before.id) + "/result",
        result.refine(
          ({ status: s, snapshot, splunk: v }) =>
            same(before, s) &&
            s.state === "committed" &&
            s.result_sha256 === before.result_sha256 &&
            (s.draft.action === "kev_refresh"
              ? !!snapshot && snapshot.id === s.entry_id && !v
              : !snapshot &&
                !!v &&
                v.operation_id === s.id &&
                v.attempt_id === s.attempt_id &&
                v.draft.action === s.draft.action &&
                v.draft.source_revision === s.draft.source_revision &&
                v.draft.source_sha256 === s.draft.source_sha256 &&
                !!v.evidence === (s.draft.action === "splunk_read")),
        ),
      ),
  };
}
