import { z } from "zod";

import type { revisions } from "./revisions-api";

export type FreshPreview = Awaited<ReturnType<ReturnType<typeof revisions>["numeric" | "inspect"]>>;
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const count = z.int().min(0).max(1000);
// Fixed profiles from aggregate.py and sigma_preview.py. A changed worker profile
// needs fresh qualification, even when it reports matching counts.
const aggregate = z.strictObject({
  schema: z.literal("omniforge.local-aggregate-verification.v1"),
  engine: z.literal("duckdb"),
  version: z.literal("2.0.1"),
  profile_sha256: z.literal("15490758381bfb03d5eaa3b9a3b8d6aa812e0f9b381ef33690f0760a37b1085f"),
  reference_sha256: hash,
  grouped: z.boolean(),
  accepted: count,
  filtered: count,
  unknown: count,
  no_match: count,
  group_count: count,
  groups_sha256: hash,
  matched: z.literal(true),
  closed: z.literal(true),
});
export const diagnostic = {
  sysmon_event_id_added: "The Sysmon pipeline adds EventID=1.",
  sysmon_event_id_repeated: "The pipeline repeats your EventID=1 condition.",
  sysmon_event_id_conflict:
    "The pipeline requires EventID=1. Your rule specifies another event ID, so both conditions cannot hold.",
  backend_field_mapping_unverified: "Field mapping on an actual Splunk system is unverified.",
  native_execution_not_performed: "The translated query has not been run.",
  missing_parent_local_unknown: "The record lacks ParentProcessId. The local match remains unknown.",
} as const;
const sigmaProfile = "3e7973ed77545ec20e1bcc63f44370b308051bd6882563a4e3e6673cf5954c76";
const sigma = z.strictObject({
  schema: z.literal("omniforge.sysmon-splunk-review.v1"),
  profile_sha256: z.literal(sigmaProfile),
  request_sha256: hash,
  versions: z.strictObject({
    pysigma: z.literal("2.5.0"),
    "pysigma-pipeline-sysmon": z.literal("3.1.0"),
    "pysigma-backend-splunk": z.literal("3.3.0"),
  }),
  license_sha256: z.literal("20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331"),
  pipeline: z.literal("sysmon"),
  backend: z.literal("splunk.default"),
  mapping_sha256: z.literal("19840f750225cb43bfcf69c1a28316694830be8b1c6879645c0c038e623f8de9"),
  source_sha256: hash,
  rule_sha256: hash,
  rule_identity: hash,
  compiled_sha256: hash,
  evidence_sha256: hash,
  local_result_sha256: hash,
  local_status: z.enum(["match", "no_match", "unknown"]),
  diagnostics: z
    .array(z.enum(Object.keys(diagnostic) as (keyof typeof diagnostic)[]))
    .min(3)
    .max(4),
  status: z.literal("translated_for_review"),
  review_query: z.string().min(1).max(128),
  query_sha256: hash,
  native_equivalence: z.literal("not_established"),
  native_result: z.literal("not_observed"),
  actual_alert: z.literal("not_established"),
  deployed_rule: z.literal("not_established"),
  source_coverage: z.literal("unknown"),
  connector_allowed: z.literal(false),
});
export const reasons = {
  tool_input: "The optional checker could not admit this input.",
  tool_unavailable: "The optional checker is unavailable on this installation.",
  tool_start: "The local checker could not start.",
  tool_exit: "The local checker exited without a verified result.",
  tool_output: "The checker returned an unexpected result.",
  tool_busy: "Another local check is in progress.",
  tool_canceled: "The service canceled the local check.",
  tool_timeout: "The local check exceeded its time limit.",
  tool_unsettled: "The service could not confirm that the local check stopped.",
  check_in_progress_or_interrupted: "The service recorded a check but has no confirmed outcome.",
} as const;
const receipt = z.strictObject({
  operation_id: z
    .string()
    .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    .refine((v) => v !== "00000000-0000-0000-0000-000000000000"),
  engine: z.enum(["aggregate", "sigma"]),
  result_sha256: hash,
  state: z.enum(["verified", "unavailable", "unknown"]),
  settled: z.boolean(),
  reason: z.enum(Object.keys(reasons) as (keyof typeof reasons)[]).nullable(),
  verification: z.union([aggregate, sigma]).nullable(),
});
export type LocalReceipt = z.infer<typeof receipt>;
async function sha(text: string) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(bytes), (v) => v.toString(16).padStart(2, "0")).join("");
}
// Only ASCII field names, hashes, bounded integers and fixed status codes enter these projections.
function canonical(value: unknown) {
  return JSON.stringify(value, (_, v) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, v[k]]),
        )
      : v,
  );
}

async function matchesPreview(fresh: FreshPreview) {
  if (fresh.engine === "aggregate") {
    const { result: r, preview: p } = fresh;
    const groups = r.groups_capped
      ? undefined
      : await sha(canonical(r.groups.map(({ group_sha256, count }) => ({ group_sha256, count }))));
    return (v: NonNullable<LocalReceipt["verification"]>) =>
      "engine" in v &&
      r.source_sha256 === p.profile.origin.sha256 &&
      v.reference_sha256 === r.reference_sha256 &&
      v.grouped === (p.query.group_by !== null) &&
      v.accepted === r.accepted &&
      v.filtered === r.filtered &&
      v.unknown === r.unknown &&
      v.no_match === r.no_match &&
      v.group_count === r.group_count &&
      (groups === undefined || v.groups_sha256 === groups);
  }
  const { result: r, preview: p } = fresh;
  // Reconstruct the one supported inert numeric translation; reject arbitrary backend text.
  const selection = z
    .strictObject({
      EventID: z.int().min(0).max(65535).optional(),
      ProcessId: z.uint32().optional(),
      ParentProcessId: z.uint32().optional(),
    })
    .parse(JSON.parse(p.rule_source)?.detection?.selection);
  const fields = Object.entries(selection).sort(([a], [b]) => (a < b ? -1 : a === b ? 0 : 1));
  const query = "EventID=1 " + fields.map(([k, v]) => k + "=" + v).join(" ");
  const expected = [
    selection.EventID === undefined
      ? "sysmon_event_id_added"
      : selection.EventID === 1
        ? "sysmon_event_id_repeated"
        : "sysmon_event_id_conflict",
    "backend_field_mapping_unverified",
    "native_execution_not_performed",
  ];
  if (r.missing.length) expected.push("missing_parent_local_unknown");
  const queryHash = await sha(query);
  const ruleHash = await sha(p.rule_source);
  const requestHash = await sha(
    canonical({
      schema: "omniforge.sysmon-numeric-translation-request.v1",
      profile_sha256: sigmaProfile,
      selection,
      local: r,
    }),
  );
  return (v: NonNullable<LocalReceipt["verification"]>) =>
    "pipeline" in v &&
    fields.length > 0 &&
    v.request_sha256 === requestHash &&
    v.mapping_sha256 === r.mapping_sha256 &&
    v.source_sha256 === p.origin.sha256 &&
    v.source_sha256 === r.source_sha256 &&
    v.rule_sha256 === r.rule_sha256 &&
    v.rule_sha256 === ruleHash &&
    v.rule_identity === r.rule_identity &&
    v.compiled_sha256 === r.compiled_sha256 &&
    v.evidence_sha256 === r.evidence_sha256 &&
    v.local_result_sha256 === r.result_sha256 &&
    v.local_status === r.status &&
    v.review_query === query &&
    v.query_sha256 === queryHash &&
    canonical(v.diagnostics) === canonical(expected);
}
export async function prepareCheck(fresh: FreshPreview) {
  const pin = fresh.engine === "aggregate" ? fresh.result.receipt.result_sha256 : fresh.result.result_sha256;
  const matches = await matchesPreview(fresh);
  return {
    path: "analyses/check-" + fresh.engine,
    body: { preview: fresh.preview, result_sha256: pin },
    schema: receipt.refine((r) => {
      if (r.engine !== fresh.engine || r.result_sha256 !== pin) return false;
      if (r.state === "verified") return r.settled && r.reason === null && !!r.verification && matches(r.verification);
      if (r.verification !== null || r.reason === null) return false;
      const unknown = r.reason === "tool_unsettled" || r.reason === "check_in_progress_or_interrupted";
      return r.settled === !unknown && r.state === (unknown ? "unknown" : "unavailable");
    }),
  };
}
