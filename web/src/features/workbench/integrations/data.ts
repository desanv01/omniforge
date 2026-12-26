import { z } from "zod";

import { findings, readers, type Snapshot } from "../findings/data";
import { check, hash, instant, uuid } from "../tasks/use-panel";

const timestamp = "2026-01-02T09:10:00Z";
const registry = {
  splunk: [
    "Splunk read-only",
    "sync",
    "logs.splunk.read",
    { event_id: "training-01", event_type: "4624", timestamp, outcome: "success" },
    "json_logs",
  ],
  windows: [
    "Windows events",
    "sync",
    "logs.windows.read",
    { RecordID: "training-02", EventID: 4624, SystemTime: timestamp, Outcome: "success" },
    "windows_events",
  ],
  search: ["Hosted search", "sync", "search.read", { redacted_query: "training [redacted]", matches: 1 }, null],
  advisory: ["Advisory sync", "sync", "advisory.read", { advisory_id: "training-03", severity: "info" }, null],
  inventory: [
    "Inventory sync",
    "sync",
    "inventory.read",
    { entity: "training-04", category: "training", observed_at: timestamp, freshness: "stale" },
    "inventory",
  ],
  outbound: ["Outbound notifications", "outbound", "notifications.send", { category: "exercise", count: 1 }, null],
  inbound: ["Inbound status", "inbound", "status.receive", { status: "ready" }, null],
  telemetry: ["Telemetry export", "outbound", "telemetry.send", { counter: "exercise_count", count: 1 }, null],
  local: ["Local inbox", "local", "inbox.subscribe", { status: "ready" }, "any"],
} as const;
export type ID = keyof typeof registry;
export const scenarios = {
  success: "Success",
  missing: "Missing service",
  denied: "Access denied",
  expired: "Expired reply",
  late: "Late reply",
  partial: "Partial page",
  unknown_cost: "Unknown cost",
  duplicate: "Duplicate delivery",
};
export type Scenario = keyof typeof scenarios;
const ids = Object.keys(registry) as ID[];
const connector = z.enum(ids);
const scenario = z.enum(Object.keys(scenarios) as Scenario[]);
const count = z.int().nonnegative();
const source = z.strictObject({
  record_id: uuid,
  association_id: uuid,
  kind: z.enum(Object.keys(readers) as (keyof typeof readers)[]),
  observation_id: hash,
  captured_at: instant.nullable(),
});
export type Source = z.infer<typeof source>;
const profile = z.strictObject({
  id: connector,
  label: z.string(),
  direction: z.enum(["sync", "outbound", "inbound", "local"]),
  permission: z.string(),
  state: z.enum(["disabled", "paused", "revoked", "enabled"]),
  consent_version: count,
  cursor: count,
  manual: z.literal(true),
  live: z.literal(false),
});
export type Profile = z.infer<typeof profile>;
const proof = {
  connection_id: connector,
  permission: z.string(),
  window: z.literal("2026-01-02 09:00–09:15 UTC · training data"),
  source: source.nullable(),
  proof: z.literal("offline_fixture"),
};
const receipt = z.strictObject({
  ...proof,
  version: z.literal("offline-integrations-v1"),
  freshness: z.literal("training_only"),
  observation: z.record(z.string(), z.unknown()),
});
const preview = z.strictObject({
  ...proof,
  id: uuid,
  case_id: uuid,
  owner_id: uuid,
  workspace_id: uuid,
  consent_version: count,
  scenario,
  destination: z.string(),
  fields: z.array(z.string()),
  omissions: z.array(z.string()),
  limits: z.strictObject({ records: z.literal(1), bytes: z.literal(4096), seconds: z.literal(30) }),
  cost_ceiling: z.literal(0),
  sample: z.record(z.string(), z.union([z.string(), z.int()])),
  source_id: uuid.nullable(),
  retention: z.string(),
  expires_at: instant,
  approval_digest: hash,
});
export type Preview = z.infer<typeof preview>;
const entry = z.strictObject({
  id: uuid,
  connection_id: z.enum(["inbound", "local"]),
  status: z.literal("ready"),
  received_at: instant,
  read: z.boolean(),
});
const response = z.strictObject({
  connections: z.array(profile).length(ids.length),
  inbox: z.array(entry).max(50),
  outcome: z.enum(["enabled", "disabled", "revoked", "paused", "status", "preview", "read"]).or(scenario),
  preview: preview.nullable(),
});
export const isInbox = (id: ID) => id === "inbound" || id === "local";
export const allowed = (id: ID, item: Source) => id === "local" || registry[id][4] === item.kind;
export const title = (id: ID) => registry[id][0];

function provenance(state: Snapshot, caseId: string) {
  const sources = new Map<string, Source>();
  for (const history of findings(state, caseId).histories) {
    for (const step of history.steps) {
      const data = step.data;
      if (!("evidence" in data)) continue;
      sources.set(
        step.id,
        source.parse({
          record_id: step.id,
          association_id: data.association_id,
          kind: data.kind,
          observation_id: data.observation_id,
          captured_at: data.evidence.observation.fields.utc_timestamp ?? null,
        }),
      );
    }
  }
  return sources;
}
function verifyLink(id: ID, link: Source | null, sources: Map<string, Source>) {
  if (link) check(allowed(id, link) && JSON.stringify(sources.get(link.record_id)) === JSON.stringify(link));
}
function verifyPreview(p: Preview, caseId: string, profiles: Profile[], sources: Map<string, Source>) {
  const id = p.connection_id;
  const row = profiles.find((item) => item.id === id);
  const sample: Record<string, string | number> = registry[id][3];
  check(
    row?.state === "enabled" &&
      row.consent_version === p.consent_version &&
      p.permission === row.permission &&
      p.case_id === caseId &&
      p.destination === `training-${row.direction}-${id}` &&
      p.source_id === (p.source?.record_id ?? null) &&
      Date.parse(p.expires_at) > Date.now() &&
      JSON.stringify(p.fields) === JSON.stringify(Object.keys(sample)) &&
      Object.keys(p.sample).length === p.fields.length &&
      p.fields.every((key) => p.sample[key] === sample[key]) &&
      JSON.stringify(p.omissions) ===
        JSON.stringify(["original files", "credentials", "message text", "personal data", "external traffic"]) &&
      p.retention ===
        (isInbox(id)
          ? "Local status visible for 30 days under current consent."
          : "Keep the offline receipt with the case."),
  );
  verifyLink(id, p.source, sources);
}
export function project(raw: unknown, state: Snapshot, caseId: string) {
  const result = response.parse(raw);
  check(new Set(result.connections.map((item) => item.id)).size === ids.length);
  for (const row of result.connections) {
    const [label, direction, permission] = registry[row.id];
    check(
      row.label === label &&
        row.direction === direction &&
        row.permission === permission &&
        (row.state === "enabled" ? row.consent_version > 0 : row.cursor === 0),
    );
  }
  check(
    new Set(result.inbox.map((item) => item.id)).size === result.inbox.length &&
      result.inbox.every((entry) =>
        result.connections.some((row) => row.id === entry.connection_id && row.state === "enabled"),
      ),
  );
  const sources = provenance(state, caseId);
  check((result.outcome === "preview") === !!result.preview);
  if (result.preview) verifyPreview(result.preview, caseId, result.connections, sources);
  const history = state.records
    .filter((row) => row.kind === "integration_receipt")
    .map((row) => {
      const data = receipt.parse(row.data);
      check(
        !isInbox(data.connection_id) &&
          data.permission === registry[data.connection_id][2] &&
          JSON.stringify(row.references) === JSON.stringify(data.source ? [data.source.record_id] : []),
      );
      verifyLink(data.connection_id, data.source, sources);
      return { ...row, data };
    })
    .reverse();
  return { ...result, sources, history, generation: state.generation };
}
export type Model = ReturnType<typeof project>;
export const transitions = { enable: "enabled", disable: "disabled", pause: "paused", revoke: "revoked" } as const;
export type Action = keyof typeof transitions | "preview" | "confirm" | "read";
export function verifyChange(
  result: Model,
  action: Action,
  row: Profile,
  before: Model,
  body: Record<string, unknown>,
) {
  const current = result.connections.find((item) => item.id === row.id);
  check(current);
  if (action !== "preview" && action !== "confirm" && action !== "read") {
    check(
      result.outcome === transitions[action] &&
        current.state === result.outcome &&
        current.consent_version === row.consent_version + 1,
    );
    return;
  }
  check(current.state === "enabled" && row.state === "enabled" && current.consent_version === row.consent_version);
  if (action === "preview") {
    const p = result.preview;
    check(
      p?.connection_id === row.id &&
        p.scenario === body.scenario &&
        p.source_id === (body.source_id ?? null) &&
        result.generation === before.generation &&
        current.cursor === row.cursor,
    );
  } else if (action === "read") {
    check(
      result.outcome === "read" &&
        result.inbox.some((item) => item.id === body.id && item.connection_id === row.id && item.read),
    );
  } else {
    const p = before.preview;
    check(p && p.id === body.id && row.id === p.connection_id && scenario.safeParse(result.outcome).success);
    if (result.outcome === "success") {
      check(p.scenario === "success" && current.cursor === row.cursor + 1);
      if (isInbox(row.id)) check(result.inbox.some((item) => item.id === p.id && item.connection_id === row.id));
      else
        check(
          result.history.some(
            (item) =>
              item.id === p.id &&
              item.generation > before.generation &&
              item.data.connection_id === row.id &&
              JSON.stringify(item.data.source) === JSON.stringify(p.source),
          ),
        );
    } else
      check(
        current.cursor === row.cursor &&
          !result.history.some((item) => item.id === p.id) &&
          !result.inbox.some((item) => item.id === p.id),
      );
  }
}
