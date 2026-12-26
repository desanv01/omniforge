import { z } from "zod";

import type { Snapshot } from "../findings/data";
import { check, hash, instant, uuid } from "./use-panel";

export const profiles = {
  local: { title: "Local task", proof: "local_fixed", detail: "Compare the training bytes in this application." },
  lab: {
    title: "Isolated lab",
    proof: "isolated_lab",
    detail: "Use the preinstalled, pinned image. Run without a network or host mounts, then verify removal.",
  },
  simulated: {
    title: "Simulated peer",
    proof: "simulated_peer",
    detail: "Simulate one lease and reply in memory. No remote worker connects.",
  },
};
const profile = z.enum(["local", "lab", "simulated"]);
export type Profile = z.infer<typeof profile>;
const line = "OmniForge Workbench integrity exercise v1\n";
const evidence = {
  capability: z.literal("omniforge.fixture.artifact-integrity"),
  version: z.literal("1"),
  bytes: z.literal(line.length),
  sha256: hash,
};
const receipt = z.strictObject({
  ...evidence,
  task_id: uuid,
  profile,
  proof: z.enum(["local_fixed", "isolated_lab", "simulated_peer"]),
  manifest_sha256: hash,
  verdict: z.literal("match"),
  settled: z.literal(true),
});
const preview = z.strictObject({
  ...evidence,
  case_id: uuid,
  workspace_id: uuid,
  owner_id: uuid,
  input: z.literal(line),
  objective: z.literal("Compare the training bytes with their expected SHA-256."),
  destination: z.string(),
  permissions: z.array(z.string()),
  limits: z.strictObject({ seconds: z.literal(60), memory_bytes: z.literal(16777216), output_bytes: z.literal(1024) }),
  cost: z.literal("No paid service"),
  retention: z.literal("Keep the receipt with this case. Discard runtime output."),
  output: z.literal("One integrity receipt after verified settlement."),
});
export const statuses = {
  planned: "Awaiting approval",
  running: "Running",
  cancel_requested: "Stop requested",
  cleanup_pending: "Cleanup unconfirmed",
  canceled: "Canceled",
  expired: "Expired",
  interrupted: "Interrupted",
  failed: "Failed",
  completed: "Completed",
};
const task = z.strictObject({
  id: uuid,
  profile,
  status: z.enum(Object.keys(statuses) as (keyof typeof statuses)[]),
  events: z.array(z.enum([...Object.keys(statuses), "registered", "leased", "settled", "settlement_unknown"])).min(1),
  preview,
  approval_digest: hash.nullable(),
  expires_at: instant.nullable(),
  result: receipt.nullable(),
});
export type Task = z.infer<typeof task>;
export const active = (row: Task) => ["running", "cancel_requested", "cleanup_pending"].includes(row.status);
export function records(state: Snapshot) {
  return state.records
    .filter((row) => row.kind === "task_receipt")
    .map((row) => {
      const data = receipt.parse(row.data);
      check(row.references.length === 0 && data.task_id === row.id && data.proof === profiles[data.profile].proof);
      return { ...row, data };
    })
    .reverse();
}
export async function verify(
  raw: unknown,
  state: Snapshot,
  caseId: string,
  expected: { id?: string; profile?: Profile },
) {
  const row = task.parse(raw);
  const permissions = ["read_training_bytes", "append_integrity_receipt"];
  if (row.profile === "lab") permissions.push("create_and_remove_isolated_container");
  check(
    row.preview.case_id === caseId &&
      (!expected.id || row.id === expected.id) &&
      (!expected.profile || row.profile === expected.profile) &&
      row.preview.destination === profiles[row.profile].proof &&
      JSON.stringify(row.preview.permissions) === JSON.stringify(permissions) &&
      (row.status === "planned" || active(row)) === !!row.expires_at &&
      (row.status === "planned" || !row.approval_digest) &&
      row.events.at(-1) === row.status,
  );
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(line));
  check(Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("") === row.preview.sha256);
  const saved = records(state).find((item) => item.id === row.id);
  check((row.status === "completed") === !!row.result && !!saved === !!row.result);
  if (row.result)
    check(
      saved &&
        saved.data.profile === row.profile &&
        row.preview.sha256 === row.result.sha256 &&
        JSON.stringify(saved.data) === JSON.stringify(row.result),
    );
  return row;
}
