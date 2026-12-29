import { z } from "zod";

import type { StageRecord } from "../stage-client";
import type { PendingScan } from "./scan-session";

const count = z.int().nonnegative();
const uuid = z.string().uuid();
// Match caseIdentifier for restored association IDs without RFC version bits.
export const associationIdentifier = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
  .refine((value) => value !== "00000000-0000-0000-0000-000000000000");
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const range = z.object({ start_byte: count, end_byte: count });
const pin = range.extend({ passage_sha256: hash });
export const passage = pin.extend({ text: z.string(), next_byte: count.nullable(), line: z.int().positive() });
export type Passage = z.infer<typeof passage>;
export const citation = pin.extend({ snapshot_id: uuid, member_id: uuid });
export type Citation = z.infer<typeof citation>;
const member = z.object({
  id: uuid,
  path: z.string(),
  bytes: count.max(1048576),
  sha256: hash,
  encoding: z.enum(["utf-8", "utf-8-bom", "binary"]),
  newline: z.enum(["lf", "crlf", "mixed", "none"]),
  editable: z.boolean(),
});
const selection = z.object({
  mode: z.enum(["files", "bundle"]),
  repository: z.string(),
  revision: z.string().nullable(),
  origins: z
    .array(z.object({ association_id: associationIdentifier, association_revision: count, sha256: hash }))
    .max(32),
});
export type Selection = z.infer<typeof selection>;
export const snapshot = z.object({
  selection,
  tree_sha256: hash,
  snapshot_sha256: hash,
  manifest_sha256: hash,
  repository: z.string(),
  revision: z.string().nullable(),
  issuer: z.string(),
  local_revision: z.string(),
  enumeration: z.string(),
  total_bytes: count.max(8388608),
  members: z.array(member).min(1).max(32),
});
export type Snapshot = z.infer<typeof snapshot>;
export type Member = z.infer<typeof member>;
export const coverage = z
  .object({
    planned: count,
    eligible: count,
    reviewed: count,
    skipped: count,
    malformed: count,
    truncated: count,
  })
  .refine(
    (row) =>
      row.planned === row.eligible + row.skipped && row.eligible === row.reviewed + row.malformed + row.truncated,
  );
export type Coverage = z.infer<typeof coverage>;
const finding = pin.extend({
  id: uuid,
  member_id: uuid,
  message: z.string(),
  confidence: z.string(),
  severity: z.literal("low"),
});
export type Finding = z.infer<typeof finding>;
export const scan = z.object({
  snapshot_id: uuid,
  method: z.string(),
  version: z.string(),
  coverage,
  members: z.array(
    z.object({
      member_id: uuid,
      outcome: z.string(),
      reason: z.string().nullable(),
      locations: z.array(range.extend({ kind: z.string(), label: z.string() })),
    }),
  ),
  findings: z.array(finding),
});
export type Scan = z.infer<typeof scan>;
export type ScanTarget = {
  snapshotId: string;
  digest: string;
} & (
  | { state: "saved"; id: string; operation?: string }
  | { state: "pending" | "unconfirmed" | "canceled" | "failed" | "capacity" | "stale"; operation: string }
);

export async function submitScan(
  source: RecordOf<Snapshot>,
  signal: AbortSignal,
  submit: (snapshotId: string, operation: string) => Promise<string>,
  refresh: (target: PendingScan) => Promise<PendingScan | undefined>,
  publish: (target: ScanTarget) => void,
  version = 0,
  reserve?: (operation: string) => Promise<void>,
) {
  signal.throwIfAborted();
  const target = {
    operation: crypto.randomUUID(),
    snapshotId: source.id,
    digest: source.data.snapshot_sha256,
    version,
  };
  if (reserve) await reserve(target.operation);
  signal.throwIfAborted();
  publish({ ...target, state: "pending" });
  let final: PendingScan;
  try {
    const id = await submit(target.snapshotId, target.operation);
    final = { ...target, state: "saved", id };
  } catch (error) {
    signal.throwIfAborted();
    const status = error instanceof Error && "status" in error ? error.status : undefined;
    if (status === 401 || status === 403 || status === 404) throw error;
    if (status === 409) final = { ...target, state: "stale" };
    else if (status === 413) final = { ...target, state: "capacity" };
    else if (status === 422) final = { ...target, state: "failed" };
    else if (error instanceof Error && error.name === "AbortError") final = { ...target, state: "canceled" };
    else final = { ...target, state: "unconfirmed" };
  }
  signal.throwIfAborted();
  // Keep the receipt even if the state read failed. A later refresh only reads.
  try {
    final = (await refresh(final)) ?? final;
  } finally {
    if (!signal.aborted) publish(final);
  }
}

// The journal permits one scan per snapshot. A matching record without a receipt
// can be inspected, but does not prove that this particular submission succeeded.
export function resolveScan(target: ScanTarget, snapshots: RecordOf<Snapshot>[], scans: RecordOf<Scan>[]) {
  const source = snapshots.find((row) => row.id === target.snapshotId);
  if (!source || source.data.snapshot_sha256 !== target.digest)
    return { message: "The selected revision changed or is unavailable. Reopen Source and check the revision." };
  const prefix = `Python scan · source #${source.seq} · `;
  if (target.state === "pending") return { message: `${prefix}Waiting for the scan receipt…` };
  const candidates = scans.filter((row) => row.data.snapshot_id === source.id);
  const result = candidates.length === 1 ? candidates[0] : undefined;
  if (target.state === "saved" && result?.id !== target.id)
    return { message: `${prefix}The saved result is missing. Refresh Review to check again.` };
  const outcome = {
    saved: "Completed.",
    unconfirmed: "Receipt unconfirmed.",
    canceled: "Request canceled. The scan may still have finished.",
    stale: "Review changed. This request was refused.",
    capacity: "The storage or transfer limit prevented the scan.",
    failed: "The scan failed.",
  }[target.state];
  if (!result) return { message: `${prefix}${outcome} No result verified. Refresh Review to check again.` };
  const count = result.data.findings.length;
  const summary = result.data.coverage.reviewed
    ? `${count} ${count === 1 ? "observation" : "observations"} in the saved result.`
    : "No members reviewed. No assessment available.";
  return { result, message: `${prefix}${outcome} ${summary}` };
}
export const verdicts = ["confirmed", "disputed", "unresolved", "retest"] as const;
export const severities = ["low", "medium", "high"] as const;
export const decision = z.object({
  scan_id: uuid,
  finding_id: uuid,
  revision: z.int().positive(),
  status: z.enum(verdicts),
  severity: z.enum(severities),
  reason: z.string(),
  contradiction: citation.nullable(),
});
export type Decision = z.infer<typeof decision>;
export type RecordOf<T> = Omit<StageRecord, "data"> & { data: T };
export function records<T>(items: StageRecord[], kind: string, schema: z.ZodType<T>): RecordOf<T>[] {
  return items
    .filter((item) => item.kind === kind && !item.archived)
    .flatMap((item) => {
      const parsed = schema.safeParse(item.data);
      return parsed.success ? [{ ...item, data: parsed.data }] : [];
    })
    .sort((a, b) => b.seq - a.seq);
}
export function historical(current: RecordOf<Snapshot>, all: RecordOf<Snapshot>[]) {
  return all.some((row) => row.seq > current.seq && row.data.repository === current.data.repository);
}
export function pinOf(snapshot_id: string, member_id: string, value: Passage) {
  const { start_byte, end_byte, passage_sha256 } = value;
  return { snapshot_id, member_id, start_byte, end_byte, passage_sha256 };
}
