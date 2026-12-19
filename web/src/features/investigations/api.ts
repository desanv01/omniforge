import { z } from "zod";

import {
  CaseError,
  type CaseRecord,
  type Client,
  digest,
  caseIdentifier as id,
  json,
  verify,
} from "@/features/cases/client";

const count = z.int().nonnegative();
const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const time = z.string().refine((s) => Number.isFinite(Date.parse(s)));
const role = z.enum(["investigator", "verifier", "reporter", "chat", "diagnostic"]);
const text = z.string().max(65536);
const decision = z.enum(["agree", "disagree", "comment"]);
const status = z.object({
  model: z.literal("deepseek-flash"),
  credential: z.string(),
  transport: z.enum(["fixture", "live"]),
  generation: count,
  price_revision: z.string(),
  spent_microusd: count,
  reserved_microusd: count,
  daily_limit_microusd: count,
  holds: z.array(z.object({ id, role, reserved_microusd: count, created_at: time })).optional(),
});
const range = z
  .object({ association_id: id, revision: z.int().positive(), sha256, start: count, end: z.int().positive() })
  .refine((p) => p.start < p.end && p.end - p.start <= 4096);
const citation = z
  .object({ ...range.shape, alias: z.string().regex(/^E[1-8]$/), passage_sha256: sha256 })
  .refine((p) => range.safeParse(p).success);
const citations = z
  .array(citation)
  .max(8)
  .refine(
    (items) =>
      new Set(items.map((p) => p.alias)).size === items.length &&
      items.reduce((n, p) => n + p.end - p.start, 0) <= 12000,
  );
const preview = z.object({
  id,
  body: z.string().min(1).max(262144),
  sha256,
  role,
  expires_at: time,
  estimated_input: count,
  max_tokens: count,
  reserved_microusd: count,
  redactions: count,
  passages: citations,
});
const payload = z.object({
  model: z.literal("deepseek-flash"),
  max_tokens: count,
  messages: z.tuple([
    z.object({ role: z.literal("system"), content: text }),
    z.object({ role: z.literal("user"), content: text }),
  ]),
});
const result = z.object({
  outcome: z.enum(["answered", "insufficient_data"]),
  summary: text,
  claims: z.array(z.object({ text, supporting: z.array(text), contradicting: z.array(text), uncertainty: text })),
  gaps: z.array(text),
});
const operation = z
  .object({
    id,
    case_id: id.nullable(),
    thread_id: id,
    parent_id: id.nullable(),
    role,
    question: text,
    status: z.enum([
      "queued",
      "leased",
      "running",
      "completed",
      "uncertain",
      "failed",
      "canceled",
      "paused",
      "interrupted",
      "expired",
      "reconciled",
    ]),
    reason: z.string().nullish(),
    settling: z.boolean().optional(),
    created_at: time,
    passages: citations,
    result: result.nullable(),
    usage: z
      .object({ input_tokens: count.nullable(), output_tokens: count.nullable(), cached_tokens: count.nullable() })
      .nullable(),
    cost_microusd: count.nullable(),
    reserved_microusd: count,
    branch: z.boolean(),
    promoted: z.boolean(),
    review: z.object({ decision, text }).nullable(),
    restored: z.boolean().optional(),
  })
  .refine((op) => {
    if ((op.status === "completed") !== Boolean(op.result)) return false;
    if (!op.case_id && (op.passages.length || !["diagnostic", "chat"].includes(op.role))) return false;
    if (op.case_id && ["diagnostic", "chat"].includes(op.role)) return false;
    const aliases = new Set(op.passages.map((p) => p.alias));
    return (
      !op.result || op.result.claims.every((c) => [...c.supporting, ...c.contradicting].every((a) => aliases.has(a)))
    );
  });
const summary = z.object({ id, title: text, archived: z.boolean(), restored: z.boolean().optional() });
const list = z.object({ items: z.array(summary.extend({ updated_at: time })) });
const thread = summary.extend({
  items: z.array(operation),
  promotions: z
    .array(z.object({ operation_id: id, parent_id: id, created_at: time.nullable() }))
    .optional()
    .default([]),
});
export type Role = z.infer<typeof role>;
export type Decision = z.infer<typeof decision>;
export type Status = z.infer<typeof status>;
export type Citation = z.infer<typeof citation>;
export type Selection = z.infer<typeof range>;
export type Operation = z.infer<typeof operation>;
export type Thread = z.infer<typeof thread>;
export type Index = z.infer<typeof list>["items"];
type Request = {
  role: Role;
  question: string;
  case_id: string | null;
  case_revision: number | null;
  passages: Selection[];
  parent_id: string | null;
  branch: boolean;
  memory_ids?: string[];
};
export type Approval = Awaited<ReturnType<typeof prepare>>;
export type Control = "pause" | "cancel" | "promote" | "review" | "reconcile";
export type Edit = "rename" | "archive" | "unarchive" | "delete";
export const active = (op: Operation) => !!op.settling || ["queued", "leased", "running"].includes(op.status);
export const recoverable = (op: Operation) =>
  !op.restored &&
  !op.result &&
  !active(op) &&
  op.role !== "diagnostic" &&
  ["interrupted", "paused", "expired", "failed", "canceled", "reconciled"].includes(op.status);

const events = z.object({
  items: z.array(z.object({ sequence: count, type: z.string().max(96), created_at: time })).max(128),
});
export type Events = z.infer<typeof events>["items"];
export const loadEvents = async (api: Client, op: Operation) =>
  (await api.ai.read(`/operations/${id.parse(op.id)}/events`, events)).items;

export const money = (n: number | null) =>
  n === null
    ? "Unknown"
    : (n / 1_000_000).toLocaleString("en-US", {
        style: "currency",
        currency: "USD",
        minimumFractionDigits: 2,
        maximumFractionDigits: 6,
      });
export const refreshStatus = (api: Client) => api.ai.read("/status", status);
export async function reconcileHold(api: Client, holdId: string) {
  const result = await api.ai.read(
    `/operations/${id.parse(holdId)}/reconcile`,
    z.object({ id, status: z.literal("reconciled") }),
    json({ confirm: true }, crypto.randomUUID()),
  );
  verify(result.id === holdId);
}
const memory = z.object({
  items: z.array(z.object({ id, text, created_at: time, expires_at: time.nullish(), supersedes: id.nullish() })),
});
export type Memory = z.infer<typeof memory>["items"];
export const unexpired = (entry: Memory[number], now: number) =>
  !entry.expires_at || Date.parse(entry.expires_at) > now;
export const loadMemory = async (api: Client, caseId: string) =>
  (await api.ai.read("/memory?case_id=" + id.parse(caseId), memory)).items.filter((entry) =>
    unexpired(entry, Date.now()),
  );
export const saveMemory = (
  api: Client,
  case_id: string,
  text: string,
  expires_days: number | null = null,
  replaces_id: string | null = null,
) =>
  api.ai.read(
    "/memory",
    z.object({ ok: z.literal(true) }),
    json(
      {
        case_id: id.parse(case_id),
        text,
        expires_days: z.int().min(1).max(365).nullable().parse(expires_days) ?? undefined,
        replaces_id: id.nullable().parse(replaces_id) ?? undefined,
      },
      crypto.randomUUID(),
    ),
  );
export const removeMemory = (api: Client, memoryId: string) =>
  api.ai.read(
    "/memory/" + id.parse(memoryId) + "/remove",
    z.object({ ok: z.literal(true) }),
    json({}, crypto.randomUUID()),
  );
const selections = z
  .array(range)
  .min(1)
  .max(8)
  .refine(
    (rows) =>
      rows.reduce((n, p) => n + p.end - p.start, 0) <= 12000 &&
      rows.every((p, i) => rows.findIndex((v) => sameRange(p, v)) === i),
  );
const savedSets = z.object({
  items: z.array(
    z.object({ id, title: text, case_revision: z.int().positive(), passages: selections, created_at: time }),
  ),
});
export type SavedSet = z.infer<typeof savedSets>["items"][number];
export async function checkRevision(api: Client, item: CaseRecord) {
  if ((await api.getCase(item.id)).revision !== item.revision)
    throw new CaseError("This case changed. Refresh the case and review your selection.");
}
export async function loadSets(api: Client, caseId: string) {
  return (await api.ai.read(`/sets?case_id=${id.parse(caseId)}`, savedSets)).items;
}
export async function saveSet(api: Client, item: CaseRecord, title: string, passages: Selection[]) {
  const body = { case_id: item.id, case_revision: item.revision, title, passages: selections.parse(passages) };
  await checkRevision(api, item);
  await api.ai.read("/sets", z.object({ ok: z.literal(true) }), json(body, crypto.randomUUID()));
}
export const removeSet = (api: Client, setId: string) =>
  api.ai.read(`/sets/${id.parse(setId)}/remove`, z.object({ ok: z.literal(true) }), json({}, crypto.randomUUID()));

export async function verifySet(api: Client, item: CaseRecord, saved: SavedSet) {
  verify(saved.case_revision === item.revision);
  await checkRevision(api, item);
  const ranges = selections.parse(saved.passages);
  for (const p of ranges) {
    await api.passage(item.id, { id: p.association_id, revision: p.revision, sha256: p.sha256 }, p.start, p.end);
  }
  const fresh = (await loadSets(api, item.id)).find((row) => row.id === saved.id);
  verify(
    fresh &&
      fresh.case_revision === saved.case_revision &&
      fresh.passages.length === ranges.length &&
      fresh.passages.every((p, i) => sameRange(p, ranges[i])),
  );
  await checkRevision(api, item);
  api.signal.throwIfAborted();
  return ranges;
}
export const threads = async (api: Client, caseId: string | null) =>
  (await api.ai.read("/threads" + (caseId ? "?case_id=" + id.parse(caseId) : ""), list)).items;

export async function openThread(api: Client, caseId: string | null, threadId: string) {
  const data = await api.ai.read("/threads/" + id.parse(threadId), thread);
  verify(data.id === threadId && data.items.every((op) => op.thread_id === threadId && op.case_id === caseId));
  return data;
}

export async function editThread(api: Client, threadId: string, action: Edit, title?: string) {
  return api.ai.read(
    "/threads/" + id.parse(threadId) + "/edit",
    z.object({ ok: z.literal(true) }),
    json({ action, title }, crypto.randomUUID()),
  );
}

export function sameRange(a: Selection, b: Selection) {
  return (
    a.association_id === b.association_id &&
    a.revision === b.revision &&
    a.sha256 === b.sha256 &&
    a.start === b.start &&
    a.end === b.end
  );
}

export function selectionOf({ association_id, revision, sha256, start, end }: Selection): Selection {
  return { association_id, revision, sha256, start, end };
}

function sameSources(actual: Citation[], expected: Citation[]) {
  return (
    actual.length === expected.length &&
    actual.every(
      (p, i) =>
        p.alias === expected[i].alias && p.passage_sha256 === expected[i].passage_sha256 && sameRange(p, expected[i]),
    )
  );
}

export async function prepare(api: Client, input: Request, parent?: Operation) {
  // A resumed side question belongs to a different thread. Read just its
  // selected parent on preview rather than silently dropping that context.
  const prior =
    parent ??
    (input.branch && input.parent_id
      ? await api.ai.read(`/operations/${id.parse(input.parent_id)}`, operation)
      : undefined);
  if (input.parent_id) {
    verify(
      prior &&
        prior.id === input.parent_id &&
        prior.case_id === input.case_id &&
        prior.status === "completed" &&
        !prior.restored,
    );
  }
  const data = await api.ai.read("/previews", preview, json(input));
  const decoded = payload.safeParse(JSON.parse(data.body));
  const hash = await digest(new TextEncoder().encode(data.body).buffer);
  api.signal.throwIfAborted();
  verify(
    hash === data.sha256 && data.role === input.role && decoded.success && decoded.data.max_tokens === data.max_tokens,
  );
  if (!input.case_id) verify(data.passages.length === 0);
  if (prior && !input.passages.length) {
    verify(sameSources(data.passages, prior.passages));
  } else {
    verify(
      data.passages.length === input.passages.length && input.passages.every((p, i) => sameRange(p, data.passages[i])),
    );
  }
  const originals = [];
  for (const p of data.passages) {
    verify(input.case_id);
    originals.push(await original(api, input.case_id as string, p));
  }
  return { ...data, originals, messages: decoded.data.messages, input, key: crypto.randomUUID() };
}

export async function approve(api: Client, p: Approval) {
  if (Date.now() >= Date.parse(p.expires_at)) throw new CaseError("Approval expired. Prepare a fresh preview.");
  const op = await api.ai.read("/previews/" + p.id + "/approve", operation, json({ sha256: p.sha256 }, p.key));
  verify(
    op.case_id === p.input.case_id &&
      op.role === p.role &&
      op.parent_id === p.input.parent_id &&
      op.branch === p.input.branch &&
      sameSources(op.passages, p.passages),
  );
  return op;
}

export async function observe(api: Client, prior: Operation, action?: Control, body: unknown = {}) {
  const path = "/operations/" + id.parse(prior.id);
  const op = await api.ai.read(
    path + (action ? "/" + action : ""),
    operation,
    action ? json(body, crypto.randomUUID()) : undefined,
  );
  verify(
    op.id === prior.id && op.thread_id === prior.thread_id && op.case_id === prior.case_id && op.role === prior.role,
  );
  return op;
}

export function original(api: Client, caseId: string, p: Citation) {
  return api.passage(caseId, { id: p.association_id, revision: p.revision, sha256: p.sha256 }, p.start, p.end, {
    digest: p.passage_sha256,
  });
}

export async function restoreDraft(api: Client, op: Operation, item?: CaseRecord) {
  verify(recoverable(op) && op.case_id === (item?.id ?? null));
  const current = await observe(api, op);
  verify(
    recoverable(current) &&
      current.status === op.status &&
      current.parent_id === op.parent_id &&
      current.branch === op.branch &&
      current.question === op.question &&
      sameSources(current.passages, op.passages),
  );
  if (item) {
    await checkRevision(api, item);
    for (const p of current.passages) await original(api, item.id, p);
    await checkRevision(api, item);
  }
  api.signal.throwIfAborted();
  return {
    question: current.question,
    passages: current.passages.map(selectionOf),
    intent: { role: current.role, parent_id: current.parent_id, branch: current.branch },
  };
}
