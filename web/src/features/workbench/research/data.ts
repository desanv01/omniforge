import { z } from "zod";

const id = z
  .string()
  .regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/)
  .refine((value) => value !== "00000000-0000-0000-0000-000000000000");
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const revision = z.int().positive().max(2147483647);
const count = z.int().nonnegative();
const instant = z.iso.datetime({ offset: true });
const origin = z.object({ id, revision, sha256: hash, name: z.string(), bytes: count });
const citation = z.object({
  association_id: id,
  association_revision: revision,
  sha256: hash,
  start_byte: count,
  end_byte: count,
  passage_sha256: hash,
});
const note = citation.extend({ text: z.string().min(1), expires_at: instant.nullish() });
const record = z.object({
  id,
  generation: z.int().positive(),
  case_revision: revision,
  kind: z.string(),
  references: z.array(id),
  created_at: instant,
  data: z.unknown(),
});
const state = z.object({ origins: z.array(origin), records: z.array(record), generation: count });
export const receipt = z.object({ id });
export const researchIntent = z.object({
  action: z.enum(["research_note", "research_correction", "research_delete", "research_expire"]),
  payload: z.record(z.string(), z.unknown()),
});
export const modes = { exact: "Exact text", id: "Exact ID", full_text: "Full text" };
export type Mode = keyof typeof modes;
export type Origin = z.infer<typeof origin>;
export type Citation = z.infer<typeof citation>;
export type Entry = Omit<z.infer<typeof record>, "data"> & { data: z.infer<typeof note> };
export type Thread = { current: Entry; prior: Entry[]; origin: Origin };
export type Scope = { origins: Origin[]; generation: number; threads: Thread[]; retired: number };

// A retired note must never survive merely because its editor was opened.
export function changedDraft(text: string, expiry: string | undefined, original?: Entry["data"]) {
  const changed = text !== original?.text ? text : "";
  if (expiry === undefined) return changed;
  const prior = original?.expires_at ? Date.parse(original.expires_at) : null;
  if ((expiry ? Date.parse(expiry) : null) === prior) return changed;
  const change = expiry ? `Expires at ${expiry} local time` : "Expiry removed";
  return changed ? `${changed}\n${change}` : change;
}
export const pageSize = 25;
export const maxBytes = 8 << 20;

function check(value: unknown): asserts value {
  if (!value) throw new Error("The research snapshot changed.");
}

export function samePassage(left: Citation, right: Citation) {
  return (
    left.association_id === right.association_id &&
    left.association_revision === right.association_revision &&
    left.sha256 === right.sha256 &&
    left.start_byte === right.start_byte &&
    left.end_byte === right.end_byte &&
    left.passage_sha256 === right.passage_sha256
  );
}

// Only the authorized receipt lookup can bind a journal row to this operation.
// Two different submissions can legitimately have identical text and bytes.
export function researchProof(
  raw: unknown,
  revision: number,
  expected: number,
  intent: z.infer<typeof researchIntent>,
  acknowledged?: string,
) {
  const snapshot = state.extend({ saved_id: id.nullable() }).parse(raw);
  const { action, payload } = intent;
  const saved = snapshot.saved_id;
  check(snapshot.generation >= expected && snapshot.generation === snapshot.records.length);
  check(!acknowledged || saved === acknowledged);
  const scope = project(snapshot, revision, saved ?? undefined, action);
  const row = snapshot.records[expected];
  function matches() {
    if (!row || row.kind !== action || row.case_revision !== revision || row.generation !== expected + 1) return false;
    if (action !== "research_note" && row.references[0] !== payload.previous_id) return false;
    if (action === "research_delete" || action === "research_expire") {
      return z.object({ reason: z.string() }).parse(row.data).reason === payload.reason;
    }
    const data = note.parse(row.data);
    return (
      data.text === payload.text &&
      data.expires_at === payload.expires_at &&
      (action !== "research_note" || samePassage(data, citation.parse(payload)))
    );
  }
  // A matching row without a keyed receipt is ambiguous. Fail verification
  // so the caller retains the original key and cannot offer another write.
  check(saved ? row?.id === saved && matches() : !matches());
  return { scope, saved, expected };
}

// Fold the ordered journal before exposing any text. A terminal entry
// retires its entire chain, including every superseded version.
export function project(value: unknown, caseRevision: number, savedId?: string, savedKind?: string): Scope {
  revision.parse(caseRevision);
  const snapshot = state.parse(value);
  const origins = new Map(snapshot.origins.map((row) => [row.id, row]));
  check(origins.size === snapshot.origins.length);
  const seen = new Set<string>();
  const active = new Map<string, Thread>();
  let generation = 0;
  let retired = 0;
  for (const row of snapshot.records) {
    check(
      !seen.has(row.id) &&
        row.case_revision <= caseRevision &&
        row.generation > generation &&
        row.generation <= snapshot.generation,
    );
    seen.add(row.id);
    generation = row.generation;
    if (!row.kind.startsWith("research_")) continue;
    const original = row.kind === "research_note";
    check(row.references.length === (original ? 0 : 1));
    const previous = active.get(row.references[0]);
    if (!original) {
      check(previous);
      active.delete(previous.current.id);
      if (row.kind === "research_delete" || row.kind === "research_expire") {
        retired++;
        continue;
      }
      check(row.kind === "research_correction");
    }
    const data = note.parse(row.data);
    const source = origins.get(data.association_id);
    check(
      source &&
        source.sha256 === data.sha256 &&
        source.revision === data.association_revision &&
        data.start_byte < data.end_byte &&
        data.end_byte <= source.bytes,
    );
    if (previous) {
      check(samePassage(previous.current.data, data));
      previous.prior.push(previous.current);
    }
    active.set(row.id, { current: { ...row, data }, prior: previous?.prior ?? [], origin: source });
  }
  if (savedId) check(snapshot.records.some((entry) => entry.id === savedId && entry.kind === savedKind));
  return {
    origins: snapshot.origins,
    generation: snapshot.generation,
    threads: [...active.values()].reverse(),
    retired,
  };
}

const identity = z.object({
  association_id: id,
  association_revision: revision,
  source_id: id,
  sha256: hash,
  name: z.string(),
  extractor: z.string().min(1),
});
const page = z.int().positive().max(100);
const coverage = z
  .array(
    identity.extend({
      status: z.string(),
      passages: count.max(16384),
      bytes: count.max(maxBytes),
      pages: count.max(100),
      no_text_pages: z.array(page),
      unreadable_pages: z.array(page),
    }),
  )
  .min(1)
  .max(32);
const hit = identity.extend({
  page: page.nullable(),
  row: z.int().positive().nullable(),
  text: z.string(),
  score: count.nullable(),
  start_text: count.nullable(),
  end_text: count.nullable(),
  start_byte: count.nullable(),
  end_byte: count.nullable(),
  citable: z.boolean(),
  passage_sha256: hash.nullable(),
});
const index = z.object({
  generation: id,
  coverage,
  documents: count,
  passages: count.max(16384),
  bytes: count.max(maxBytes),
});
const results = z.object({
  generation: id,
  mode: z.enum(["exact", "full_text", "id"]),
  fallback: z.boolean(),
  coverage,
  offset: count,
  total: count,
  next_offset: count.nullable(),
  hits: z.array(hit).max(pageSize),
});
export type Coverage = z.infer<typeof coverage>;
export type Results = z.infer<typeof results>;
export type Hit = z.infer<typeof hit>;

function verifyCoverage(rows: Coverage, selected: Origin[]) {
  check(rows.length === selected.length && new Set(rows.map((row) => row.association_id)).size === selected.length);
  for (const row of rows) {
    const source = selected.find((item) => item.id === row.association_id);
    check(
      source &&
        source.revision === row.association_revision &&
        source.name === row.name &&
        source.sha256 === row.sha256 &&
        source.bytes === row.bytes,
    );
  }
}

export function verifyIndex(raw: unknown, selected: Origin[]) {
  const data = index.parse(raw);
  verifyCoverage(data.coverage, selected);
  check(
    data.documents === selected.length &&
      data.bytes === selected.reduce((total, row) => total + row.bytes, 0) &&
      data.passages === data.coverage.reduce((total, row) => total + row.passages, 0),
  );
  return data;
}

export function verifySearch(
  raw: unknown,
  selected: Origin[],
  query: string,
  mode: Mode,
  offset: number,
  previous?: Results,
) {
  const data = results.parse(raw);
  verifyCoverage(data.coverage, selected);
  const actualMode = mode === "full_text" && data.fallback ? "exact" : mode;
  check(
    data.mode === actualMode &&
      data.offset === offset &&
      data.hits.length === Math.min(pageSize, data.total - offset) &&
      data.next_offset === (offset + pageSize < data.total ? offset + pageSize : null),
  );
  if (previous)
    check(previous.generation === data.generation && previous.total === data.total && previous.mode === data.mode);
  for (const row of data.hits) {
    const source = data.coverage.find((item) => item.association_id === row.association_id);
    check(
      source &&
        source.sha256 === row.sha256 &&
        source.source_id === row.source_id &&
        source.name === row.name &&
        source.association_revision === row.association_revision &&
        source.extractor === row.extractor,
    );
    if (data.mode === "id") {
      check(
        [row.association_id, row.source_id].includes(query) &&
          !row.text &&
          !row.citable &&
          row.start_byte === null &&
          row.end_byte === null,
      );
      continue;
    }
    check(
      row.start_text !== null &&
        row.end_text === row.start_text + Array.from(row.text).length &&
        row.text.length > 0 &&
        row.passage_sha256 &&
        (data.mode !== "exact" || row.text === query),
    );
    if (row.citable) {
      check(
        row.page === null &&
          row.start_byte !== null &&
          row.end_byte !== null &&
          row.end_byte <= source.bytes &&
          row.end_byte - row.start_byte === new TextEncoder().encode(row.text).length,
      );
    } else check(row.start_byte === null && row.end_byte === null && row.page && row.page <= source.pages);
  }
  return data;
}

export function citationFor(row: Hit): Citation {
  check(row.citable);
  return citation.parse(row);
}

const target = z.object({ selection: id, root: id, label: z.string().trim().min(1) });
export type PassageTarget = z.infer<typeof target>;

export function passageTargets(raw: unknown): PassageTarget[] {
  const { targets } = z.object({ targets: z.array(target) }).parse(raw);
  check(new Set(targets.map((item) => `${item.selection}/${item.root}`)).size === targets.length);
  return targets;
}

export async function verifyPassage(raw: unknown, pin: Citation, expected?: string) {
  const result = z.object({ text: z.string().min(1), passage_sha256: hash }).parse(raw);
  const bytes = new TextEncoder().encode(result.text);
  check(
    bytes.length === pin.end_byte - pin.start_byte &&
      result.passage_sha256 === pin.passage_sha256 &&
      (expected === undefined || expected === result.text),
  );
  const sum = await crypto.subtle.digest("SHA-256", bytes);
  check(Array.from(new Uint8Array(sum), (byte) => byte.toString(16).padStart(2, "0")).join("") === pin.passage_sha256);
  return result.text;
}
