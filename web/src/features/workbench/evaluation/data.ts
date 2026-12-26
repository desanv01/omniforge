import { z } from "zod";

import type { Saved, Snapshot } from "../findings/data";

export const scopes = ["documents", "tasks", "detection"] as const;
export const versions = ["exact-v1", "lexical-v1", "regression-v1"] as const;
const scope = z.enum(scopes);
export type Scope = z.infer<typeof scope>;
const active = z.enum(["exact-v1", "lexical-v1"]);
const challenger = z.enum(["lexical-v1", "regression-v1"]);
const id = z.string().regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const count = z.int().nonnegative();
const citation = z.object({
  origin: z.string(),
  choice: count,
  start_byte: count,
  end_byte: count,
  passage_sha256: hash,
});
const score = z.object({
  total: count,
  correct: count,
  unknown: count,
  evaluated: count,
  tp: count,
  fp: count,
  tn: count,
  fn: count,
  citation_fidelity: z.object({ correct: count, assessed: count }),
  pairs: z.array(z.object({ input_sha256: hash, citation: citation.nullable(), correct: z.boolean().nullable() })),
});
const scores = z.record(z.enum(versions), score);
const decision = z.object({
  eligible: z.boolean(),
  decision: z.enum(["eligible", "inconclusive", "rejected"]),
  reasons: z.array(z.string()),
});
const base = z.object({
  scope,
  case_id: id,
  baseline: z.literal("exact-v1"),
  selected: challenger.nullable(),
  tuning: scores,
  limits: z.string(),
  policy: z.string(),
  versions: z.record(z.string(), z.string()),
  budget: z.record(z.string(), count),
  measurements: z.record(
    z.enum(versions),
    z.array(z.object({ latency_us: count.nullable(), retained_bytes: count.nullable() })),
  ),
});
const tuning = base.extend({ stage: z.literal("tuning") }).strict();
const paired = base.extend({
  stage: z.literal("paired"),
  held_out: scores,
  candidates: z.record(challenger, decision),
  input_sha256: hash,
  plan_sha256: hash,
  answers_sha256: hash,
  resource_basis: z.string(),
  cost_basis: z.string(),
});
const change = z.object({
  scope,
  case_id: id,
  prior_version: active,
  version: active,
  reason: z.string(),
  limits: z.string(),
});
const promotion = change.extend({ experiment_id: id, candidate: challenger, previous_id: id.nullable() });
const rollback = change.extend({ promotion_id: id });
const ranking = z.object({ indices: z.array(count), version: active, previous_id: id.nullable() });
export type Preview = z.infer<typeof tuning>;
export type Paired = z.infer<typeof paired>;
export type Change = z.infer<typeof promotion | typeof rollback>;
export type Entry = Saved<Paired | Change>;
export type Pointer = { version: z.infer<typeof active>; previous_id: string | null };
export function verifyRanking(result: unknown, pointer: Pointer, choices: string[]) {
  const { indices, version, previous_id } = ranking.parse(result);
  if (
    version !== pointer.version ||
    previous_id !== pointer.previous_id ||
    new Set(indices).size !== indices.length ||
    indices.some((i) => i >= choices.length)
  )
    throw new Error("Stale suggestion result.");
  return indices.map((index) => ({ index, text: choices[index] }));
}
function verifyScores(data: Preview | Paired) {
  for (const name of versions) {
    const groups = data.stage === "tuning" ? [data.tuning[name]] : [data.tuning[name], data.held_out[name]];
    let total = 0;
    for (const score of groups) {
      if (
        score.total !== score.pairs.length ||
        score.total !== score.evaluated + score.unknown ||
        score.tp + score.fp + score.tn + score.fn !== score.evaluated ||
        score.correct !== score.pairs.filter((p) => p.correct).length ||
        score.unknown !== score.pairs.filter((p) => p.correct === null).length
      )
        throw new Error("Incomplete comparison.");
      total += score.total;
    }
    if (total !== data.measurements[name].length) throw new Error("Incomplete measurement history.");
  }
}
export function preview(value: unknown, caseId: string, expected: Scope) {
  const result = tuning.parse(value);
  if (result.case_id !== caseId || result.scope !== expected) throw new Error("Wrong experiment scope.");
  verifyScores(result);
  return result;
}
export function evaluations(state: Snapshot, caseId: string) {
  const rows: Entry[] = [];
  for (const row of state.records) {
    if (!["experiment", "promote", "rollback"].includes(row.kind)) continue;
    const decisionSchema = row.kind === "promote" ? promotion : rollback;
    const data = (row.kind === "experiment" ? paired : decisionSchema).parse(row.data);
    if (data.case_id !== caseId) throw new Error("Wrong case.");
    if ("stage" in data) verifyScores(data);
    else {
      const { pointer, latest, eligible } = current(rows, data.scope);
      if (data.prior_version !== pointer.version) throw new Error("Outdated comparison.");
      if ("promotion_id" in data) {
        if (
          data.promotion_id !== pointer.previous_id ||
          data.version !== "exact-v1" ||
          data.prior_version === "exact-v1"
        )
          throw new Error("Wrong rollback.");
      } else if (
        data.previous_id !== pointer.previous_id ||
        data.experiment_id !== latest?.id ||
        data.candidate !== eligible ||
        data.version !== eligible
      )
        throw new Error("Wrong decision.");
    }
    rows.push({ ...row, data });
  }
  return rows;
}

export function current(rows: Entry[], scope: Scope) {
  const history = rows.filter((r) => r.data.scope === scope).reverse();
  const head = history.find((r): r is Saved<Change> => "version" in r.data);
  const latest = history.find((r): r is Saved<Paired> => "stage" in r.data);
  const pointer: Pointer = { version: head?.data.version ?? "exact-v1", previous_id: head?.id ?? null };
  const selected = latest?.data.selected;
  const fresh = latest && latest.generation > (head?.generation ?? 0);
  const result = selected && latest?.data.candidates[selected];
  const eligible =
    fresh &&
    pointer.version === "exact-v1" &&
    selected === "lexical-v1" &&
    result?.eligible &&
    result.decision === "eligible" &&
    !result.reasons.length
      ? selected
      : null;
  return { history, latest, head, pointer, eligible };
}

export function validChoices(query: string, choices: string[]) {
  const bytes = (value: string) => new TextEncoder().encode(value).length;
  return (
    !!query.trim() &&
    bytes(query) <= 256 &&
    choices.length > 0 &&
    choices.length <= 128 &&
    choices.every((text) => !!text.trim() && bytes(text) <= 1536) &&
    bytes(choices.join("")) <= 65536
  );
}
