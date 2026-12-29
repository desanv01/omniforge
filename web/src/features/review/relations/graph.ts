import { z } from "zod";

export const predicates = ["contains", "references", "precedes", "related_to"] as const;
export const statuses = ["confirmed", "disputed", "unresolved"] as const;
export const sources = ["declared", "extracted", "inferred", "unknown"] as const;
export const stances = ["support", "contradiction", "unresolved"] as const;
const id = z.string().uuid();
const sha = z.string().regex(/^[a-f0-9]{64}$/);
const kind = z.enum(["link", "browser", "member", "finding"]);
const basic = z.object({ id, kind: z.enum(["asset", ...kind.options]), label: z.string() });
const selection = z
  .object({
    id,
    label: z.string(),
    node_ids: z.array(id).min(1).max(64),
    edge_ids: z.array(id).max(64),
    head_ids: z.array(id).max(64),
  })
  .refine(
    (value) =>
      new Set(value.edge_ids).size === value.edge_ids.length &&
      value.head_ids.every((entry) => value.edge_ids.includes(entry)),
  );
export const options = z.object({ nodes: z.array(basic), selections: z.array(selection) }).refine((value) => {
  const visible = new Set(value.nodes.map((node) => node.id));
  return value.selections.every((row) => row.node_ids.every((key) => visible.has(key)));
});
export type Options = z.infer<typeof options>;
export type Option = Options["nodes"][number];
export const query = z.object({
  selection_id: id,
  root: id,
  edge_id: id.optional(),
  radius: z.int().min(1).max(4),
  predicate: z.enum(predicates).nullable(),
  status: z.enum(statuses).nullable(),
});
export type Query = z.infer<typeof query>;
const review = z.object({ status: z.enum(statuses), provenance: z.enum(sources), reason: z.string() });
const asset = basic.extend({
  kind: z.literal("asset"),
  aliases: z.array(z.string()).max(8),
  observed_at: z.string().nullable(),
  freshness: z.enum(["current", "stale", "unknown"]),
  ...review.shape,
});
const pin = z.object({
  id,
  kind,
  start_byte: z.int().nonnegative(),
  end_byte: z.int().positive(),
  passage_sha256: sha,
  sequence: z.int().nonnegative().optional(),
  member_id: id.optional(),
  finding_id: id.optional(),
  side: z.enum(["page", "member"]).optional(),
});
const anchor = basic.extend({ kind, pin, text: z.string() });
const citation = z.object({ id, stance: z.enum(stances) });
const edge = review.extend({
  id,
  source: id,
  target: id.nullable(),
  selection_id: id,
  predicate: z.enum(predicates),
  citations: z.array(citation).min(1).max(8),
  revision: z.int().positive(),
  previous_id: id.nullable(),
  valid_from: z.string().nullable(),
  valid_until: z.string().nullable(),
});
export type Edge = z.infer<typeof edge>;
const graph = z.object({
  schema_version: z.literal(1),
  query,
  nodes: z
    .array(z.union([asset, anchor]))
    .min(1)
    .max(64),
  edges: z.array(edge).max(64),
  partial: z.boolean(),
  reasons: z.array(z.string()),
});
export type Graph = z.infer<typeof graph>;
export const envelope = z.object({ payload: z.string().max(65536), reportSha256: sha, report_sha256: sha });
export type Envelope = z.infer<typeof envelope>;
export type Checked = { graph: Graph; envelope: Envelope };
const encoder = new TextEncoder();
async function digest(bytes: Uint8Array<ArrayBuffer>) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (value) =>
    value.toString(16).padStart(2, "0"),
  ).join("");
}
function requireValue(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid relationship projection");
}
export function safeNumbers(value: string) {
  // Reject ambiguous decimal/exponent forms before JSON.parse rounds them.
  const parts = value.match(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g) ?? [];
  return parts.every((part) => part.startsWith('"') || (/^\d+$/.test(part) && Number.isSafeInteger(Number(part))));
}
export async function validateGraph(
  result: Envelope,
  verified: Envelope,
  scope: Query,
  allowed: Option[],
): Promise<Checked> {
  requireValue(
    result.payload === verified.payload &&
      result.reportSha256 === verified.reportSha256 &&
      result.report_sha256 === verified.report_sha256,
  );
  const bytes = encoder.encode(verified.payload);
  requireValue(bytes.length <= 65536 && (await digest(bytes)) === result.reportSha256 && safeNumbers(result.payload));
  const data = graph.parse(JSON.parse(verified.payload));
  requireValue(
    JSON.stringify(data.query) === JSON.stringify(query.parse(scope)) && data.partial === !!data.reasons.length,
  );
  const ids = new Set(data.nodes.map((node) => node.id));
  if (scope.edge_id) {
    const item = data.edges[0];
    requireValue(!data.partial && data.edges.length === 1 && item.id === scope.edge_id && item.previous_id === null);
    const endpoints = new Set([item.source, item.target, ...item.citations.map((value) => value.id)]);
    requireValue(data.nodes.every((node) => endpoints.has(node.id)));
  }
  requireValue(
    (scope.edge_id
      ? scope.predicate === null && scope.status === null && allowed.some((option) => option.id === scope.root)
      : ids.has(scope.root)) &&
      ids.size === data.nodes.length &&
      new Set(data.edges.map((entry) => entry.id)).size === data.edges.length,
  );
  for (const node of data.nodes) {
    requireValue(
      allowed.some((option) => option.id === node.id && option.kind === node.kind && option.label === node.label),
    );
    if (node.kind === "asset") continue;
    const content = encoder.encode(node.text);
    requireValue(
      node.pin.kind === node.kind &&
        content.length > 0 &&
        content.length <= 4096 &&
        node.pin.end_byte - node.pin.start_byte === content.length &&
        node.pin.passage_sha256 === (await digest(content)),
    );
  }
  for (const item of data.edges) {
    requireValue(
      item.selection_id === scope.selection_id &&
        ids.has(item.source) &&
        (item.target ? ids.has(item.target) : item.status === "unresolved"),
    );
    requireValue(
      (!scope.predicate || item.predicate === scope.predicate) && (!scope.status || item.status === scope.status),
    );
    requireValue(item.citations.every((ref) => data.nodes.some((node) => node.kind !== "asset" && node.id === ref.id)));
  }
  return { graph: data, envelope: verified };
}
