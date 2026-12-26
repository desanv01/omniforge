import { z } from "zod";

import { type Client, caseIdentifier as id, verify } from "@/features/cases/client";

import { count, hash, matches, type Origin, origin, rev, timestamp } from "./research-contracts";

const text = z.string();
const key = text.regex(/^CVE-[0-9]{4}-[0-9]{4,19}$/);
const kind = z.enum(["kev", "inventory"]);
const status = z.enum(["reviewing", "relevant", "dismissed", "needs_evidence"]);
const priority = z.enum(["low", "normal", "high", "urgent"]);
const snapshot = z.object({
  id,
  kind,
  publisher: text,
  title: text,
  revision: rev,
  origin,
  digest: hash,
  source_version: z.union([text, z.int()]),
  source_at: text,
  retrieved_at: text,
  age_days: count,
  total: count,
  added: count,
  updated: count,
  withdrawn: count,
  reappeared: count,
});
const summary = z.object({
  id: key,
  title: text,
  vendor: text,
  product: text,
  date_added: text.nullable(),
  date_disputed: z.boolean(),
  revision: rev,
  digest: hash,
  withdrawn: z.boolean(),
  state: z.enum([...status.options, "new", "withdrawn"]),
  priority: priority.nullable(),
  decision_id: id.nullable(),
});
const review = z.object({
  id: key,
  expected_case_revision: rev,
  snapshot_id: id,
  item_digest: hash,
  previous_id: id.nullable(),
  inventory_id: id.nullable(),
  state: status,
  priority,
  reason: text,
  note: text.nullable(),
  asset_id: text.nullable(),
  finding: origin.nullable(),
  link_case: z.boolean(),
});
const decision = review.extend({
  decision_id: id,
  decision_sha256: hash.optional(),
  revision: rev,
  created_at: timestamp,
  asset_digest: hash.nullable(),
});
const basis = z.enum(["observed", "inferred", "owner_entered"]);
const hint = z.object({
  asset_id: text,
  digest: hash,
  revision: rev,
  status: z.enum(["product_hint", "unknown", "conflict", "stale", "unrelated"]),
  versions: z.array(text),
  basis: z.array(basis),
  stale: z.boolean(),
  applicability: z.literal("unknown"),
  assertions: z.array(
    z.object({
      asset_id: text,
      vendor: text.nullable(),
      product: text.nullable(),
      version: text.nullable(),
      basis,
      observed_at: text,
      source: text,
    }),
  ),
});
const inbox = z.object({
  case_id: id,
  kev: snapshot.nullable(),
  inventory: snapshot.nullable(),
  total: count,
  items: z.array(summary).max(100),
});
const detail = z.object({
  case_id: id,
  snapshot,
  inventory: snapshot.nullable(),
  current: z.boolean(),
  item: summary,
  passage: z
    .object({ start: count, end: rev, digest: hash, kind: z.enum(["record", "identifier"]) })
    .refine((p) => p.end > p.start && p.end - p.start <= 65536 && p.end <= 25 * 1024 * 1024)
    .optional(),
  excerpt: text,
  required_action: text,
  due_date: text.nullable(),
  ransomware: text.nullable(),
  notes: text,
  references: z.array(text),
  cwes: z.array(text),
  severity: z.null(),
  display_severity: z.literal("unknown"),
  hints: z.array(hint),
  decisions: z.array(decision),
  versions: z.array(snapshot),
});
export type Inbox = z.infer<typeof inbox>;
export type Snapshot = z.infer<typeof snapshot>;
export type Detail = z.infer<typeof detail>;
export type Review = z.infer<typeof review>;
export type Filter = { search: string; recent_days: number | null; offset: number; limit: number };

export function advisory(api: Client, caseId: string) {
  const service = api.defense(caseId);
  return {
    list: (filter: Filter) =>
      service.inspect(
        "advisories/list",
        filter,
        inbox.refine((o) => o.case_id === caseId && o.items.length <= filter.limit),
      ),
    item: (cve: string, snapshot_id: string | null = null) =>
      service.inspect(
        "advisories/item",
        { id: key.parse(cve), snapshot_id },
        detail.refine(
          (d) =>
            d.case_id === caseId &&
            d.item.id === cve &&
            d.snapshot.kind === "kev" &&
            (snapshot_id === null ? d.current : d.snapshot.id === snapshot_id),
        ),
      ),
    async importFile(
      kind: Snapshot["kind"],
      origin: Origin,
      expected_case_revision: number,
      previous_id: string | null,
    ) {
      const saved = await service.post(
        "advisories/import",
        { kind, origin, expected_case_revision, previous_id },
        z.object({ case_id: id, snapshot, duplicate: z.boolean() }),
      );
      verify(
        saved.case_id === caseId &&
          saved.snapshot.kind === kind &&
          (saved.duplicate || matches(saved.snapshot.origin, origin)),
      );
      return saved;
    },
    async review(input: Review) {
      const saved = await service.post("advisories/review", input, z.object({ case_id: id, decision }));
      const d = saved.decision;
      verify(
        saved.case_id === caseId &&
          d.id === input.id &&
          d.snapshot_id === input.snapshot_id &&
          d.previous_id === input.previous_id &&
          d.item_digest === input.item_digest &&
          d.state === input.state,
      );
      return d;
    },
  };
}
