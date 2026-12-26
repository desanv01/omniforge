import { z } from "zod";

import { type Artifact, caseIdentifier as id } from "@/features/cases/client";

export const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const rev = z.int().positive();
export const count = z.int().nonnegative();
export const timestamp = z.string().refine((s) => Number.isFinite(Date.parse(s)));
export const origin = z.object({ association_id: id, association_revision: rev, sha256: hash });
export type Origin = z.infer<typeof origin>;
export function pin(file: Artifact): Origin {
  return { association_id: file.id, association_revision: file.revision, sha256: file.sha256 };
}
export function matches(a: Origin, b: Origin) {
  return (
    a.association_id === b.association_id && a.association_revision === b.association_revision && a.sha256 === b.sha256
  );
}
export const catalogCitation = origin
  .extend({ start: count, end: rev })
  .refine((r) => r.start < r.end && r.end - r.start <= 65536 && r.end <= 25 * 1024 * 1024);
export const citation = catalogCitation.refine((r) => r.end <= 2097152);
export type Citation = z.infer<typeof citation>;
export const advisoryBasis = z.object({
  id: z.string().regex(/^CVE-[0-9]{4}-[0-9]{4,19}$/),
  item_revision: rev,
  item_digest: hash,
  decision_id: id,
  decision_revision: rev,
  decision_sha256: hash,
  snapshot_id: id,
  snapshot_revision: rev,
  snapshot_digest: hash,
  passage_kind: z.enum(["record", "identifier"]),
  passage_sha256: hash,
});
export type AdvisorySeed = { title: string; citation: Citation; review: z.infer<typeof advisoryBasis> };
