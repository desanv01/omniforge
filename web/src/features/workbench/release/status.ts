import { z } from "zod";

export const stages = ["source", "inventory", "dry_run", "differences", "recovery", "decision"] as const;

// Only single-line labels and instructions belong in this view. Never accept a path or URL.
const description = z
  .string()
  .trim()
  .min(1)
  .max(500)
  .refine((value) => !/[/\\\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value));
const timestamp = z.iso
  .datetime({ offset: true })
  .refine((value) => /(?:Z|\+00:00)$/.test(value))
  .nullable();
const total = z.int().nonnegative();

export const releaseStatus = z.strictObject({
  edition: description,
  workspace: description,
  last_clean_stop: timestamp,
  verified_backup: timestamp,
  free_bytes: total.nullable(),
  stage: z.enum(stages),
  checkpoint: description.nullable(),
  source: description.nullable(),
  destination: description.nullable(),
  counts: z
    .strictObject({
      converted: total,
      archived: total,
      excluded: total,
      unsupported: total,
      conflicting: total,
    })
    .nullable(),
  blockers: z.array(description).max(100),
  next_action: description,
  return_route: description,
  synthetic: z.boolean(),
});

export type ReleaseStatus = z.infer<typeof releaseStatus>;
