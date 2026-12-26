import { z } from "zod";

import { CaseError, type Client, caseIdentifier as id, verify } from "@/features/cases/client";

import { comparison, type Overview } from "./api";
import { activeFirst, pagePath, pageSize, resultAvailable, type Step, steps } from "./operation-state";
import { hash, origin, rev, timestamp } from "./research-contracts";

const draft = z
  .object({
    action: z.enum(["comparison", "kev_refresh", "splunk_check", "splunk_read"]),
    case_revision: rev,
    request_sha256: hash,
    source_sha256: hash,
    source_revision: rev.nullable(),
    dataset_revision: rev.nullable(),
    dataset_sha256: hash.nullable(),
    comparison_id: id.nullable(),
    comparison_revision: rev.nullable(),
    origins: z.array(origin).max(2),
    credential_generation: rev.nullable(),
    disclosure_sha256: hash.nullable(),
  })
  .refine((d) => {
    if (
      (d.dataset_revision && !d.dataset_sha256) ||
      new Set(d.origins.map((o) => o.association_id)).size !== d.origins.length
    )
      return false;
    if (d.action !== "comparison")
      return (
        !!d.disclosure_sha256 &&
        !d.comparison_id &&
        !d.comparison_revision &&
        d.action.startsWith("splunk_") === !!d.credential_generation
      );
    return (
      !!d.comparison_id &&
      !!d.comparison_revision &&
      !!d.dataset_sha256 &&
      d.origins[0]?.sha256 === d.source_sha256 &&
      d.origins[0].association_revision === d.source_revision &&
      !d.credential_generation &&
      !d.disclosure_sha256
    );
  });
const generation = rev.max(512);
const phase = z.enum([
  "previewed",
  "awaiting_confirmation",
  "reserved",
  "running",
  "staged",
  "committed",
  "paused",
  "stopping",
  "canceled",
  "failed",
  "stale",
  "blocked",
  "unknown",
]);
const status = z
  .object({
    id,
    draft,
    generation,
    state: phase,
    attempt_id: id,
    entry_id: id.nullable(),
    result_sha256: hash.nullable(),
    outstanding: z.boolean(),
    abandoned: z.boolean(),
    external: z.boolean(),
    expires_at: timestamp.nullable(),
    updated_at: timestamp,
    current_session: z.boolean(),
    // No approval digest is consumed by this local replay UI.
  })
  .refine(
    (s) =>
      s.external === (s.draft.action !== "comparison") &&
      (s.state === "committed") === !!s.entry_id &&
      (!s.abandoned || s.state === "unknown") &&
      (!["committed", "staged"].includes(s.state) || !!s.result_sha256) &&
      (s.external
        ? !!s.expires_at
        : !s.expires_at && !s.outstanding && !["unknown", "awaiting_confirmation"].includes(s.state)),
  );
const event = z.object({ sequence: generation, phase: z.enum([...phase.options, "abandoned"]), created_at: timestamp });
const operation = z
  .object({ status, events: z.array(event).min(1).max(512) })
  .refine(
    ({ status: s, events }) =>
      events.length === s.generation &&
      events[0]?.phase === "previewed" &&
      events.at(-1)?.phase === (s.abandoned ? "abandoned" : s.state) &&
      events.every((e, index) => e.sequence === index + 1),
  );
export type Status = z.infer<typeof status>;
export type Operation = z.infer<typeof operation>;
type Saved = Overview["comparisons"][number];

export function operations(api: Client, caseId: string) {
  const http = api.defense(caseId);
  const path = (key: string) => "operations/" + id.parse(key);
  return {
    async list(page = 1) {
      const url = pagePath(page);
      verify(url);
      const rows = await http.get(
        url,
        z
          .array(status)
          .max(pageSize)
          .refine((rows) => new Set(rows.map((s) => s.id)).size === rows.length),
      );
      return activeFirst(rows);
    },
    read: (key: string) =>
      http.get(
        path(key),
        operation.refine((detail) => detail.status.id === key),
      ),
    async create(saved: Saved, expected_case_revision: number) {
      return http.post(
        "operations",
        { comparison_id: saved.id, expected_revision: saved.revision, expected_case_revision },
        status.refine(
          (s) =>
            !s.external &&
            s.draft.comparison_id === saved.id &&
            s.draft.comparison_revision === saved.revision &&
            s.draft.request_sha256 === saved.digest &&
            s.draft.case_revision === expected_case_revision,
        ),
      );
    },
    async advance(current: Status, step: Step) {
      verify(steps(current, api.canWrite, false).includes(step));
      return http.post(
        path(current.id) + "/steps",
        { step, expected_generation: current.generation },
        status.refine(
          (s) =>
            s.id === current.id &&
            !s.external &&
            s.generation > current.generation &&
            s.draft.comparison_id === current.draft.comparison_id &&
            s.draft.request_sha256 === current.draft.request_sha256,
        ),
      );
    },
    async result(current: Status) {
      verify(resultAvailable(current, false));
      const d = current.draft;
      return http.get(
        path(current.id) + "/result",
        comparison
          .and(z.object({ rerun_of: id, result: z.object({ result_sha256: hash }) }))
          .refine(
            (c) =>
              c.case_id === caseId &&
              c.id === current.entry_id &&
              c.rerun_of === d.comparison_id &&
              (c.library?.dataset.revision ?? null) === d.dataset_revision &&
              c.digest === d.request_sha256 &&
              c.result.result_sha256 === current.result_sha256 &&
              c.result.dataset_sha256 === d.dataset_sha256 &&
              c.sha256 === d.source_sha256 &&
              c.association_id === d.origins[0].association_id &&
              c.association_revision === d.origins[0].association_revision &&
              (c.tuning_association_id ?? null) === (d.origins[1]?.association_id ?? null) &&
              (c.tuning_association_revision ?? null) === (d.origins[1]?.association_revision ?? null) &&
              (c.tuning_sha256 ?? null) === (d.origins[1]?.sha256 ?? null),
          ),
      );
    },
  };
}

export function operationFailure(error: unknown): never {
  if (error instanceof CaseError) {
    if (error.status === 409)
      throw new CaseError(
        "This operation is busy, already queued or out of date. Refresh the queue and check the saved inputs before continuing.",
        409,
      );
    if (error.status >= 400 && error.status < 500) throw error;
  }
  throw new CaseError(
    "Could not confirm the operation. Refresh the queue and inspect its history before taking another action.",
  );
}
