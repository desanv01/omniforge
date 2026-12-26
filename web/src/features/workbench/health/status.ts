import { z } from "zod";

const services = [
  "history",
  "core",
  "storage",
  "recovery",
  "search",
  "tasks",
  "browser",
  "ide",
  "lab",
  "ai",
  "integrations",
  "telemetry",
] as const;

const service = z.strictObject({
  id: z.enum(services),
  label: z.string().min(1),
  state: z.enum(["ready", "unavailable", "unverified", "parked", "disabled", "blocked"]),
  detail: z.string().min(1),
  action: z.string().min(1).nullable(),
});

export const workbenchStatus = z.strictObject({
  edition: z.literal("workbench"),
  schema_version: z.literal(1),
  revision: z.literal("0018_workbench_documents"),
  checked_at: z.iso.datetime({ offset: true }),
  free_mib: z.int().nonnegative().nullable(),
  services: z
    .array(service)
    .length(services.length)
    .refine((rows) => new Set(rows.map((row) => row.id)).size === services.length),
});

export type WorkbenchStatus = z.infer<typeof workbenchStatus>;
export type Service = z.infer<typeof service>;

export function casesReady(status: WorkbenchStatus) {
  return ["core", "storage"].every((id) => status.services.some((row) => row.id === id && row.state === "ready"));
}
