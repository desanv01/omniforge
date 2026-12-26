import { z } from "zod";

const sha = z.string().regex(/^[a-f0-9]{64}$/);
const index = z.int().positive().max(100);
const exchange = z.object({
  sequence: index,
  occurrence: index,
  method: z.string(),
  resource: z.string(),
  status: z.int().nonnegative().max(599),
  started_at: z.string().nullable(),
  duration_ms: z.number().nonnegative().nullable(),
  mime: z.string().nullable(),
  redirect: z.string().nullable(),
  redirect_sequence: index.nullable(),
  body: z.string().max(65536).nullable(),
  body_bytes: z.int().nonnegative().max(65536).nullable(),
  body_sha256: sha.nullable(),
  omissions: z.array(z.string()),
  path: z.string(),
});
export type Exchange = z.infer<typeof exchange>;
export const session = z
  .object({
    schema_version: z.literal(1),
    kind: z.enum(["html", "text", "har", "example"]),
    name: z.string(),
    origin: z.enum(["supplied", "controlled"]),
    original: z.enum(["exact", "sanitized"]),
    sha256: sha,
    bytes: z.int().positive().max(2097152),
    input_sha256: sha,
    input_bytes: z.int().positive().max(2097152),
    retain_bodies: z.boolean(),
    time_basis: z.enum(["supplied", "unknown", "observed"]),
    omissions: z.array(z.string()),
    text: z.string().max(1048576).nullable(),
    start_byte: z.literal(0).nullable(),
    end_byte: z.int().positive().max(1048576).nullable(),
    exchanges: z.array(exchange).max(100),
    receipt: z
      .object({ version: z.string(), clean: z.literal(true), duration_ms: z.number().nonnegative() })
      .optional(),
  })
  .refine((value) => {
    if (value.kind === "example") return value.origin === "controlled" && !!value.receipt;
    if (value.origin !== "supplied") return false;
    if (value.kind === "har") return value.original === "sanitized" && value.text === null;
    return (
      value.original === "exact" && value.text !== null && value.start_byte === 0 && value.end_byte === value.bytes
    );
  });
export type Session = z.infer<typeof session>;
const example = z.object({
  kind: z.literal("example"),
  method: z.literal("GET"),
  url: z.literal("https://training.invalid/handbook"),
  version: z.string(),
  limit_seconds: z.int().positive().max(15),
  retention: z.string(),
  sha256: sha,
});
export const approval = z.object({
  approval_id: z.string().uuid(),
  expires_at: z.string().refine((value) => Number.isFinite(Date.parse(value))),
  digest: sha,
  preview: z.union([example, session.refine((value) => value.kind !== "example")]),
});
export type Submission = { kind: "html" | "text" | "har"; name: string; content: string; retain_bodies: boolean };
export type Approval = z.infer<typeof approval> & { submission?: Submission };
export function recordingType(file: File): Submission["kind"] | undefined {
  if (/\.(har|json)$/i.test(file.name)) return "har";
  if (/\.html?$/i.test(file.name)) return "html";
  if (/\.txt$/i.test(file.name)) return "text";
}
export function preflight(file: File) {
  const kind = recordingType(file);
  if (!kind) return "Choose an HTML, TXT or HAR file.";
  if (!file.size) return "Choose a nonempty file.";
  if (file.size > (kind === "har" ? 2097152 : 1048576)) return "Choose a page up to 1 MiB or a HAR up to 2 MiB.";
  return "";
}
export async function submission(file: File, retain: boolean): Promise<Submission> {
  const kind = recordingType(file);
  if (!kind || preflight(file)) throw new Error("Invalid selection");
  const content = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
  return { name: file.name, kind, content, retain_bodies: kind === "har" && retain };
}

export function trainingHar() {
  const url = "https://training.invalid/handbook";
  const entries = [
    {
      startedDateTime: "2026-12-26T00:00:00Z",
      time: 10,
      request: { method: "GET", url: "https://training.invalid/start", headers: [] },
      response: { status: 302, redirectURL: url, content: { mimeType: "text/html" } },
    },
    {
      startedDateTime: "2026-12-26T00:00:01Z",
      time: 15,
      request: { method: "GET", url },
      response: { status: 200, content: { mimeType: "text/plain", text: "Review ready · Café · Review ready" } },
    },
  ];
  return new File([JSON.stringify({ log: { version: "1.2", entries } })], "handbook.har", { type: "application/json" });
}

export function compareExchanges(before: Exchange[], after: Exchange[]) {
  const identity = (row: Exchange) => JSON.stringify([row.method, row.resource, row.occurrence]);
  const first = new Map(before.map((row) => [identity(row), row]));
  const next = new Map(after.map((row) => [identity(row), row]));
  return Array.from(new Set([...first.keys(), ...next.keys()]), (key) => ({
    key,
    left: first.get(key),
    right: next.get(key),
  }));
}

export function filters(rows: Exchange[], status: string, asset: string, from: string, to: string) {
  const earliest = from ? Date.parse(from) : Number.NEGATIVE_INFINITY;
  const latest = to ? Date.parse(to) : Number.POSITIVE_INFINITY;
  return rows.filter((item) => {
    if (status && String(item.status) !== status) return false;
    if (!item.resource.toLowerCase().includes(asset.trim().toLowerCase())) return false;
    if (!from && !to) return true;
    if (!item.started_at) return false;
    const time = Date.parse(item.started_at);
    return time >= earliest && time <= latest;
  });
}
