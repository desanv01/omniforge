import { z } from "zod";

import { auth } from "@/lib/auth";

const status = z.strictObject({
  state: z.enum(["unenrolled", "enrolled", "locked", "stale", "consumed", "unavailable"]),
  revision: z.int().nonnegative(),
  attempts_remaining: z.int().min(0).max(5),
  updated_at: z.union([z.literal(""), z.iso.datetime({ offset: true })]),
});

export type RecoveryStatus = z.infer<typeof status>;

const enrollment = z.strictObject({
  factor: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  revision: z.int().positive(),
});
const success = z.strictObject({ ok: z.literal(true) });

export class RecoveryFailure extends Error {
  constructor(readonly status: number) {
    super("Local recovery could not be verified.");
  }
}

type Request =
  | { path: "status"; session: string }
  | { path: "enroll"; session: string; body: { current_password: string; expected_revision: number } }
  | { path: "reset"; body: { factor: string; proof: string; new_password: string } };

// Use independent one-shot operations. Never pass a password or a factor to
// the case retry journal, a generic API logger or an automatic replay path.
async function request(input: Request, signal: AbortSignal): Promise<unknown> {
  signal.throwIfAborted();
  if (!auth.isWorkbench()) throw new RecoveryFailure(403);
  const headers = new Headers();
  if ("session" in input) headers.set("X-OmniForge-Session", input.session);
  if ("body" in input) {
    headers.set("Content-Type", "application/json");
    headers.set("Idempotency-Key", crypto.randomUUID());
  }
  const response = await fetch(`/api/auth/recovery/${input.path}`, {
    method: "body" in input ? "POST" : "GET",
    body: "body" in input ? JSON.stringify(input.body) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "origin",
    headers,
    signal,
  });
  if (!response.ok) throw new RecoveryFailure(response.status);
  const data: unknown = await response.json();
  signal.throwIfAborted();
  return data;
}

export async function readStatus(session: string, signal: AbortSignal) {
  return status.parse(await request({ path: "status", session }, signal));
}

export async function enroll(session: string, revision: number, password: string, signal: AbortSignal) {
  const body = { current_password: password, expected_revision: revision };
  const issued = enrollment.parse(await request({ path: "enroll", session, body }, signal));
  // A password change, a second tab or a lost session may supersede the
  // response in flight. Never reveal a factor based on the POST alone.
  const current = await readStatus(session, signal);
  if (current.state !== "enrolled" || issued.revision !== revision + 1 || current.revision !== issued.revision)
    throw new RecoveryFailure(409);
  return { current, factor: issued.factor };
}

export async function reset(factor: string, proof: string, password: string, signal: AbortSignal) {
  const body = { factor, proof, new_password: password };
  success.parse(await request({ path: "reset", body }, signal));
}

export function passwordLength(value: string) {
  return new TextEncoder().encode(value).length;
}
