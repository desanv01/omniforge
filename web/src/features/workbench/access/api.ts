import { z } from "zod";

import { auth } from "@/lib/auth";

import { issuer, validAuthorization, valuePattern } from "./authorization";

const availability = z.strictObject({ available: z.boolean() });
const status = availability.extend({
  local: z.boolean(),
  ready: z.boolean(),
  linked: z.boolean(),
  revision: z.int().nonnegative(),
  pending: z
    .strictObject({
      issuer: z.literal(issuer),
      subject: z.string().regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/),
      link_token: z.string().regex(valuePattern),
    })
    .optional(),
});

export type Identity = z.infer<typeof status>;
type Request =
  | { action: "status"; session?: string }
  | { action: "start"; body: { purpose: "login" } }
  | { action: "start"; session: string; body: { purpose: "link"; expected_revision: number } }
  | {
      action: "link";
      session: string;
      body: { link_token: string; current_password: string; expected_revision: number };
    }
  | { action: "unlink"; session: string; body: { current_password: string; expected_revision: number } };

async function request(input: Request, signal: AbortSignal): Promise<unknown> {
  signal.throwIfAborted();
  if (!auth.isWorkbench()) throw new Error();
  const headers = new Headers();
  if ("session" in input && input.session) headers.set("X-OmniForge-Session", input.session);
  if ("body" in input) {
    headers.set("Content-Type", "application/json");
    headers.set("Idempotency-Key", crypto.randomUUID());
  }
  const response = await fetch(`/api/auth/oidc/${input.action}`, {
    method: "body" in input ? "POST" : "GET",
    body: "body" in input ? JSON.stringify(input.body) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
    referrerPolicy: "origin",
    signal,
    headers,
  });
  if (!response.ok) throw new Error();
  const result: unknown = await response.json();
  signal.throwIfAborted();
  return result;
}

export async function loginAvailable(signal: AbortSignal) {
  return availability.parse(await request({ action: "status" }, signal)).available;
}

export async function identity(session: string, signal: AbortSignal) {
  const result = status.parse(await request({ action: "status", session }, signal));
  if (result.pending && (!result.local || result.linked || !result.ready || !result.available)) throw new Error();
  return result;
}

export async function start(signal: AbortSignal, link?: { session: string; revision: number }) {
  const result = link
    ? await request(
        { action: "start", session: link.session, body: { purpose: "link", expected_revision: link.revision } },
        signal,
      )
    : await request({ action: "start", body: { purpose: "login" } }, signal);
  const url = z.strictObject({ authorization_url: z.string() }).parse(result).authorization_url;
  signal.throwIfAborted();
  if (document.hidden || !validAuthorization(url, window.location.origin)) throw new Error();
  window.location.assign(url);
}

export async function changeLink(session: string, current: Identity, password: string, signal: AbortSignal) {
  if (!current.local || !current.available || !password || new TextEncoder().encode(password).length > 72)
    throw new Error();
  const body = { current_password: password, expected_revision: current.revision };
  let result: unknown;
  if (current.linked) {
    result = await request({ action: "unlink", body, session }, signal);
  } else {
    if (!current.pending || !current.ready) throw new Error();
    result = await request(
      { action: "link", session, body: { ...body, link_token: current.pending.link_token } },
      signal,
    );
  }
  z.strictObject({ ok: z.literal(true) }).parse(result);
  const fresh = await identity(session, signal);
  if (!fresh.local || !fresh.available || fresh.revision <= current.revision || fresh.linked === current.linked)
    throw new Error();
  return fresh;
}
