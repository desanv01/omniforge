import { z } from "zod";

import { recoveryDetails, workbenchDetails } from "@/features/review/reports-data";
import { workbenchStatus } from "@/features/workbench/health/status";
import { releaseStatus } from "@/features/workbench/release";
import { receipt, researchIntent, researchProof } from "@/features/workbench/research/data";
import { auth } from "@/lib/auth";
import type { DefensiveCase, DefensiveCaseSummary } from "@/lib/defensive-api";

import { noteDifference, reconcileNote } from "./note-receipt";

// The embedded Next export builds with web/ as its entire context. Keep these
// projections aligned with the v1 SDK and validate responses at the Go boundary.
// Case packages may preserve UUIDs predating standardized version or variant
// bits. Accept precisely the same nonzero canonical spelling as the gateway.
export const caseIdentifier = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
  .refine((value) => value !== "00000000-0000-0000-0000-000000000000");
const id = caseIdentifier;
const revision = z.int().positive();
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const session = z.object({
  authenticated: z.literal(true),
  session_id: z.string().min(1),
  owner_scope: z.string().min(1),
  paired: z.boolean(),
  expires_at: z.string(),
});
export type Session = z.infer<typeof session>;
const capabilities = z.object({
  features: z.record(z.string(), z.object({ status: z.string() })),
  upload_limit: z.int().positive().optional(),
});
export type Capabilities = z.infer<typeof capabilities>;
const record = z.object({
  id,
  revision,
  title: z.string(),
  objective: z.string(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type CaseRecord = z.infer<typeof record>;
const artifact = z.object({
  id,
  case_id: id,
  source_id: id,
  artifact_id: id,
  revision,
  sha256: hash,
  bytes: z.int().nonnegative(),
  original_name: z.string(),
  publication_status: z.enum(["pending", "committed", "failed"]),
  imported_at: z.string(),
  captured_at_original: z.string().nullish(),
});
export type Artifact = z.infer<typeof artifact>;
const cursor = z.string().min(1).max(100).nullable();
const results = z.object({
  case_id: id,
  matches: z.array(
    z.object({
      association_id: id,
      revision,
      location_id: id,
      sha256: hash,
      start: z.int().nonnegative(),
      end: z.int().positive(),
    }),
  ),
  total_matches: z.int().nonnegative(),
  next_cursor: cursor,
  has_more: z.boolean(),
  snapshot_identity: hash,
  coverage: z.literal("supplied_snapshot_only"),
});
export type Results = z.infer<typeof results>;
const note = z.object({
  id,
  case_id: id,
  case_revision: revision,
  association_id: id,
  association_revision: revision,
  author: z.string(),
  start_byte: z.int().nonnegative(),
  end_byte: z.int().positive(),
  sha256: hash,
  passage_sha256: hash,
  text: z.string(),
  created_at: z.string(),
  status: z.literal("unverified"),
  resolved: z.boolean(),
});
export type Note = z.infer<typeof note>;
const noteReceipt = z.object({
  items: z.array(note).max(128),
  operation_note_id: id.nullable(),
  case_revision: revision,
});
const preview = z.strictObject({
  case_id: id,
  title: z.string(),
  revision,
  associations: z.int().nonnegative(),
  artifacts: z.int().nonnegative(),
  notes: z.int().nonnegative(),
  total_bytes: z.int().nonnegative(),
  sha256: hash,
  confirmation: z.string(),
});
const recoveryMax = 128 * 1024 * 1024;
const incoming = preview
  .extend({
    format: z.enum(["omniforge-case-v1", "omniforge-case-v2"]),
    contains_investigation_history: z.boolean(),
    package_bytes: z
      .int()
      .positive()
      .max(96 * 1024 * 1024),
  })
  .strict()
  .refine((p) => p.contains_investigation_history === (p.format === "omniforge-case-v2"));
const recovery = preview
  .extend({
    format: z.literal("omniforge-case-v3"),
    base_format: z.enum(["omniforge-case-v1", "omniforge-case-v2"]),
    package_bytes: z.int().positive().max(recoveryMax),
    base_bytes: z
      .int()
      .positive()
      .max(96 * 1024 * 1024),
    appendix_bytes: z
      .int()
      .positive()
      .max(24 * 1024 * 1024),
    appendix_sha256: hash,
    defense_entries: z.int().nonnegative().max(512),
    defense_exposures: z.int().nonnegative(),
    defense_operations: z.int().nonnegative().max(4096),
    contains_investigation_history: z.boolean(),
  })
  .strict()
  .refine(
    (p) =>
      p.base_bytes + p.appendix_bytes < p.package_bytes &&
      p.sha256 === p.confirmation &&
      p.contains_investigation_history === (p.base_format === "omniforge-case-v2"),
  );
const defensePreview = z.union([recovery, incoming]);
const reviewRecovery = recoveryDetails
  .safeExtend({ case_id: id, base_format: recovery.shape.base_format })
  .strict()
  .refine((p) => p.contains_investigation_history === (p.base_format === "omniforge-case-v2"));
const reviewPreview = z.union([reviewRecovery, defensePreview]);
const workbenchRecovery = workbenchDetails
  .safeExtend({ case_id: id, base_format: recovery.shape.base_format })
  .strict()
  .refine((p) => p.contains_investigation_history === (p.base_format === "omniforge-case-v2"));
const workbenchExport = z.union([workbenchRecovery, reviewRecovery]);
const workbenchPreview = z.union([workbenchRecovery, reviewPreview]);
export type RecoveryPreview = z.infer<typeof workbenchExport> | z.infer<typeof recovery>;
export type Preview =
  | (z.infer<typeof preview> & {
      format?: "omniforge-case-v1" | "omniforge-case-v2";
      contains_investigation_history?: boolean;
      package_bytes?: number;
    })
  | RecoveryPreview;
export type HistoryPage = {
  cases: (DefensiveCaseSummary & { finding_id?: string })[] | null;
  total: number;
  history_truncated?: boolean;
};
export type Passage = {
  origin: Artifact;
  start: number;
  end: number;
  digest: string;
  text: string;
  before: string;
  after: string;
};
const base = "/api/v1/cases";
const old = "/api/defensive/cases";
const encoder = new TextEncoder();
export const searchMax = 128 * 1024;
export const packageMax = 96 * 1024 * 1024;

export class CaseError extends Error {
  constructor(
    message: string,
    readonly status = 0,
  ) {
    super(message);
  }
}

// A newer locked revision and no receipt prove the old operation can no
// longer commit. Release its stale slot without submitting a replacement.
export class AdvancedNoteRevision extends CaseError {}

export class PendingNote extends CaseError {
  constructor(
    readonly retry = false,
    conflict?: string,
  ) {
    super(
      conflict
        ? `${conflict} Your draft is preserved. The list may be out of date. Select “Check saved note” to verify the result.`
        : retry
          ? "No matching saved note yet. Retry the unchanged note with the same operation key or check again."
          : "Save unconfirmed. Select “Check saved note” before retrying. Your draft is still here.",
    );
  }
}

function problem(status: number, code?: unknown) {
  if (code === "workbench_storage")
    return new CaseError(
      "Storage is unavailable. Check System health on Home and leave at least 256 MiB free.",
      status,
    );
  if (code === "review_access_changed")
    return new CaseError("Review access changed. Reload saved links and select both passages again.", status);
  if (code === "review_package_required")
    return new CaseError(
      "Open Review and choose Review report and package to preview a package that includes all saved history.",
      status,
    );
  if (code === "review_recovery")
    return new CaseError("Review history could not be verified. Check Activity and access before retrying.", status);
  if (code === "review_stale")
    return new CaseError(
      "The originals changed. Close Review and refresh the case before selecting both passages again.",
      status,
    );
  if (code === "review_selection")
    return new CaseError(
      "Choose complete UTF-8 text without control characters or secrets in a page and a Python file.",
      status,
    );
  if (code === "sensitive_content")
    return new CaseError("Remove credentials from your selection and question before preparing a request.", status);
  if (code === "ai_budget")
    return new CaseError("This request exceeds the current budget. Check usage and outstanding holds.", status);
  if (code === "ai_expired" || code === "ai_stale" || code === "case_changed" || code === "stale_selection")
    return new CaseError("The reviewed context is no longer current. Refresh and prepare a new preview.", status);
  if (code === "ai_busy")
    return new CaseError("Another request is still active. Check history before trying again.", status);
  if (code === "credential_unavailable")
    return new CaseError("Check the current credential in AI & privacy before sending.", status);
  if (code === "ai_dependent_branch")
    return new CaseError("Review and remove dependent side threads before deleting their parent.", status);
  if (code === "ai_conflict")
    return new CaseError(
      "This operation conflicts with the latest saved state. Refresh history before continuing.",
      status,
    );
  if (code === "context_too_large" || code === "invalid_context")
    return new CaseError("Choose shorter passages with complete UTF-8 byte boundaries.", status);
  if (code === "case_not_portable")
    return new CaseError(
      "Export requires complete originals, supported metadata and resolved citations within the package limits.",
      status,
    );
  if (code === "invalid_package")
    return new CaseError("This package is incomplete, changed or unsupported. Choose an intact case package.", status);
  if (code === "citation_unresolved")
    return new CaseError("Unresolved citation. Refresh the original before saving.", status);
  if (code === "restore_pending")
    return new CaseError(
      "Restore is pending. Keep this package and retry the identical restore after reconnecting.",
      status,
    );
  if (code === "match_limit")
    return new CaseError("Too many matches. Search a longer passage or fewer origins.", status);
  if (code === "stale_revision")
    return new CaseError("This case changed. Refresh the case and review your draft before trying again.", status);
  const messages: Record<number, string> = {
    401: "Your session expired. Sign in again.",
    403: "You no longer have permission to open this workspace.",
    404: "This record is missing or no longer available to you.",
    409: "There is a conflict. Refresh before retrying. Restore requires a separate, empty destination.",
    413: "The request exceeds the storage or transfer limit.",
    415: "Unsupported file format.",
    422: "The server could not validate this request. Check your selection, file integrity and limits.",
    429: "Too many requests. Wait a moment and try again.",
    503: "Service unavailable. Check the local profile and retry.",
  };
  return new CaseError(messages[status] ?? "The service could not complete this request.", status);
}

export function verify(ok: unknown): asserts ok {
  if (!ok) throw new CaseError("The returned record did not match the request. Refresh and check the original.");
}

// Bind the public generation at discovery time. A cookie replacement in a
// second tab must never silently transfer an existing case, draft or retry.
function transport(sessionId: string | null) {
  async function request(signal: AbortSignal, path: string, init?: RequestInit) {
    signal.throwIfAborted();
    const headers = new Headers(init?.headers);
    if (sessionId === null) {
      verify(path === "/api/auth/session" && !init);
    } else {
      verify(sessionId.length > 0 && (path.startsWith("/api/v1/") || path === old || path.startsWith(old + "/")));
      headers.set("X-OmniForge-Session", sessionId);
    }
    const response = await fetch(path, {
      ...init,
      headers,
      signal,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
    });
    signal.throwIfAborted();
    if (!response.ok) {
      if (response.status === 401) {
        window.dispatchEvent(new Event("omniforge:auth-lost"));
        throw problem(401);
      }
      const body = await response.json().catch(() => null);
      signal.throwIfAborted();
      if (response.status === 403 && body?.code === "pairing_mismatch") {
        window.dispatchEvent(new Event("omniforge:auth-lost"));
      }
      throw problem(response.status, body?.code);
    }
    return response;
  }

  async function read<T>(
    signal: AbortSignal,
    path: string,
    schema: z.ZodType<T>,
    init?: RequestInit,
    mutation = !!init?.method && init.method !== "GET",
  ) {
    // Expire both the fetch and its body, without aborting the session or replaying a mutation.
    const deadline = AbortSignal.timeout(mutation ? 90000 : 20000);
    const current = AbortSignal.any([signal, deadline]);
    try {
      const response = await request(current, path, init);
      const parsed = schema.safeParse(await response.json());
      current.throwIfAborted();
      verify(parsed.success);
      return parsed.data;
    } catch (error) {
      signal.throwIfAborted();
      if (deadline.aborted)
        throw new CaseError(
          mutation
            ? "No confirmation received. Check the saved result before retrying."
            : "The read took over 20 seconds. Check the local service and try again.",
          408,
        );
      throw error;
    }
  }
  return { request, read };
}

export function getSession(signal: AbortSignal) {
  return transport(null).read(signal, "/api/auth/session", session);
}

export async function digest(bytes: ArrayBuffer) {
  const sum = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(sum), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function json(body: unknown, key?: string): RequestInit {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (key) headers.set("Idempotency-Key", key);
  return { method: "POST", body: JSON.stringify(body), headers };
}

function query(limit: number, next?: string | null) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (next) params.set("cursor", next);
  return `?${params}`;
}

// Persist only an opaque operation key and its original revision. The lookup
// digest binds the action, current owner and exact inputs. On lost acknowledgement
// the same input, even after reload, replays against the original revision.
async function write<T>(
  signal: AbortSignal,
  scope: string,
  action: string,
  input: unknown,
  version: number,
  send: (key: string, expected: number, replay: boolean) => Promise<T>,
  requirePrevious = false,
  retain?: (result: T) => boolean,
) {
  const slot = `cases.pending.${await digest(encoder.encode(JSON.stringify([scope, action, input])).buffer)}`;
  signal.throwIfAborted();
  let key: string;
  let expected: number;
  let replay = false;
  try {
    const saved = sessionStorage.getItem(slot);
    replay = !!saved;
    if (requirePrevious && !replay) throw new PendingNote();
    const op = saved
      ? z.object({ key: id, expected: z.int().nonnegative() }).parse(JSON.parse(saved))
      : { key: crypto.randomUUID(), expected: version };
    ({ key, expected } = op);
    sessionStorage.setItem(slot, JSON.stringify(op));
  } catch (error) {
    if (error instanceof PendingNote) throw error;
    throw new CaseError("Enable session storage for retry protection before writing.");
  }
  try {
    const result = await send(key, expected, replay);
    signal.throwIfAborted();
    if (!retain?.(result)) sessionStorage.removeItem(slot);
    return result;
  } catch (error) {
    if (error instanceof PendingNote) throw error;
    if (error instanceof CaseError && error.status >= 400 && error.status < 500 && error.status !== 408) {
      // A Research receipt conflict does not rule out an earlier commit.
      if ((error.status === 409 && !retain) || error.status === 422 || error.status === 413)
        sessionStorage.removeItem(slot);
      throw error;
    }
    if (error instanceof CaseError && error.status === 503) throw error;
    throw new CaseError(
      "The write is unconfirmed. Retry with identical inputs in this tab to check the result safely.",
    );
  }
}

function decode(bytes: Uint8Array) {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new CaseError("The selected bytes are not complete UTF-8 text. Check both byte boundaries.");
  }
}

type CaseGrant = { writable: boolean; permit: (signal: AbortSignal) => Promise<boolean> };
export function client(signal: AbortSignal, { owner_scope: owner, session_id }: Session, grant?: CaseGrant) {
  const { read, request } = transport(session_id);
  async function requireWrite() {
    if (grant && (!grant.writable || !(await grant.permit(signal)))) {
      throw new CaseError("Case write access is unavailable. Reopen this case and check permissions.", 403);
    }
    signal.throwIfAborted();
  }
  const getCase = async (caseId: string) => {
    const item = await read(signal, `${base}/${id.parse(caseId)}`, record);
    verify(item.id === caseId);
    return item;
  };
  const getArtifact = async (caseId: string, originId: string) => {
    const item = await read(signal, `/api/v1/artifacts/${id.parse(originId)}`, artifact);
    verify(item.id === originId && item.case_id === caseId);
    return item;
  };
  return {
    signal,
    sessionId: session_id,
    canWrite: grant?.writable ?? true,
    async workbenchDiagnostics(): Promise<unknown> {
      return read(signal, "/api/v1/workbench/diagnostics", z.unknown());
    },
    async workbenchSupportPreview(): Promise<unknown> {
      return read(signal, "/api/v1/workbench/support-bundle/preview", z.unknown(), json({}, crypto.randomUUID()));
    },
    async workbenchSupportDownload(payload: { nonce: string; sha256: string }): Promise<ArrayBuffer> {
      const response = await request(
        signal,
        "/api/v1/workbench/support-bundle/download",
        json(payload, crypto.randomUUID()),
      );
      const data = await response.arrayBuffer();
      signal.throwIfAborted();
      verify(data.byteLength <= 16384 && response.headers.get("content-type")?.split(";")[0] === "application/json");
      return data;
    },
    unsettled: () => read(signal, "/api/v1/workbench/unsettled", z.array(z.object({ id, revision })).max(128)),
    workbench(caseId: string, version: number) {
      const path = `${base}/${id.parse(caseId)}/workbench/work`;
      const reply = z.object({
        case_revision: z.literal(version),
        access_revision: id,
        generation: z.int().nonnegative(),
        result: z.record(z.string(), z.unknown()),
      });
      let grantId: string | null = null;
      let generation = 0;
      return async (
        action: string,
        payload: Record<string, unknown>,
        save: boolean,
        stop?: AbortSignal,
      ): Promise<unknown> => {
        const active = !save && stop ? AbortSignal.any([signal, stop]) : signal;
        active.throwIfAborted();
        if (!auth.isWorkbench() || (!grantId && action !== "state" && action !== "recovery")) {
          throw new CaseError("Open the current Workbench case first.", 409);
        }
        if (!save && action === "research_access") {
          const probe = { action, payload: {}, expected_revision: version, access_revision: grantId, generation: 0 };
          const result = await read(
            active,
            path,
            reply.extend({ case_revision: revision }),
            json(probe, crypto.randomUUID()),
            false,
          );
          active.throwIfAborted();
          if (grantId !== result.access_revision) throw new CaseError("Reopen this case.", 409);
          return result.case_revision;
        }
        const checking = !save && action === "research_receipt";
        const research = checking || (save && action.startsWith("research_"));
        const operation = checking ? payload : { action, payload };
        const intent = research ? researchIntent.parse(operation) : undefined;
        const inputs = { ...(intent ?? { action, payload }), expected_revision: version, access_revision: grantId };
        async function send(key: string, expected: number, probe = false) {
          if (save && !probe) await requireWrite();
          const body = probe ? { ...inputs, action: "research_receipt", payload: intent } : inputs;
          const value = await read(active, path, reply, json({ ...body, generation: expected }, key), save && !probe);
          active.throwIfAborted();
          if (grantId && grantId !== value.access_revision) throw new CaseError("Reopen this case.", 409);
          grantId = value.access_revision;
          generation = Math.max(generation, value.generation);
          return value.result;
        }
        if (intent) {
          return write(
            active,
            owner,
            path,
            inputs,
            generation,
            async (key, expected, replay) => {
              const lookup = async (acknowledged?: string) => {
                try {
                  return researchProof(await send(key, expected, true), version, expected, intent, acknowledged);
                } catch (error) {
                  active.throwIfAborted();
                  if (error instanceof CaseError && [401, 403, 404, 409].includes(error.status)) throw error;
                  // A refused or interrupted verification is not a rejected write.
                  throw new PendingNote();
                }
              };
              if (replay) {
                const proof = await lookup();
                if (checking || proof.saved || proof.scope.generation !== expected) return proof;
              }
              const saved = receipt.parse(await send(key, expected));
              return lookup(saved.id);
            },
            checking,
            (proof) => !proof.saved && proof.scope.generation === proof.expected,
          );
        }
        return save
          ? write(signal, owner, path, inputs, generation, (key, expected) => send(key, expected))
          : send(crypto.randomUUID(), generation);
      };
    },
    review(caseId: string, stop: AbortSignal) {
      const current = AbortSignal.any([signal, stop]);
      const root = `${base}/${id.parse(caseId)}/review/links`;
      return {
        work<T>(body: unknown, schema: z.ZodType<T>, key: string = crypto.randomUUID()) {
          const action = typeof body === "object" && body && "action" in body ? body.action : undefined;
          const inspect =
            typeof action === "string" &&
            [
              "report",
              "relation_options",
              "relation_view",
              "relation_verify",
              "edit_open",
              "edit_preview",
              "edit_rollback_preview",
              "source_preview",
              "source_read",
              "source_locate",
              "state",
              "activity",
              "redacted",
            ].includes(action);
          return read(current, `${base}/${id.parse(caseId)}/review/work`, schema, json(body, key), !inspect);
        },
        relationships<T>(schema: z.ZodType<T>) {
          return read(current, `${base}/${id.parse(caseId)}/review/relationships`, schema);
        },
        links<T>(schema: z.ZodType<T>) {
          return read(current, root, schema);
        },
        open<T>(linkId: string, schema: z.ZodType<T>) {
          return read(current, `${root}/${id.parse(linkId)}`, schema);
        },
        save<T>(body: object, version: number, schema: z.ZodType<T>, check: (value: T) => Promise<T>) {
          return write(current, owner, root, body, version, async (key, expected_revision) => {
            await requireWrite();
            const value = await read(current, root, schema, json({ ...body, expected_revision }, key));
            // Keep the retry key until both pins and the returned passages have been verified.
            return check(value);
          });
        },
      };
    },
    // Use the same session generation, expiry and retry custody as case writes.
    defense(caseId: string, stop?: AbortSignal) {
      const current = stop ? AbortSignal.any([signal, stop]) : signal;
      const root = `${base}/${id.parse(caseId)}/defense/`;
      const endpoint = (path: string) => {
        verify(/^[a-z0-9-]+(?:\/[a-z0-9-]+)*$/.test(path));
        return root + path;
      };
      return {
        get<T>(path: string, schema: z.ZodType<T>) {
          return read(current, endpoint(path), schema);
        },
        inspect<T>(
          path: "advisories/list" | "advisories/item" | "case-report" | "windows/compare",
          body: unknown,
          schema: z.ZodType<T>,
        ) {
          verify(["advisories/list", "advisories/item", "case-report", "windows/compare"].includes(path));
          return read(current, endpoint(path), schema, json(body, crypto.randomUUID()), false);
        },
        post<T>(path: string, body: unknown, schema: z.ZodType<T>) {
          return write(current, owner, endpoint(path), body, 0, async (key) => {
            await requireWrite();
            return read(current, endpoint(path), schema, json(body, key));
          });
        },
        async report(comparisonId: string) {
          const response = await request(current, root + "reports/" + id.parse(comparisonId) + ".md");
          const blob = await response.blob();
          current.throwIfAborted();
          verify(blob.size > 0 && !blob.type.includes("text/html"));
          saveFile(blob, "detection-" + comparisonId + ".md");
        },
      };
    },
    ai: {
      read<T>(path: string, schema: z.ZodType<T>, init?: RequestInit) {
        verify(path.startsWith("/") && !path.includes(".."));
        return read(signal, "/api/v1/ai" + path, schema, init);
      },
      async report(operationId: string) {
        const response = await request(signal, "/api/v1/ai/operations/" + id.parse(operationId) + "/report.md");
        const blob = await response.blob();
        signal.throwIfAborted();
        verify(blob.size > 0 && !blob.type.includes("text/html"));
        saveFile(blob, "investigation-" + operationId + ".md");
      },
    },
    getCase,
    getArtifact,
    capabilities: () => read(signal, "/api/v1/capabilities", capabilities),
    releaseStatus: () => read(signal, "/api/v1/workbench/release", releaseStatus),
    workbenchStatus: () => read(signal, "/api/v1/workbench/status", workbenchStatus),
    switchCases: () =>
      read(
        signal,
        base + "/switch",
        z.object({
          items: z.array(record.pick({ id: true, title: true, updated_at: true })).max(500),
          limited: z.boolean(),
        }),
      ),
    list: (next?: string) =>
      read(signal, base + query(20, next), z.object({ items: z.array(record), next_cursor: cursor })),
    async history() {
      const page: HistoryPage = await (await request(signal, old)).json();
      signal.throwIfAborted();
      verify(
        page.cases === null ||
          (Array.isArray(page.cases) &&
            page.cases.every((item) => typeof item.id === "string" && /^[1-9]\d*$/.test(item.id))),
      );
      return page;
    },
    async historical(caseId: string) {
      const item: DefensiveCase = await (await request(signal, `${old}/${encodeURIComponent(caseId)}`)).json();
      signal.throwIfAborted();
      verify(item.id === caseId);
      return item;
    },
    create(title: string, objective: string) {
      const data = { title, objective, policy_profile_ref: "local-read-only-v1" };
      return write(signal, owner, "create", data, 0, (key) => read(signal, base, record, json(data, key)));
    },
    async evidence(caseId: string) {
      const items: Artifact[] = [];
      let next: string | null = null;
      do {
        const page: { items: Artifact[]; next_cursor: string | null } = await read(
          signal,
          `${base}/${id.parse(caseId)}/artifacts${query(100, next)}`,
          z.object({ items: z.array(artifact), next_cursor: cursor }),
        );
        verify(page.items.every((item) => item.case_id === caseId) && (!page.next_cursor || page.items.length > 0));
        items.push(...page.items);
        next = page.next_cursor;
      } while (next && items.length < 128);
      return { items, partial: !!next };
    },
    async upload(item: CaseRecord, file: File, limit: number, onAttempt?: (file: File) => void) {
      if (file.size > limit) throw new CaseError("The file is over the upload limit.");
      const bytes = await file.arrayBuffer();
      if (!auth.isWorkbench() || !/\.(pdf|pcap)$/i.test(file.name)) decode(new Uint8Array(bytes));
      const sha = await digest(bytes);
      return write(
        signal,
        owner,
        `upload/${item.id}`,
        [file.name, file.type, sha],
        item.revision,
        async (key, expected) => {
          await requireWrite();
          const body = new FormData();
          body.append("file", file);
          onAttempt?.(file);
          const staged = await read(signal, `${base}/${item.id}/artifacts?expected_revision=${expected}`, artifact, {
            method: "POST",
            headers: { "Idempotency-Key": key },
            body,
          });
          verify(staged.case_id === item.id && staged.sha256 === sha && staged.bytes === file.size);
          const origin = await getArtifact(item.id, staged.id);
          verify(origin.source_id === staged.source_id && origin.sha256 === sha && origin.bytes === file.size);
          return { origin, record: await getCase(item.id) };
        },
      );
    },
    async search(caseId: string, origins: Artifact[], literal: string, next: string | null) {
      if (!literal.trim() || encoder.encode(literal).length > 256)
        throw new CaseError("Enter a literal phrase of 1–256 UTF-8 bytes.");
      if (
        !origins.length ||
        origins.length > 32 ||
        origins.some((a) => a.publication_status !== "committed" || a.bytes > searchMax) ||
        origins.reduce((n, a) => n + a.bytes, 0) > 1024 * 1024
      )
        throw new CaseError("Select 1–32 committed files up to 128 KiB each and 1 MiB combined.");
      const data = await read(
        signal,
        `${base}/${id.parse(caseId)}/evidence/search`,
        results,
        json({ association_ids: origins.map((a) => a.id), query: literal, limit: 25, cursor: next }),
        false,
      );
      verify(
        data.case_id === caseId &&
          data.has_more === Boolean(data.next_cursor) &&
          data.matches.every((m) =>
            origins.some(
              (a) =>
                a.id === m.association_id &&
                a.revision === m.revision &&
                a.sha256 === m.sha256 &&
                m.start < m.end &&
                m.end <= a.bytes,
            ),
          ),
      );
      return data;
    },
    async passage(
      caseId: string,
      ref: Pick<Artifact, "id" | "revision" | "sha256">,
      start: number,
      end: number,
      expected?: { text?: string; digest?: string },
      hint?: Artifact,
    ): Promise<Passage> {
      // The admitted case listing supplies only a speculative length. Both endpoints
      // authorize this session independently. Never display a range without a fresh pin.
      const known =
        hint?.id === ref.id &&
        hint.case_id === caseId &&
        hint.revision === ref.revision &&
        hint.sha256 === ref.sha256 &&
        hint.publication_status === "committed"
          ? hint
          : await getArtifact(caseId, ref.id);
      if (
        !Number.isSafeInteger(start) ||
        !Number.isSafeInteger(end) ||
        start < 0 ||
        start >= end ||
        end > known.bytes ||
        end - start > 1048576
      )
        throw new CaseError("Use a nonempty byte range within this file, up to 1 MiB.");
      const padding = Math.min(96, Math.floor((1048576 - (end - start)) / 2));
      const left = Math.max(0, start - padding);
      const last = Math.min(known.bytes, end + padding);
      const current = AbortSignal.any([signal, AbortSignal.timeout(20000)]);
      const range = async () => {
        const response = await request(
          current,
          `/api/v1/artifacts/${known.id}/ranges?start_byte=${left}&end_byte=${last}`,
        );
        return { response, raw: new Uint8Array(await response.arrayBuffer()) };
      };
      const [origin, { response, raw }] = await Promise.all([
        known === hint ? getArtifact(caseId, ref.id) : known,
        range(),
      ]);
      current.throwIfAborted();
      if (
        origin.publication_status !== "committed" ||
        origin.sha256 !== ref.sha256 ||
        origin.revision !== ref.revision ||
        origin.bytes !== known.bytes
      )
        throw new CaseError("Unresolved citation. The original is unavailable or has changed.");
      verify(
        response.headers.get("X-Artifact-SHA256") === origin.sha256 &&
          response.headers.get("X-Start-Byte") === String(left) &&
          response.headers.get("X-End-Byte") === String(last) &&
          response.headers.get("X-Total-Bytes") === String(origin.bytes) &&
          raw.length === last - left,
      );
      const bytes = raw.slice(start - left, end - left);
      const text = decode(bytes);
      const sum = await digest(bytes.buffer);
      signal.throwIfAborted();
      verify(
        (expected?.text === undefined || text === expected.text) && (!expected?.digest || sum === expected.digest),
      );
      // Context may split UTF-8 only at the outer edges. Trim those fragments.
      let i = 0;
      while (i < start - left && (raw[i] & 192) === 128) i++;
      let j = raw.length;
      if (last < origin.bytes) {
        let k = j - 1;
        while (k >= end - left && (raw[k] & 192) === 128) k--;
        if (k >= end - left && raw[k] >= 192 && j - k < (raw[k] < 224 ? 2 : raw[k] < 240 ? 3 : 4)) j = k;
      }
      return {
        origin,
        start,
        end,
        text,
        digest: sum,
        before: decode(raw.slice(i, start - left)),
        after: decode(raw.slice(end - left, j)),
      };
    },
    async notes(caseId: string) {
      const data = await read(signal, `${base}/${id.parse(caseId)}/notes`, z.object({ items: z.array(note) }));
      verify(data.items.every((n) => n.case_id === caseId));
      return data.items;
    },
    save(item: CaseRecord, p: Passage, text: string, recovery?: "check" | "retry") {
      verify(p.origin.case_id === item.id && p.origin.publication_status === "committed");
      const body = {
        association_id: p.origin.id,
        association_revision: p.origin.revision,
        sha256: p.origin.sha256,
        start_byte: p.start,
        end_byte: p.end,
        text,
      };
      return write(
        signal,
        owner,
        `note/${item.id}`,
        body,
        item.revision,
        async (key, expected_revision, replay) => {
          const url = `${base}/${id.parse(item.id)}/notes`;
          const intent = { caseId: item.id, expected: expected_revision, passage: p, text };
          let posting = false;
          try {
            if (replay) {
              if (auth.isWorkbench()) {
                const proof = await read(signal, `${base}/${item.id}/note-receipt`, noteReceipt, {
                  headers: { "Idempotency-Key": key },
                });
                const result = reconcileNote(proof, intent);
                if ("saved" in result) return result.saved;
                if ("conflict" in result) {
                  if (result.advanced) throw new AdvancedNoteRevision(result.conflict, 409);
                  throw new PendingNote(false, result.conflict);
                }
              } else {
                // Earlier editions have only the note list and revision endpoints.
                const current = await getCase(item.id);
                const list = await read(signal, url, z.object({ items: z.array(note) }));
                const found = list.items.filter((n) => !noteDifference(n, intent));
                if (found.length === 1) return found[0];
                if (found.length || current.revision !== expected_revision)
                  throw new PendingNote(false, "This case changed.");
              }
              if (recovery !== "retry") throw new PendingNote(true);
            }
            await requireWrite();
            posting = true;
            const saved = await read(signal, url, note, json({ ...body, expected_revision }, key));
            verify(!noteDifference(saved, intent));
            return saved;
          } catch (error) {
            signal.throwIfAborted();
            if (error instanceof PendingNote || error instanceof AdvancedNoteRevision) throw error;
            if (error instanceof CaseError) {
              if ([401, 403, 404].includes(error.status)) throw error;
              // Only a definitive rejection of the POST releases its key. A
              // failed receipt read says nothing about the original commit.
              if (posting && [413, 422].includes(error.status)) throw error;
              if (error.status === 409) throw new PendingNote(false, error.message);
            }
            throw new PendingNote();
          }
        },
        !!recovery,
      );
    },
    async download(
      caseId: string,
      kind: "package" | "investigation-package" | "report.md" | "historical",
      version?: number,
    ) {
      const historic = kind === "historical";
      const path = historic
        ? `${old}/${encodeURIComponent(caseId)}/export`
        : `${base}/${id.parse(caseId)}/${kind}?expected_revision=${revision.parse(version)}`;
      const response = await request(signal, path);
      const blob = await response.blob();
      signal.throwIfAborted();
      verify(blob.size > 0 && !blob.type.includes("text/html"));
      if (!historic)
        verify(response.headers.get("X-OmniForge-Package-SHA256") === (await digest(await blob.arrayBuffer())));
      signal.throwIfAborted();
      const prefix = historic ? "defensive-case-" : kind === "investigation-package" ? "investigations-" : "case-";
      saveFile(blob, prefix + caseId + (kind === "report.md" ? ".md" : ".json"));
    },
    async reviewRecovery(
      caseId: string,
      version: number,
      stop?: AbortSignal,
      edition: "defense" | "review" = "defense",
    ) {
      const active = stop ? AbortSignal.any([signal, stop]) : signal;
      const path = `${base}/${id.parse(caseId)}/recovery-review?expected_revision=${revision.parse(version)}`;
      const exportSchema = auth.isWorkbench() ? workbenchExport : reviewRecovery;
      const checked =
        edition === "review"
          ? await read<RecoveryPreview>(active, path, exportSchema)
          : await read(active, path, recovery);
      verify(checked.case_id === caseId && checked.revision === version);
      active.throwIfAborted();
      return checked;
    },
    async downloadRecovery(checked: RecoveryPreview, stop?: AbortSignal) {
      const active = stop ? AbortSignal.any([signal, stop]) : signal;
      const exportSchema = auth.isWorkbench() ? workbenchExport : reviewRecovery;
      const pin = auth.isReview() ? exportSchema.parse(checked) : recovery.parse(checked);
      const path = `${base}/${pin.case_id}/recovery-package?expected_revision=${pin.revision}`;
      const response = await request(active, path, { headers: { "X-OmniForge-Package-SHA256": pin.confirmation } });
      verify(response.headers.get("X-OmniForge-Package-SHA256") === pin.sha256);
      const blob = await response.blob();
      active.throwIfAborted();
      verify(
        blob.type === "application/json" &&
          blob.size === pin.package_bytes &&
          (await digest(await blob.arrayBuffer())) === pin.sha256,
      );
      active.throwIfAborted();
      return { blob, filename: `recovery-${pin.case_id}.json` };
    },
    async preview(file: File, defenseEnabled = false, reviewEnabled = false, stop?: AbortSignal): Promise<Preview> {
      const active = stop ? AbortSignal.any([signal, stop]) : signal;
      const limit = defenseEnabled ? recoveryMax : packageMax;
      if (file.size === 0 || file.size > limit)
        throw new CaseError(`Choose a case package of up to ${limit / 1048576} MiB.`);
      const sum = await digest(await file.arrayBuffer());
      const options = { method: "POST", body: file, headers: { "Content-Type": "application/json" } };
      const path = `${base}/restore/preview`;
      const imports = auth.isWorkbench() ? workbenchPreview : reviewPreview;
      const checked: Preview = defenseEnabled
        ? await read<Preview>(active, path, reviewEnabled ? imports : defensePreview, options)
        : await read(active, path, preview, options);
      verify(
        sum === checked.sha256 &&
          sum === checked.confirmation &&
          (!defenseEnabled || checked.package_bytes === file.size),
      );
      return checked;
    },
    restore(file: File, checked: Preview, stop?: AbortSignal) {
      const active = stop ? AbortSignal.any([signal, stop]) : signal;
      if (checked.format === "omniforge-case-v5")
        verify(
          auth.isWorkbench() &&
            workbenchRecovery.safeParse(checked).success &&
            checked.package_bytes === file.size &&
            checked.confirmation === checked.sha256,
        );
      return write(active, owner, "restore", checked.sha256, 0, async (key) => {
        const restored = await read(active, `${base}/restore`, record, {
          method: "POST",
          body: file,
          headers: {
            "Content-Type": "application/json",
            "X-OmniForge-Package-SHA256": checked.sha256,
            "Idempotency-Key": key,
          },
        });
        verify(restored.id === checked.case_id);
        return restored;
      });
    },
  };
}
export type Client = ReturnType<typeof client>;

export function saveFile(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  window.setTimeout(() => URL.revokeObjectURL(url), 30000);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
}
