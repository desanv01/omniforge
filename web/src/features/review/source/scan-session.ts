import { z } from "zod";

import type { RecordOf, ScanTarget, Snapshot } from "./contracts";

const lifetime = 30 * 60 * 1000;
const hash = z.string().regex(/^[0-9a-f]{64}$/);
const handle = z.object({
  scope: hash,
  binding: hash,
  operation: z.string().uuid(),
  version: z.int().nonnegative(),
  expires: z.int().positive(),
});
export type PendingScan = ScanTarget & { operation: string; version: number };

async function fingerprint(values: unknown[]) {
  const value = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(values)));
  return Array.from(new Uint8Array(value), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Only one unresolved submission per case in this tab. Neither source bytes,
// labels, record identifiers nor the grant are written to session storage.
export async function scanSession(
  caseId: string,
  revision: number,
  grant: string,
  sessionId: string,
  signal: AbortSignal,
  storage?: Storage,
) {
  const slot = `review.scan.${await fingerprint([caseId])}`;
  const scope = await fingerprint([caseId, revision, grant, sessionId]);
  const binding = (id: string, digest: string) => fingerprint([scope, id, digest]);
  const store = () => storage ?? sessionStorage;
  function current() {
    signal.throwIfAborted();
    const raw = store().getItem(slot);
    if (!raw) return;
    try {
      const saved = handle.parse(JSON.parse(raw));
      const remaining = saved.expires - Date.now();
      if (scope === saved.scope && remaining > 0 && remaining <= lifetime) return saved;
    } catch {
      // Never use a malformed handle to construct a request.
    }
    store().removeItem(slot);
  }
  return {
    async save(id: string, digest: string, operation: string, version: number) {
      const pin = await binding(id, digest);
      if (current()) return false;
      store().setItem(
        slot,
        JSON.stringify({ scope, binding: pin, operation, version, expires: Date.now() + lifetime }),
      );
      return true;
    },
    async recover(snapshots: RecordOf<Snapshot>[]): Promise<PendingScan | undefined> {
      const saved = current();
      if (!saved) return;
      for (const source of snapshots) {
        const digest = source.data.snapshot_sha256;
        const candidate = await binding(source.id, digest);
        signal.throwIfAborted();
        if (candidate === saved.binding) {
          if (current()?.operation !== saved.operation) return;
          return {
            snapshotId: source.id,
            digest,
            operation: saved.operation,
            version: saved.version,
            state: "unconfirmed",
          };
        }
      }
      if (current()?.operation === saved.operation) store().removeItem(slot);
      throw new Error("The pending scan source is unavailable.");
    },
    forget(operation: string) {
      if (current()?.operation === operation) store().removeItem(slot);
    },
    prune() {
      current();
    },
  };
}
