import { useCallback, useLayoutEffect, useRef, useState } from "react";

import type { ResearchProps } from "../research/research";
import {
  type Action,
  active,
  checked,
  type Lease,
  LeaseChanged,
  launchOnce,
  leaseId,
  leaseScope,
  type Source,
} from "./data";

// Review may remount when the local editor gets focus. Keep only the public
// lease ID under the current case session, never a response or credential.
const sessions = new WeakMap<AbortSignal, Map<string, string>>();
function cache(signal: AbortSignal) {
  let leases = sessions.get(signal);
  if (!leases) {
    leases = new Map();
    sessions.set(signal, leases);
    signal.addEventListener("abort", () => sessions.delete(signal), { once: true });
  }
  return leases;
}

function message(error: unknown, action: Action, preflight: boolean) {
  const status = error && typeof error === "object" && "status" in error ? error.status : null;
  if (status === 401 || status === 403 || status === 404)
    return "Access or lease unavailable. Check the current owner and case before continuing.";
  if (error instanceof LeaseChanged || (preflight && status === 409))
    return "The case version, access or lease changed. Refresh IDE status and review the current lease before continuing.";
  if (preflight)
    return "Could not verify the current case and lease. No IDE command was sent. Keep the editor tab open and refresh IDE status.";
  if (status === 413) return "Case storage is full. Check the lease and close the guest before continuing.";
  if (status === 503)
    return "Storage or the local service is unavailable. Keep the editor tab open and refresh IDE status before retrying.";
  if (status === 409 && action === "changes")
    return "No valid change was verified. Refresh IDE status. If the tab has unsaved edits, return to the editor, save line 2 and preview again.";
  if (status === 409 && action === "preview")
    return "The exercise or case changed. Reopen the original two-line training member in Review.";
  if (status === 409 && action === "start")
    return "Launch conflicted with another active guest or a changed lease. Refresh IDE status and check Session recovery before trying again.";
  if (status === 409)
    return "The lease, permission or version changed. Check status before continuing. Reconcile a stranded guest if needed.";
  if (status === 422)
    return "Only the trusted training member on an approved local installation can open this workspace.";
  if (action === "start")
    return "Launch could not be verified. Check status and close any active guest before starting again.";
  if (action === "publish")
    return "Publication could not be verified. Check status and the Review copy history before taking any further action.";
  if (action === "close" || action === "reconcile")
    return "Closure is unconfirmed. Refresh IDE status before deciding whether to discard unpublished changes.";
  return "The local IDE response could not be verified. Check status before continuing.";
}

type Model = { generation: number; lease?: Lease };
export type Props = ResearchProps & { source: Source; onClose?: () => void };

export function useLease({ signal, caseId, source, revision, request, canWrite = false }: Props) {
  const key = [caseId, source.snapshot_id, source.member_id].join("/");
  const [model, setModel] = useState<Model>();
  const [busy, setBusy] = useState<Action | "">("");
  const [error, setError] = useState("");
  const [, wake] = useState(0);
  const [ready, setReady] = useState(false);
  const opening = useRef<(() => void) | undefined>(undefined);
  const expiry = useRef<number | undefined>(undefined);
  const disarm = useCallback(() => {
    opening.current = undefined;
    window.clearTimeout(expiry.current);
    setReady(false);
  }, []);
  const epoch = useRef(0);
  const locked = useRef(false);
  const reader = useRef(request);
  useLayoutEffect(() => {
    reader.current = request;
  }, [request]);
  const clear = useCallback(
    (why: string) => {
      disarm();
      epoch.current++;
      locked.current = false;
      setModel(undefined);
      setBusy("");
      setError(why);
    },
    [disarm],
  );
  const { snapshot_id, member_id } = source;
  const run = useCallback(
    (action: Action, base?: Model, supplied?: string) => {
      if (locked.current || signal.aborted || document.hidden || (action !== "status" && !canWrite)) return;
      const leases = cache(signal);
      const id = supplied ? leaseId.parse(supplied) : leases.get(key);
      disarm();
      const version = ++epoch.current;
      const current = () => !signal.aborted && !document.hidden && epoch.current === version;
      const ensure = () => {
        if (!current()) throw new Error();
      };
      locked.current = true;
      setBusy(action);
      setError("");
      setModel(undefined);
      let preflight = true;
      async function perform() {
        const item = { snapshot_id, member_id };
        // The reservation checks expected_generation atomically on the server.
        const scope = action === "preview" ? undefined : await leaseScope(reader.current, canWrite ? id : undefined);
        ensure();
        const generation = scope?.generation ?? base?.generation;
        if (generation === undefined) throw new Error();
        if (action === "status" && !id) return { generation };
        const lease = base?.lease;
        let payload: Record<string, unknown>;
        if (action === "preview") {
          if (id) throw new Error();
          payload = { ...item, expected_revision: revision, expected_generation: generation };
        } else {
          if (!id) throw new Error();
          if (action !== "status") {
            if (!base || !lease || !scope?.verify) throw new Error();
            scope.verify(lease, base.generation);
          }
          payload = action === "status" ? { lease_id: id } : { id };
          if (action === "close" || action === "reconcile") {
            if (!lease) throw new Error();
            payload.expected_status = lease.status;
            payload.expected_generation = generation;
          }
          if (action === "start") {
            if (!lease?.approval_digest || lease.status !== "planned" || Date.parse(lease.expires_at) <= Date.now())
              throw new Error();
            payload.approval_digest = lease.approval_digest;
          }
          if (action === "publish") {
            if (!lease?.changes || lease.status !== "running" || Date.parse(lease.expires_at) <= Date.now())
              throw new Error();
            payload.preview_sha256 = lease.changes.preview_sha256;
          }
        }
        preflight = false;
        const raw = await reader.current(`ide_${action}`, payload, action !== "status");
        ensure();
        const result = await checked(raw, action, caseId, item, id);
        ensure();
        const next = result.lease;
        if (action === "status") scope?.verify?.(next);
        if (active(next.status) || next.status === "planned") leases.set(key, next.id);
        else leases.delete(key);
        if (result.launch) {
          const launch = result.launch;
          const deadline = Math.min(Date.parse(next.expires_at), Date.now() + 15000);
          if (deadline <= Date.now()) throw new Error();
          // A fresh click is needed after startup. Hold one callable only in this
          // mounted view and consume it even if the browser rejects the POST.
          opening.current = () => {
            if (!current() || Date.now() >= deadline) throw new Error();
            launchOnce(launch);
          };
          expiry.current = window.setTimeout(disarm, deadline - Date.now());
          setReady(true);
        }
        return { generation, lease: next };
      }
      void perform()
        .then((result) => {
          if (!current()) return;
          setModel(result);
        })
        .catch((error: unknown) => {
          if (!current()) return;
          setModel(undefined);
          // A cached or supplied ID never authorizes disposal. Restore controls
          // only after a fresh status response passes all identity checks.
          const status = error && typeof error === "object" && "status" in error ? error.status : null;
          if (status === 401 || status === 403 || status === 404) leases.delete(key);
          setError(message(error, action, preflight));
        })
        .finally(() => {
          if (!current()) return;
          locked.current = false;
          setBusy("");
        });
    },
    [canWrite, caseId, key, member_id, revision, signal, snapshot_id, disarm],
  );
  const refresh = useCallback(() => run("status"), [run]);

  useLayoutEffect(() => {
    const retire = () => clear("View cleared. Refresh status to recheck the case and lease.");
    const hide = () => {
      if (document.hidden) retire();
    };
    const abort = () => clear("The session ended. Reopen the case with current access.");
    signal.addEventListener("abort", abort);
    window.addEventListener("focus", retire);
    window.addEventListener("pagehide", retire);
    document.addEventListener("visibilitychange", hide);
    if (signal.aborted || document.hidden) retire();
    else refresh();
    return () => {
      opening.current = undefined;
      window.clearTimeout(expiry.current);
      epoch.current++;
      locked.current = false;
      signal.removeEventListener("abort", abort);
      window.removeEventListener("focus", retire);
      window.removeEventListener("pagehide", retire);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [clear, refresh, signal]);
  const until = model?.lease?.expires_at;
  useLayoutEffect(() => {
    if (!until) return;
    const wait = Date.parse(until) - Date.now();
    if (wait <= 0) return;
    const timer = window.setTimeout(() => wake((value) => value + 1), Math.min(wait + 1, 2147483647));
    return () => window.clearTimeout(timer);
  }, [until]);
  const expired = !!until && Date.parse(until) <= Date.now();
  function open() {
    const once = opening.current;
    disarm();
    try {
      once?.();
    } catch {
      setError("The one-time launch could not be submitted. Refresh status and close the guest before starting again.");
    }
  }
  return {
    model,
    error,
    busy,
    expired,
    refresh,
    ready,
    open,
    lookup: (id: string) => run("status", undefined, id),
    act: (action: Action) => run(action, model),
  };
}
