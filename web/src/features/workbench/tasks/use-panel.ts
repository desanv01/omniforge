import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { z } from "zod";

import { type Snapshot, snapshot } from "../findings/data";
import type { ResearchProps } from "../research/research";

export const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/)
  .refine((v) => v !== "00000000-0000-0000-0000-000000000000");
export const hash = z.string().regex(/^[0-9a-f]{64}$/);
export const instant = z.iso.datetime({ offset: true });
export function check(value: unknown): asserts value {
  if (!value) throw new Error("Check the current case.");
}

export function useElapsed(deadline?: string | null) {
  const [, wake] = useState(0);
  useLayoutEffect(() => {
    if (!deadline) return;
    const wait = Date.parse(deadline) - Date.now();
    if (wait <= 0) return;
    const timer = window.setTimeout(() => wake((v) => v + 1), Math.min(wait + 1, 2147483647));
    return () => window.clearTimeout(timer);
  }, [deadline]);
  return !!deadline && Date.parse(deadline) <= Date.now();
}

function failureMessage(error: unknown) {
  const status = error && typeof error === "object" && "status" in error ? error.status : null;
  if ([401, 403, 404].some((code) => code === status))
    return "Access or item unavailable. Check the session and case permissions.";
  if (status === 409) return "The case, permission or operation changed. Refresh to check its status.";
  if (status === 413) return "The case storage limit was reached. Refresh to check saved receipts.";
  if (status === 422) return "Request refused. Refresh and check the selection.";
  return "";
}
type Request = ResearchProps["request"];
type Load<T> = (state: Snapshot, request: Request, caseId: string) => Promise<T>;
type Job<T> = (request: Request, read: () => Promise<Snapshot>) => Promise<T>;

// The status and journal must belong to the same active view. Cancellation
// can supersede a waiting start response. Neither response can restore a stale view.
export function usePanel<T>(
  { request, caseId, revision, signal, canWrite = false }: ResearchProps,
  load: Load<T>,
  lost: string,
) {
  const [data, setData] = useState<T>();
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const latest = useRef(request);
  const epoch = useRef(0);
  const pending = useRef("");
  useLayoutEffect(() => {
    latest.current = request;
  }, [request]);
  const retire = useCallback((why: string) => {
    epoch.current++;
    pending.current = "";
    setBusy("");
    setData(undefined);
    setError(why);
  }, []);
  const run = useCallback(
    (name: string, job: Job<T>) => {
      if (signal.aborted || document.hidden || (pending.current && !(pending.current === "start" && name === "cancel")))
        return;
      const version = ++epoch.current;
      const current = () => epoch.current === version && !signal.aborted && !document.hidden;
      const ask: Request = async (action, payload, write) => {
        check(current() && (!write || canWrite));
        const raw = await latest.current(action, payload, write);
        check(current());
        return raw;
      };
      const read = async () => {
        uuid.parse(caseId);
        return snapshot(await ask("state", {}, false), revision);
      };
      pending.current = name;
      setBusy(name);
      setError("");
      if (name === "refresh") setData(undefined);
      void job(ask, read)
        .then((next) => {
          if (current()) setData(next);
        })
        .catch((error: unknown) => {
          if (current()) retire(failureMessage(error) || lost);
        })
        .finally(() => {
          if (current()) {
            pending.current = "";
            setBusy("");
          }
        });
    },
    [caseId, revision, signal, canWrite, lost, retire],
  );
  const refresh = useCallback(
    () => run("refresh", async (ask, read) => load(await read(), ask, caseId)),
    [caseId, load, run],
  );
  useLayoutEffect(() => {
    const clear = () => retire("View cleared. Refresh to check the case and current access.");
    const hide = () => {
      if (document.hidden) clear();
    };
    window.addEventListener("pagehide", clear);
    window.addEventListener("focus", clear);
    document.addEventListener("visibilitychange", hide);
    signal.addEventListener("abort", clear);
    if (signal.aborted || document.hidden) clear();
    else refresh();
    return () => {
      epoch.current++;
      pending.current = "";
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("focus", clear);
      document.removeEventListener("visibilitychange", hide);
      signal.removeEventListener("abort", clear);
    };
  }, [refresh, retire, signal]);
  return { data, busy, error, run, refresh };
}
