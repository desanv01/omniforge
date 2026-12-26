import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { z } from "zod";

import { CaseError, type CaseRecord, type Client, caseIdentifier, verify } from "@/features/cases/client";
import type { WorkspaceProps } from "@/features/cases/common";

const count = z.int().nonnegative();
const at = z.string().refine((v) => Number.isFinite(Date.parse(v)));
const fields = z.record(z.string(), z.unknown());
const record = z.object({
  id: caseIdentifier,
  kind: z.string(),
  seq: count,
  at,
  data: fields,
  archived: z.boolean(),
});
const activity = z.object({ id: caseIdentifier, action: z.string(), status: z.string(), at });
export const activityPage = z.object({
  activity: z.array(activity).max(25),
  next_cursor: z.string().min(1).max(256).nullable(),
});
const state = activityPage.extend({
  items: z.array(record).max(512),
  remaining_bytes: count,
  remaining_records: count,
  example_available: z.boolean(),
});
const receipt = z.object({ id: caseIdentifier });
const reply = z.object({
  version: count,
  access_revision: caseIdentifier,
  case_revision: z.int().positive(),
  result: fields,
});
export type StageRecord = z.infer<typeof record>;
export type StageState = z.infer<typeof state> & { version: number };
type Scope = WorkspaceProps & { item: CaseRecord; accessRevision: string };
type Request = <T>(action: string, payload: object, schema: z.ZodType<T>) => Promise<T>;

function scopedRequest(api: Client, item: CaseRecord, accessRevision: string, version: number, signal: AbortSignal) {
  return async (action: string, payload: object) => {
    const body = { action, payload, expected_revision: item.revision, access_revision: accessRevision, version };
    const result = await api.review(item.id, signal).work(body, reply, crypto.randomUUID());
    signal.throwIfAborted();
    if (result.access_revision !== accessRevision || result.case_revision !== item.revision) {
      throw new CaseError("Case access or revision changed. Refresh the case.", 409);
    }
    return result;
  };
}

export function useStage({ api, deny, item, accessRevision }: Scope) {
  const [data, setData] = useState<StageState>();
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [observing, setObserving] = useState<string>();
  const [canceling, setCanceling] = useState(false);
  const active = useRef<AbortController | undefined>(undefined);
  const load = useCallback(
    async (signal: AbortSignal) => {
      const { version, result } = await scopedRequest(api, item, accessRevision, 0, signal)("state", {});
      signal.throwIfAborted();
      const view = state.safeParse(result);
      verify(view.success);
      setData({ ...view.data, version });
    },
    [api, item, accessRevision],
  );
  const run = useCallback(
    (label: string, task: (signal: AbortSignal) => Promise<void>) => {
      if (active.current || api.signal.aborted) return;
      const owner = new AbortController();
      active.current = owner;
      const signal = AbortSignal.any([owner.signal, api.signal]);
      setBusy(label);
      setError("");
      setStatus("");
      void task(signal)
        .catch((failure: unknown) => {
          if (signal.aborted) return;
          setData(undefined);
          if (failure instanceof CaseError && [401, 403, 404].includes(failure.status)) {
            deny(failure.message);
            return;
          }
          setError(
            failure instanceof CaseError
              ? failure.message
              : "Unable to verify the result. Reload Activity before retrying.",
          );
        })
        .finally(() => {
          if (signal.aborted) return;
          active.current = undefined;
          setObserving(undefined);
          setCanceling(false);
          setBusy("");
        });
    },
    [api, deny],
  );
  const refresh = useCallback(
    () =>
      run("Checking Review access and activity…", async (signal) => {
        setData(undefined);
        await load(signal);
      }),
    [run, load],
  );
  useLayoutEffect(() => {
    refresh();
    return () => {
      active.current?.abort();
      active.current = undefined;
    };
  }, [refresh]);

  function inspect(label: string, task: (request: Request, signal: AbortSignal) => Promise<void>) {
    if (!data) return;
    run(label, async (signal) => {
      const send = scopedRequest(api, item, accessRevision, data.version, signal);
      await task(async (action, payload, schema) => {
        const response = await send(action, payload);
        signal.throwIfAborted();
        if (response.version !== data.version) throw new CaseError("Review changed. Reload before continuing.", 409);
        const result = schema.safeParse(response.result);
        verify(result.success);
        return result.data;
      }, signal);
    });
  }

  function recheck(then: () => void) {
    if (!data) return;
    inspect("Rechecking selected evidence…", async (request, signal) => {
      const current = await request("state", {}, state);
      signal.throwIfAborted();
      // A location grant may change without changing the case version. Do
      // not reuse a projection whose inputs are no longer all visible.
      verify(JSON.stringify(current.items) === JSON.stringify(data.items));
      then();
    });
  }

  function commit(action: string, payload: object, label: string, done?: (id: string) => void) {
    if (!data || !api.canWrite) return;
    run(label, async (signal) => {
      if (action === "observe" && "approval_id" in payload) setObserving(caseIdentifier.parse(payload.approval_id));
      const send = scopedRequest(api, item, accessRevision, data.version, signal);
      let response: z.infer<typeof reply>;
      try {
        response = await send(action, payload);
      } catch (failure) {
        if (
          action !== "observe" ||
          signal.aborted ||
          (failure instanceof CaseError && [401, 403, 404].includes(failure.status))
        )
          throw failure;
        setObserving(undefined);
        setStatus("Check Activity for the final observation and cleanup status.");
        await load(signal);
        return;
      }
      signal.throwIfAborted();
      const value = receipt.safeParse(response.result);
      verify(value.success);
      setObserving(undefined);
      done?.(value.data.id);
      setStatus("Action recorded. See Activity for the result.");
      await load(signal);
    });
  }
  function cancel() {
    const owner = active.current;
    if (!observing || !owner || !data || canceling) return;
    const signal = AbortSignal.any([owner.signal, api.signal]);
    setCanceling(true);
    const request = scopedRequest(api, item, accessRevision, data.version, signal);
    void request("cancel", { approval_id: observing })
      .then(({ result }) => {
        if (owner !== active.current || signal.aborted) return;
        verify(receipt.safeParse(result).success);
        setBusy("Cancellation requested. Waiting for a final activity receipt…");
      })
      .catch((failure: unknown) => {
        if (owner !== active.current || signal.aborted) return;
        if (failure instanceof CaseError && [401, 403, 404].includes(failure.status)) {
          deny(failure.message);
          return;
        }
        setBusy("Cancellation unconfirmed. Check Activity for the final outcome.");
        setCanceling(false);
      });
  }
  return {
    data,
    busy,
    error,
    status,
    observing,
    canceling,
    cancel,
    refresh,
    recheck,
    inspect,
    commit,
    canWrite: api.canWrite,
    item,
  };
}
export type Stage = ReturnType<typeof useStage> & { data: StageState };
