import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { z } from "zod";

import { CaseError, type CaseRecord, type Client, caseIdentifier, verify } from "@/features/cases/client";
import type { WorkspaceProps } from "@/features/cases/common";

import { matchesScope, type Write } from "./navigation";
import { type Options, options } from "./relations/graph";
import {
  type RecordOf,
  records,
  resolveScan,
  type ScanTarget,
  type Snapshot,
  scan,
  snapshot,
  submitScan,
} from "./source/contracts";
import { type PendingScan, scanSession } from "./source/scan-session";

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
  scan_status: z
    .discriminatedUnion("status", [
      z.object({ status: z.literal("committed"), id: caseIdentifier }),
      z.object({ status: z.literal("unknown"), id: z.null() }),
    ])
    .optional(),
});
const relationshipState = state.extend({ relation_options: options });
const receipt = z.object({ id: caseIdentifier });
const reply = z.object({
  version: count,
  access_revision: caseIdentifier,
  case_revision: z.int().positive(),
  result: fields,
});
export const relationshipReply = reply.extend({ result: relationshipState });
export type StageRecord = z.infer<typeof record>;
export type StageState = z.infer<typeof state> & { version: number; relation_options?: Options };
type Scope = WorkspaceProps & {
  item: CaseRecord;
  stage: string;
  initialState?: StageState;
  accessRevision: string;
  setWrite: (write: Write) => void;
  setScanTarget: (target?: ScanTarget) => void;
};
type Request = <T>(action: string, payload: object, schema: z.ZodType<T>) => Promise<T>;

function scopedRequest(api: Client, item: CaseRecord, accessRevision: string, version: number, signal: AbortSignal) {
  return async (action: string, payload: object, key: string = crypto.randomUUID()) => {
    const body = { action, payload, expected_revision: item.revision, access_revision: accessRevision, version };
    const result = await api.review(item.id, signal).work(body, reply, key);
    signal.throwIfAborted();
    if (!matchesScope(result, item.revision, accessRevision)) {
      throw new CaseError("Case access or revision changed. Refresh the case.", 409);
    }
    return result;
  };
}

export function useStage({ api, deny, item, stage, initialState, accessRevision, setWrite, setScanTarget }: Scope) {
  const [data, setData] = useState<StageState | undefined>(initialState);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [observing, setObserving] = useState<string>();
  const [canceling, setCanceling] = useState(false);
  const active = useRef<AbortController | undefined>(undefined);
  const load = useCallback(
    async (signal: AbortSignal, pending?: PendingScan) => {
      async function read(target?: PendingScan) {
        const send = scopedRequest(api, item, accessRevision, target?.version ?? 0, signal);
        const relationships = stage === "Relationships";
        const scanPayload = target ? { scan_snapshot_id: target.snapshotId } : {};
        const payload = relationships ? { view: "relationships" } : scanPayload;
        const { version, result } = await send("state", payload, target?.operation);
        signal.throwIfAborted();
        const view = (relationships ? relationshipState : state).safeParse(result);
        verify(view.success);
        return { ...view.data, version };
      }
      const session =
        stage === "Source" || stage === "Source findings"
          ? await scanSession(item.id, item.revision, accessRevision, api.sessionId, signal)
          : undefined;
      signal.throwIfAborted();
      const rejected = pending && ["stale", "capacity", "failed"].includes(pending.state);
      if (rejected) session?.forget(pending.operation);
      let target = rejected ? undefined : pending;
      let view = await read(target);
      signal.throwIfAborted();
      if (session && !pending) {
        try {
          target = await session.recover(records(view.items, "snapshot", snapshot));
        } catch (error) {
          signal.throwIfAborted();
          if (error instanceof DOMException && error.name === "SecurityError")
            setStatus("Enable session storage before starting or recovering a Python scan.");
          else throw new CaseError("The pending scan source is unavailable. Refresh Review to check current access.");
        }
        signal.throwIfAborted();
        if (target) view = await read(target);
      }
      signal.throwIfAborted();
      if (target && session) {
        const receipt = view.scan_status;
        verify(receipt);
        if (receipt.status === "committed") {
          verify(target.state !== "saved" || target.id === receipt.id);
          target = { ...target, state: "saved", id: receipt.id };
          const outcome = resolveScan(
            target,
            records(view.items, "snapshot", snapshot),
            records(view.items, "scan", scan),
          );
          if (outcome.result) session.forget(target.operation);
        } else {
          verify(target.state !== "saved");
        }
        if (!pending) setScanTarget(target);
      }
      setData(view);
      return target;
    },
    [api, item, accessRevision, stage, setScanTarget],
  );
  const run = useCallback(
    (label: string, task: (signal: AbortSignal) => Promise<void>, write?: Write) => {
      if (active.current || api.signal.aborted) return;
      const owner = new AbortController();
      active.current = owner;
      const signal = AbortSignal.any([owner.signal, api.signal]);
      if (write) setWrite(write);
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
          setWrite(undefined);
          setObserving(undefined);
          setCanceling(false);
          setBusy("");
        });
    },
    [api, deny, setWrite],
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
    // A fresh snapshot is supplied only on mount. Explicit refreshes and
    // changes after a mutation still use the version-bound work endpoint.
    if (!initialState) refresh();
    return () => {
      active.current?.abort();
      active.current = undefined;
      setWrite(undefined);
    };
  }, [refresh, setWrite, initialState]);

  function inspect(label: string, task: (request: Request, signal: AbortSignal) => Promise<void>) {
    if (!data) return;
    run(label, async (signal) => {
      const send = scopedRequest(api, item, accessRevision, data.version, signal);
      await task(async (action, payload, schema) => {
        // A browser preview records an approval in the journal.
        if (action === "preview") setWrite("write");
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
    run(
      label,
      async (signal) => {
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
      },
      "write",
    );
  }

  function scanPython(source: RecordOf<Snapshot>) {
    if (!data || !api.canWrite) return;
    run(
      "Checking Python syntax…",
      async (signal) => {
        const send = scopedRequest(api, item, accessRevision, data.version, signal);
        const session = await scanSession(item.id, item.revision, accessRevision, api.sessionId, signal);
        await submitScan(
          source,
          signal,
          async (snapshot_id, operation) => {
            const response = await send("source_scan", { snapshot_id }, operation);
            const value = receipt.safeParse(response.result);
            verify(value.success);
            return value.data.id;
          },
          (pending) => {
            setBusy("Checking the saved scan result…");
            return load(signal, pending);
          },
          setScanTarget,
          data.version,
          async (operation) => {
            let reserved: boolean;
            try {
              reserved = await session.save(source.id, source.data.snapshot_sha256, operation, data.version);
            } catch {
              signal.throwIfAborted();
              throw new CaseError("The scan was not sent. Enable session storage to track its receipt.");
            }
            if (!reserved) throw new CaseError("A scan is still unconfirmed. Refresh Review to check its receipt.");
          },
        );
      },
      "scan",
    );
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
    scanPython,
    canWrite: api.canWrite,
    item,
  };
}
export type Stage = ReturnType<typeof useStage> & { data: StageState };
