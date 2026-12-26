"use client";

import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { RefreshCw } from "lucide-react";
import { z } from "zod";

import { Button } from "@/components/ui/button";
import { Notice, ScrollTarget } from "@/features/cases/common";

import type { ResearchProps } from "../research/research";

// Cleanup must remain independent of the recording, evidence and journal readers.
const fields = {
  id: z.string().uuid(),
  deadline: z.iso.datetime({ offset: true }).refine((value) => Number.isFinite(Date.parse(value))),
};
const recovery = z
  .strictObject({
    generation: z.int().nonnegative(),
    tasks: z.array(z.strictObject({ ...fields, status: z.enum(["running", "cancel_requested", "cleanup_pending"]) })),
    leases: z.array(z.strictObject({ ...fields, status: z.enum(["starting", "running", "cleanup_pending"]) })),
  })
  .refine(({ tasks, leases }) =>
    [tasks, leases].every((rows) => new Set(rows.map((row) => row.id)).size === rows.length),
  );

type Summary = z.infer<typeof recovery>;
type Kind = "tasks" | "leases";
type Session = Summary[Kind][number];
type Choice = { kind: Kind; row: Session };
const labels = { tasks: "Task", leases: "IDE lease" };
const statuses = {
  running: "Running",
  starting: "Starting",
  cancel_requested: "Stop requested",
  cleanup_pending: "Cleanup unconfirmed",
};

function Entry({
  row,
  kind,
  choose,
  canWrite,
}: {
  row: Session;
  kind: Kind;
  choose: (choice: Choice) => void;
  canWrite: boolean;
}) {
  const deadline = Date.parse(row.deadline);
  const [, wake] = useState(0);
  const waiting = kind === "tasks" && Date.now() < deadline;
  useLayoutEffect(() => {
    if (!waiting) return;
    const timer = window.setTimeout(
      () => wake((value) => value + 1),
      Math.min(Math.max(0, deadline - Date.now() + 1), 2147483647),
    );
    return () => window.clearTimeout(timer);
  }, [deadline, waiting]);
  return (
    <li className="flex min-w-0 flex-wrap items-center justify-between gap-3 border-t py-3">
      <div className="min-w-0 flex-1 basis-60 space-y-1">
        <p className="font-medium">
          {labels[kind]} · {statuses[row.status]}
        </p>
        <p className="font-mono text-xs">{row.id}</p>
        <p className="text-muted-foreground">
          Deadline · <time dateTime={row.deadline}>{new Date(deadline).toLocaleString()}</time>
        </p>
        {waiting && <p>Wait until the task deadline to reconcile.</p>}
      </div>
      {canWrite && (
        <Button type="button" variant="outline" disabled={waiting} onClick={() => choose({ row, kind })}>
          {kind === "tasks" ? "Reconcile task" : "Reconcile IDE lease"}
        </Button>
      )}
    </li>
  );
}

function problem(error: unknown) {
  const status = error && typeof error === "object" && "status" in error ? error.status : null;
  if (status === 401 || status === 403 || status === 404)
    return "Access unavailable. Check your session and case permissions.";
  if (status === 409)
    return "The case, grant or session changed, or the session deadline has not passed. Check unsettled sessions again.";
  return "Unable to verify cleanup status. Check unsettled sessions again before taking further action.";
}

export function SessionRecovery(props: ResearchProps) {
  return <Recovery key={`${props.caseId}/${props.revision}/${props.canWrite}`} {...props} />;
}

function Recovery({ canWrite = false, signal, request }: ResearchProps) {
  const [data, setData] = useState<Summary>();
  const [selected, select] = useState<Choice>();
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const epoch = useRef(0);
  const pending = useRef(false);
  const reader = useRef(request);
  const clear = useCallback((reason: string) => {
    epoch.current++;
    pending.current = false;
    setData(undefined);
    select(undefined);
    setBusy(false);
    setMessage("");
    setError(reason);
  }, []);
  useLayoutEffect(() => {
    reader.current = request;
    clear("");
    const retire = () => clear("Session list cleared. Check again to verify current case access.");
    const hide = () => {
      if (document.hidden) retire();
    };
    signal.addEventListener("abort", retire);
    window.addEventListener("pagehide", retire);
    window.addEventListener("focus", retire);
    document.addEventListener("visibilitychange", hide);
    return () => {
      epoch.current++;
      pending.current = false;
      signal.removeEventListener("abort", retire);
      window.removeEventListener("pagehide", retire);
      window.removeEventListener("focus", retire);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [clear, signal, request]);

  async function run(choice?: Choice) {
    if (document.hidden || signal.aborted || pending.current) return;
    if (choice) {
      if (!canWrite || choice !== selected || !data?.[choice.kind].some((row) => row === choice.row)) return;
      if (choice.kind === "tasks" && Date.now() < Date.parse(choice.row.deadline)) {
        clear("Wait for the task deadline, then check unsettled sessions again.");
        return;
      }
    }
    clear("");
    const version = epoch.current;
    const current = () => !document.hidden && !signal.aborted && epoch.current === version;
    pending.current = true;
    setBusy(true);
    setMessage(choice ? "Checking cleanup…" : "Checking unsettled sessions…");
    try {
      const raw = choice
        ? await reader.current(choice.kind === "tasks" ? "task_settle" : "ide_settle", { id: choice.row.id }, true)
        : await reader.current("recovery", {}, false);
      if (!current()) return;
      const next = recovery.parse(raw);
      if (data && next.generation < data.generation) throw new Error();
      setData(next);
      setMessage("");
      if (choice) {
        if (next[choice.kind].some((row) => row.id === choice.row.id)) {
          setError("Cleanup remains unconfirmed. The session is still listed.");
        } else {
          setMessage(`${labels[choice.kind]} no longer listed as unsettled.`);
        }
      } else if (!next.tasks.length && !next.leases.length) setMessage("No unsettled sessions in this case.");
    } catch (failure) {
      if (current()) clear(problem(failure));
    } finally {
      if (current()) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  return (
    <section aria-label="Session recovery" className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold text-xl">Session recovery</h3>
        <Button
          type="button"
          variant="outline"
          className="h-auto max-w-full whitespace-normal"
          disabled={signal.aborted || busy || !!selected}
          onClick={() => void run()}
        >
          <RefreshCw aria-hidden />
          Check unsettled sessions
        </Button>
      </div>
      <p>
        Find unfinished tasks and IDE leases in this case, including sessions started under an earlier grant. Only IDs,
        status and deadlines are available here.
      </p>
      <p className="text-muted-foreground">
        Reconcile tasks after their deadline. Active IDE leases can stop now. For an IDE still starting or in an
        uncertain state, wait until its deadline. Cleanup stops active work and discards unpublished changes and output.
      </p>
      {!canWrite && <p>Read only. Cleanup requires case write permission.</p>}
      {error && <Notice>{error}</Notice>}
      <p role="status" className="empty:hidden">
        {message}
      </p>
      {selected && (
        <ScrollTarget>
          <section
            aria-label="Confirm cleanup"
            className="min-w-0 space-y-3 rounded-lg border border-amber-600/40 bg-amber-500/5 p-3"
          >
            <h4 className="font-semibold">Stop and discard this {selected.kind === "tasks" ? "task" : "IDE lease"}?</h4>
            <p className="font-mono text-xs">{selected.row.id}</p>
            <p>
              This stops any active work for this ID. Unpublished changes and output are discarded. You cannot undo this
              action.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" onClick={() => select(undefined)}>
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={!canWrite || busy || signal.aborted}
                onClick={() => void run(selected)}
              >
                Confirm cleanup
              </Button>
            </div>
          </section>
        </ScrollTarget>
      )}
      {data && (
        <fieldset className="min-w-0 space-y-4" disabled={!!selected || busy || signal.aborted}>
          <legend className="sr-only">Unsettled sessions</legend>
          {(["tasks", "leases"] as const).map((kind) => (
            <section key={kind} className="min-w-0 space-y-2">
              <h4 className="font-semibold text-base">
                {kind === "tasks" ? "Tasks" : "IDE leases"} · {data[kind].length}
              </h4>
              <ul>
                {data[kind].map((row) => (
                  <Entry key={row.id} kind={kind} row={row} choose={select} canWrite={canWrite} />
                ))}
              </ul>
            </section>
          ))}
        </fieldset>
      )}
    </section>
  );
}
