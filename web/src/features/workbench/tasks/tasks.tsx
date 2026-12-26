"use client";
import { useState } from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Notice, ScrollTarget, size } from "@/features/cases/common";

import type { Snapshot } from "../findings/data";
import type { ResearchProps } from "../research/research";
import { active, type Profile, profiles, records, statuses, type Task, verify } from "./data";
import { check, useElapsed, usePanel, uuid } from "./use-panel";

type Model = { generation: number; history: ReturnType<typeof records>; task?: Task };
async function load(state: Snapshot): Promise<Model> {
  return { generation: state.generation, history: records(state) };
}
const lost =
  "Response interrupted. Refresh tasks and check the original task ID before trying again. For a lost preview, repeat the same preview in this tab.";
export function Tasks(props: ResearchProps) {
  return <CaseTasks key={`${props.caseId}-${props.revision}-${props.canWrite}`} {...props} />;
}
function CaseTasks(props: ResearchProps) {
  const { caseId, revision, signal, canWrite = false } = props;
  const { data, error, busy, run, refresh } = usePanel(props, load, lost);
  const [profile, choose] = useState<Profile>("local");
  const [id, identify] = useState("");
  const row = data?.task;
  const pending = row && (active(row) || row.status === "planned");
  const elapsed = useElapsed(row?.expires_at);
  const valid = uuid.safeParse(id).success;
  function act(action: "preview" | "status" | "start" | "cancel" | "reconcile") {
    if (!data || (action !== "status" && !canWrite)) return;
    const isPreview = action === "preview";
    if (isPreview) identify("");
    const taskId = pending ? row.id : id;
    const payload: Record<string, unknown> = isPreview
      ? { profile, expected_revision: revision, expected_generation: data.generation }
      : { task_id: taskId };
    if (!isPreview) {
      if (!uuid.safeParse(taskId).success) return;
      if (action !== "status") payload.id = taskId;
      if (action === "start") {
        if (
          !row?.approval_digest ||
          !row.expires_at ||
          Date.parse(row.expires_at) <= Date.now() ||
          row.status !== "planned"
        )
          return;
        payload.approval_digest = row.approval_digest;
      }
    }
    run(action, async (ask, read) => {
      const raw = await ask(`task_${action}`, payload, action !== "status");
      const next = await read();
      const task = await verify(raw, next, caseId, isPreview ? { profile } : { id: taskId });
      if (isPreview) check(task.status === "planned" && task.approval_digest && next.generation === data.generation);
      return { ...(await load(next)), task };
    });
  }
  // Keep the exact ID across a failed start, without saving it to browser storage.
  function remember(action: "start" | "cancel" | "reconcile") {
    if (!row) return;
    identify(row.id);
    act(action);
  }
  return (
    <section aria-label="Case tasks" className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold text-xl">Tasks and lab</h3>
        <Button
          type="button"
          variant="outline"
          disabled={!!busy || signal.aborted}
          onClick={() => {
            if (row) identify(row.id);
            refresh();
          }}
        >
          <RefreshCw aria-hidden />
          Refresh tasks
        </Button>
      </div>
      <p className="text-muted-foreground">
        Check one built-in training line against its expected SHA-256. Your evidence stays outside the exercise.
      </p>
      <p>
        If a task fails or you lose its ID, open <strong>Session recovery</strong> in this case to check for unfinished
        tasks. Cleanup is available after the task deadline.
      </p>
      {error && <Notice>{error}</Notice>}
      <p role="status" className="empty:hidden">
        {busy === "start"
          ? "Starting the approved exercise. Keep this task ID until settlement."
          : busy && "Checking task and case…"}
      </p>
      {data && (
        <>
          <div className="grid min-w-0 gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)]">
            <div className="min-w-0 space-y-5">
              {canWrite ? (
                <fieldset className="min-w-0 space-y-3" disabled={!!busy || !!pending}>
                  <legend className="font-semibold text-base">Choose an exercise</legend>
                  {(Object.keys(profiles) as Profile[]).map((key) => (
                    <label className="flex items-start gap-2" key={key}>
                      <input
                        className="mt-0.5 size-4 shrink-0"
                        type="radio"
                        name="exercise"
                        value={key}
                        checked={profile === key}
                        onChange={() => choose(key)}
                      />
                      <span>
                        <span className="block font-medium">{profiles[key].title}</span>
                        <span className="text-muted-foreground">{profiles[key].detail}</span>
                      </span>
                    </label>
                  ))}
                  <Button type="button" onClick={() => act("preview")}>
                    Preview exercise
                  </Button>
                </fieldset>
              ) : (
                <p>Read-only access. A writer can preview and run exercises.</p>
              )}
              <fieldset className="min-w-0 space-y-2 border-t pt-3" disabled={!!busy}>
                <legend className="font-semibold">Recover a task</legend>
                <p>After an interruption, check the original ID. A planned task never runs without approval.</p>
                <Input
                  aria-label="Original task ID"
                  placeholder="Task ID"
                  autoComplete="off"
                  value={pending ? row.id : id}
                  maxLength={36}
                  readOnly={!!pending}
                  onChange={(e) => identify(e.target.value)}
                />
                <div className="flex flex-wrap gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!pending && !valid}
                    onClick={() => {
                      if (pending) identify(row.id);
                      act("status");
                    }}
                  >
                    Check status
                  </Button>
                  {canWrite && !pending && valid && (
                    <Button type="button" variant="outline" onClick={() => act("reconcile")}>
                      Reconcile by ID
                    </Button>
                  )}
                </div>
                <p className="text-muted-foreground text-xs">
                  Reconcile only an abandoned task after its lease expires. Uncertain cleanup blocks further runs.
                </p>
              </fieldset>
            </div>
            {row ? (
              <ScrollTarget key={row.id + row.status}>
                <section aria-label="Exercise details" className="min-w-0 space-y-3 rounded-lg border bg-card p-4">
                  <h4 className="font-semibold text-base">
                    {profiles[row.profile].title} · {statuses[row.status]}
                  </h4>
                  <p>
                    Task ID <span className="font-mono text-xs">{row.id}</span>
                  </p>
                  <p>
                    {row.preview.objective} {profiles[row.profile].detail}
                  </p>
                  <div className="space-y-1 rounded bg-muted p-3 text-xs">
                    <p>Training input · {row.preview.bytes} bytes including one final newline</p>
                    <p className="font-mono">{row.preview.input}</p>
                    <p>Expected SHA-256</p>
                    <p className="font-mono">{row.preview.sha256}</p>
                  </div>
                  <p>
                    {row.preview.capability} · v{row.preview.version} · {row.preview.destination}
                  </p>
                  <p>Permissions · {row.preview.permissions.map((p) => p.replaceAll("_", " ")).join(" · ")}</p>
                  <p>
                    Lease {row.preview.limits.seconds} seconds · Memory {size(row.preview.limits.memory_bytes)} · Output{" "}
                    {size(row.preview.limits.output_bytes)}
                  </p>
                  {row.profile === "lab" ? (
                    <p>One CPU, one CPU-second and eight processes. The fixed runtime must already be installed.</p>
                  ) : (
                    <p>These exercise limits do not provide operating system isolation.</p>
                  )}
                  <p>
                    {row.preview.cost}. {row.preview.output} {row.preview.retention}
                  </p>
                  <div className="space-y-1 text-xs">
                    <p>Owner · {row.preview.owner_id}</p>
                    <p>Workspace · {row.preview.workspace_id}</p>
                    <p>Case · {caseId}</p>
                  </div>
                  <p>History · {row.events.map((e) => e.replaceAll("_", " ")).join(" → ")}</p>
                  {row.expires_at && (
                    <p>
                      {row.status === "planned" ? "Approval expires" : "Lease ends"} · {row.expires_at}
                    </p>
                  )}
                  {row.status === "planned" && (elapsed || !row.approval_digest) && (
                    <Notice>
                      Approval expired or unavailable in this session. Check status before requesting a new preview.
                    </Notice>
                  )}
                  {active(row) && (
                    <Notice>
                      Settlement is unconfirmed. A stop request alone does not confirm cleanup. Check status, then
                      reconcile after expiry if necessary.
                    </Notice>
                  )}
                  {row.status === "failed" && (
                    <Notice>Exercise failed. Check the approved local runtime before another preview.</Notice>
                  )}
                  {row.result && <p className="font-medium">Digest matched. Receipt verified in case history.</p>}
                  {canWrite && (
                    <div className="flex flex-wrap gap-2">
                      {row.status === "planned" && row.approval_digest && (
                        <Button type="button" disabled={!!busy || elapsed} onClick={() => remember("start")}>
                          Approve and start
                        </Button>
                      )}
                      {(row.status === "planned" || row.status === "running") && (
                        <Button
                          type="button"
                          variant="outline"
                          disabled={!!busy && busy !== "start"}
                          onClick={() => remember("cancel")}
                        >
                          {busy === "start" || row.status === "running" ? "Request stop" : "Cancel preview"}
                        </Button>
                      )}
                      {active(row) && (
                        <Button
                          type="button"
                          variant="outline"
                          disabled={!!busy || !elapsed}
                          onClick={() => remember("reconcile")}
                        >
                          Reconcile task
                        </Button>
                      )}
                    </div>
                  )}
                </section>
              </ScrollTarget>
            ) : (
              <p className="text-muted-foreground">
                A preview reserves a task ID for five minutes. Keep the ID to recover status if the connection closes.
              </p>
            )}
          </div>
          <div className="min-w-0 space-y-2 border-t pt-4">
            <h4 className="font-semibold text-base">Saved receipts · {data.history.length}</h4>
            <p className="text-muted-foreground">Receipts preserve past results. They cannot restart a task.</p>
            {data.history.map((item) => (
              <details key={item.id} className="border-b py-2">
                <summary className="cursor-pointer">
                  {profiles[item.data.profile].title} · Match · {item.created_at}
                </summary>
                <div className="space-y-1 pt-2 font-mono text-xs">
                  <p>Task · {item.id}</p>
                  <p>Proof · {item.data.proof}</p>
                  <p>Manifest · {item.data.manifest_sha256}</p>
                  <p>SHA-256 · {item.data.sha256}</p>
                </div>
              </details>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
