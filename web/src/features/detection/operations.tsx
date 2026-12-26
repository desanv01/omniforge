import { useEffect, useRef, useState } from "react";

import { ArrowLeft, ArrowUpRight, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { type Client, caseIdentifier, verify } from "@/features/cases/client";
import { Notice, path, ScrollTarget } from "@/features/cases/common";

import { type Comparison, detection, type Overview } from "./api";
import { selectClass } from "./editor";
import { type Operation, operationFailure, operations, type Status } from "./operation-api";
import { attempts, inputsChanged, pageLinks, resultAvailable, type Step, steps } from "./operation-state";
import { label, type ResearchProps, Time } from "./research";

type Props = ResearchProps & {
  initialID?: string;
  selected?: Pick<Comparison, "id" | "revision" | "digest">;
  display: (c: Comparison) => void;
  refresh: (overview: Overview) => void;
  history: () => void;
};
const actionLabels = {
  comparison: "Local comparison replay",
  kev_refresh: "Catalog refresh",
  splunk_check: "Connection check",
  splunk_read: "Historical read",
};
const stepLabels: Record<Step, string> = {
  reserve: "Reserve replay",
  execute: "Execute replay",
  pause: "Pause",
  stop: "Stop",
  resume: "Resume",
  recover: "Recover interruption",
};
const help: Record<Status["state"], string> = {
  previewed: "Check the comparison and source revisions. Reserve the replay to continue. No calculation has started.",
  reserved:
    "The inputs are reserved. Execute to calculate and save a separate comparison. Nothing starts automatically.",
  running:
    "Calculation was started. Refresh to confirm its current state. Pause and stop take effect at the next checkpoint.",
  staged: "A result hash was recorded. The result is unavailable until the operation commits.",
  committed: "The saved result will be checked against the original inputs before opening.",
  paused: "Resume checks the saved inputs and reserves a fresh attempt. Execute again to calculate from the beginning.",
  stopping: "A stop was requested. Refresh to confirm cancellation.",
  canceled: "Canceled. This operation cannot publish a result.",
  failed: "The calculation failed. Check the saved comparison and original files before preparing another replay.",
  stale: "The inputs have changed. Review the current comparison before preparing another replay.",
  blocked: "This operation was blocked. Check permissions and the original files.",
  unknown: "The outcome cannot be confirmed. Do not assume that the request was stopped.",
  awaiting_confirmation: "Waiting for confirmation.",
};
function name(status: Status, overview: Overview) {
  const key = status.draft.comparison_id;
  return (key && overview.comparisons.find((c) => c.id === key)?.title) || actionLabels[status.draft.action];
}
function Queue({
  props,
  number,
  move,
  rows,
  open,
  start,
}: {
  props: Props;
  number: number;
  move: (page: number) => void;
  rows: Status[];
  open: (id: string) => void;
  start: (c: Overview["comparisons"][number]) => void;
}) {
  const { canEdit, overview, history } = props;
  const { previous, older } = pageLinks(number, rows.length);
  const exact =
    props.selected &&
    overview.comparisons.some(
      (c) =>
        c.id === props.selected?.id && c.revision === props.selected.revision && c.digest === props.selected.digest,
    );
  const [key, select] = useState(exact ? (props.selected?.id ?? "") : "");
  const selected = overview.comparisons.find((c) => c.id === key);
  const pending =
    selected &&
    rows.find(
      (s) =>
        s.draft.comparison_id === selected.id &&
        !inputsChanged(s, props.item.revision, overview.comparisons) &&
        ["previewed", "reserved", "running", "paused", "stopping", "staged"].includes(s.state),
    );
  return (
    <>
      {rows.some((s) => s.external && s.outstanding) && (
        <Notice>
          An external operation remains unresolved. Check outstanding work below. No request will be retried here.
        </Notice>
      )}
      {canEdit && number === 1 && (
        <div className="space-y-3 rounded-lg border p-4">
          <h4 className="font-semibold text-base">Replay a saved comparison</h4>
          <p className="text-muted-foreground text-sm">
            Use this queue to pause a replay or check the outcome after a restart. For an immediate rerun, reopen a
            result in History.
          </p>
          {overview.comparisons.length ? (
            <div className="flex flex-wrap items-end gap-3">
              <label className="grid min-w-0 flex-1 basis-56 gap-1.5">
                Saved comparison
                <select className={selectClass} value={selected?.id ?? ""} onChange={(e) => select(e.target.value)}>
                  <option value="">Choose a saved revision</option>
                  {overview.comparisons.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.title} · v{c.revision} · {c.id.slice(0, 8)}
                    </option>
                  ))}
                </select>
              </label>
              {pending ? (
                <Button type="button" onClick={() => open(pending.id)}>
                  Reopen active replay
                </Button>
              ) : (
                <Button type="button" disabled={!selected} onClick={() => selected && start(selected)}>
                  Preview replay
                </Button>
              )}
            </div>
          ) : (
            <p>Freeze a comparison in Compare first.</p>
          )}
          {props.selected && !exact && !key && (
            <p>
              The selected comparison revision has changed or is unavailable. Check History before choosing another
              revision.
            </p>
          )}
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-base">
          Operation queue · page {number} · {rows.length} {rows.length === 1 ? "record" : "records"}
        </h4>
        <Button type="button" variant="outline" onClick={history}>
          Comparison history
        </Button>
      </div>
      <p className="text-muted-foreground text-sm">
        Up to 50 records per page. Outstanding external work and active replays appear first. Updates may move records
        between pages.
      </p>
      <div className="flex flex-wrap gap-2">
        {number > 2 && (
          <Button type="button" variant="outline" onClick={() => move(1)}>
            Latest
          </Button>
        )}
        <Button type="button" variant="outline" disabled={!previous} onClick={() => previous && move(previous)}>
          Previous
        </Button>
        <Button type="button" variant="outline" disabled={!older} onClick={() => older && move(older)}>
          Older
        </Button>
      </div>
      {!rows.length && (
        <p>
          {number === 1
            ? "No operations saved in this case."
            : "No older records on this page. Return to the previous page or refresh."}
        </p>
      )}
      <ul className="divide-y">
        {rows.map((s) => (
          <li key={s.id}>
            <button
              type="button"
              className="grid w-full min-w-0 gap-1 rounded-lg p-3 text-left hover:bg-muted focus-visible:outline-ring"
              onClick={() => open(s.id)}
            >
              <span className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium text-base">{name(s, overview)}</span>
                <span className="rounded-md bg-muted px-2 py-1 text-sm">
                  {label(s.state)}
                  {s.outstanding ? " · Outstanding" : ""}
                  {s.abandoned ? " · Abandoned" : ""}
                </span>
              </span>
              <span className="text-muted-foreground text-xs">
                {s.external ? "External · Read only" : "Local"} · {s.id.slice(0, 8)} · Step {s.generation} ·{" "}
                <Time value={s.updated_at} />
              </span>
            </button>
          </li>
        ))}
      </ul>
    </>
  );
}
function RecordDetails({
  record,
  props,
  caseChanged,
  advance,
  result,
}: {
  record: Operation;
  props: Props;
  caseChanged: boolean;
  advance: (step: Step) => void;
  result: () => void;
}) {
  const { status: s, events } = record;
  const d = s.draft;
  const changed = caseChanged || inputsChanged(s, props.item.revision, props.overview.comparisons);
  const available = steps(s, props.canEdit, changed);
  const groups = attempts(events);
  const href = path(false, props.item.id) + "&view=detection&operation=" + s.id;
  return (
    <ScrollTarget>
      <article className="min-w-0 space-y-4">
        <div className="space-y-1">
          <p className="text-muted-foreground text-xs">
            {actionLabels[d.action]} · {s.id}
          </p>
          <h4 className="font-semibold text-xl tracking-tight">{name(s, props.overview)}</h4>
          <p className="font-medium">
            Last verified step {s.generation} · {label(s.state)} · <Time value={s.updated_at} />
          </p>
        </div>
        {s.external ? (
          <div className="space-y-2">
            <p>External operation · Read only. This view cannot approve, repeat or stop an external request.</p>
            {s.outstanding && <Notice>Outstanding external work. Termination is unconfirmed.</Notice>}
            {s.abandoned && <Notice>Abandoned. The external outcome remains unknown.</Notice>}
            {s.expires_at && (
              <p>
                Approval expiry · <Time value={s.expires_at} />
              </p>
            )}
          </div>
        ) : (
          <>
            <p>
              Original comparison {d.comparison_id} · revision {d.comparison_revision}
            </p>
            {changed ? (
              <Notice>
                Case or comparison revision changed. Refresh the case and check the latest saved comparison. A pending
                operation on old inputs can be stopped.
              </Notice>
            ) : (
              <p>{help[s.state]}</p>
            )}
            {!s.current_session && available.length > 0 && (
              <p>
                Created in a previous session. Pause or recover interrupted work before resuming with current access.
              </p>
            )}
            {!!available.length && (
              <div className="space-y-3 rounded-lg border p-3">
                {available.includes("execute") && (
                  <p className="text-sm">
                    During execution, open this operation in another tab, refresh its status and choose Pause or Stop.
                    Closing this tab does not stop a replay.
                  </p>
                )}
                {available.includes("stop") && (
                  <p className="text-muted-foreground text-sm">
                    Stop ends this replay permanently. Refresh to confirm cancellation.
                  </p>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  {available
                    .filter((step) => step !== "recover")
                    .map((step) => (
                      <Button
                        type="button"
                        key={step}
                        variant={step === "stop" ? "destructive" : step === "pause" ? "outline" : "default"}
                        onClick={() => advance(step)}
                      >
                        {stepLabels[step]}
                      </Button>
                    ))}
                  <a
                    className="inline-flex items-center gap-1 text-sm underline underline-offset-2"
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    Open controls in another tab
                    <ArrowUpRight className="size-4" aria-hidden />
                  </a>
                </div>
                {available.includes("recover") && (
                  <details className="space-y-2 border-t pt-3">
                    <summary className="cursor-pointer font-medium">After an interruption or restart</summary>
                    <p>
                      Refresh first. Recover only after confirming the previous worker has ended. Recovery{" "}
                      {s.state === "stopping" ? "finishes cancellation" : "moves this operation to paused"}. It never
                      runs a calculation.
                    </p>
                    <Button type="button" variant="outline" onClick={() => advance("recover")}>
                      {stepLabels.recover}
                    </Button>
                  </details>
                )}
              </div>
            )}
            {resultAvailable(s, changed) && (
              <Button type="button" onClick={result}>
                Open verified result
              </Button>
            )}
          </>
        )}
        <details className="min-w-0 space-y-2 border-t pt-3">
          <summary className="cursor-pointer font-medium">Input revisions and hashes</summary>
          <div className="space-y-2 font-mono text-xs [overflow-wrap:anywhere]">
            <p>
              Case revision {d.case_revision} · {s.current_session ? "Current session" : "Previous session"}
            </p>
            <p>Request SHA-256 {d.request_sha256}</p>
            <p>
              Source revision {d.source_revision ?? "unspecified"} · SHA-256 {d.source_sha256}
            </p>
            {d.dataset_sha256 && (
              <p>
                Dataset revision {d.dataset_revision ?? "unspecified"} · SHA-256 {d.dataset_sha256}
              </p>
            )}
            {d.origins.map((o) => (
              <p key={o.association_id}>
                Attachment {o.association_id} · v{o.association_revision} · SHA-256 {o.sha256}
              </p>
            ))}
            {d.disclosure_sha256 && <p>Disclosure SHA-256 {d.disclosure_sha256}</p>}
            {s.result_sha256 && <p>Recorded result SHA-256 {s.result_sha256}</p>}
            {s.entry_id && <p>Committed record {s.entry_id}</p>}
          </div>
        </details>
        <section className="space-y-3 border-t pt-3">
          <h5 className="font-semibold text-base">Attempt history · {groups.length}</h5>
          {groups.map((group, index) => (
            <details key={group[0].sequence} className="space-y-2" open={index === groups.length - 1}>
              <summary className="cursor-pointer font-medium">
                Attempt {index + 1} · {label(group.at(-1)?.phase ?? "")} · {group.length} steps
              </summary>
              {index === groups.length - 1 && <p className="font-mono text-muted-foreground text-xs">{s.attempt_id}</p>}
              <ol className="max-h-72 divide-y overflow-y-auto">
                {group.map((e) => (
                  <li key={e.sequence} className="flex flex-wrap justify-between gap-1 py-2">
                    <span>
                      {e.sequence}. {label(e.phase)}
                    </span>
                    <span className="text-muted-foreground text-xs">
                      <Time value={e.created_at} />
                    </span>
                  </li>
                ))}
              </ol>
            </details>
          ))}
        </section>
      </article>
    </ScrollTarget>
  );
}

export function Operations(props: Props) {
  const { work, item, canEdit, overview, initialID } = props;
  const [rows, setRows] = useState<Status[]>();
  const [record, setRecord] = useState<Operation>();
  const [target, setTarget] = useState(initialID);
  const [number, setNumber] = useState(1);
  const [lookup, setLookup] = useState("");
  const lookupID = caseIdentifier.safeParse(lookup.trim().toLowerCase()).data;
  const [caseRevision, setCaseRevision] = useState(item.revision);
  const caseChanged = caseRevision !== item.revision;
  const started = useRef(false);
  const { run } = work;
  const { refresh } = props;
  const { id } = item;

  function request(
    message: string,
    key?: string,
    change?: (service: ReturnType<typeof operations>) => Promise<Status>,
    pageNumber = number,
  ) {
    if (work.busy || (change && !canEdit)) return;
    setRows(undefined);
    setRecord(undefined);
    setTarget(key);
    setNumber(pageNumber);
    run(message, async (api: Client) => {
      try {
        const service = operations(api, id);
        const applied = await change?.(service);
        api.signal.throwIfAborted();
        const selected = applied?.id ?? key;
        if (selected) setTarget(selected);
        const comparisons = await detection(api, id).overview();
        const current = await api.getCase(id);
        const detail = selected ? await service.read(selected) : undefined;
        const page = selected ? undefined : await service.list(pageNumber);
        api.signal.throwIfAborted();
        if (applied) verify(detail && detail.status.generation >= applied.generation);
        refresh(comparisons);
        setCaseRevision(current.revision);
        setRows(page);
        setRecord(detail);
      } catch (e) {
        operationFailure(e);
      }
    });
  }
  useEffect(() => {
    if (!started.current && !work.busy) {
      started.current = true;
      request("Checking saved operations…", initialID);
    }
  });
  function advance(step: Step) {
    if (
      !record ||
      !steps(
        record.status,
        canEdit,
        caseChanged || inputsChanged(record.status, item.revision, overview.comparisons),
      ).includes(step)
    )
      return;
    const current = record.status;
    request(stepLabels[step] + "…", current.id, (service) => service.advance(current, step));
  }
  function release() {
    if (
      !record ||
      caseChanged ||
      !resultAvailable(record.status, inputsChanged(record.status, item.revision, overview.comparisons))
    )
      return;
    setRecord(undefined);
    run("Verifying committed replay…", async (api) => {
      try {
        const result = await operations(api, id).result(record.status);
        api.signal.throwIfAborted();
        props.display(result);
      } catch (e) {
        operationFailure(e);
      }
    });
  }
  return (
    <section className="min-w-0 space-y-4 [overflow-wrap:anywhere]" aria-label="Operation history">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold text-xl tracking-tight">Operations</h3>
        <div className="flex flex-wrap items-center gap-2">
          {target && (
            <Button type="button" variant="outline" onClick={() => request("Checking queue…")}>
              <ArrowLeft />
              Queue
            </Button>
          )}
          <Button type="button" variant="outline" onClick={() => request("Checking saved operations…", target)}>
            <RefreshCw />
            {target ? "Refresh status" : "Refresh queue"}
          </Button>
        </div>
      </div>
      {target && !record && caseIdentifier.safeParse(target).success && (
        <a
          href={path(false, id) + "&view=detection&operation=" + target}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-sm underline underline-offset-2"
        >
          Check this operation in another tab
          <ArrowUpRight className="size-4" aria-hidden />
        </a>
      )}
      {!canEdit && (
        <p className="text-muted-foreground text-sm">
          Read only. Inspect history or open a committed replay under current access.
        </p>
      )}
      {caseChanged && (
        <Notice>
          The case changed in another view. Reload this case before starting, resuming or opening a replay.
        </Notice>
      )}
      {!target && (
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            if (lookupID) request("Checking operation ID…", lookupID);
          }}
        >
          <label htmlFor="operation-lookup" className="grid min-w-0 flex-1 basis-56 gap-1.5">
            Operation ID
            <Input
              id="operation-lookup"
              value={lookup}
              maxLength={128}
              autoComplete="off"
              spellCheck={false}
              placeholder="Paste the full ID from this case"
              onChange={(e) => setLookup(e.target.value)}
            />
          </label>
          <Button type="submit" variant="outline" disabled={!lookupID}>
            Open by ID
          </Button>
          {lookup && !lookupID && (
            <p className="basis-full text-muted-foreground text-sm">
              Use the full 36-character operation ID including hyphens.
            </p>
          )}
        </form>
      )}
      {!target && !rows && number > 1 && !work.busy && (
        <Button type="button" variant="outline" onClick={() => request("Checking queue…", undefined, undefined, 1)}>
          Latest
        </Button>
      )}
      {rows && (
        <Queue
          props={{ ...props, canEdit: canEdit && !caseChanged }}
          number={number}
          move={(page) => request("Checking queue…", undefined, undefined, page)}
          rows={rows}
          open={(key) => request("Opening operation…", key)}
          start={(saved) =>
            request("Saving replay preview…", undefined, (service) => service.create(saved, item.revision))
          }
        />
      )}
      {record && (
        <RecordDetails props={props} record={record} advance={advance} result={release} caseChanged={caseChanged} />
      )}
    </section>
  );
}
