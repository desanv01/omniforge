import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, caseIdentifier as id } from "@/features/cases/client";

import { Field, label, type ResearchProps } from "./research";
import {
  type Activity,
  actions,
  connected,
  names,
  type Plan,
  type Receipt,
  type Start,
  type Status,
  type Step,
} from "./sources-connected";
import { WindowEvidence, WindowFields } from "./sources-evidence";
import { eligible, initial, intervalOK } from "./sources-policy";

function Scope({ plan, request }: { plan: Plan; request: Start }) {
  const d = plan.disclosure;
  return (
    <section
      aria-label="Request disclosure"
      className="space-y-2 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
    >
      <h4 className="font-semibold">
        {names[request.action]} · {plan.available ? "Simulation available" : "Unavailable"}
      </h4>
      <p>Unqualified destination · {d.method}</p>
      <code>
        {d.destination}
        {"path" in d ? d.path : ""}
      </code>
      {"publisher" in d ? (
        <>
          <p>
            {d.publisher} · {d.format} · {label(d.availability)}
          </p>
          <p>Up to {d.max_advisories} advisories.</p>
        </>
      ) : (
        <>
          <p>
            Source {d.source_id} · revision {d.source_revision} · Splunk {d.product_version} · credential generation{" "}
            {plan.status.draft.credential_generation}
          </p>
          <p>
            Server {d.server_guid} · certificate SHA-256 {d.leaf_sha256}
          </p>
          <p>Identity checks · {d.max_identity_bytes_each} bytes each</p>
          {d.identity_checks.map((check) => (
            <code key={check} className="block">
              {check}
            </code>
          ))}
          {request.read && (
            <p>
              {d.channel} · {request.read.start} → {request.read.end} · up to {d.max_rows} rows
            </p>
          )}
          {Object.entries(d.filters).map(([k, v]) => (
            <p key={k}>
              {label(k)} · <code>{v}</code>
            </p>
          ))}
        </>
      )}
      <p>
        {d.max_bytes} data bytes maximum · {d.timeout_seconds} seconds
      </p>
      <p>{d.leaving}</p>
      <p>{d.cost}</p>
      <p>{d.retention}</p>
      <p>Approval expires {plan.status.expires_at}.</p>
      <details>
        <summary>Request fingerprints</summary>
        <p>Profile SHA-256 · {plan.status.draft.source_sha256}</p>
        <p>Request SHA-256 · {plan.status.draft.request_sha256}</p>
        <p>Disclosure SHA-256 · {plan.status.draft.disclosure_sha256}</p>
        <p>Approval · {plan.status.approval_digest ?? "No current approval available"}</p>
      </details>
    </section>
  );
}
function RefreshHistory({ data, open }: { data: Activity; open: (key: string) => void }) {
  return (
    <section aria-label="Saved refresh activity" className="space-y-3 border-l-2 pl-3">
      <p className="text-muted-foreground">
        {data.availability === "unavailable" ? "Refresh unavailable." : "Simulation only."} A recorded attempt means
        work started locally. Delivery can still be unknown.
      </p>
      <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <dt className="text-muted-foreground">Last attempt</dt>
          <dd>
            {data.last_attempt_id && data.last_attempted_at && data.last_attempt_state ? (
              <>
                <strong>{label(data.last_attempt_state)}</strong>
                <time className="block" dateTime={data.last_attempted_at}>
                  {data.last_attempted_at}
                </time>
                <Button type="button" variant="link" className="px-0" onClick={() => open(data.last_attempt_id!)}>
                  Inspect attempt
                </Button>
              </>
            ) : (
              "No attempt recorded"
            )}
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Last successful refresh</dt>
          <dd>
            {data.last_success_id && data.last_successful_at ? (
              <>
                <time className="block" dateTime={data.last_successful_at}>
                  {data.last_successful_at}
                </time>
                <Button type="button" variant="link" className="px-0" onClick={() => open(data.last_success_id!)}>
                  Inspect saved refresh
                </Button>
              </>
            ) : (
              "No successful refresh"
            )}
          </dd>
        </div>
      </dl>
      {data.active_id && data.active_state ? (
        <p>
          Open operation · {label(data.active_state)}{" "}
          <Button variant="outline" type="button" onClick={() => open(data.active_id!)}>
            View status
          </Button>
        </p>
      ) : (
        <p>No open refresh</p>
      )}
    </section>
  );
}

const stopStates = ["previewed", "awaiting_confirmation", "reserved", "running", "staged"];
export function Preflight({ reader, changed }: { reader: ResearchProps; changed: () => void }) {
  const { work, item, canEdit } = reader;
  const [history, setHistory] = useState<Activity>();
  const [action, choose] = useState<Start["action"]>("splunk_check");
  const [interval, setInterval] = useState(initial);
  const [plan, setPlan] = useState<{ preview: Plan; request: Start }>();
  const [status, show] = useState<Status>();
  const [result, display] = useState<Receipt>();
  const [confirm, check] = useState(false);
  const [lookup, enter] = useState("");
  const [notice, warn] = useState("");
  const [expired, expire] = useState(false);
  const [retired, retire] = useState(false);
  const planned = plan?.preview;
  const locked =
    !!status &&
    (stopStates.includes(status.state) ||
      status.state === "stopping" ||
      (status.state === "unknown" && !status.abandoned));
  const canPreview = canEdit && !locked && !retired && (action !== "splunk_read" || intervalOK(interval));
  useEffect(() => {
    if (!planned) return;
    const delay = Date.parse(planned.status.expires_at) - Date.now();
    const timer = window.setTimeout(() => expire(true), Math.max(0, delay));
    return () => window.clearTimeout(timer);
  }, [planned]);
  function clear() {
    setHistory(undefined);
    setPlan(undefined);
    show(undefined);
    display(undefined);
    check(false);
    expire(false);
    warn("");
    work.clear();
  }
  function run(
    title: string,
    job: (port: ReturnType<typeof connected>, signal: AbortSignal) => Promise<void>,
    preparing = false,
  ) {
    setHistory(undefined);
    setPlan(undefined);
    check(false);
    display(undefined);
    warn("");
    expire(false);
    work.run(title, async (api) => {
      try {
        await job(connected(api, item.id), api.signal);
      } catch (error) {
        if (api.signal.aborted) return;
        show(undefined);
        if (error instanceof CaseError && error.status === 409) {
          warn(
            preparing
              ? "Preview unavailable. The source may be unconfigured, the case may have changed, or another request may be open. Check Operations before trying again."
              : "This operation changed or cannot proceed. Reload its status before another action.",
          );
          return;
        }
        if (error instanceof CaseError && error.status === 422) {
          warn("Check the supplied UTC offsets and choose a historical interval of at most one day.");
          return;
        }
        if (error instanceof CaseError && [401, 403, 404].includes(error.status)) throw error;
        warn("Outcome unconfirmed. Check the operation ID in Operations before making another request.");
      }
    });
  }
  function accept(s: Status) {
    show(s);
    enter(s.id);
    if (s.state === "committed" && s.draft.action !== "splunk_check" && s.draft.case_revision >= item.revision) {
      changed();
      retire(true);
    }
  }
  function inspect(key: string) {
    clear();
    run("Reading source status…", async (port, signal) => {
      const row = await port.read(key);
      signal.throwIfAborted();
      accept(row);
    });
  }
  function readHistory() {
    setHistory(undefined);
    warn("");
    work.run("Reading saved refresh activity…", async (api) => {
      const data = await connected(api, item.id).activity();
      api.signal.throwIfAborted();
      setHistory(data);
    });
  }
  function preview() {
    if (!canPreview) return;
    const request = {
      action,
      expected_case_revision: item.revision,
      ...(action === "splunk_read" ? { read: interval } : {}),
    };
    clear();
    run(
      "Preparing local disclosure…",
      async (port, signal) => {
        const p = await port.preview(request);
        signal.throwIfAborted();
        setPlan({ preview: p, request });
        accept(p.status);
      },
      true,
    );
  }
  function control(step: Step) {
    if (!status || !canEdit || (step === "abandon" && !confirm)) return;
    run("Updating source operation…", async (port, signal) => {
      const next = await port.control(status, step);
      signal.throwIfAborted();
      accept(next);
    });
  }
  function approve() {
    if (
      !canEdit ||
      !plan ||
      !confirm ||
      expired ||
      retired ||
      plan.preview.status !== status ||
      !eligible(plan.preview, Date.now())
    )
      return;
    run("Waiting for the approved operation…", async (port, signal) => {
      const next = await port.approve(status, plan.request);
      signal.throwIfAborted();
      accept(next);
    });
  }
  return (
    <section aria-label="Source preflight" className="min-w-0 space-y-4 text-sm [overflow-wrap:anywhere]">
      <h4 className="font-semibold text-lg">Preview one request</h4>
      <p>
        The default installation has no live source bindings. Preview records an operation locally without contacting a
        destination. Close it before starting another. No schedule or automatic retries.
      </p>
      <div className="space-y-2 border-y py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h5 className="font-medium">CISA KEV refresh history</h5>
          <Button type="button" variant="outline" onClick={readHistory}>
            Check saved activity
          </Button>
        </div>
        {history && <RefreshHistory data={history} open={inspect} />}
      </div>
      {canEdit && !retired && (
        <fieldset disabled={locked} className="min-w-0 space-y-3">
          <Field name="Request type">
            <select
              value={action}
              className="h-10 w-full min-w-0 rounded-md border bg-background px-2"
              aria-label="Request type"
              onChange={(e) => {
                choose(e.target.value as Start["action"]);
                clear();
              }}
            >
              {actions.map((a) => (
                <option value={a} key={a}>
                  {names[a]}
                </option>
              ))}
            </select>
          </Field>
          {action === "splunk_read" && (
            <WindowFields
              value={interval}
              change={(v) => {
                setInterval(v);
                clear();
              }}
            />
          )}
          <p>
            {action === "kev_refresh"
              ? "Review the fixed catalog destination, transfer size, retention and cost. Live refresh is disabled."
              : action === "splunk_check"
                ? "Two read-only identity checks on a configured server. No event search."
                : "One historical search using the configured index and source type. Up to 200 rows and 1 MiB."}
          </p>
          <Button type="button" disabled={!canPreview} onClick={preview}>
            Preview source request
          </Button>
        </fieldset>
      )}
      {notice && <p role="alert">{notice}</p>}
      {plan && (
        <>
          <Scope plan={plan.preview} request={plan.request} />
          {(!planned?.available || expired) && (
            <p role="status">
              {expired ? "Approval expired." : "Approval unavailable."} Close this preview to release the operation.
            </p>
          )}
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={confirm}
              disabled={!canEdit || expired || !eligible(plan.preview, Date.now())}
              onChange={(e) => check(e.target.checked)}
            />
            I approve this exact one-time simulation, disclosure, limits and retention.
          </label>
          <Button
            type="button"
            disabled={!canEdit || !confirm || expired || !eligible(plan.preview, Date.now())}
            onClick={approve}
          >
            Approve once
          </Button>
        </>
      )}
      {status && (
        <section aria-label="Source operation" className="space-y-2 rounded-lg border p-3">
          <p className="font-semibold">
            {names[status.draft.action]} · {label(status.state)}
          </p>
          <p>
            {status.id} · generation {status.generation} · {status.updated_at}
          </p>
          {retired && <p>Use Refresh case to see newly published evidence.</p>}
          {status.state === "awaiting_confirmation" && (
            <p>Keep this ID to reopen or stop the request from another tab. Leaving this page does not cancel it.</p>
          )}
          {status.outstanding && (
            <p>
              Delivery and termination may be uncertain. Do not repeat the request. To stop a running request, open this
              operation ID in another tab.
            </p>
          )}
          {status.abandoned && <p>Abandoned. Actual completion and cost remain unknown.</p>}
          {canEdit && stopStates.includes(status.state) && (
            <Button type="button" variant="outline" onClick={() => control("stop")}>
              {status.state === "awaiting_confirmation" ? "Close preview" : "Request stop"}
            </Button>
          )}
          {canEdit && ["running", "reserved", "staged", "stopping"].includes(status.state) && (
            <Button type="button" variant="outline" onClick={() => control("recover")}>
              Recover interrupted request
            </Button>
          )}
          {canEdit && status.state === "unknown" && !status.abandoned && (
            <>
              <label className="flex gap-2">
                <input type="checkbox" checked={confirm} onChange={(e) => check(e.target.checked)} />I understand that
                the earlier request could still complete or incur cost.
              </label>
              <Button type="button" disabled={!confirm} onClick={() => control("abandon")}>
                Abandon unknown operation
              </Button>
            </>
          )}
          {status.state === "committed" && (
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                run("Checking saved receipt…", async (port, signal) => {
                  const r = await port.result(status);
                  signal.throwIfAborted();
                  display(r);
                })
              }
            >
              Open receipt
            </Button>
          )}
        </section>
      )}
      {result && (
        <>
          <p>Result SHA-256 · {result.status.result_sha256}</p>
          {result.snapshot && (
            <p>
              {result.snapshot.title} · {result.snapshot.total} advisories · revision {result.snapshot.revision}. Open
              Advisories to review.
            </p>
          )}
          {result.splunk && (
            <p>
              Identity receipt · {result.splunk.observed_at} · SHA-256 {result.splunk.identity_sha256}
            </p>
          )}
          {result.splunk?.evidence && <WindowEvidence evidence={result.splunk.evidence} reader={reader} />}
        </>
      )}
      <div className="space-y-2 border-t pt-3">
        <p>Reopen by ID from Operations. A status lookup never authorizes a read.</p>
        <Field name="Source operation ID">
          <Input
            aria-label="Source operation ID"
            maxLength={36}
            value={lookup}
            onChange={(e) => {
              enter(e.target.value.trim());
              clear();
            }}
          />
        </Field>
        <Button
          type="button"
          variant="outline"
          disabled={!id.safeParse(lookup).success}
          onClick={() => inspect(lookup)}
        >
          Load source status
        </Button>
      </div>
    </section>
  );
}
