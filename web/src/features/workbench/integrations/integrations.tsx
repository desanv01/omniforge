"use client";
import { useState } from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Notice, ScrollTarget } from "@/features/cases/common";

import { readers, type Snapshot } from "../findings/data";
import type { ResearchProps } from "../research/research";
import { check, useElapsed, usePanel } from "../tasks/use-panel";
import {
  type Action,
  allowed,
  type ID,
  isInbox,
  type Model,
  type Preview,
  type Profile,
  project,
  type Scenario,
  type Source,
  scenarios,
  title,
  verifyChange,
} from "./data";

async function load(state: Snapshot, request: ResearchProps["request"], caseId: string) {
  const data = project(await request("connection_status", {}, false), state, caseId);
  check(data.outcome === "status");
  return data;
}
const lost =
  "Response interrupted. Refresh integrations and check the cursor, inbox and receipts before requesting another preview.";
const selectClass = "block w-full min-w-0 max-w-full truncate rounded-md border bg-background px-2 py-2 text-sm";
const messages = {
  enabled: "Enabled for this case. Every run needs a separate preview.",
  disabled: "Disabled. Pending approval cleared and cursor reset.",
  paused: "Paused. Pending approval cleared. The cursor is retained.",
  revoked: "Consent revoked. Pending approval cleared and cursor reset.",
  read: "Notification marked as read.",
  status: "",
  preview: "Review the sample before confirming.",
  success: "Offline delivery verified.",
  missing: "Service missing.",
  denied: "Access or reply refused.",
  expired: "Approval or reply expired.",
  late: "Reply arrived too late.",
  partial: "Page incomplete.",
  unknown_cost: "Cost unavailable.",
  duplicate: "Duplicate delivery ignored.",
};
type Act = (row: Profile, action: Action, details?: Record<string, unknown>) => void;
export function Integrations(props: ResearchProps) {
  return <CaseIntegrations key={`${props.caseId}-${props.revision}-${props.canWrite}`} {...props} />;
}
function CaseIntegrations(props: ResearchProps) {
  const { caseId, revision, signal, canWrite = false } = props;
  const { busy, data, error, run, refresh } = usePanel(props, load, lost);
  const [selected, choose] = useState<ID>("local");
  const current = data?.connections.find((item) => item.id === selected);
  const act: Act = (row, action, details = {}) => {
    if (!canWrite || !data || busy) return;
    const payload = { connection_id: row.id, consent_version: row.consent_version, ...details };
    run(action, async (ask, read) => {
      const raw = await ask(`connection_${action}`, payload, true);
      const result = project(raw, await read(), caseId);
      verifyChange(result, action, row, data, payload);
      return result;
    });
  };
  return (
    <section
      aria-label="Case integrations"
      className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold text-xl">Integrations</h3>
        <Button type="button" variant="outline" disabled={!!busy || signal.aborted} onClick={refresh}>
          <RefreshCw aria-hidden />
          Refresh integrations
        </Button>
      </div>
      <p className="text-muted-foreground">
        Offline training only. Nothing leaves this computer. Each permission applies to one case and one manual
        integration.
      </p>
      {error && <Notice>{error}</Notice>}
      <p role="status" className="empty:hidden">
        {busy ? "Checking permission and delivery…" : data && messages[data.outcome]}{" "}
        {!busy &&
          data &&
          Object.hasOwn(scenarios, data.outcome) &&
          data.outcome !== "success" &&
          "No delivery saved. Cursor unchanged."}
      </p>
      {data && current && (
        <fieldset disabled={!!busy} className="min-w-0 space-y-5">
          <legend className="sr-only">Offline permissions and local notifications</legend>
          <div className="grid min-w-0 gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]">
            <div className="min-w-0 space-y-2">
              <h4 className="font-semibold text-base">Permissions</h4>
              <p className="text-muted-foreground">
                {data.connections.filter((row) => row.state === "enabled").length} enabled · {data.connections.length}{" "}
                available
              </p>
              <div className="divide-y rounded-lg border">
                {data.connections.map((row) => (
                  <button
                    key={row.id}
                    type="button"
                    className="flex w-full flex-wrap items-center justify-between gap-1 p-3 text-left hover:bg-muted aria-pressed:bg-muted aria-pressed:font-medium"
                    aria-pressed={selected === row.id}
                    onClick={() => choose(row.id)}
                  >
                    <span>{row.label}</span>
                    <span className="text-muted-foreground text-xs capitalize">{row.state}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="min-w-0 space-y-4">
              <Controls key={selected} row={current} act={act} canWrite={canWrite} revision={revision} data={data} />
              <Inbox data={data} act={act} canWrite={canWrite} />
            </div>
          </div>
          <div className="min-w-0 space-y-2 border-t pt-4">
            <h4 className="font-semibold text-base">Case receipts · {data.history.length}</h4>
            <p className="text-muted-foreground">
              Offline observations stay with the case. Receipts cannot restore a permission or resume delivery.
            </p>
            {data.history.map((item) => (
              <details key={item.id} className="border-b py-2">
                <summary className="cursor-pointer">
                  {title(item.data.connection_id)} · Training only · {item.created_at}
                </summary>
                <div className="space-y-1 pt-2 text-xs">
                  <p>Receipt · {item.id}</p>
                  <p>
                    {item.data.permission} · {item.data.window}
                  </p>
                  <p>
                    Source · {item.data.version} · {item.data.proof}
                  </p>
                  {item.data.source && <SourceDetails source={item.data.source} />}
                </div>
              </details>
            ))}
          </div>
        </fieldset>
      )}
    </section>
  );
}
function SourceDetails({ source }: { source: Source }) {
  return (
    <div className="space-y-1 text-xs">
      <p>
        {readers[source.kind]} · Captured {source.captured_at ?? "at an unknown time"}
      </p>
      <p>Finding record · {source.record_id}</p>
      <p>Original · {source.association_id}</p>
      <p>Observation · {source.observation_id}</p>
    </div>
  );
}
function Controls({
  row,
  act,
  data,
  revision,
  canWrite,
}: {
  row: Profile;
  act: Act;
  data: Model;
  revision: number;
  canWrite: boolean;
}) {
  const [scenario, select] = useState<Scenario>("success");
  const [sourceId, link] = useState("");
  const choices = Array.from(data.sources.values()).filter((source) => allowed(row.id, source));
  const source = choices.find((source) => source.record_id === sourceId);
  const preview = data.preview?.connection_id === row.id ? data.preview : null;
  const enabled = row.state === "enabled";
  const elapsed = useElapsed(preview?.expires_at);
  const body: Record<string, unknown> = { scenario, expected_revision: revision, expected_generation: data.generation };
  if (source) body.source_id = source.record_id;
  return (
    <section aria-label="Selected permission" className="min-w-0 space-y-3 rounded-lg border bg-card p-4">
      <h4 className="font-semibold text-base">
        {row.label} · {row.state}
      </h4>
      <p className="font-mono text-xs">
        {row.permission} · {row.direction}
      </p>
      <p>
        Consent version {row.consent_version}
        {enabled && ` · Cursor ${row.cursor}`}
      </p>
      <p>
        {isInbox(row.id)
          ? "Manual subscription. A verified status creates a local inbox entry only."
          : "A verified result adds a training receipt to this case."}
      </p>
      <p className="text-muted-foreground text-xs">
        Pause preserves the cursor. Disable or revoke clears pending approval and resets the cursor. Changing consent
        hides prior notifications.
      </p>
      {canWrite ? (
        <div className="flex flex-wrap gap-2">
          {!enabled && (
            <Button type="button" onClick={() => act(row, "enable")}>
              Enable for case
            </Button>
          )}
          {enabled && (
            <Button type="button" variant="outline" onClick={() => act(row, "pause")}>
              Pause
            </Button>
          )}
          {(enabled || row.state === "paused") && (
            <Button type="button" variant="outline" onClick={() => act(row, "disable")}>
              Disable
            </Button>
          )}
          {row.state !== "revoked" && row.state !== "disabled" && (
            <Button type="button" variant="outline" onClick={() => act(row, "revoke")}>
              Revoke consent
            </Button>
          )}
        </div>
      ) : (
        <p>Read-only access. A writer can manage permissions and check deliveries.</p>
      )}
      {canWrite &&
        enabled &&
        (preview && !elapsed ? (
          <ScrollTarget>
            <Disclosure
              item={preview}
              confirm={() => {
                if (Date.parse(preview.expires_at) > Date.now())
                  act(row, "confirm", { id: preview.id, approval_digest: preview.approval_digest });
              }}
            />
          </ScrollTarget>
        ) : (
          <div className="min-w-0 space-y-3 border-t pt-3">
            {elapsed && <Notice>Preview expired. Request a new one.</Notice>}
            <label className="block min-w-0 space-y-1">
              <span>Scripted response</span>
              <select className={selectClass} value={scenario} onChange={(e) => select(e.target.value as Scenario)}>
                {Object.entries(scenarios).map(([key, label]) => (
                  <option key={key} value={key}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            {!!choices.length && (
              <label className="block min-w-0 space-y-1">
                <span>Optional observation</span>
                <select className={selectClass} value={source?.record_id ?? ""} onChange={(e) => link(e.target.value)}>
                  <option value="">Training sample only</option>
                  {choices.map((item) => (
                    <option key={item.record_id} value={item.record_id}>
                      {readers[item.kind]} · {item.record_id}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {source && <SourceDetails source={source} />}
            <Button type="button" onClick={() => act(row, "preview", body)}>
              Preview delivery
            </Button>
          </div>
        ))}
    </section>
  );
}
function Disclosure({ item, confirm }: { item: Preview; confirm: () => void }) {
  return (
    <section aria-label="Delivery preview" className="min-w-0 space-y-3 border-t pt-3">
      <h5 className="font-semibold">Offline preview · {scenarios[item.scenario]}</h5>
      <p>Destination · {item.destination}</p>
      <p>{item.window}</p>
      <dl className="space-y-1 rounded bg-muted p-3 text-xs">
        {item.fields.map((key) => (
          <div key={key} className="flex flex-wrap gap-2">
            <dt className="font-medium">{key}</dt>
            <dd>{item.sample[key]}</dd>
          </div>
        ))}
      </dl>
      <p>Excluded · {item.omissions.join(", ")}</p>
      <p>
        {item.limits.records} record · {item.limits.bytes} bytes · {item.limits.seconds} seconds · Cost ceiling{" "}
        {item.cost_ceiling}
      </p>
      <p>{item.retention}</p>
      <div className="space-y-1 text-xs">
        <p>Owner · {item.owner_id}</p>
        <p>Workspace · {item.workspace_id}</p>
        <p>Case · {item.case_id}</p>
        <p>Preview · {item.id}</p>
      </div>
      {item.source && <SourceDetails source={item.source} />}
      <p>Approval expires · {item.expires_at}</p>
      <Button type="button" className="h-auto min-h-8 max-w-full whitespace-normal" onClick={confirm}>
        Confirm offline delivery
      </Button>
      <p className="text-muted-foreground text-xs">
        Refresh to dismiss this preview. Pause or revoke to invalidate it now.
      </p>
    </section>
  );
}
function Inbox({ data, act, canWrite }: { data: Model; act: Act; canWrite: boolean }) {
  return (
    <section aria-label="Local notifications" className="min-w-0 space-y-2">
      <h4 className="font-semibold text-base">Local inbox · {data.inbox.filter((item) => !item.read).length} unread</h4>
      <p className="text-muted-foreground">
        Up to 50 statuses from the last 30 days under current consent. Messages cannot edit the case or run commands.
      </p>
      {data.inbox.map((item) => {
        const row = data.connections.find((r) => r.id === item.connection_id);
        return (
          row && (
            <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 border-b py-2">
              <div>
                <p>
                  {row.label} · Ready · {item.read ? "Read" : "Unread"}
                </p>
                <p className="text-muted-foreground text-xs">{item.received_at}</p>
              </div>
              {canWrite && !item.read && (
                <Button type="button" variant="outline" onClick={() => act(row, "read", { id: item.id })}>
                  Mark read
                </Button>
              )}
            </div>
          )
        );
      })}
    </section>
  );
}
