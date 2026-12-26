"use client";

import { useState } from "react";

import { Button } from "@/components/ui/button";
import { ScrollTarget, size } from "@/features/cases/common";

import type { ResearchProps } from "../research/research";
import { findings, type History, inspect, type Observation, type Report, readers, severity, validText } from "./data";
import { type Actions, box, grid, Panel, Reason, Select, TextField, Values, type View } from "./panel";
import { Compare, Versions } from "./scenario";

export function Findings(props: ResearchProps) {
  return (
    <Panel {...props} title="Findings" project={findings}>
      {(view) => <Desk {...view} />}
    </Panel>
  );
}

function ObservationDetails({ observation }: { observation: Observation }) {
  return (
    <div className="space-y-2">
      <p className="font-medium">
        Row {observation.ordinal} · {observation.label}
      </p>
      {!!observation.unknowns.length && <p>Unknown · {observation.unknowns.join(", ").replaceAll("_", " ")}</p>}
      <Values values={observation.fields} />
      <p className="text-muted-foreground text-xs">Observation {observation.id}</p>
    </div>
  );
}

function describe(data: History["latest"]["data"]) {
  if ("decision" in data) return `Review · ${data.decision}`;
  if ("outcome" in data) return `Retest · ${data.outcome.replaceAll("_", " ")}`;
  return "Initial finding";
}

function Timeline({ history }: { history: History }) {
  return (
    <section aria-label="Finding history" className={box}>
      <h4 className="font-semibold text-base">
        {history.root.data.title} · {history.latest.data.severity}
      </h4>
      <p className="text-muted-foreground">Original finding {history.root.id}</p>
      {[...history.steps].reverse().map(({ id, data, created_at }) => (
        <article key={id} className="space-y-2 border-t pt-3">
          <h5 className="font-medium">
            Revision {data.revision} · {describe(data)}
          </h5>
          <p>
            Severity {"previous_severity" in data ? `${data.previous_severity} → ` : ""}
            {data.severity}
          </p>
          <p>{data.reason}</p>
          <p className="text-muted-foreground text-xs">
            {created_at} · {id}
          </p>
          {"evidence" in data && (
            <details className="space-y-2">
              <summary className="cursor-pointer">
                {readers[data.kind]} · {data.evidence.observation.label} · Supplied evidence only
              </summary>
              <ObservationDetails observation={data.evidence.observation} />
              <p>Unknown · {data.evidence.unknowns.join(", ").replaceAll("_", " ")}</p>
              <Values
                values={{ ...data.evidence.origin, reader: data.evidence.version, report_sha256: data.evidence.sha256 }}
              />
            </details>
          )}
        </article>
      ))}
    </section>
  );
}

type Source = { report: Report; item: Observation };
function RecordChange({
  source,
  history,
  save,
  canWrite,
  cancel,
}: Pick<Actions, "save" | "canWrite"> & { source?: Source; history?: History; cancel: () => void }) {
  const [title, setTitle] = useState("");
  const [level, setLevel] = useState("");
  const [decision, setDecision] = useState("");
  const [reason, setReason] = useState("");
  const parent = history && { finding_id: history.root.id, previous_id: history.latest.id };
  const evidence = source && {
    association_id: source.report.origin.association_id,
    kind: source.report.kind,
    observation_id: source.item.id,
  };
  const retest = history && source;
  const saveLabel = history ? "Confirm review" : "Confirm finding";
  const unknownOnly =
    source &&
    (source.report.kind === "pcap" ||
      (["windows_events", "json_logs", "endpoint"].includes(source.report.kind) &&
        [source.item.fields.entity, source.item.fields.event_type].some((value) => !value || value === "unknown")));
  const ready = canWrite && validText(reason) && (history ? !!decision : validText(title)) && (retest || level);
  function commit() {
    if (!ready) return;
    const why = { reason: reason.trim() };
    if (!parent && evidence)
      save("finding", { ...evidence, ...why, title: title.trim(), severity: level }, "Finding saved.");
    else if (parent && evidence)
      save("finding_retest", { ...parent, ...evidence, ...why, outcome: decision }, "Retest saved.");
    else if (parent) save("finding_review", { ...parent, ...why, severity: level, decision }, "Review saved.");
  }
  return (
    <div className={box}>
      <h5 className="font-semibold">
        {history ? `${history.root.data.title} · Revision ${history.latest.data.revision + 1}` : "Record a finding"}
      </h5>
      {source && (
        <p>
          Using {source.item.label} from association {source.report.origin.association_id}
        </p>
      )}
      {!history && <TextField label="Finding title" max={160} value={title} onChange={setTitle} />}
      {title && !validText(title) && <p>Use a plain text title without special characters.</p>}
      {history &&
        (!retest ? (
          <Select
            label="Review decision"
            value={decision}
            onChange={setDecision}
            options={["agrees", "contradicts", "uncertain"]}
          />
        ) : (
          <>
            <p>Retests keep the current severity. A missing observation does not prove resolution.</p>
            {unknownOnly && <p>Only an unknown result is available for this evidence.</p>}
            <Select
              label="Retest outcome"
              value={decision}
              onChange={setDecision}
              options={unknownOnly ? ["unknown"] : ["observed", "not_observed", "unknown"]}
            />
          </>
        ))}
      {!retest && <Select label="Severity" value={level} onChange={setLevel} options={severity} />}
      <Reason value={reason} onChange={setReason} />
      <p className="text-muted-foreground">Confirm to append a permanent record to this case.</p>
      <div className="flex flex-wrap gap-2">
        <Button disabled={!ready} onClick={commit}>
          {retest ? "Confirm retest" : saveLabel}
        </Button>
        <Button variant="outline" onClick={cancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

function Desk({ state, data, caseId, saved, read, save, canWrite, lockRefresh }: View<ReturnType<typeof findings>>) {
  const { histories, scenarios } = data;
  const [historyId, setHistoryId] = useState(
    histories.find((h) => h.steps.some((step) => step.id === saved))?.root.id ?? "",
  );
  const history = histories.find((h) => h.root.id === historyId);
  const [originId, setOriginId] = useState("");
  const [kind, setKind] = useState("");
  const [report, setReport] = useState<Report>();
  const [observationId, setObservationId] = useState("");
  const [edit, setMode] = useState<"finding" | "review" | "retest" | "scenario">();
  function setEdit(value: typeof edit) {
    lockRefresh(!!value);
    setMode(value);
  }
  const scenarioCount =
    scenarios.length + state.records.filter((row) => ["experiment", "promote", "rollback"].includes(row.kind)).length;
  const origin = state.origins.find((o) => o.id === originId);
  const item = report?.observations.find((o) => o.id === observationId);
  const source = report && item ? { report, item } : undefined;
  const existing = histories.find((h) => h.root.data.observation_id === observationId);
  const eligible =
    history &&
    source &&
    history.root.data.kind === kind &&
    !history.steps.some(({ data }) => "observation_id" in data && data.observation_id === observationId);
  const records = histories.reduce((count, h) => count + h.steps.length, 0);
  const write = canWrite && records < 256;
  function clear() {
    setReport(undefined);
    setObservationId("");
  }
  return (
    <>
      <p>
        Inspect one committed original without contacting a system or opening a device. Coverage and authenticity stay
        unknown. This case uses {records} of 256 finding records, subject to remaining recovery space.
      </p>
      <fieldset className="min-w-0 space-y-4" disabled={!!edit}>
        <legend className="sr-only">Evidence and finding selection</legend>
        {!!histories.length && (
          <div className="space-y-2">
            <Select
              label="Saved finding"
              placeholder="Choose a finding to review or retest"
              value={historyId}
              onChange={setHistoryId}
              options={Object.fromEntries(
                histories.map((h) => [h.root.id, `${h.root.data.title} · ${h.latest.data.severity} · ${h.root.id}`]),
              )}
            />
            {history && (
              <Button variant="outline" disabled={!write} onClick={() => setEdit("review")}>
                Review finding
              </Button>
            )}
          </div>
        )}
        {!state.origins.length ? (
          <p>Attach an original in Notes before inspecting observations.</p>
        ) : (
          <div className={box}>
            <h4 className="font-semibold text-base">Inspect supplied observations</h4>
            <p>
              Up to 256 KiB and 128 records. Use classic Ethernet PCAP or UTF-8 JSON with version 1, the selected kind
              and a records array. Use Windows summaries or JSON logs to compare event checks.
            </p>
            <div className={grid}>
              <Select
                label="Supplied original"
                value={originId}
                options={Object.fromEntries(state.origins.map((o) => [o.id, `${o.name} · ${size(o.bytes)} · ${o.id}`]))}
                onChange={(id) => {
                  clear();
                  setOriginId(id);
                }}
              />
              <Select
                label="Reader"
                value={kind}
                options={readers}
                onChange={(v) => {
                  clear();
                  setKind(v);
                }}
              />
            </div>
            {origin && (
              <p className="text-muted-foreground text-xs">
                {origin.name} · {origin.id} · Revision {origin.revision} · {size(origin.bytes)}
              </p>
            )}
            {origin && origin.bytes > 262144 && <p role="alert">Choose an original of 256 KiB or less.</p>}
            {kind && kind !== "pcap" && (
              <p>
                Required JSON kind · <code>{kind}</code>
              </p>
            )}
            <Button
              disabled={!origin || origin.bytes > 262144 || !kind}
              onClick={() =>
                origin &&
                read("inspect", { association_id: origin.id, kind }, (raw) => {
                  clear();
                  setReport(inspect(raw, caseId, origin, kind));
                })
              }
            >
              Inspect original
            </Button>
            {report && (
              <>
                <p role="status" className="font-medium">
                  {report.summary}
                </p>
                <p>Unknown · {report.unknowns.join(", ").replaceAll("_", " ")}</p>
                <details>
                  <summary className="cursor-pointer">Source and reader</summary>
                  <Values values={{ ...report.origin, reader: report.version, report_sha256: report.sha256 }} />
                </details>
                {report.window && <Values values={report.window} />}
                {(kind === "windows_events" || kind === "json_logs") && (
                  <>
                    <p>Scenarios and evaluations use {scenarioCount} of 128 records.</p>
                    <Button variant="outline" disabled={scenarioCount >= 128} onClick={() => setEdit("scenario")}>
                      Compare events
                    </Button>
                  </>
                )}
                <Select
                  label="Observation"
                  value={observationId}
                  onChange={setObservationId}
                  options={Object.fromEntries(report.observations.map((o) => [o.id, `${o.ordinal} · ${o.label}`]))}
                />
                {item && (
                  <>
                    <ObservationDetails observation={item} />
                    {existing ? (
                      <p>Already recorded · {existing.root.data.title}</p>
                    ) : (
                      <Button disabled={!write} onClick={() => setEdit("finding")}>
                        New finding
                      </Button>
                    )}
                    {history && (
                      <div className="space-y-2">
                        <p>
                          To retest <strong>{history.root.data.title}</strong>, choose another{" "}
                          {readers[history.root.data.kind]} observation of the same subject at the same or a later time.
                          Recorded exchanges need a higher attempt number.
                        </p>
                        <Button variant="outline" disabled={!write || !eligible} onClick={() => setEdit("retest")}>
                          Retest finding
                        </Button>
                      </div>
                    )}
                  </>
                )}
              </>
            )}
          </div>
        )}
      </fieldset>
      {edit === "scenario" && report ? (
        <ScrollTarget>
          <Compare report={report} rows={scenarios} read={read} save={save} canWrite={canWrite} />
          <Button variant="outline" onClick={() => setEdit(undefined)}>
            Close comparison
          </Button>
        </ScrollTarget>
      ) : (
        edit && (
          <ScrollTarget>
            <RecordChange
              source={edit === "review" ? undefined : source}
              history={edit === "finding" ? undefined : history}
              save={save}
              canWrite={write}
              cancel={() => setEdit(undefined)}
            />
          </ScrollTarget>
        )
      )}
      {history && <Timeline history={history} />}
      <Versions rows={scenarios} />
    </>
  );
}
