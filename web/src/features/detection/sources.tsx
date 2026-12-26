import { useEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, caseIdentifier as id } from "@/features/cases/client";

import { Attachment, Choice, Field, type ResearchProps } from "./research";
import { type Origin, pin } from "./research-contracts";
import {
  formats,
  type Observation,
  type Summary,
  sources,
  summaryOf,
  supplied,
  validPair,
  type WindowRecord,
} from "./sources-api";
import { RowLabel, WindowEvidence, WindowFields } from "./sources-evidence";
import { follows, type Interval, initial } from "./sources-policy";
import { Preflight } from "./sources-preflight";

const pageSize = 16;

export function Sources(props: ResearchProps) {
  return <Panels key={props.item.id + "/" + props.item.revision + "/" + props.canEdit} {...props} />;
}
function Panels(reader: ResearchProps) {
  const { work, canEdit, item, origins } = reader;
  const [external, mode] = useState(false);
  const [rows, show] = useState<Summary[]>();
  const [offset, setOffset] = useState(0);
  const [record, focus] = useState<WindowRecord>();
  const [report, compare] = useState<Observation>();
  const [lookup, enter] = useState("");
  const [later, pick] = useState("");
  const [window, setWindow] = useState<Interval>(initial);
  const [source, setSource] = useState("");
  const [stamp, setStamp] = useState("");
  const [origin, select] = useState<Origin | null>(null);
  const [format, choose] = useState<(typeof formats)[number]>("results");
  const [complete, confirm] = useState(false);
  const [project, enable] = useState(false);
  const [stale, refresh] = useState(false);
  const loaded = useRef(false);
  const proposal = supplied.safeParse({
    ...window,
    source_id: source,
    observed_at: stamp,
    origin,
    format,
    transport_complete: complete,
  });
  function request(title: string, job: (s: ReturnType<typeof sources>, signal: AbortSignal) => Promise<void>) {
    work.run(title, async (api) => {
      try {
        await job(sources(api, item.id, item.revision), api.signal);
      } catch (e) {
        if (api.signal.aborted) return;
        if (e instanceof CaseError && e.status === 409)
          throw new CaseError(
            "Check the current case revision and ensure both windows use distinct originals from the same channel and format.",
            409,
          );
        if (e instanceof CaseError && e.status === 422)
          throw new CaseError(
            "Check your dates and source ID. For audit conversion, use complete in-window rows with flat JSON fields, or save without conversion.",
            422,
          );
        throw e;
      }
    });
  }
  function reset() {
    compare(undefined);
    pick("");
    focus(undefined);
    work.clear();
  }
  function reload() {
    reset();
    setOffset(0);
    show(undefined);
    request("Loading supplied windows…", async (s, signal) => {
      const { windows } = await s.list();
      signal.throwIfAborted();
      show(windows);
    });
  }
  useEffect(() => {
    if (!work.busy && !loaded.current) {
      loaded.current = true;
      reload();
    }
  });
  function open(key: string) {
    reset();
    request("Checking the original export…", async (s, signal) => {
      const w = await s.open(key);
      signal.throwIfAborted();
      focus(w);
      const index = rows?.findIndex((r) => r.id === w.id) ?? -1;
      if (index >= 0) setOffset(Math.floor(index / pageSize) * pageSize);
      if (w.case_revision > item.revision) refresh(true);
    });
  }
  function save() {
    if (!canEdit || stale || !proposal.success || (project && (!complete || window.channel !== "audit"))) return;
    reset();
    request("Verifying the supplied export…", async (s, signal) => {
      const w = await s.save(proposal.data, project);
      signal.throwIfAborted();
      focus(w);
      show((old) => [summaryOf(w), ...(old ?? []).filter((r) => r.id !== w.id)].slice(0, 512));
      setOffset(0);
      refresh(w.case_revision > item.revision);
      select(null);
      enable(false);
      confirm(false);
      setStamp("");
      work.setMessage(project ? "Window saved. Refresh case before using the new audit JSONL." : "Window saved.");
    });
  }
  function review() {
    if (!record || stale || !id.safeParse(later).success) return;
    compare(undefined);
    request("Checking the two intervals…", async (s, signal) => {
      const second = await s.open(later);
      signal.throwIfAborted();
      if (!validPair(record, second))
        throw new CaseError(
          "Choose a different file with a later observation, the same source, channel and format, and a non-overlapping interval.",
        );
      const result = await s.compare(record, second);
      signal.throwIfAborted();
      compare(result);
    });
  }
  const audit = window.channel === "audit";
  const first = record && summaryOf(record);
  const choices = first ? rows?.filter((r) => r.id !== first.id && r.status !== "unresolved" && follows(first, r)) : [];
  return (
    <section aria-label="Source windows" className="min-w-0 space-y-4 [overflow-wrap:anywhere]">
      <h3 className="font-semibold text-xl">Source windows</h3>
      <p className="text-sm text-muted-foreground">
        Review exported Splunk records by interval. Audit events and alerts stay separate. An empty file cannot
        establish source coverage.
      </p>
      <div className="flex flex-wrap gap-2">
        {["Saved exports", "Connection preview"].map((title, i) => (
          <Button
            variant={external === !!i ? "secondary" : "outline"}
            type="button"
            key={title}
            aria-pressed={external === !!i}
            disabled={!!i && stale}
            onClick={() => {
              mode(!!i);
              work.clear();
            }}
          >
            {title}
          </Button>
        ))}
      </div>
      {external ? (
        <Preflight reader={reader} changed={() => refresh(true)} />
      ) : (
        <>
          {stale && (
            <p role="status" className="rounded-lg border p-3">
              The case changed. Use Refresh case above before saving another window or working with a new attachment.
            </p>
          )}
          {canEdit && !stale && (
            <section aria-label="Record a window" className="min-w-0 space-y-3 rounded-xl border p-4">
              <h4 className="font-semibold">Record a supplied window</h4>
              <p className="text-sm">
                Attach an export in Evidence first. Select a committed UTF-8 file up to 1 MiB and 200 events. No
                external request is made. Saving marks the original and any new JSONL as reviewed for evaluation.
              </p>
              <div className="grid min-w-0 gap-3 @2xl:grid-cols-2">
                <Attachment
                  name="Original export"
                  origins={origins}
                  selected={origin}
                  max={1048576}
                  onChange={(o) => {
                    select(o ? pin(o) : null);
                    confirm(false);
                    enable(false);
                  }}
                />
                <Choice
                  name="Export format"
                  value={format}
                  values={formats}
                  change={(v) => {
                    choose(v);
                    confirm(false);
                    enable(false);
                  }}
                />
                <Field name="Source ID">
                  <Input
                    aria-label="Source ID"
                    value={source}
                    placeholder="training"
                    maxLength={100}
                    onChange={(e) => setSource(e.target.value.trim())}
                  />
                </Field>
                <Field name="Observed at">
                  <Input
                    aria-label="Observed at"
                    value={stamp}
                    placeholder="2026-01-02T09:02:00Z"
                    maxLength={32}
                    onChange={(e) => setStamp(e.target.value.trim())}
                  />
                </Field>
              </div>
              <p className="text-muted-foreground text-xs">
                {format === "results"
                  ? "Results expects one JSON object containing results, preview, messages and init_offset."
                  : format === "export"
                    ? "Export expects one JSON record per line with a final lastrow marker."
                    : format === "csv"
                      ? "CSV needs the exact header event_id,_time,_raw. Quote values containing commas, quotes or newlines."
                      : "JSONL needs one event object per line. Use Export for a stream with lastrow markers."}{" "}
                {(format === "csv" || format === "jsonl") &&
                  "Use three text fields, an explicit UTC offset and a newline after the last row. "}
                Each result needs event_id, _time and _raw. Reuse a source ID for the same system.
              </p>
              <WindowFields
                value={window}
                change={(v) => {
                  setWindow(v);
                  confirm(false);
                  enable(false);
                }}
              />
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  checked={complete}
                  onChange={(e) => {
                    confirm(e.target.checked);
                    enable(false);
                  }}
                />
                I received the complete export
              </label>
              {!complete && <p className="text-sm">Without confirmation the window stays unresolved.</p>}
              {audit ? (
                <>
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      disabled={!complete}
                      checked={project}
                      onChange={(e) => enable(e.target.checked)}
                    />
                    Create a new audit JSONL attachment
                  </label>
                  <p className="text-sm">
                    Optional conversion needs complete events with flat JSON objects in _raw containing only text or
                    boolean values. It creates a separate case file for Evidence lab. It assigns no labels.
                  </p>
                </>
              ) : (
                <p>Alerts cannot be converted into audit events.</p>
              )}
              {origin && source && stamp && window.start && window.end && !proposal.success && (
                <p role="status">
                  Check your times and use a source ID beginning with a letter, number or underscore, followed by
                  letters, digits, periods, colons, underscores or hyphens.
                </p>
              )}
              <Button type="button" disabled={!proposal.success} onClick={save}>
                {project ? "Save and create audit JSONL" : "Save window"}
              </Button>
            </section>
          )}
          {!canEdit && <p>Read only. Open a saved window to inspect its evidence.</p>}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="font-semibold">Saved windows · newest first</h4>
              <Button type="button" variant="outline" onClick={reload}>
                Refresh windows
              </Button>
            </div>
            <div className="flex flex-wrap gap-2">
              <Input
                className="min-w-0 flex-1 basis-56"
                aria-label="Window ID"
                placeholder="Window ID, including older records"
                value={lookup}
                onChange={(e) => enter(e.target.value.trim())}
                maxLength={36}
              />
              <Button
                type="button"
                variant="outline"
                disabled={!id.safeParse(lookup).success}
                onClick={() => open(lookup)}
              >
                Open window
              </Button>
            </div>
            {rows?.length === 0 && <p>No windows saved yet.</p>}
            {rows && rows.length > pageSize && (
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Button
                  type="button"
                  variant="outline"
                  disabled={offset === 0}
                  onClick={() => setOffset(offset - pageSize)}
                >
                  Newer windows
                </Button>
                <span role="status">
                  {offset + 1}–{Math.min(offset + pageSize, rows.length)} of {rows.length}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  disabled={offset + pageSize >= rows.length}
                  onClick={() => setOffset(offset + pageSize)}
                >
                  Older windows
                </Button>
              </div>
            )}
            <div className="grid min-w-0 items-start gap-3 @4xl:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)]">
              <div key={offset} className="max-h-80 space-y-2 overflow-auto">
                {rows?.slice(offset, offset + pageSize).map((r) => (
                  <button
                    type="button"
                    className="block w-full rounded-lg border p-3 text-left hover:bg-muted aria-pressed:border-primary aria-pressed:bg-primary/5"
                    key={r.id}
                    aria-pressed={r.id === record?.id}
                    onClick={() => open(r.id)}
                  >
                    <RowLabel row={r} />
                  </button>
                ))}
              </div>
              {record && (
                <div className="min-w-0 space-y-3" key={record.id}>
                  <WindowEvidence reader={reader} record={record} evidence={record.evidence} />
                  {!stale && record.evidence.status !== "unresolved" && (
                    <section aria-label="Compare windows" className="space-y-2 rounded-xl border p-4 text-sm">
                      <h4 className="font-semibold">Compare with a later window</h4>
                      <p>
                        Use the same source, channel and format, a different file, a later observation and no
                        overlapping time.
                      </p>
                      <Field name="Later window ID">
                        <Input
                          aria-label="Later window ID"
                          list="later-source-windows"
                          value={later}
                          onChange={(e) => {
                            pick(e.target.value.trim());
                            compare(undefined);
                          }}
                          maxLength={36}
                        />
                        <datalist id="later-source-windows">
                          {choices?.map((r) => (
                            <option key={r.id} value={r.id}>
                              {r.start} · {r.rows} rows
                            </option>
                          ))}
                        </datalist>
                      </Field>
                      <Button
                        type="button"
                        disabled={!id.safeParse(later).success || later === record.id}
                        onClick={review}
                      >
                        Compare windows
                      </Button>
                      {report && (
                        <div role="status" className="space-y-1">
                          <p>First window · {report.first_supplied_rows} rows</p>
                          <p>Later window · {report.later_supplied_rows} rows</p>
                          <p>These are separate supplied {report.channel} windows. Policy effect is not established.</p>
                          <p className="font-mono text-xs">First SHA-256 · {report.first_digest}</p>
                          <p className="font-mono text-xs">Later SHA-256 · {report.later_digest}</p>
                        </div>
                      )}
                    </section>
                  )}
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </section>
  );
}
