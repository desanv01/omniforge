import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

import { useSearchParams } from "next/navigation";

import {
  Check,
  Download,
  FilePlus2,
  FlaskConical,
  GitCompareArrows,
  History,
  RotateCw,
  ShieldCheck,
  Square,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { type Artifact, CaseError, type CaseRecord, type Client, caseIdentifier } from "@/features/cases/client";
import { date, Notice, type useWork } from "@/features/cases/common";

import { Advisories } from "./advisories";
import {
  type Comparison,
  type Decision,
  detection,
  matchesSource,
  type Overview,
  type Range,
  type Result,
  type Selection,
  sourceRef,
} from "./api";
import { CaseReport } from "./case-report";
import { draft, RuleChanges, Rules, Source, sample } from "./editor";
import { Operations } from "./operations";
import { Recovery } from "./recovery";
import type { AdvisorySeed } from "./research-contracts";
import { type Citation, Events, MetricsReview, Quality, tradeoff } from "./results";
import { Revisions } from "./revisions";
import { Scenarios } from "./scenarios";
import { Sources } from "./sources";

type Props = {
  canWrite: boolean;
  item: CaseRecord;
  origins: Artifact[];
  limit: number;
  work: ReturnType<typeof useWork>;
  update: (record: CaseRecord, origin: Artifact) => void;
};
const decisions = {
  keep_baseline: "Keep baseline",
  needs_evidence: "Needs evidence",
  accept_candidate: "Prefer candidate",
};

function DecisionForm({
  saved,
  record,
  canEdit,
  onDirty,
}: {
  onDirty: (value: boolean) => void;
  saved: Comparison;
  record: (choice: Decision, reason: string) => void;
  canEdit: boolean;
}) {
  const [choice, setChoice] = useState<Decision>("keep_baseline");
  const [reason, setReason] = useState("");
  return (
    <div className="space-y-4 border-t pt-4">
      <h4 className="font-semibold text-base">Review decision</h4>
      {!!saved.decisions.length && (
        <ol className="divide-y">
          {saved.decisions.map((d) => (
            <li key={d.created_at} className="space-y-1 py-2">
              <p className="font-medium">
                {decisions[d.decision]} · {d.author}
              </p>
              <p className="text-muted-foreground text-xs">
                {date(d.created_at)} · {d.created_at}
              </p>
              <p className="whitespace-pre-wrap">{d.reason}</p>
            </li>
          ))}
        </ol>
      )}
      {canEdit && (
        <form
          className="space-y-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (reason.trim()) record(choice, reason.trim());
          }}
        >
          <fieldset className="flex flex-wrap gap-3">
            <legend className="sr-only">Preference for future comparisons</legend>
            {(Object.keys(decisions) as Decision[]).map((key) => (
              <label key={key} className="inline-flex items-center gap-2 font-medium">
                <input
                  type="radio"
                  name="decision"
                  checked={choice === key}
                  disabled={key === "accept_candidate" && !saved.result.comparable}
                  onChange={() => {
                    setChoice(key);
                    onDirty(key !== "keep_baseline" || !!reason);
                  }}
                />
                {decisions[key]}
              </label>
            ))}
          </fieldset>
          <p className="text-muted-foreground text-xs">
            This preference stays in the case. It never deploys a rule. A new decision keeps the previous reasons in
            history.
          </p>
          <label htmlFor="detection-reason" className="grid gap-1.5">
            Reason
            <Textarea
              id="detection-reason"
              required
              maxLength={2000}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
                onDirty(!!e.target.value || choice !== "keep_baseline");
              }}
              placeholder="Which changes and missing evidence influenced this decision?"
            />
          </label>
          <Button type="submit" disabled={!reason.trim()}>
            <Check />
            Record decision
          </Button>
        </form>
      )}
    </div>
  );
}

function Provenance({ saved }: { saved: Comparison }) {
  return (
    <details>
      <summary className="cursor-pointer font-medium">Frozen rules, source and reproducibility</summary>
      <div className="mt-3 space-y-3">
        <div className="grid gap-3 @3xl:grid-cols-2">
          {(["baseline", "candidate"] as const).map((side) => (
            <div key={side} className="min-w-0 space-y-2">
              <p className="font-semibold capitalize">
                {side} · {saved[side].name}
              </p>
              {saved[side].any.map((group, i) => (
                <p key={"group" + i} className="font-mono text-sm">
                  {i > 0 ? "OR " : ""}
                  {group.all
                    .map(
                      (c) =>
                        c.field +
                        " " +
                        c.op +
                        " " +
                        JSON.stringify(c.value) +
                        (c.case_sensitive ? " (match case)" : ""),
                    )
                    .join(" AND ")}
                </p>
              ))}
            </div>
          ))}
        </div>
        <div className="space-y-1 font-mono text-xs">
          <p>
            Comparison {saved.id} · revision {saved.revision}
          </p>
          <p>
            Saved {date(saved.created_at)} · {saved.created_at}
          </p>
          <p>
            Origin {saved.association_id} · revision {saved.association_revision}
          </p>
          <p>Source SHA-256 {saved.sha256}</p>
          {saved.tuning_association_id && (
            <p>
              Tuning origin {saved.tuning_association_id} · revision {saved.tuning_association_revision} · SHA-256{" "}
              {saved.tuning_sha256}
            </p>
          )}
          <p>Selection {JSON.stringify(saved.options)}</p>
          <p>Mapping SHA-256 {saved.result.mapping_sha256}</p>
          <p>Dataset SHA-256 {saved.result.dataset_sha256}</p>
          <p>Label revision SHA-256 {saved.result.label_revision_sha256}</p>
          {saved.library && (
            <>
              <p>
                Labels from saved dataset {saved.library.dataset.id} · revision {saved.library.dataset.revision}
              </p>
              <p>Saved dataset SHA-256 {saved.library.dataset.digest}</p>
              <p>
                Baseline library revision {saved.library.baseline.revision} · {saved.library.baseline.id} ·{" "}
                {saved.library.baseline.digest}
              </p>
              <p>
                Candidate library revision {saved.library.candidate.revision} · {saved.library.candidate.id} ·{" "}
                {saved.library.candidate.digest}
              </p>
            </>
          )}
          <p>Baseline SHA-256 {saved.result.baseline_rule_sha256}</p>
          <p>Candidate SHA-256 {saved.result.candidate_rule_sha256}</p>
          <p>Evaluator {saved.result.engine}</p>
          <p>Result digest {saved.digest}</p>
        </div>
      </div>
    </details>
  );
}

type Mode =
  | "edit"
  | "result"
  | "history"
  | "advisories"
  | "scenarios"
  | "operations"
  | "revisions"
  | "sources"
  | "report"
  | "recovery";

export function Detection({ item, origins, limit, work, update, canWrite }: Props) {
  const { run, clear, setMessage } = work;
  const { id } = item;
  const [overview, setOverview] = useState<Overview>();
  const [saved, setSaved] = useState<Comparison>();
  const [preview, setPreview] = useState<Result>();
  const [accepted, setAccepted] = useState(false);
  const params = useSearchParams();
  const [operationID, setOperationID] = useState(() => caseIdentifier.safeParse(params.get("operation")).data);
  const [replay, setReplay] = useState<Pick<Comparison, "id" | "revision" | "digest">>();
  const [mode, setMode] = useState<Mode>(operationID ? "operations" : canWrite ? "edit" : "history");
  const [seed, setSeed] = useState<AdvisorySeed>();
  const [value, setValue] = useState<Selection>(() => draft(origins.find((o) => o.publication_status === "committed")));
  const [editing, setEditing] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [reset, setReset] = useState(0);
  const [citation, setCitation] = useState<Citation>();
  const [operation, setOperation] = useState<AbortController>();
  const status = useRef<HTMLHeadingElement>(null);
  const busy = !!work.busy;
  const canEdit = !!limit && canWrite && overview?.can_write === true;
  const research = overview && { item, origins, work, canEdit, overview };
  const ready = origins.some((o) => matchesSource(value, o));
  const tuningQuality = preview?.tuning.quality;
  const tuningExclusions = tuningQuality ? tuningQuality.total - tuningQuality.accepted : 0;
  const disagreements = (preview?.quality.clock_disagreement ?? 0) + (tuningQuality?.clock_disagreement ?? 0);
  const partial = !!preview && (preview.excluded.length > 0 || tuningExclusions > 0 || disagreements > 0);
  const loaded = overview !== undefined;
  const load = useCallback(() => {
    run("Checking comparison history…", async (api) => {
      const response = await detection(api, id).overview();
      if (!api.signal.aborted) {
        setOverview(response);
        if (!response.can_write) setMode((previous) => (previous === "edit" ? "history" : previous));
      }
    });
  }, [id, run]);
  useEffect(load, [load]);
  useLayoutEffect(() => {
    if (mode === "result" && saved) status.current?.focus({ preventScroll: false });
  }, [mode, saved]);

  function change(next: Selection) {
    setEditing(true);
    setValue(next);
    setPreview(undefined);
    setAccepted(false);
    setCitation(undefined);
    clear();
  }
  function show(next: Mode) {
    if (deciding && next !== mode) {
      setMessage("Record or discard your decision before leaving this result.");
      return;
    }
    clear();
    setReplay(undefined);
    if (operationID) {
      setOperationID(undefined);
      const url = new URL(window.location.href);
      url.searchParams.delete("operation");
      window.history.replaceState(null, "", url);
    }
    setSeed(undefined);
    setCitation(undefined);
    setMode(next);
  }
  function attach(file: File, example = false) {
    if (!canEdit) return;
    run("Attaching evidence…", async (api) => {
      const { record, origin } = await api.upload(item, file, limit);
      if (api.signal.aborted) return;
      update(record, origin);
      if (origin.publication_status !== "committed")
        throw new CaseError("Attachment is pending. Refresh the case before using it.");
      change(
        example
          ? draft(origin)
          : { ...value, association_id: origin.id, association_revision: origin.revision, sha256: origin.sha256 },
      );
      setMessage(
        example
          ? "Eight invented service events attached. Review the two example rules."
          : "File attached. Select its format and review the rules.",
      );
    });
  }
  function action(
    label: string,
    task: (service: ReturnType<typeof detection>, api: Client, signal: AbortSignal) => Promise<void>,
  ) {
    run(label, async (api) => {
      const controller = new AbortController();
      setOperation(controller);
      const signal = AbortSignal.any([controller.signal, api.signal]);
      try {
        await task(detection(api, id, signal), api, signal);
      } catch (e) {
        if (!signal.aborted) throw e;
        if (!api.signal.aborted) setMessage("Stopped waiting. Check history before repeating a save.");
      } finally {
        setOperation(undefined);
      }
    });
  }
  function display(c: Comparison) {
    setOverview((prev) => prev && { ...prev, comparisons: [c, ...prev.comparisons.filter((p) => p.id !== c.id)] });
    show("result");
    setSaved(c);
  }
  function openRow(selection: Comparison, row: Range) {
    run("Verifying original bytes…", async (api) => {
      const passage = await api.passage(id, sourceRef(selection), row.start, row.end, { digest: row.sha256 });
      api.signal.throwIfAborted();
      const trace = selection.audit_trail;
      if (!trace) {
        setCitation({ row, passage });
        return;
      }
      const source = trace.source;
      const locator = trace.links.find((link) => link.event_id === row.event_id)?.source;
      if (!locator) throw new CaseError("The supplied audit record could not be verified.");
      const supplied = await api.passage(
        id,
        {
          id: source.association_id,
          revision: source.association_revision,
          sha256: source.sha256,
        },
        locator.start,
        locator.end,
        { digest: locator.sha256 },
      );
      if (!api.signal.aborted) setCitation({ row, passage, supplied });
    });
  }
  function fork(c: Comparison) {
    if (c.library) return;
    const {
      title,
      options,
      association_id,
      association_revision,
      sha256,
      tuning_association_id,
      tuning_association_revision,
      tuning_sha256,
      baseline,
      candidate,
    } = c;
    change({
      title,
      options,
      association_id,
      association_revision,
      sha256,
      tuning_association_id,
      tuning_association_revision,
      tuning_sha256,
      baseline,
      candidate,
    });
    show("edit");
  }
  function submit(freeze: boolean) {
    const input = { ...value, title: value.title.trim() };
    if (!input.title || !ready || !canEdit) return;
    if (freeze && (!preview || (partial && !accepted))) return;
    if (freeze)
      action("Freezing and comparing rules…", async (service, _, signal) => {
        const c = await service.compare(input, item.revision, accepted && partial);
        signal.throwIfAborted();
        setEditing(false);
        display(c);
        setMessage("Comparison saved.");
      });
    else
      action("Checking data quality…", async (service, _, signal) => {
        const result = await service.preview(input, item.revision);
        signal.throwIfAborted();
        setPreview(result);
        setAccepted(false);
        setCitation(undefined);
        setMessage("Preview ready. Review source quality before freezing both rules.");
      });
  }
  return (
    <section
      className="@container min-w-0 space-y-4 border-t pt-4"
      aria-label="Detection workspace"
      data-case-dirty={editing || deciding || busy}
    >
      {(editing || deciding) && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-muted p-2 text-sm">
          <span>{deciding ? "Decision in progress" : "Comparison draft in progress"}</span>
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => {
              if (deciding) {
                setDeciding(false);
                setReset((previous) => previous + 1);
              } else {
                setValue(draft(origins.find((origin) => origin.publication_status === "committed")));
                setEditing(false);
                setPreview(undefined);
                setAccepted(false);
              }
              clear();
            }}
          >
            {deciding ? "Discard decision draft" : "Discard comparison draft"}
          </Button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <label className="flex w-full min-w-0 items-center gap-2 @2xl:hidden">
          <span className="font-medium">Detection</span>
          <select
            className="min-w-0 flex-1 rounded-md border bg-background px-2 py-2"
            disabled={busy}
            value={mode}
            onChange={(event) => {
              const selected = event.target.value as Mode;
              show(selected);
              if (selected === "history") load();
            }}
          >
            <option value="edit" disabled={!canEdit}>
              Compare
            </option>
            {saved && <option value="result">Saved result</option>}
            <option value="history">History {overview?.comparisons.length}</option>
            <optgroup label="Tools" disabled={!loaded}>
              <option value="revisions">Evidence lab</option>
              <option value="sources">Source windows</option>
              <option value="advisories">Advisories</option>
              <option value="scenarios">Investigations</option>
              <option value="operations">Operations</option>
              <option value="report">Case report</option>
              <option value="recovery">Recovery</option>
            </optgroup>
          </select>
        </label>
        <fieldset className="hidden min-w-0 flex-wrap gap-1.5 @2xl:flex" aria-label="Detection views">
          <Button
            variant={mode === "edit" ? "secondary" : "ghost"}
            aria-pressed={mode === "edit"}
            disabled={busy || !canEdit}
            onClick={() => show("edit")}
          >
            <GitCompareArrows />
            Compare
          </Button>
          {saved && (
            <Button
              variant={mode === "result" ? "secondary" : "ghost"}
              aria-pressed={mode === "result"}
              disabled={busy}
              onClick={() => show("result")}
            >
              Saved result
            </Button>
          )}
          <Button
            variant={mode === "history" ? "secondary" : "ghost"}
            aria-pressed={mode === "history"}
            disabled={busy}
            onClick={() => {
              show("history");
              load();
            }}
          >
            <History />
            History {overview?.comparisons.length}
          </Button>
          {(["revisions", "sources", "advisories", "scenarios", "operations", "report", "recovery"] as const).map(
            (next) => (
              <Button
                key={next}
                type="button"
                variant={mode === next ? "secondary" : "ghost"}
                aria-pressed={mode === next}
                disabled={busy || !loaded}
                onClick={() => {
                  if (next !== mode) show(next);
                }}
              >
                {
                  {
                    revisions: "Evidence lab",
                    sources: "Source windows",
                    report: "Case report",
                    recovery: "Recovery",
                    advisories: "Advisories",
                    scenarios: "Investigations",
                    operations: "Operations",
                  }[next]
                }
              </Button>
            ),
          )}
        </fieldset>
        {operation ? (
          <Button variant="outline" onClick={() => operation.abort()}>
            <Square />
            Stop waiting
          </Button>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-muted-foreground text-xs">
            <ShieldCheck className="size-4" aria-hidden />
            Offline · case files only
          </span>
        )}
      </div>
      {!loaded && !busy && <Notice retry={load}>Comparison history unavailable. Check the local service.</Notice>}
      <fieldset disabled={busy || !loaded} className="min-w-0 space-y-4">
        {research && mode === "advisories" && (
          <Advisories
            {...research}
            investigate={(selected) => {
              if (canEdit) {
                show("scenarios");
                setSeed(selected);
              }
            }}
          />
        )}
        {research && mode === "revisions" && <Revisions {...research} display={display} />}
        {research && mode === "sources" && <Sources {...research} />}
        {research && mode === "report" && <CaseReport {...research} />}
        {research && mode === "recovery" && <Recovery {...research} />}
        {research && mode === "scenarios" && <Scenarios {...research} seed={seed} />}
        {research && mode === "operations" && (
          <Operations
            {...research}
            initialID={operationID}
            selected={replay}
            display={display}
            refresh={setOverview}
            history={() => {
              show("history");
              load();
            }}
          />
        )}
        {mode === "edit" && canEdit && (
          <>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="font-semibold text-xl tracking-tight">Compare detection rules</h3>
                <p className="mt-1 text-muted-foreground">Test both rules against the same frozen events.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="outline" disabled={!canEdit} onClick={() => attach(sample(), true)}>
                  <FlaskConical />
                  Attach 8-event sample
                </Button>
                <Button type="button" variant="outline" asChild>
                  <label className="relative cursor-pointer focus-within:ring-2 focus-within:ring-ring">
                    <FilePlus2 />
                    Attach file
                    <input
                      className="absolute inset-0 w-full cursor-pointer opacity-0"
                      type="file"
                      aria-label="Attach file"
                      disabled={!canEdit}
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        e.target.value = "";
                        if (file) attach(file);
                      }}
                    />
                  </label>
                </Button>
              </div>
            </div>
            <div className="space-y-3 rounded-xl border p-4">
              <Source origins={origins} value={value} onChange={change} />
              <details className="text-muted-foreground text-xs">
                <summary className="cursor-pointer">
                  File format and limits · UTF-8, 2 MiB and 1,000 events combined
                </summary>
                <p className="my-2">
                  JSON lines use one event per line. JSON arrays use the same objects. Each needs event_id and fields.
                  Optional labels are attack, benign, unknown and disputed. CSV uses event_id, optional label and
                  timestamp columns, plus a column per field.
                </p>
                <code className="block rounded bg-muted p-2 text-foreground">
                  {'{"event_id":"P1","label":"attack","fields":{"service":"svc-P1","action":"start","approved":false}}'}
                </code>
                <p className="mt-2">
                  Use occurred_at with a UTC offset for time filtering. Sysmon requires one Event 1 version 5 XML
                  document and a known ingest time.
                </p>
              </details>
            </div>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                const button = (e.nativeEvent as SubmitEvent).submitter;
                submit(button?.getAttribute("value") === "freeze");
              }}
            >
              <label className="grid gap-1.5 font-medium" htmlFor="detection-title">
                Comparison title
                <Input
                  id="detection-title"
                  required
                  maxLength={160}
                  value={value.title}
                  onChange={(e) => change({ ...value, title: e.target.value })}
                />
              </label>
              <Rules value={value} onChange={change} />
              {!preview && (
                <p className="text-sm text-muted-foreground">
                  Preview reveals evaluation label information. Treat these events as reviewed from then on. Use a fresh
                  held-out set for independent evaluation.
                </p>
              )}
              {preview && (
                <div className="space-y-3 rounded-xl border bg-muted/30 p-4">
                  <Quality result={preview} />
                  {partial && (
                    <>
                      {tuningQuality && (
                        <p className="text-sm">
                          Tuning · {tuningQuality.accepted} of {tuningQuality.total} accepted · {tuningExclusions}{" "}
                          excluded · {tuningQuality.clock_disagreement} clock disagreements.
                        </p>
                      )}
                      {disagreements > 0 && (
                        <p role="note" className="text-sm">
                          Ingest precedes the event on {disagreements} accepted {disagreements === 1 ? "row" : "rows"}.
                          Treat the timing as uncertain.
                        </p>
                      )}
                      {preview.excluded.length > 0 && (
                        <details>
                          <summary className="cursor-pointer font-medium">
                            Inspect exclusions ({preview.excluded.length})
                          </summary>
                          <ol className="mt-2 max-h-56 divide-y overflow-y-auto">
                            {preview.excluded.map((row) => (
                              <li key={row.start} className="py-1.5 text-sm">
                                {row.event_id} · {row.reason.replaceAll("_", " ")} · bytes [{row.start}, {row.end})
                              </li>
                            ))}
                          </ol>
                        </details>
                      )}
                      <label className="flex items-center gap-2">
                        <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
                        {disagreements > 0
                          ? "I reviewed the clock disagreements and any exclusions and accept the partial selection."
                          : "I reviewed the exclusions and want to use this subset."}
                      </label>
                    </>
                  )}
                </div>
              )}
              <div className="flex flex-wrap items-center justify-end gap-2">
                {!ready && (
                  <p className="mr-auto text-muted-foreground text-xs">
                    Attach an event file or try the eight-event sample.
                  </p>
                )}
                <Button
                  type="submit"
                  variant="outline"
                  value="preview"
                  size="lg"
                  disabled={!canEdit || !ready || !value.title.trim()}
                >
                  Preview data quality
                </Button>
                <Button
                  type="submit"
                  value="freeze"
                  size="lg"
                  disabled={!ready || !canEdit || !value.title.trim() || !preview || (!accepted && partial)}
                >
                  <GitCompareArrows />
                  Freeze and compare
                </Button>
              </div>
            </form>
          </>
        )}
        {mode === "history" && (
          <section aria-label="Comparison history" className="space-y-3">
            <h3 className="font-semibold text-lg">Saved comparisons</h3>
            {!overview?.comparisons.length && (
              <p>No comparisons saved for this case.{canEdit && " Open Compare to freeze your first pair."}</p>
            )}
            <ol className="divide-y">
              {overview?.comparisons.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <h4 className="font-medium">{c.title}</h4>
                    <p className="text-muted-foreground text-xs">
                      <time dateTime={c.created_at} title={c.created_at}>
                        {date(c.created_at)}
                      </time>{" "}
                      · revision {c.revision} · {c.id.slice(0, 8)}
                    </p>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    aria-label={`Reopen ${c.title} · revision ${c.revision} · ${date(c.created_at)} · ${c.id.slice(0, 8)}`}
                    onClick={() =>
                      action("Opening saved comparison…", async (service, _, signal) => {
                        const opened = await service.open(c.id);
                        signal.throwIfAborted();
                        display(opened);
                      })
                    }
                  >
                    <History />
                    Reopen
                  </Button>
                </li>
              ))}
            </ol>
          </section>
        )}
        {mode === "result" && saved && (
          <>
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="scroll-mt-20 font-semibold text-lg" tabIndex={-1} ref={status}>
                  {saved.title}
                </h3>
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    disabled={!canEdit || !!saved.library || deciding || editing}
                    onClick={() => fork(saved)}
                  >
                    Edit as new
                  </Button>
                  <Button
                    variant="outline"
                    disabled={!canEdit || deciding}
                    onClick={() =>
                      action("Rerunning frozen inputs…", async (service, _, signal) => {
                        const replay = await service.rerun(saved);
                        signal.throwIfAborted();
                        display(replay);
                        setMessage(
                          replay.digest === saved.digest
                            ? "Reproduced the saved result. Digests match."
                            : "Result changed. Review both digests before recording a decision.",
                        );
                      })
                    }
                  >
                    <RotateCw />
                    Rerun
                  </Button>
                  {canEdit && (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => {
                        show("operations");
                        setReplay({ id: saved.id, revision: saved.revision, digest: saved.digest });
                      }}
                    >
                      Plan replay
                    </Button>
                  )}
                  <Button
                    variant="outline"
                    onClick={() => action("Preparing Markdown…", (service) => service.report(saved.id))}
                  >
                    <Download />
                    Export report
                  </Button>
                </div>
              </div>
              <p className="text-muted-foreground text-xs">
                {origins.find((o) => matchesSource(saved, o))?.original_name ?? "Saved original"} ·{" "}
                {saved.options.start ? saved.options.start + " through " + saved.options.end : "Entire file"} · saved{" "}
                {date(saved.created_at)}
              </p>
              <p className="text-pretty font-medium text-xl tracking-tight">{tradeoff(saved.result)}</p>
              {saved.audit_trail && (
                <p className="text-sm text-muted-foreground [overflow-wrap:anywhere]">
                  This evaluation uses a projected file. Opening a row also verifies the supplied audit event from
                  window {saved.audit_trail.window_id}.
                </p>
              )}
            </div>
            <RuleChanges key={saved.id} baseline={saved.baseline} candidate={saved.candidate} />
            <div className="grid min-w-0 gap-5 @4xl:grid-cols-[minmax(0,1fr)_minmax(320px,36%)]">
              <MetricsReview key={saved.id} result={saved.result} />
              <div className="min-w-0 @4xl:border-l @4xl:pl-5">
                <Events
                  key={saved.id}
                  result={saved.result}
                  citation={citation}
                  open={(row) => openRow(saved, row)}
                  clear={() => setCitation(undefined)}
                />
              </div>
            </div>
            <Quality result={saved.result} />
            {saved.library && (
              <p className="text-muted-foreground text-sm">
                This comparison uses saved dataset revision {saved.library.dataset.revision}. Rerun preserves those
                labels. To change a rule or label, open the saved versions in Evidence lab.
              </p>
            )}
            <Provenance saved={saved} />
            <DecisionForm
              canEdit={canEdit}
              key={`${saved.id}/${saved.revision}/${reset}`}
              onDirty={setDeciding}
              saved={saved}
              record={(choice, reason) =>
                action("Recording decision…", async (service, _, signal) => {
                  const current = await service.record(saved, choice, reason);
                  signal.throwIfAborted();
                  setDeciding(false);
                  display(current);
                  setMessage("Decision recorded.");
                })
              }
            />
          </>
        )}
      </fieldset>
    </section>
  );
}
