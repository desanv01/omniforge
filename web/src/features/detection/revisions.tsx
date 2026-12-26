import { useEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, verify } from "@/features/cases/client";
import { Notice } from "@/features/cases/common";

import { type Comparison, matchesSource, type Rule, type Selection } from "./api";
import { draft, Rules, Source } from "./editor";
import { Attachment, Field, type ResearchProps } from "./research";
import { matches, pin } from "./research-contracts";
import { FilterFields, filterDraft, NumericRule, Preview } from "./revisions-analysis";
import {
  type Analysis,
  type Entry,
  type ExclusionReview,
  type Fix,
  type Numeric,
  type Recommendation,
  ref,
  revisions,
  type Spec,
  type Summary,
  same,
  type Version,
} from "./revisions-api";
import type { FreshPreview } from "./revisions-checks";
import { type Persist, RawRule, Save, Suggestions } from "./revisions-controls";
import { Corrections, HistoryPanel } from "./revisions-history";
import {
  live,
  ready,
  reviewedAtRead,
  type Saved,
  type Slot,
  sameData,
  sourceOf,
  sourceValid,
  type Tab,
  tabs,
  tuningOf,
  valid,
  withTuning,
} from "./revisions-state";
import { OptionalCheck } from "./revisions-verification";
import { sourceQuality } from "./source-quality";
import { SourceQuality } from "./source-quality-panel";

type Props = ResearchProps & { display: (c: Comparison) => void };
type Service = ReturnType<typeof revisions>;
type Side = "baseline" | "candidate";
const exclusionReasons = {
  duplicate: "Duplicate event",
  missing_time: "Missing event time",
  out_of_window: "Outside the time window",
};

export function Revisions(props: Props) {
  const { work, item, origins, canEdit } = props;
  const [rows, setRows] = useState<Summary[]>();
  const [current, show] = useState<Entry>();
  const [saved, retain] = useState<Saved>({});
  const [tab, select] = useState<Tab>(canEdit ? "source" : "history");
  const [value, set] = useState(() => draft(origins.find((o) => o.publication_status === "committed")));
  const [query, change] = useState(filterDraft);
  const [observation, stamp] = useState("");
  const [analysis, preview] = useState<Analysis>();
  const [numeric, inspect] = useState<Numeric>();
  const [check, offer] = useState<FreshPreview>();
  const [tuneReport, checkTuning] = useState<Analysis>();
  const [changes, correct] = useState<Fix[]>([]);
  const [suggestion, propose] = useState<Recommendation>();
  const [raw, keep] = useState<Partial<Record<Side, string>>>({});
  const [review, setReview] = useState<ExclusionReview>();
  const [savedClocks, setSavedClocks] = useState<{ dataset: Version; revision: number; tuning: number }>();
  const [accepted, accept] = useState<string>();
  const [ackScore, ack] = useState(false);
  const [disclosed, reveal] = useState<Set<string>>(() => new Set());
  const started = useRef(false);
  const history = rows ?? [];
  const { profile, dataset, baseline, candidate } = saved;
  const source = sourceOf(value),
    tuning = tuningOf(value);
  const origin = origins.find((o) => matchesSource(value, o));
  const other = origins.find((o) => tuning && matches(tuning, pin(o)) && o.publication_status === "committed");
  const validSource = sourceValid(value) && !!origin && origin.bytes <= 2097152;
  const ok = ready(value, saved, history, query, changes, raw);
  const fresh = validSource && ok.profile && profile?.case_id === item.id;
  const manifest = dataset?.snapshot.kind === "dataset" ? dataset.snapshot : undefined;
  const stats = profile?.snapshot.kind === "profile" ? profile.snapshot : undefined;
  const linked =
    dataset?.case_id === item.id &&
    dataset?.spec.kind === "dataset" &&
    sameData(tuning, dataset.spec.tuning) &&
    !!profile &&
    same(profile, dataset.spec.profile) &&
    live(dataset, history);
  const reviewed =
    disclosed.has(source.origin.sha256) ||
    !!(fresh && profile && reviewedAtRead(profile)) ||
    !!(linked && dataset && reviewedAtRead(dataset));
  const validTuning =
    !tuning || !!(origin && other && origin.sha256 !== other.sha256 && origin.bytes + other.bytes <= 2097152);
  const activeTune =
    tuning &&
    tuneReport &&
    tuneReport.anchor.caseId === item.id &&
    tuneReport.anchor.revision === item.revision &&
    sameData(tuneReport.anchor.source, { ...source, origin: tuning }) &&
    tuneReport.mapping_sha256 === stats?.receipt.mapping_sha256
      ? tuneReport
      : undefined;
  const savedTuningCount =
    linked && savedClocks?.revision === item.revision && same(savedClocks.dataset, dataset)
      ? savedClocks.tuning
      : undefined;
  const tuningClocks = tuning ? (activeTune?.quality.clock_disagreement ?? savedTuningCount) : 0;
  const evaluationClocks = stats?.quality.clock_disagreement ?? 0;
  const tuningChecked =
    !tuning ||
    (linked && savedTuningCount !== undefined) ||
    !!(activeTune?.accepted && !activeTune.quality.rejected && !activeTune.quality.conflicting);
  const excluded = linked
    ? (manifest?.excluded ?? 0)
    : (stats ? stats.total - stats.accepted : 0) + (activeTune?.excluded.length ?? 0);
  const clockConflict = evaluationClocks > 0 || !!tuningClocks;
  const partial = !!excluded || clockConflict;
  const clockSummary = clockConflict && tuningClocks !== undefined && (
    <div className="text-sm">
      <p className="font-medium">
        Clock disagreements · Evaluation {evaluationClocks} · Tuning {tuningClocks}
      </p>
      <p>
        Ingest precedes event time on these accepted records. They remain in the split, but their timing is uncertain.
      </p>
    </div>
  );
  const eligible = !!(
    fresh &&
    validTuning &&
    tuningChecked &&
    stats?.accepted &&
    sourceQuality(stats) &&
    tuningClocks !== undefined &&
    !stats.quality.rejected &&
    !stats.quality.conflicting
  );
  const omissions =
    eligible &&
    review?.case_id === item.id &&
    review.case_revision === item.revision &&
    profile &&
    same(profile, review.profile) &&
    sameData(tuning, review.tuning) &&
    sameData(source.origin, review.origin) &&
    (!linked || manifest?.split_sha256 === review.split_sha256) &&
    (review.clock_disagreements?.evaluation ?? 0) === evaluationClocks &&
    (review.clock_disagreements?.tuning ?? 0) === tuningClocks &&
    review.excluded.length === excluded
      ? review
      : undefined;
  const acknowledged = !!omissions && accepted === omissions.review_sha256;
  const canSuggest = !!(fresh && ok.dataset && ok.baseline && tuning && validTuning && !reviewed);
  const comparable = !!(eligible && ok.compare && dataset && baseline && candidate && manifest);
  const dirty = Object.entries(saved).some(
    ([key, entry]) =>
      !live(entry, history) ||
      (entry.spec.kind !== "profile" && (!profile || !same(entry.spec.profile, profile))) ||
      (key === "profile" && !ok.profile),
  );
  function mark(hash: string) {
    reveal((previous) => new Set(previous).add(hash));
  }
  function rememberExposure(v: Entry, parent = profile) {
    if (v.spec.kind === "dataset" && v.spec.tuning) mark(v.spec.tuning.sha256);
    if (!reviewedAtRead(v)) return;
    if ("receipt" in v.snapshot) mark(v.snapshot.receipt.source_sha256);
    else if (v.spec.kind !== "profile" && parent?.spec.kind === "profile" && same(parent, v.spec.profile))
      mark(parent.spec.origin.sha256);
  }
  function resetReview() {
    setReview(undefined);
    accept(undefined);
  }
  function resetReports() {
    offer(undefined);
    preview(undefined);
    inspect(undefined);
    checkTuning(undefined);
    propose(undefined);
    resetReview();
    ack(false);
  }
  function goto(next: Tab) {
    ack(false);
    offer(undefined);
    work.clear();
    // The numeric rule draft belongs to the source panel and resets on unmount.
    inspect(undefined);
    select(next);
    propose(undefined);
  }
  function request(title: string, job: (service: Service, signal: AbortSignal) => Promise<void>, write = true) {
    if (write && !canEdit) return;
    work.run(title, async (api) => {
      try {
        await job(revisions(api, item.id, item.revision), api.signal);
      } catch (e) {
        if (api.signal.aborted) return;
        if (e instanceof CaseError && e.status === 409) {
          setRows(undefined);
          show(undefined);
          resetReports();
          throw new CaseError(
            "The selection changed or is ineligible. Refresh versions and check the current mapping, exposure and exclusions before trying again.",
            409,
          );
        }
        if (e instanceof CaseError && e.status === 422)
          throw new CaseError(
            "Check the file format, field names, split overlap and required values. Date and time fields need a UTC offset.",
            422,
          );
        throw e;
      }
    });
  }
  function reload() {
    setRows(undefined);
    show(undefined);
    resetReports();
    request(
      "Loading saved versions…",
      async (service, signal) => {
        const h = await service.list();
        signal.throwIfAborted();
        setRows(h.items);
      },
      false,
    );
  }
  useEffect(() => {
    if (!started.current && !work.busy) {
      started.current = true;
      reload();
    }
  });
  function sourceChange(next: Selection) {
    offer(undefined);
    if (!sameData(source, sourceOf(next))) resetReports();
    if (!sameData(tuning, tuningOf(next))) {
      checkTuning(undefined);
      propose(undefined);
      resetReview();
      ack(false);
      correct(
        dataset?.spec.kind === "dataset" && sameData(dataset.spec.tuning, tuningOf(next))
          ? dataset.spec.corrections
          : [],
      );
    }
    work.clear();
    set(next);
  }
  function apply(side: Side, rule: Rule, text?: string) {
    set({ ...value, [side]: rule });
    keep({ ...raw, [side]: text });
    propose(undefined);
    ack(false);
    work.clear();
  }
  function loadEntry(entry: Entry, parent: Entry, slot: Slot) {
    verify(parent.spec.kind === "profile" && !parent.historical && !entry.historical && !entry.stale_profile);
    const changed = !profile || !same(profile, parent);
    const next = changed
      ? { ...draft(), ...parent.spec.origin, options: parent.spec.options }
      : { ...value, ...parent.spec.origin, options: parent.spec.options };
    const pins: Saved = changed ? { profile: parent } : { ...saved, profile: parent };
    rememberExposure(parent);
    rememberExposure(entry, parent);
    const sources = changed ? {} : { ...raw };
    if (changed) {
      correct([]);
      change(filterDraft());
      stamp("");
    }
    const spec = entry.spec;
    if (spec.kind === "dataset") {
      set(withTuning(next, spec.tuning));
      correct(spec.corrections);
    } else if (spec.kind === "rule" && (slot === "candidate" || slot === "baseline")) {
      set({ ...next, [slot]: spec.rule });
      sources[slot] = spec.raw_source ?? undefined;
    } else {
      set(next);
      if (spec.kind === "filter") {
        change(spec.query);
        stamp("");
      }
    }
    pins[slot] = entry;
    retain(pins);
    keep(sources);
    resetReports();
    select(slot === "profile" || slot === "filter" ? "source" : slot === "dataset" ? "dataset" : "rules");
  }
  function load(entry: Entry, right: boolean) {
    request(
      "Checking the selected versions…",
      async (service, signal) => {
        const record = await service.open(entry);
        const attached = record.spec.kind === "profile" ? record : await service.open(record.spec.profile);
        // Manifests do not retain tuning clocks. An explicit load can check
        // aggregate counts without retrieving any event fields or labels.
        const split =
          canEdit && record.spec.kind === "dataset" && record.spec.tuning
            ? await service.exclusions(attached, record.spec.tuning)
            : undefined;
        const h = await service.list();
        signal.throwIfAborted();
        setRows(h.items);
        if (!live(record, h.items) || !live(attached, h.items)) throw new CaseError("This version has changed.", 409);
        if (split) {
          verify(
            record.snapshot.kind === "dataset" &&
              split.split_sha256 === record.snapshot.split_sha256 &&
              split.excluded.length === record.snapshot.excluded &&
              (split.clock_disagreements?.tuning ?? 0) <= record.snapshot.tuning,
          );
          setSavedClocks({
            dataset: ref(record),
            revision: item.revision,
            tuning: split.clock_disagreements?.tuning ?? 0,
          });
        }
        loadEntry(
          record,
          attached,
          record.spec.kind === "rule" ? (right ? "candidate" : "baseline") : record.spec.kind,
        );
        work.setMessage("Loaded " + record.title + " v" + record.revision + ".");
      },
      false,
    );
  }
  const persist: Persist = (slot, title, reason, asNew) => {
    let spec: Spec;
    if (slot === "profile") {
      if (!validSource) return;
      spec = source;
    } else {
      if (!fresh || !profile) return;
      const common = ref(profile);
      if (slot === "dataset") {
        if (!eligible || (partial && !acknowledged)) return;
        spec = {
          kind: "dataset",
          profile: common,
          tuning,
          corrections: changes,
          acknowledge_exclusions: partial && acknowledged,
        };
      } else if (slot === "filter") spec = { kind: "filter", profile: common, query };
      else spec = { kind: "rule", profile: common, rule: value[slot], raw_source: raw[slot] ?? null };
    }
    const prior = asNew ? undefined : saved[slot];
    if (prior && !live(prior, history)) return;
    request("Saving " + slot + "…", async (service, signal) => {
      const receipt = slot === "dataset" && partial && acknowledged ? omissions?.review_sha256 : undefined;
      const entry = await service.save(title, reason, spec, prior, receipt);
      const h = await service.list();
      signal.throwIfAborted();
      setRows(h.items);
      if (!live(entry, h.items)) throw new CaseError("The revision is no longer current.", 409);
      if (slot === "dataset") {
        verify(
          tuningClocks !== undefined &&
            entry.snapshot.kind === "dataset" &&
            sameData(entry.spec, spec) &&
            entry.snapshot.excluded === excluded &&
            entry.snapshot.tuning >= tuningClocks &&
            (!receipt || entry.snapshot.split_sha256 === omissions?.split_sha256),
        );
        setSavedClocks({ dataset: ref(entry), revision: item.revision, tuning: tuningClocks });
      }
      if (slot === "profile") verify(sameData(entry.spec, source));
      rememberExposure(entry);
      if (slot === "profile") {
        retain({ profile: entry });
        correct([]);
        set({ ...value, ...source.origin, options: source.options });
        resetReports();
      } else {
        const next = { ...saved, [slot]: entry };
        if (slot === "baseline" && entry.id === candidate?.id) next.candidate = undefined;
        if (slot === "candidate" && entry.id === baseline?.id) next.baseline = undefined;
        retain(next);
        propose(undefined);
        ack(false);
        if (slot === "dataset") {
          resetReview();
          if (changes.length) mark(source.origin.sha256);
        }
      }
      show(entry);
      work.setMessage("Saved " + slot + " v" + entry.revision + ".");
    });
  };
  function savePane(slot: Slot, title: string, disabled = false) {
    const prior = saved[slot];
    const clean = !!ok[slot];
    if (prior && !live(prior, history))
      return <Notice>Load the current {slot} in Version history before editing.</Notice>;
    return (
      <Save
        key={slot + (prior?.digest ?? "")}
        slot={slot}
        title={title}
        previous={prior}
        clean={clean}
        disabled={disabled}
        save={persist}
      />
    );
  }
  function view(kind: "preview" | "replay" | "tuning") {
    if (!validSource) return;
    offer(undefined);
    const otherSplit = kind === "tuning";
    const input = otherSplit && tuning ? { ...source, origin: tuning } : source;
    if (otherSplit) {
      checkTuning(undefined);
      resetReview();
      ack(false);
    } else preview(undefined);
    const filter = saved.filter;
    request("Checking supplied events…", async (service, signal) => {
      let result: Analysis;
      if (kind === "replay") {
        if (!ok.filter || !filter || filter.snapshot.kind !== "filter" || !profile) return;
        result = (await service.replay(filter, profile)).preview;
        verify(
          result.receipt.result_sha256 === filter.snapshot.receipt.result_sha256 &&
            result.source_sha256 === source.origin.sha256,
        );
      } else {
        const captured = await service.inspect(
          input,
          otherSplit ? filterDraft() : query,
          otherSplit ? undefined : observation || undefined,
        );
        signal.throwIfAborted();
        result = captured.result;
        if (fresh && stats) verify(result.mapping_sha256 === stats.receipt.mapping_sha256);
        if (otherSplit && linked && savedTuningCount !== undefined)
          verify(result.quality.clock_disagreement === savedTuningCount && result.accepted === manifest?.tuning);
        offer(captured);
      }
      signal.throwIfAborted();
      mark(input.origin.sha256);
      if (otherSplit) checkTuning(result);
      else preview(result);
      work.setMessage(
        kind === "replay"
          ? "Saved filter reproduced. The result digests match."
          : otherSplit
            ? "Tuning quality checked."
            : "Preview ready. Evaluation has been reviewed.",
      );
    });
  }
  function score() {
    if (
      !comparable ||
      !dataset ||
      !baseline ||
      !candidate ||
      !manifest ||
      !value.title.trim() ||
      (partial && !ackScore)
    )
      return;
    request("Checking saved revisions and comparing…", async (service, signal) => {
      const c = await service.score(
        { ...value, title: value.title.trim() },
        dataset,
        baseline,
        candidate,
        partial && ackScore,
      );
      signal.throwIfAborted();
      props.display(c);
      work.setMessage("Compared saved revisions. This evaluation is now reviewed.");
    });
  }
  const filterValid =
    query.limit > 0 &&
    query.limit <= 100 &&
    Number.isInteger(query.limit) &&
    !!query.sort_by.trim() &&
    query.filters.every(valid);
  function section() {
    if (!canEdit || tab === "history")
      return (
        <>
          <HistoryPanel
            rows={history}
            current={current}
            inspect={(pin) => {
              show(undefined);
              request(
                "Opening saved version…",
                async (service, signal) => {
                  const v = await service.open(pin);
                  signal.throwIfAborted();
                  rememberExposure(v);
                  show(v);
                },
                false,
              );
            }}
            restore={(from, head, reason) => {
              if (from.id !== head.id || head.historical || from.stale_profile) return;
              request("Restoring as a new revision…", async (service, signal) => {
                const v = await service.restore(from, head, reason.trim());
                const h = await service.list();
                signal.throwIfAborted();
                setRows(h.items);
                if (!live(v, h.items)) throw new CaseError("The revision is no longer current.", 409);
                rememberExposure(v);
                show(v);
                resetReports();
                work.setMessage("Restored " + v.title + " as v" + v.revision + ". Load the new revision to use it.");
              });
            }}
            edit={load}
            permitted={canEdit}
            reload={reload}
          />
          {current?.case_id === item.id && current.spec.kind === "profile" && current.snapshot.kind === "profile" && (
            <details>
              <summary className="cursor-pointer">
                Source quality · {current.title} v{current.revision}
              </summary>
              <SourceQuality result={current.snapshot} source={current.spec} />
            </details>
          )}
        </>
      );
    if (tab === "source")
      return (
        <>
          <section className="min-w-0 space-y-3">
            <h4 className="font-semibold text-lg">1 · Select a source</h4>
            <p>
              Choose a committed case file and map the fields you need. Save a profile to reuse its file, format, field
              names and time window. A tuning file is saved separately with a dataset.
            </p>
            {!origin && <Notice>Attach events in Evidence or use the example in Compare first.</Notice>}
            <Source origins={origins} value={value} onChange={sourceChange} />
            <p className="text-muted-foreground text-sm">
              UTF-8 · 2 MiB and 1,000 records combined. JSON records use event_id and fields. CSV requires an event_id
              column. Use explicit UTC offsets. Missing timestamps remain unknown.
            </p>
            {!validSource && origin && (
              <Notice>
                Check file size, unique field names and both time boundaries. Sysmon requires a supplied ingest time.
              </Notice>
            )}
            {profile && !ok.profile && (
              <Notice>
                A revised mapping puts earlier filters, datasets and rules in history. Save new versions against the new
                mapping before comparing.
              </Notice>
            )}
            {savePane("profile", "Event source", !validSource)}
            {fresh && profile?.spec.kind === "profile" && stats && (
              <details>
                <summary className="cursor-pointer">
                  Profile v{profile.revision} · {stats.total} rows · {stats.accepted} accepted ·{" "}
                  {stats.total - stats.accepted} excluded · {stats.status}
                </summary>
                <SourceQuality result={stats} source={profile.spec} />
              </details>
            )}
          </section>
          <section className="min-w-0 space-y-3 border-t pt-4">
            <h4 className="font-semibold text-lg">Explore supplied rows</h4>
            <p className="text-sm">
              Previewing, saving or replaying a filter exposes evaluation data. For tuning suggestions, save the
              profile, dataset and baseline first. Request suggestions before exploring rows or correcting labels.
            </p>
            <FilterFields
              value={query}
              change={(v) => {
                change(v);
                preview(undefined);
                offer(undefined);
                work.clear();
              }}
            />
            <Field name="Observation time with offset (preview only)">
              <Input
                aria-label="Observation time"
                maxLength={35}
                placeholder="Optional · 2026-01-31T12:00:00Z"
                value={observation}
                onChange={(e) => {
                  stamp(e.target.value);
                  preview(undefined);
                  offer(undefined);
                }}
              />
            </Field>
            <p className="text-muted-foreground text-xs">
              Saved filters and their replays use no observation time. Filters affect the preview only. The dataset uses
              the full profile selection.
            </p>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                variant="outline"
                disabled={!validSource || !filterValid}
                onClick={() => view("preview")}
              >
                Preview filter
              </Button>
              {saved.filter && (
                <Button type="button" variant="outline" disabled={!fresh || !ok.filter} onClick={() => view("replay")}>
                  Replay saved filter
                </Button>
              )}
            </div>
            {analysis &&
              (!analysis.anchor.replay ||
                (ok.filter && saved.filter && same(analysis.anchor.replay, saved.filter))) && (
                <Preview result={analysis} reader={props} source={source} />
              )}
            {check?.engine === "aggregate" && analysis === check.result && (
              <OptionalCheck reader={props} fresh={check} />
            )}
            {fresh && (
              <p className="text-sm">
                Saving a filter records review of its source, even if you skip preview. Use a fresh evaluation file for
                tuning suggestions after that.
              </p>
            )}
            {fresh ? (
              savePane("filter", "Event filter", !filterValid)
            ) : (
              <p>Save this profile before saving a filter.</p>
            )}
          </section>
          {value.options.format === "sysmon" && validSource && (
            <NumericRule
              clear={() => {
                inspect(undefined);
                offer(undefined);
              }}
              result={numeric}
              run={(rule) => {
                inspect(undefined);
                offer(undefined);
                request("Checking numeric fields…", async (service, signal) => {
                  const result = await service.numeric(source, rule);
                  signal.throwIfAborted();
                  mark(source.origin.sha256);
                  inspect(result.result);
                  offer(result);
                });
              }}
            />
          )}
          {check?.engine === "sigma" && numeric === check.result && <OptionalCheck reader={props} fresh={check} />}
        </>
      );
    if (!fresh || !profile || !stats)
      return (
        <Notice>
          Save or load a current source profile in Source &amp; filters. Earlier versions remain available in Version
          history.
        </Notice>
      );
    if (tab === "dataset")
      return (
        <>
          <h4 className="font-semibold text-lg">2 · Freeze an event dataset</h4>
          <p>
            Score each eligible evaluation event once. Tuning uses a separate file with the same mapping. Duplicate
            events, shared groups and identical features across files are refused.
          </p>
          <p>
            Evaluation · {origin?.original_name} · {stats.accepted} of {stats.total} accepted. Source coverage remains
            unknown.
          </p>
          <Attachment
            name="Separate tuning file"
            origins={origins.filter((o) => o.id !== origin?.id)}
            max={2097152}
            empty="No tuning file"
            selected={tuning}
            onChange={(o) => sourceChange(withTuning(value, o ? pin(o) : null))}
          />
          {tuning &&
            (!validTuning ? (
              <Notice>Select distinct committed files totaling at most 2 MiB.</Notice>
            ) : (
              <>
                <Button type="button" variant="outline" onClick={() => view("tuning")}>
                  Check tuning quality
                </Button>
                {!tuningChecked && (
                  <p>Check the tuning file before saving. Any rejected or conflicting events must be resolved.</p>
                )}
                {activeTune && <Preview result={activeTune} reader={props} source={{ ...source, origin: tuning }} />}
                {check?.engine === "aggregate" && activeTune === check.result && (
                  <OptionalCheck reader={props} fresh={check} />
                )}
              </>
            ))}
          {stats.quality.rejected || stats.quality.conflicting || !stats.accepted ? (
            <Notice>Resolve rejected, conflicting or empty input before saving this dataset.</Notice>
          ) : null}
          {linked && dataset && manifest && (
            <>
              <section className="space-y-2 rounded-lg border p-3">
                <h5 className="font-semibold">
                  {dataset.title} · v{dataset.revision}
                </h5>
                <p>
                  {manifest.evaluation} evaluation · {manifest.tuning} tuning · {manifest.excluded} excluded
                </p>
                <p>
                  Prior exposure when saved · {dataset.prior_exposure ? "yes" : "none recorded"}. Blind status is
                  unverified.
                </p>
                <p className="font-mono text-xs">Split SHA-256 · {manifest.split_sha256}</p>
                <p className="font-mono text-xs">Labels SHA-256 · {manifest.label_revision_sha256}</p>
                <details>
                  <summary className="cursor-pointer">Membership and exclusions</summary>
                  <ol className="max-h-72 divide-y overflow-y-auto">
                    {manifest.members.map((m) => (
                      <li className="py-1" key={m.split + "/" + m.start}>
                        {m.event_id} · {m.split} · {m.exclusion ?? "included"} · [{m.start}, {m.end})
                      </li>
                    ))}
                  </ol>
                </details>
              </section>
              <Corrections
                review={() => mark(source.origin.sha256)}
                key={dataset.digest}
                dataset={dataset}
                profile={profile}
                reader={props}
                changes={changes}
                update={(v) => {
                  correct(v);
                  accept(undefined);
                  ack(false);
                  propose(undefined);
                }}
              />
            </>
          )}
          {eligible && partial && (
            <section className="space-y-3 rounded-lg border p-3" aria-label="Dataset exclusions">
              <h5 className="font-medium">
                {excluded} {excluded === 1 ? "event" : "events"} excluded from scoring
              </h5>
              {clockSummary}
              {omissions ? (
                <>
                  {excluded > 0 && (
                    <ol className="max-h-72 divide-y overflow-y-auto" aria-label="Excluded events">
                      {omissions.excluded.map((row) => (
                        <li key={row.split + "/" + row.start} className="space-y-1 py-2">
                          <p>
                            <strong>{row.event_id}</strong> · {exclusionReasons[row.reason]}
                          </p>
                          <p className="text-muted-foreground text-sm">
                            {row.split === "evaluation" ? "Evaluation" : "Tuning"} · bytes [{row.start}, {row.end})
                          </p>
                        </li>
                      ))}
                    </ol>
                  )}
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      checked={acknowledged}
                      onChange={(e) => accept(e.target.checked ? omissions.review_sha256 : undefined)}
                    />
                    I reviewed the {excluded ? "excluded events" : "clock disagreements"}
                    {excluded && clockConflict ? " and clock disagreements" : ""} and accept the partial dataset.
                  </label>
                </>
              ) : (
                <>
                  <p className="text-sm">Check this split without opening labels or event fields.</p>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      resetReview();
                      request("Checking partial data…", async (service, signal) => {
                        const result = await service.exclusions(profile, tuning);
                        signal.throwIfAborted();
                        verify(
                          result.excluded.length === excluded &&
                            (result.clock_disagreements?.tuning ?? 0) === tuningClocks &&
                            (!linked || manifest?.split_sha256 === result.split_sha256) &&
                            result.excluded.every(
                              (r) => r.end <= ((r.split === "evaluation" ? origin : other)?.bytes ?? 0),
                            ),
                        );
                        setReview(result);
                        work.setMessage("Review the partial dataset before saving.");
                      });
                    }}
                  >
                    {excluded ? "Review exclusions" : "Review clock disagreements"}
                  </Button>
                </>
              )}
            </section>
          )}
          {savePane("dataset", "Event dataset", !eligible || (partial && !acknowledged))}
          {!linked && (
            <p className="text-muted-foreground text-sm">
              After saving, review event membership or record justified label corrections in a new revision.
            </p>
          )}
        </>
      );
    if (tab === "rules")
      return (
        <>
          <h4 className="font-semibold text-lg">3 · Save both rules</h4>
          <p>
            Use the mapped field names. Each group requires every condition. Any matching group is enough. Missing
            fields can leave a match unknown. Save both sides before comparison.
          </p>
          <Rules
            value={value}
            onChange={(v) => {
              const side = v.baseline !== value.baseline ? "baseline" : "candidate";
              apply(side, v[side]);
            }}
          />
          <div className="grid min-w-0 items-start gap-4 @3xl:grid-cols-2">
            {(["baseline", "candidate"] as const).map((side) => (
              <div className="min-w-0 space-y-3" key={side}>
                <RawRule side={side} rule={value[side]} change={(rule, text) => apply(side, rule, text)} />
                <p className="text-muted-foreground text-xs">
                  {raw[side] ? "Supplied JSON" : "Canonical editor JSON"} · local evaluator only · no deployment
                </p>
                {savePane(
                  side,
                  value[side].name,
                  !value[side].name.trim() || !value[side].any.every((b) => b.all.every(valid)),
                )}
              </div>
            ))}
          </div>
          <Suggestions
            available={canSuggest}
            proposal={suggestion}
            clear={() => propose(undefined)}
            apply={(rule) => apply("candidate", rule)}
            run={(fields) => {
              if (!canSuggest || !dataset || !baseline) return;
              propose(undefined);
              request("Checking tuning events…", async (service, signal) => {
                const next = await service.suggest(dataset, baseline, fields, source.origin.sha256);
                signal.throwIfAborted();
                propose(next);
              });
            }}
          />
        </>
      );
    return (
      <>
        <h4 className="font-semibold text-lg">4 · Compare saved revisions</h4>
        <p>
          Both rules must be frozen against the same mapping, event split and label revision. Filters do not narrow this
          comparison.
        </p>
        <ol className="divide-y">
          {(["profile", "dataset", "baseline", "candidate"] as const).map((slot) => {
            const v = saved[slot];
            return (
              <li className="space-y-1 py-2" key={slot}>
                <p className="font-medium capitalize">
                  {slot} · {v ? v.title + " v" + v.revision : "Not saved"}
                </p>
                {v && (
                  <p className="font-mono text-xs">
                    {v.id} · {v.digest}
                  </p>
                )}
                <p>{ok[slot] ? "Matches the saved version" : "Save changes or load a current revision"}</p>
              </li>
            );
          })}
        </ol>
        {comparable && manifest ? (
          <>
            <p>
              {manifest.evaluation} evaluation · {manifest.tuning} tuning · {changes.length} label corrections ·{" "}
              {manifest.excluded} exclusions
            </p>
            <p>
              Comparing reveals labels.{" "}
              {reviewed ? "The evaluation has already been reviewed." : "Blind status has not been established."} For
              independent evaluation after tuning, use a fresh holdout.
            </p>
            {clockSummary}
            {partial && (
              <label className="flex items-start gap-2">
                <input type="checkbox" checked={ackScore} onChange={(e) => ack(e.target.checked)} />I reviewed the{" "}
                {excluded ? "exclusions in Dataset" : "clock disagreements"}
                {excluded && clockConflict ? " and clock disagreements" : ""} and accept the partial selection.
              </label>
            )}
            <Field name="Comparison title">
              <Input
                aria-label="Saved comparison title"
                maxLength={160}
                value={value.title}
                onChange={(e) => set({ ...value, title: e.target.value })}
              />
            </Field>
            <Button type="button" disabled={!value.title.trim() || (partial && !ackScore)} onClick={score}>
              Compare saved versions
            </Button>
          </>
        ) : (
          <Notice>
            Save a dataset and two distinct, compatible rule revisions. Check that all four items match their saved
            versions.
          </Notice>
        )}
      </>
    );
  }
  return (
    <section aria-label="Evidence lab" className="min-w-0 space-y-4 [overflow-wrap:anywhere]">
      <div className="space-y-2">
        <h3 className="font-semibold text-xl tracking-tight">Evidence lab</h3>
        <p className="text-muted-foreground text-sm">
          Explore files in this case. Save mappings, labels and rules separately. Unsaved edits stay here until you
          leave the lab or load a replacement.
        </p>
      </div>
      {canEdit ? (
        <fieldset aria-label="Evidence lab views" className="flex min-w-0 flex-wrap gap-2">
          {(Object.keys(tabs) as Tab[]).map((k) => (
            <Button
              type="button"
              variant={tab === k ? "secondary" : "ghost"}
              key={k}
              aria-pressed={tab === k}
              onClick={() => {
                if (k !== tab) goto(k);
              }}
            >
              {tabs[k]}
            </Button>
          ))}
        </fieldset>
      ) : (
        <p>Read only. You can inspect saved versions and their source definitions.</p>
      )}
      {profile && canEdit && (
        <p className="text-sm">
          {profile.title} · v{profile.revision} · {ok.profile ? "Saved mapping" : "Mapping changed or superseded"}
          {reviewed ? " · Evaluation reviewed" : ""}
        </p>
      )}
      {!rows ? (
        !work.busy && (
          <Button type="button" variant="outline" onClick={reload}>
            Refresh versions
          </Button>
        )
      ) : (
        <>
          {dirty && (
            <Notice>
              One or more selections changed. Save the mapping or load a current version before relying on downstream
              results.
            </Notice>
          )}
          {section()}
        </>
      )}
    </section>
  );
}
