import { useLayoutEffect, useRef, useState } from "react";

import { ArrowLeft, BookOpen, FileCheck2, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Passage } from "@/features/cases/client";
import { ScrollTarget } from "@/features/cases/common";
import { cn } from "@/lib/utils";

import type { Metrics, Range, Result, Row } from "./api";
import { selectClass } from "./editor";

export function tradeoff(result: Result) {
  if (!result.same_eligibility) return "Different events were scored. A direct verdict is unavailable.";
  if (!result.paired) return "No shared scored events. Check the labels and required fields.";
  const alarms = result.candidate.fp - result.baseline.fp;
  const misses = result.candidate.fn - result.baseline.fn;
  if (!alarms && !misses) return "False alarm and miss counts are unchanged. Check which events changed.";
  const n = (v: number) => (Math.abs(v) === 1 ? "one" : Math.abs(v));
  const first = alarms
    ? (alarms < 0 ? "removes " : "adds ") + n(alarms) + " false alarm" + (Math.abs(alarms) === 1 ? "" : "s")
    : "";
  const last = misses
    ? (misses < 0 ? "catches " : "misses ") + n(misses) + " additional positive" + (Math.abs(misses) === 1 ? "" : "s")
    : "";
  return "The candidate " + [first, last].filter(Boolean).join(" and ") + ".";
}

function signed(n: number) {
  return n === 0 ? "0" : (n > 0 ? "+" : "−") + Math.abs(n);
}
const rateNames = {
  recall: "Recall",
  precision: "Precision",
  false_positive_rate: "False-positive rate",
  accuracy: "Accuracy",
};
type Rate = keyof typeof rateNames;
function rateCell(m: Metrics, rate: Rate, subset: boolean) {
  const value = (subset ? m.subset : m)[rate];
  const numerator = { recall: m.tp, precision: m.tp, false_positive_rate: m.fp, accuracy: m.tp + m.tn }[rate];
  const denominator = {
    recall: m.tp + m.fn,
    precision: m.tp + m.fp,
    false_positive_rate: m.fp + m.tn,
    accuracy: m.scored,
  }[rate];
  if (value === null || !denominator) return <span className="text-muted-foreground">Unavailable</span>;
  return (
    <>
      {(value * 100).toFixed(1)}%{" "}
      <span className="text-muted-foreground text-xs">
        ({numerator}/{denominator})
      </span>
    </>
  );
}

function Scores({
  baseline: b,
  candidate: c,
  deltas,
  subset = false,
}: {
  baseline: Metrics;
  candidate: Metrics;
  deltas: boolean;
  subset?: boolean;
}) {
  const counts = {
    tp: "True positives",
    fp: "False alarms",
    tn: "True negatives",
    fn: "Missed positives",
    scored: "Scored",
  };
  return (
    <table className="w-full table-fixed text-right text-sm tabular-nums [overflow-wrap:normal] max-sm:text-xs">
      <thead className="text-muted-foreground">
        <tr>
          <th scope="col" className="w-[30%] py-2 text-left font-medium">
            {subset ? "Scored subset" : "Measure"}
          </th>
          <th scope="col" className="font-medium">
            Baseline
          </th>
          <th scope="col" className="font-medium">
            Candidate
          </th>
          {deltas && (
            <th scope="col" className="w-[20%] font-medium">
              Change
            </th>
          )}
        </tr>
      </thead>
      <tbody className="divide-y border-t">
        {(Object.keys(rateNames) as Rate[]).map((k) => {
          const x = subset ? b.subset[k] : b[k],
            y = subset ? c.subset[k] : c[k];
          return (
            <tr key={k}>
              <th scope="row" className="py-2 text-left font-normal">
                {rateNames[k]}
              </th>
              <td>{rateCell(b, k, subset)}</td>
              <td>{rateCell(c, k, subset)}</td>
              {deltas && <td>{x === null || y === null ? "N/A" : signed(Math.round((y - x) * 1000) / 10) + " pp"}</td>}
            </tr>
          );
        })}
        {!subset &&
          (Object.keys(counts) as (keyof typeof counts)[]).map((k) => (
            <tr key={k}>
              <th scope="row" className="py-2 text-left font-normal">
                {counts[k]}
              </th>
              <td>{b[k]}</td>
              <td>{c[k]}</td>
              {deltas && <td>{signed(c[k] - b[k])}</td>}
            </tr>
          ))}
      </tbody>
    </table>
  );
}

export function Quality({ result }: { result: Result }) {
  const q = result.quality;
  return (
    <div className="space-y-2">
      <p className="font-medium">
        Data quality · {q.accepted} of {q.total} accepted
      </p>
      <p className="text-muted-foreground text-sm">
        {q.duplicates} duplicates · {q.missing_time} excluded for missing time · {q.out_of_window} outside window ·{" "}
        {q.rejected} rejected · {q.conflicting} conflicts
      </p>
      <p className="text-muted-foreground text-xs">
        Other flags can overlap. {q.without_timestamp} without timestamps · {q.late} late · {q.clock_disagreement} clock
        disagreements · {q.unlabelled} unlabelled · {q.disputed} disputed.
      </p>
      <p className="text-muted-foreground text-xs">
        Reviewed set · Offline evaluation uses supplied labels. This set cannot establish independent performance on
        unseen data. Source completeness is unverified.
      </p>
      {result.tuning.status === "separate" && (
        <p>Tuning · {result.tuning.total} events kept separate from the evaluation.</p>
      )}
    </div>
  );
}

const outcomes = { match: "Match", no_match: "No match", unknown: "Unknown" };
const labels = { attack: "Positive", benign: "Ordinary", unknown: "Unlabelled", disputed: "Disputed" };
function excluded(r: Row) {
  return r.label === "unknown" || r.label === "disputed" || r.baseline === "unknown" || r.candidate === "unknown";
}
function impact(r: Row) {
  if (!r.changed) return excluded(r) ? "Unscored" : "Unchanged";
  if (excluded(r)) return "Scoring gap";
  if (r.label === "attack") return r.candidate === "match" ? "Recovered positive" : "New miss";
  return r.candidate === "match" ? "New false alarm" : "Avoided false alarm";
}

function Population({ baseline, candidate }: { baseline: Metrics; candidate: Metrics }) {
  const [side, select] = useState<"Baseline" | "Candidate">("Baseline");
  const active = side === "Baseline" ? baseline : candidate;
  return (
    <div className="space-y-2">
      <label className="flex flex-wrap items-center gap-2">
        Inspect one population
        <select
          className={selectClass}
          value={side}
          onChange={(event) => select(event.target.value === "Candidate" ? "Candidate" : "Baseline")}
        >
          <option>Baseline</option>
          <option>Candidate</option>
        </select>
      </label>
      <p className="text-muted-foreground">
        {active.scored} scored · {active.unknown_attack} unknown positives · {active.unknown_benign} unknown ordinary
        events
      </p>
      <table aria-label={side + " population only"} className="w-full table-fixed text-right text-sm tabular-nums">
        <thead>
          <tr>
            <th scope="col" className="w-1/2 text-left">
              Measure
            </th>
            <th scope="col">{side}</th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {(
            [
              ["True positives", active.tp],
              ["False alarms", active.fp],
              ["True negatives", active.tn],
              ["Missed positives", active.fn],
            ] as const
          ).map(([name, value]) => (
            <tr key={name}>
              <th className="py-1 text-left font-normal" scope="row">
                {name}
              </th>
              <td>{value}</td>
            </tr>
          ))}
          {(Object.keys(rateNames) as Rate[]).map((key) => (
            <tr key={key}>
              <th className="py-1 text-left font-normal" scope="row">
                {rateNames[key]}
              </th>
              <td>{rateCell(active, key, false)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <details>
        <summary className="cursor-pointer font-medium">{side} scored subset</summary>
        <dl>
          {(Object.keys(rateNames) as Rate[]).map((key) => (
            <div key={key} className="flex flex-wrap justify-between gap-1">
              <dt>{rateNames[key]}</dt>
              <dd>{rateCell(active, key, true)}</dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

export function MetricsReview({ result: r }: { result: Result }) {
  const { baseline: b, candidate: c, paired } = r;
  const together = r.comparable && r.same_eligibility && paired > 0 && paired === b.scored && paired === c.scored;
  return (
    <section className="min-w-0 space-y-3" aria-label="Evaluation">
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground text-xs">
        <span>{r.total} events</span>
        <span>Baseline {b.scored} scored</span>
        <span>Candidate {c.scored} scored</span>
        <span>{paired} in common</span>
      </div>
      {together ? (
        <Scores baseline={b} candidate={c} deltas />
      ) : (
        <>
          <p className="text-sm">A full comparison needs the same scored events on both sides.</p>
          <Population baseline={b} candidate={c} />
        </>
      )}
      <p className="text-muted-foreground text-xs">
        Rates use eligible labels. A missing required outcome or zero denominator can make a rate unavailable. Changes
        in rates use percentage points (pp).
      </p>
      {together && (
        <details>
          <summary className="cursor-pointer font-medium">Scored subsets and unknowns</summary>
          <p className="my-2 text-sm">
            Unknown matches among positives and ordinary events · baseline {b.unknown_attack} and {b.unknown_benign},
            candidate {c.unknown_attack} and {c.unknown_benign}.
          </p>
          <Scores baseline={b} candidate={c} deltas={false} subset />
        </details>
      )}
      {!together && paired > 0 && (
        <details>
          <summary className="cursor-pointer font-medium">Compare only the {paired} shared events</summary>
          <p className="my-2">
            Drops {b.scored - paired} from baseline and {c.scored - paired} from candidate. See exclusions for
            individual events. These scores describe only the intersection.
          </p>
          <Scores {...r.intersection} deltas />
        </details>
      )}
      {r.tuning.baseline && r.tuning.candidate && (
        <details>
          <summary className="cursor-pointer font-medium">Tuning results · separate development set</summary>
          <Population baseline={r.tuning.baseline} candidate={r.tuning.candidate} />
        </details>
      )}
    </section>
  );
}

export type Citation = { row: Range; passage: Passage; supplied?: Passage };

function Inspector({ citation, close }: { citation: Citation; close: () => void }) {
  const { row, passage: p } = citation;
  return (
    <ScrollTarget>
      <section className="space-y-3 rounded-lg border bg-card p-3" aria-label="Verified original">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h5 className="flex items-center gap-2 font-semibold">
            <FileCheck2 className="size-4" aria-hidden />
            {row.event_id} · Verified original
          </h5>
          <Button type="button" variant="ghost" size="icon" aria-label="Close original" onClick={close}>
            <X />
          </Button>
        </div>
        <p className="text-muted-foreground text-xs">
          {p.origin.original_name} · bytes [{p.start}, {p.end}) · end excluded
        </p>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">
          <mark className="bg-yellow-200 text-zinc-950">{p.text}</mark>
        </pre>
        <details>
          <summary className="cursor-pointer">Citation details</summary>
          <div className="mt-2 space-y-1 font-mono text-xs">
            <p>
              Origin {p.origin.id} · revision {p.origin.revision}
            </p>
            <p>File SHA-256 {p.origin.sha256}</p>
            <p>Passage SHA-256 {p.digest}</p>
          </div>
        </details>
        {citation.supplied && (
          <details className="space-y-2 [overflow-wrap:anywhere]">
            <summary className="cursor-pointer font-medium">Supplied audit event</summary>
            <p className="text-muted-foreground text-xs">
              {citation.supplied.origin.original_name} · bytes [{citation.supplied.start}, {citation.supplied.end}) ·
              end excluded
            </p>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs">
              <mark className="bg-yellow-200 text-zinc-950">{citation.supplied.text}</mark>
            </pre>
            <p className="font-mono text-xs">File SHA-256 {citation.supplied.origin.sha256}</p>
            <p className="font-mono text-xs">Passage SHA-256 {citation.supplied.digest}</p>
          </details>
        )}
        <Button type="button" variant="outline" onClick={close}>
          <ArrowLeft />
          Back to results
        </Button>
      </section>
    </ScrollTarget>
  );
}

export function Events({
  result,
  citation,
  open,
  clear,
}: {
  result: Result;
  citation?: Citation;
  open: (r: Range) => void;
  clear: () => void;
}) {
  const [filter, setFilter] = useState(result.rows.some((r) => r.changed) ? "changed" : "all");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const restore = useRef(false);
  useLayoutEffect(() => {
    if (!citation && restore.current) {
      restore.current = false;
      trigger.current?.focus();
    }
  }, [citation]);
  const gaps = result.rows.filter(excluded);
  const changes = result.rows.filter((r) => r.changed);
  const visible = filter === "changed" ? changes : filter === "excluded" ? [...gaps, ...result.excluded] : result.rows;
  const rows = visible.filter((r) => r.event_id.toLowerCase().includes(query.trim().toLowerCase()));
  const start = page * 10;
  return (
    <section className="min-w-0 space-y-3" aria-label="Event results">
      <div className={cn("space-y-3", citation && "hidden")}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="font-semibold text-base">Events</h4>
          <select
            aria-label="Show events"
            className={selectClass}
            value={filter}
            onChange={(e) => {
              setFilter(e.target.value);
              setPage(0);
            }}
          >
            <option value="changed">Changed ({changes.length})</option>
            <option value="excluded">Exclusions ({gaps.length + result.excluded.length})</option>
            <option value="all">All evaluated ({result.rows.length})</option>
          </select>
        </div>
        <Input
          type="search"
          aria-label="Filter event IDs"
          placeholder="Find event ID"
          value={query}
          onChange={(e) => {
            setPage(0);
            setQuery(e.target.value);
          }}
        />
        {filter === "excluded" && (
          <p className="text-muted-foreground text-xs">
            Includes events outside the selection and events left out of either score.
          </p>
        )}
        <ol className="divide-y">
          {rows.slice(start, start + 10).map((r) => (
            <li key={r.start} className="py-3">
              <button
                type="button"
                className="group block w-full space-y-1.5 rounded-md px-1 py-1 text-left hover:bg-muted/60 focus-visible:outline-2 focus-visible:outline-ring"
                onClick={(e) => {
                  trigger.current = e.currentTarget;
                  open(r);
                }}
              >
                <span className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold">{r.event_id}</span>
                  {"reason" in r ? (
                    <span>{r.reason.replaceAll("_", " ")}</span>
                  ) : (
                    <span
                      className={cn(
                        "font-medium",
                        r.changed &&
                          !excluded(r) &&
                          (impact(r) === "New miss" || impact(r) === "New false alarm"
                            ? "text-amber-800 dark:text-amber-300"
                            : "text-teal-800 dark:text-teal-300"),
                      )}
                    >
                      {impact(r)}
                    </span>
                  )}
                  <span className="ml-auto inline-flex items-center gap-1.5 text-xs group-hover:underline">
                    <BookOpen className="size-4" aria-hidden />
                    Open original
                  </span>
                </span>
                {"label" in r && (
                  <>
                    <span className="block text-sm">
                      {labels[r.label]} · {outcomes[r.baseline]} → {outcomes[r.candidate]}
                    </span>
                    {r.baseline_missing.length > 0 && (
                      <span className="block text-xs">Baseline missing {r.baseline_missing.join(", ")}</span>
                    )}
                    {r.candidate_missing.length > 0 && (
                      <span className="block text-xs">Candidate missing {r.candidate_missing.join(", ")}</span>
                    )}
                  </>
                )}
                <span className="block font-mono text-muted-foreground text-xs">
                  Bytes [{r.start}, {r.end})
                </span>
              </button>
            </li>
          ))}
        </ol>
        {!rows.length && <p>No events match this filter.</p>}
        {rows.length > 10 && (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button type="button" variant="outline" disabled={!page} onClick={() => setPage(page - 1)}>
              Previous
            </Button>
            {start + 1}–{Math.min(start + 10, rows.length)} of {rows.length}
            <Button
              type="button"
              variant="outline"
              disabled={start + 10 >= rows.length}
              onClick={() => setPage(page + 1)}
            >
              Next
            </Button>
          </div>
        )}
      </div>
      {citation && (
        <Inspector
          citation={citation}
          close={() => {
            restore.current = true;
            clear();
          }}
        />
      )}
    </section>
  );
}
