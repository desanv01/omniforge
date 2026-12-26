import { useState } from "react";

import { History, RotateCcw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { date } from "@/features/cases/common";

import { selectClass } from "./editor";
import { Choice, CitationLink, label, type ResearchProps } from "./research";
import { type Entry, type Fix, labels, type Summary, same } from "./revisions-api";

export function HistoryPanel({
  rows,
  current,
  inspect,
  restore,
  edit,
  permitted,
  reload,
}: {
  rows: Summary[];
  current?: Entry;
  inspect: (v: Summary) => void;
  restore: (v: Entry, head: Summary, reason: string) => void;
  edit: (v: Entry, asCandidate: boolean) => void;
  permitted: boolean;
  reload: () => void;
}) {
  const [term, search] = useState("");
  const [reason, set] = useState("");
  const selected = rows.filter((r) => (r.kind + " " + r.title).toLowerCase().includes(term.toLowerCase()));
  const head = rows.find((r) => r.id === current?.id && !r.historical);
  return (
    <section className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="max-w-sm"
          type="search"
          placeholder="Find a source, rule, dataset or filter"
          aria-label="Find a version"
          value={term}
          onChange={(e) => search(e.target.value)}
        />
        <Button type="button" variant="outline" onClick={reload}>
          <History />
          Refresh versions
        </Button>
      </div>
      <p className="text-sm">
        Saved filters reveal result counts. Loading a filter treats the evaluation file as reviewed. Restoring one
        records that review again.
      </p>
      <div className="grid items-start gap-4 @3xl:grid-cols-[minmax(13rem,.85fr)_minmax(0,1.5fr)]">
        <div className="max-h-96 min-w-0 space-y-1 overflow-y-auto">
          {!selected.length && <p className="text-muted-foreground">No saved versions match this view.</p>}
          {selected.map((r) => (
            <button
              type="button"
              key={r.id + "-" + r.revision}
              aria-pressed={!!current && same(r, current)}
              className="block w-full rounded-lg border p-3 text-left hover:bg-muted aria-pressed:border-primary aria-pressed:bg-primary/5"
              onClick={() => {
                set("");
                inspect(r);
              }}
            >
              <span className="block text-muted-foreground text-xs capitalize">
                {r.kind} · v{r.revision} · {r.historical ? "Previous" : "Current"}
              </span>
              <span className="mt-1 block font-medium">{r.title}</span>
              <span className="text-muted-foreground text-xs">{date(r.created_at)}</span>
            </button>
          ))}
        </div>
        {current ? (
          <article className="min-w-0 space-y-3 rounded-lg border p-4">
            <h4 className="font-semibold">
              {current.title} · v{current.revision}
            </h4>
            <p>{current.reason}</p>
            <p className="text-muted-foreground text-xs">
              Owner · {date(current.created_at)} ·{" "}
              {current.stale_profile
                ? "Earlier field mapping"
                : current.historical
                  ? "Earlier revision"
                  : "Current revision"}
            </p>
            {current.restored_from && <p>Restored from v{current.restored_from.revision}</p>}
            {current.evaluation_reviewed && <p>Evaluation reviewed · unavailable for new tuning suggestions.</p>}
            {current.parent && <p>Based on v{current.parent.revision}</p>}
            <p className="font-mono text-xs">Series · {current.id}</p>
            <p className="font-mono text-xs">{current.digest}</p>
            {(current.snapshot.kind === "dataset" || current.snapshot.kind === "filter") && (
              <p>
                Prior exposure when saved · {current.prior_exposure ? "yes" : "none recorded"}. Blind status is
                unverified.
              </p>
            )}
            {current.snapshot.kind === "rule" && (
              <p>
                {current.snapshot.evaluator} · {current.snapshot.backend} · no deployment
              </p>
            )}
            {current.snapshot.kind === "dataset" && (
              <p>
                {current.snapshot.evaluation} evaluation · {current.snapshot.tuning} tuning ·{" "}
                {current.snapshot.excluded} excluded
              </p>
            )}
            <details>
              <summary>View frozen definition</summary>
              <pre className="my-2 max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs">
                {JSON.stringify(current.spec, null, 2)}
              </pre>
            </details>
            <details>
              <summary>View saved measurements and fingerprints</summary>
              <pre className="my-2 max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs">
                {JSON.stringify(current.snapshot, null, 2)}
              </pre>
            </details>
            {permitted && !current.historical && !current.stale_profile && (
              <div className="flex flex-wrap gap-2">
                <p className="w-full text-xs">
                  Loading replaces this draft. Switching profiles also clears the selected dataset and rules.
                </p>
                <Button type="button" onClick={() => edit(current, false)}>
                  {current.spec.kind === "rule" ? "Use as baseline" : "Load " + label(current.spec.kind)}
                </Button>
                {current.spec.kind === "rule" && (
                  <Button variant="outline" type="button" onClick={() => edit(current, true)}>
                    Use as candidate
                  </Button>
                )}
              </div>
            )}
            {permitted && head && current.historical && !current.stale_profile && head.revision < 256 && (
              <>
                <label className="block" htmlFor="lab-restore-reason">
                  Reason to restore
                  <Textarea
                    id="lab-restore-reason"
                    value={reason}
                    onChange={(e) => set(e.target.value)}
                    maxLength={2000}
                  />
                </label>
                <Button
                  disabled={!reason.trim()}
                  variant="outline"
                  type="button"
                  onClick={() => restore(current, head, reason)}
                >
                  <RotateCcw />
                  Restore as v{head.revision + 1}
                </Button>
              </>
            )}
          </article>
        ) : (
          <p className="p-3 text-muted-foreground">
            Select a revision to see its reason, original definition and fingerprints. Earlier versions stay available
            after a restore.
          </p>
        )}
      </div>
    </section>
  );
}

export function Corrections({
  review,
  dataset,
  changes,
  reader,
  update,
  profile,
}: {
  dataset: Entry;
  changes: Fix[];
  review: () => void;
  reader: ResearchProps;
  update: (v: Fix[]) => void;
  profile: Entry;
}) {
  const [id, set] = useState("");
  const [labelChoice, choose] = useState<Fix["label"]>("unknown");
  const [why, reason] = useState("");
  if (dataset.snapshot.kind !== "dataset" || profile.spec.kind !== "profile") return null;
  const records = dataset.snapshot.members.filter((r) => r.split === "evaluation" && r.exclusion === null);
  const row = records.find((r) => r.event_id === id);
  return (
    <details className="space-y-3">
      <summary>Correct evaluation labels · {changes.length} proposed overrides</summary>
      <p className="text-muted-foreground text-xs">
        Selecting an event pauses tuning suggestions here. Opening the original exposes its label and records a review,
        even if you leave the label unchanged. Corrections preserve the original and tuning set.
      </p>
      <div className="grid min-w-0 gap-2 @md:grid-cols-2">
        <label className="grid min-w-0 gap-1">
          Event
          <select
            className={selectClass}
            value={id}
            onChange={(e) => {
              if (e.target.value) review();
              set(e.target.value);
              reason("");
            }}
          >
            <option value="">Choose an event</option>
            {records.map((r) => (
              <option key={r.event_id} value={r.event_id}>
                {r.event_id}
              </option>
            ))}
          </select>
        </label>
        <Choice name="Corrected label" values={labels} value={labelChoice} change={choose} />
      </div>
      {row && (
        <CitationLink
          key={row.sha256}
          reader={reader}
          digest={row.sha256}
          citation={{ ...profile.spec.origin, start: row.start, end: row.end }}
        />
      )}
      <label className="block" htmlFor="lab-label-evidence">
        Label evidence
        <Input id="lab-label-evidence" value={why} onChange={(e) => reason(e.target.value)} maxLength={2000} />
      </label>
      <Button
        variant="outline"
        type="button"
        disabled={!row || !why.trim()}
        onClick={() => {
          if (!row) return;
          update([
            ...changes.filter((c) => c.event_id !== id),
            { event_id: id, label: labelChoice, reason: why, origin: "owner", sha256: row.sha256 },
          ]);
          set("");
          reason("");
        }}
      >
        Add correction to draft
      </Button>
      {changes.map((c) => (
        <p key={c.event_id}>
          {c.event_id} · {c.label} · {c.reason}{" "}
          <Button type="button" variant="ghost" onClick={() => update(changes.filter((x) => x !== c))}>
            Remove
          </Button>
        </p>
      ))}
    </details>
  );
}
