"use client";

import { useId, useState } from "react";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

import { validText } from "../findings/data";
import { type Actions, box, Panel, Reason, Select, TextField, Values, type View } from "../findings/panel";
import type { ResearchProps } from "../research/research";
import {
  current,
  type Entry,
  evaluations,
  type Paired,
  type Pointer,
  type Preview,
  preview,
  type Scope,
  scopes,
  validChoices,
  verifyRanking,
  versions,
} from "./data";

export function Evaluation(props: ResearchProps) {
  return (
    <Panel {...props} title="Evaluation" project={evaluations}>
      {(view) => <Desk {...view} />}
    </Panel>
  );
}

function judgment(correct: boolean | null) {
  if (correct === null) return "unjudged";
  return correct ? "correct" : "incorrect";
}

function Scores({ data, held = false }: { data: Preview | Paired; held?: boolean }) {
  const scores = held && data.stage === "paired" ? data.held_out : data.tuning;
  return (
    <section aria-label={held ? "Held-out results" : "Tuning results"} className="space-y-2">
      <h5 className="font-semibold text-base">{held ? "Held-out results" : "Tuning results"}</h5>
      <div className="grid gap-3 lg:grid-cols-3">
        {versions.map((name) => {
          const score = scores[name];
          const fidelity = score.citation_fidelity;
          const status = held && data.stage === "paired" && name !== "exact-v1" ? data.candidates[name] : null;
          const role = name === data.selected ? "selected" : "challenger";
          return (
            <article key={name} className="min-w-0 space-y-2 rounded-md bg-muted/50 p-3 tabular-nums">
              <h6 className="font-semibold">
                {name} · {name === data.baseline ? "baseline" : (status?.decision ?? role)}
              </h6>
              <p>
                <strong>
                  {score.correct}/{score.evaluated}
                </strong>{" "}
                judged correct · {score.unknown} unknown
              </p>
              <p>
                Citation fidelity · {fidelity.assessed ? `${fidelity.correct} of ${fidelity.assessed}` : "unassessed"}
              </p>
              <p>
                TP {score.tp} · FP {score.fp} · TN {score.tn} · FN {score.fn}
              </p>
              {status && status.reasons.length > 0 && (
                <p>{status.reasons.map((reason) => reason.replaceAll("_", " ")).join(" · ")}</p>
              )}
              <details>
                <summary className="cursor-pointer">Pairs and resources</summary>
                {score.pairs.map((pair, index) => {
                  const reading = data.measurements[name][index + (held ? data.tuning[name].total : 0)];
                  return (
                    <div key={pair.input_sha256} className="space-y-1 border-t py-2">
                      <p>
                        Pair {index + 1} · {judgment(pair.correct)}
                      </p>
                      <p>
                        {reading.latency_us ?? "unknown"} µs · {reading.retained_bytes ?? "unknown"} bytes retained
                      </p>
                      <p className="font-mono text-xs">Input {pair.input_sha256}</p>
                      {pair.citation ? <Values values={pair.citation} /> : <p>No choice returned</p>}
                    </div>
                  );
                })}
              </details>
            </article>
          );
        })}
      </div>
    </section>
  );
}

function Report({ data }: { data: Preview | Paired }) {
  return (
    <div className="min-w-0 space-y-3">
      <Scores data={data} />
      <p>Tuning selection · {data.selected ?? "No qualifying challenger"}</p>
      {data.stage === "paired" ? (
        <>
          <Scores data={data} held />
          <p>
            {data.resource_basis} {data.cost_basis}
          </p>
        </>
      ) : (
        <p>
          Held-out answers remain unopened. Confirm to check the fixed selection on the separate held-out examples and
          save both results.
        </p>
      )}
      <p className="text-muted-foreground">
        TP, FP, TN and FN measure whether a match was expected. A correct citation also requires the right first choice.
        Pair details show zero-based choice positions and half-open byte ranges.
      </p>
      <details className="space-y-2">
        <summary className="cursor-pointer">Policy, budgets and versions</summary>
        <p>{data.policy}</p>
        <Values values={{ ...data.versions, ...data.budget }} />
        {data.stage === "paired" && (
          <Values
            values={{
              input_sha256: data.input_sha256,
              plan_sha256: data.plan_sha256,
              answers_sha256: data.answers_sha256,
            }}
          />
        )}
      </details>
    </div>
  );
}

function Suggestions({ scope, pointer, read }: { scope: Scope; pointer: Pointer; read: Actions["read"] }) {
  const [query, setQuery] = useState("review ready");
  const [text, setText] = useState("Draft awaiting review\nReady for Review\nTraining notes");
  const [matches, setMatches] = useState<ReturnType<typeof verifyRanking>>();
  const choices = text.split("\n");
  const ready = validChoices(query, choices);
  const id = useId();
  return (
    <section className={box} aria-label="Local suggestions">
      <h4 className="font-semibold text-base">Try {scope} suggestions</h4>
      <p>
        Active rule · <strong>{pointer.version}</strong>
      </p>
      <p>
        Only these labels are ranked. Start with the synthetic example or enter your own test labels. Inputs reset when
        you switch scope, refresh or save.
      </p>
      <TextField
        label="Suggestion query"
        value={query}
        max={256}
        onChange={(value) => {
          setMatches(undefined);
          setQuery(value);
        }}
      />
      <label className="block space-y-1 font-medium" htmlFor={id}>
        <span>Choices, one per line</span>
        <Textarea
          id={id}
          value={text}
          maxLength={65663}
          rows={4}
          onChange={(e) => {
            setMatches(undefined);
            setText(e.target.value);
          }}
        />
      </label>
      {!ready && (
        <p>Use a query of 1–256 UTF-8 bytes and 1–128 nonempty choices of up to 1,536 bytes each, 64 KiB combined.</p>
      )}
      <Button
        variant="outline"
        disabled={!ready}
        onClick={() =>
          read("suggestions", { scope, query, choices }, (raw) => setMatches(verifyRanking(raw, pointer, choices)))
        }
      >
        Rank choices
      </Button>
      {matches && (
        <div role="status" className="space-y-1 border-t pt-2">
          <p>
            {matches.length ? `${matches.length} ranked choices` : "No matching choices"} · {pointer.version}
          </p>
          <ol className="list-decimal ps-5">
            {matches.map((item) => (
              <li key={item.index}>
                {item.text} · Choice {item.index + 1}
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}

function Desk(props: View<Entry[]>) {
  const { state, data, saved } = props;
  const [scope, setScope] = useState<Scope | "">(data.find((row) => row.id === saved)?.data.scope ?? "");
  const [deciding, setDeciding] = useState(false);
  const count = data.length + state.records.filter((row) => row.kind === "scenario").length;
  return (
    <>
      <p>
        Compare local suggestion rules on fixed synthetic examples. Only the selected case and scope change. Originals,
        indexes, alerts and tasks stay unchanged.
      </p>
      <p className="text-muted-foreground">
        Scenarios and evaluations use {count} of 128 records, subject to remaining recovery space. Each active promotion reserves one rollback record.
      </p>
      <fieldset disabled={deciding} className="min-w-0">
        <legend className="sr-only">Evaluation selection</legend>
        <Select label="Suggestion scope" options={scopes} value={scope} onChange={(v) => setScope(v as Scope | "")} />
      </fieldset>
      {scope && (
        <Experiment
          key={scope}
          {...props}
          scope={scope}
          deciding={deciding}
          setDeciding={(active) => {
            props.lockRefresh(active);
            setDeciding(active);
          }}
          canWrite={props.canWrite && count < 128}
        />
      )}
    </>
  );
}
function Experiment({
  data,
  caseId,
  scope,
  canWrite,
  read,
  save,
  deciding,
  setDeciding,
}: View<Entry[]> & { scope: Scope; deciding: boolean; setDeciding: (value: boolean) => void }) {
  const { history, latest, pointer, eligible, head } = current(data, scope);
  const [trial, setTrial] = useState<Preview>();
  const [choice, setChoice] = useState("");
  const [reason, setReason] = useState("");
  const rollback = pointer.version !== "exact-v1";
  const prompt = latest
    ? "No eligible challenger in the latest comparison."
    : "Save a paired experiment to assess eligibility.";
  const ready = canWrite && validText(reason) && (rollback || (eligible && choice === eligible));
  function decide() {
    if (!ready) return;
    if (rollback && head)
      save("rollback", { promotion_id: head.id, reason: reason.trim() }, "Previous suggestion rule restored.");
    else if (latest && eligible)
      save(
        "promote",
        { experiment_id: latest.id, candidate: eligible, reason: reason.trim(), previous_id: pointer.previous_id },
        "Suggestion rule promoted.",
      );
  }
  return (
    <>
      <fieldset className="min-w-0 space-y-4" disabled={deciding}>
        <legend className="sr-only">Suggestions and tuning</legend>
        <Suggestions scope={scope} pointer={pointer} read={read} />
        <section className={box} aria-label="Synthetic experiment">
          <h4 className="font-semibold text-base">Compare ranking rules</h4>
          <p>
            Four tuning and four held-out examples provide a small engineering check. The exact baseline looks for a
            case-sensitive substring. The lexical rule matches every word regardless of case and prefers shorter word
            lists. The regression rule requires a whole-choice match.
          </p>
          <p>
            Promotion requires a strict gain on both splits, no regressions or unknown judgments, complete measurements
            and a way back. Each pair allows 1,500 ms and 1 MiB of retained objects. No paid usage or model calls.
          </p>
          <Button
            variant="outline"
            onClick={() => read("experiment_preview", { scope }, (raw) => setTrial(preview(raw, caseId, scope)))}
          >
            Preview tuning
          </Button>
          {trial && (
            <>
              <Report data={trial} />
              <div className="flex flex-wrap gap-2">
                <Button disabled={!canWrite} onClick={() => save("experiment", { scope }, "Paired experiment saved.")}>
                  Confirm paired run
                </Button>
                <Button variant="outline" onClick={() => setTrial(undefined)}>
                  Close preview
                </Button>
              </div>
            </>
          )}
        </section>
      </fieldset>
      {latest && (
        <section className={box} aria-label="Latest paired experiment">
          <h4 className="font-semibold text-base">Latest paired experiment · {scope}</h4>
          <p className="text-muted-foreground text-xs">
            {latest.created_at} · {latest.id}
          </p>
          <Report data={latest.data} />
        </section>
      )}
      {rollback || eligible ? (
        <section className={box} aria-label="Suggestion decision">
          <h4 className="font-semibold text-base">
            {rollback ? "Restore exact-v1" : "Promote an eligible challenger"}
          </h4>
          <p>
            Only {scope} suggestions change in this case. A rollback requires a fresh experiment before another
            promotion.
          </p>
          {head && <p>Latest decision · {head.id}</p>}
          {!deciding ? (
            <Button variant="outline" disabled={!canWrite || !!trial} onClick={() => setDeciding(true)}>
              {rollback ? "Roll back rule" : "Choose challenger"}
            </Button>
          ) : (
            <>
              {eligible && (
                <Select label="Eligible challenger" value={choice} onChange={setChoice} options={[eligible]} />
              )}
              <Reason value={reason} onChange={setReason} />
              <div className="flex flex-wrap gap-2">
                <Button disabled={!ready} onClick={decide}>
                  {rollback ? "Confirm rollback" : "Confirm promotion"}
                </Button>
                <Button
                  variant="outline"
                  onClick={() => {
                    setReason("");
                    setChoice("");
                    setDeciding(false);
                  }}
                >
                  Cancel
                </Button>
              </div>
            </>
          )}
        </section>
      ) : (
        <p>
          {head && (!latest || head.generation > latest.generation)
            ? "Run a fresh experiment before another promotion."
            : prompt}
        </p>
      )}
      {!!history.length && (
        <section className={box} aria-label="Evaluation history">
          <h4 className="font-semibold text-base">History · {scope}</h4>
          {history.map((row) => (
            <details key={row.id} className="space-y-2 border-t pt-2">
              <summary className="cursor-pointer">
                {row.created_at} ·{" "}
                {"stage" in row.data ? "Paired experiment" : `${row.data.prior_version} → ${row.data.version}`}
              </summary>
              <p>Record {row.id}</p>
              {"stage" in row.data ? <Report data={row.data} /> : <Values values={row.data} />}
            </details>
          ))}
        </section>
      )}
    </>
  );
}
