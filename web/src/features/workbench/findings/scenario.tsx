import { useState } from "react";

import { Button } from "@/components/ui/button";

import { comparison, comparisons, latest, type Report, type Saved, type Scenario, validValue } from "./data";
import { type Actions, box, grid, Select, TextField, Values } from "./panel";

function match(value: boolean | null) {
  if (value === null) return "unknown";
  return value ? "yes" : "no";
}

function Results({ data }: { data: Scenario }) {
  return (
    <div className="min-w-0 space-y-3">
      <p>
        {data.mode} · Revision {data.revision} · {data.field.replaceAll("_", " ")} equals{" "}
        <strong>{data.baseline}</strong> vs <strong>{data.candidate}</strong>
      </p>
      <p>
        Filter {data.filter_field ? `${data.filter_field} = ${data.filter_value}` : "off"} · {data.filtered_out}{" "}
        excluded · {data.unknown_filter} unknown filter results
      </p>
      <div className={grid}>
        {(["baseline", "candidate"] as const).map((side) => {
          const score = data.results[side];
          return (
            <div key={side} className="min-w-0 space-y-1 rounded-md bg-muted/50 p-3 tabular-nums">
              <h6 className="font-semibold capitalize">
                {side} · {data[side]}
              </h6>
              <p>
                {score.coverage.evaluated} of {score.coverage.total} evaluated · {score.unknown} unknown
              </p>
              <p>
                True positives {score.tp} · False positives {score.fp}
              </p>
              <p>
                True negatives {score.tn} · False negatives {score.fn}
              </p>
              <details>
                <summary className="cursor-pointer">Coverage and digest</summary>
                <Values values={{ ...score.coverage, comparison_sha256: score.comparison_sha256 }} />
              </details>
            </div>
          );
        })}
      </div>
      <p className="text-muted-foreground">
        Only supplied rows count. Missing labels and checks stay unknown. No native tool ran, actual alerts are unknown
        and no action was taken.
      </p>
      <details>
        <summary className="cursor-pointer">Window and available fields</summary>
        <Values values={{ ...data.window, ...data.available_fields }} />
      </details>
      <details>
        <summary className="cursor-pointer">Compare {data.observations.length} supplied rows</summary>
        {data.observations.map((row) => (
          <details key={row.id} className="border-b py-2">
            <summary className="cursor-pointer">
              {String(row.fields.event_id)} · Included {match(row.included)} · Baseline {match(row.baseline)} ·
              Candidate {match(row.candidate)}
            </summary>
            <Values values={{ ...row.fields, missing: row.missing, observation_id: row.id }} />
          </details>
        ))}
      </details>
      <details>
        <summary className="cursor-pointer">Original and version history</summary>
        <Values
          values={{
            ...data.source,
            reader: data.reader,
            mapping: data.mapping,
            rule: data.rule,
            scenario_key: data.scenario_key,
            previous_revision_id: data.previous_id ?? "First revision",
            filter_sha256: data.filter_sha256,
            dataset_sha256: data.dataset_sha256,
          }}
        />
      </details>
    </div>
  );
}
export function Versions({ rows }: { rows: Saved<Scenario>[] }) {
  if (!rows.length) return null;
  return (
    <section className={box} aria-label="Saved scenarios">
      <h4 className="font-semibold text-base">Saved scenarios · {rows.length}</h4>
      {[...rows].reverse().map(({ data, id, created_at }) => (
        <details key={id} className="space-y-2 border-t pt-2">
          <summary className="cursor-pointer">
            Revision {data.revision} · {data.mode} · {data.field} · {data.baseline} vs {data.candidate} · {created_at}
          </summary>
          <p className="text-muted-foreground text-xs">Record {id}</p>
          <Results data={data} />
        </details>
      ))}
    </section>
  );
}
function RuleValue({
  field,
  label,
  value,
  set,
}: {
  field: string;
  label: string;
  value: string;
  set: (v: string) => void;
}) {
  return field === "outcome" ? (
    <Select label={label} value={value} onChange={set} options={["failure", "success"]} />
  ) : (
    <TextField label={label} value={value} onChange={set} max={96} />
  );
}

export function Compare({ report, rows, read, save, canWrite }: Actions & { report: Report; rows: Saved<Scenario>[] }) {
  const [mode, setMode] = useState("");
  const [field, setField] = useState("");
  const [baseline, setBaseline] = useState("");
  const [candidate, setCandidate] = useState("");
  const [filter, setFilter] = useState("");
  const [value, setValue] = useState("");
  const [preview, setPreview] = useState<Scenario>();
  const { kind, origin } = report;
  if (kind !== "windows_events" && kind !== "json_logs") return null;
  const previous = latest(rows, { association_id: origin.association_id, kind, field, baseline });
  const payload = {
    kind,
    association_id: origin.association_id,
    field,
    baseline,
    candidate,
    mode,
    previous_id: previous?.id ?? null,
    filter_field: filter || null,
    filter_value: filter ? value : null,
  };
  const ready =
    mode &&
    field &&
    validValue(field, baseline) &&
    validValue(field, candidate) &&
    (!filter || validValue(filter, value));
  const source = {
    id: origin.association_id,
    revision: origin.association_revision,
    sha256: origin.sha256,
    bytes: origin.bytes,
    name: "",
  };
  return (
    <section className={box} aria-label="Event comparison">
      <h5 className="font-semibold text-base">Compare event checks</h5>
      <p>
        Replay and shadow compare exact values locally. Both use the same supplied rows and score against separate truth
        labels. Changing the original, field or baseline starts a new series.
      </p>
      <div className={grid}>
        <Select
          label="Comparison mode"
          value={mode}
          options={["replay", "shadow"]}
          onChange={(v) => {
            setPreview(undefined);
            setMode(v);
          }}
        />
        <Select
          label="Comparison field"
          value={field}
          options={comparisons}
          onChange={(v) => {
            setPreview(undefined);
            setField(v);
            setBaseline("");
            setCandidate("");
          }}
        />
        {field && (
          <>
            <RuleValue
              label="Baseline value"
              field={field}
              value={baseline}
              set={(v) => {
                setPreview(undefined);
                setBaseline(v);
              }}
            />
            <RuleValue
              label="Candidate value"
              field={field}
              value={candidate}
              set={(v) => {
                setPreview(undefined);
                setCandidate(v);
              }}
            />
          </>
        )}
        <Select
          label="Filter field"
          placeholder="No filter"
          value={filter}
          options={comparisons}
          onChange={(v) => {
            setPreview(undefined);
            setFilter(v);
            setValue("");
          }}
        />
        {filter && (
          <RuleValue
            label="Filter value"
            field={filter}
            value={value}
            set={(v) => {
              setPreview(undefined);
              setValue(v);
            }}
          />
        )}
      </div>
      <p className="text-muted-foreground">
        Enter an exact supplied label, up to 96 characters. Unknown values cannot be rules.
      </p>
      <Button
        variant="outline"
        disabled={!ready}
        onClick={() =>
          read("scenario_preview", payload, (result) =>
            setPreview(comparison(result, origin.case_id, [source], rows, payload)),
          )
        }
      >
        Preview comparison
      </Button>
      {preview && (
        <div className="space-y-3 border-t pt-3">
          <h6 className="font-semibold">Scenario preview</h6>
          <Results data={preview} />
          <Button disabled={!canWrite} onClick={() => save("scenario", payload, "Scenario revision saved.")}>
            Confirm scenario revision
          </Button>
        </div>
      )}
    </section>
  );
}
