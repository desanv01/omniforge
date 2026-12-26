import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { ScrollTarget } from "@/features/cases/common";

import { selectClass } from "./editor";
import { Choice, CitationLink, label, type ResearchProps } from "./research";
import type { Analysis, Filters, Numeric, Source } from "./revisions-api";

export function filterDraft(): Filters {
  return { filters: [], group_by: null, bucket: null, sort_by: "source", descending: false, limit: 50 };
}
export function FilterFields({ value, change }: { value: Filters; change: (v: Filters) => void }) {
  function edit(i: number, v: Partial<Filters["filters"][number]>) {
    change({ ...value, filters: value.filters.map((c, n) => (n === i ? { ...c, ...v } : c)) });
  }
  return (
    <div className="space-y-3">
      <div className="grid min-w-0 gap-3 @xl:grid-cols-2 @4xl:grid-cols-4">
        <label htmlFor="lab-group">
          Group by field
          <Input
            id="lab-group"
            placeholder="Optional"
            maxLength={128}
            value={value.group_by ?? ""}
            onChange={(e) => change({ ...value, group_by: e.target.value || null })}
          />
        </label>
        <Choice
          name="UTC buckets"
          values={["none", "hour", "day"] as const}
          value={value.bucket ?? "none"}
          change={(x) => change({ ...value, bucket: x === "none" ? null : x })}
        />
        <label htmlFor="lab-sort">
          Sort by
          <Input
            id="lab-sort"
            maxLength={128}
            list="detection-sort"
            value={value.sort_by}
            onChange={(e) => change({ ...value, sort_by: e.target.value })}
          />
          <datalist id="detection-sort">
            {["source", "event_id", "occurred_at", "ingested_at"].map((s) => (
              <option key={s} value={s} />
            ))}
          </datalist>
        </label>
        <label htmlFor="lab-limit">
          Rows shown
          <Input
            id="lab-limit"
            type="number"
            min={1}
            max={100}
            value={value.limit || ""}
            onChange={(e) => change({ ...value, limit: Number(e.target.value) })}
          />
        </label>
      </div>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={value.descending}
          onChange={(e) => change({ ...value, descending: e.target.checked })}
        />{" "}
        Descending order
      </label>
      <p className="text-muted-foreground text-xs">
        Combine exact or contains filters. Every condition must hold. Missing values sort last, ties keep file order.
      </p>
      {value.filters.map((c, i) => (
        <div className="flex flex-wrap items-center gap-2" key={i.toString()}>
          <Input
            className="max-w-48"
            aria-label={"Filter field " + (i + 1)}
            placeholder="Field"
            value={c.field}
            maxLength={128}
            onChange={(e) => edit(i, { field: e.target.value })}
          />
          <select
            className={selectClass}
            aria-label={"Filter comparison " + (i + 1)}
            value={c.op}
            onChange={(e) => edit(i, { op: e.target.value === "equals" ? "equals" : "contains" })}
          >
            <option value="equals">equals</option>
            <option value="contains">contains</option>
          </select>
          <Input
            className="max-w-48"
            aria-label={"Filter value " + (i + 1)}
            placeholder="Value"
            value={c.value}
            maxLength={1024}
            onChange={(e) => edit(i, { value: e.target.value })}
          />
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={c.case_sensitive}
              onChange={(e) => edit(i, { case_sensitive: e.target.checked })}
            />
            Match case
          </label>
          <Button
            type="button"
            variant="ghost"
            onClick={() => change({ ...value, filters: value.filters.filter((_, n) => i !== n) })}
          >
            Remove filter {i + 1}
          </Button>
        </div>
      ))}
      <Button
        variant="outline"
        type="button"
        disabled={value.filters.length >= 12}
        onClick={() =>
          change({
            ...value,
            filters: [...value.filters, { field: "", value: "", op: "equals", case_sensitive: false }],
          })
        }
      >
        Add filter
      </Button>
    </div>
  );
}

export function Preview({ result: v, source, reader }: { result: Analysis; source: Source; reader: ResearchProps }) {
  return (
    <ScrollTarget>
      <section
        aria-label="Local record summary"
        className="min-w-0 space-y-3 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
      >
        <h4 className="font-semibold">Supplied records · {label(v.status)}</h4>
        <div className="grid grid-cols-2 gap-2 @xl:grid-cols-4">
          {(
            [
              ["File rows", v.total],
              ["Accepted", v.accepted],
              ["Match", v.filtered],
              ["Unknown", v.unknown],
            ] as const
          ).map(([name, n]) => (
            <div key={name} className="rounded-lg bg-muted px-3 py-2">
              <span className="text-muted-foreground text-xs">{name}</span>
              <strong className="block font-mono text-xl tabular-nums">{n}</strong>
            </div>
          ))}
        </div>
        <p>
          {v.no_match} did not match. {v.excluded.length} excluded. Source coverage is unknown.{" "}
          {v.window_closed === null
            ? "The window is unverified."
            : v.window_closed
              ? "Observation reaches the inclusive end."
              : "The observation predates the end."}
        </p>
        <details>
          <summary className="cursor-pointer font-medium">Data quality and fields</summary>
          <p className="py-2 text-muted-foreground text-xs">
            Primary exclusions count each row once. Other flags can overlap.
          </p>
          <dl className="grid gap-2 @lg:grid-cols-2">
            {Object.entries(v.quality).map(([key, n]) => (
              <div key={key} className="flex justify-between border-b py-1">
                <dt>{label(key)}</dt>
                <dd className="font-mono">{n}</dd>
              </div>
            ))}
          </dl>
          {v.fields.map((f) => (
            <p key={f.field} className="mt-1">
              <code>{f.field}</code> · {f.present} present · {f.missing} missing
            </p>
          ))}
        </details>
        {v.groups.length > 0 && (
          <div className="space-y-1">
            <h5 className="font-medium">
              Groups · {v.groups.length} of {v.group_count}
            </h5>
            {v.groups.map((g) => (
              <div className="flex justify-between gap-2 border-b py-1" key={g.group_sha256 ?? "missing"}>
                <span>
                  {g.omitted
                    ? "Value omitted"
                    : g.value === null
                      ? "Missing"
                      : g.value === ""
                        ? "Empty string"
                        : g.value}
                </span>
                <strong>{g.count}</strong>
              </div>
            ))}
          </div>
        )}
        {v.buckets.length > 0 && (
          <details>
            <summary>
              UTC distribution · {v.buckets.length} of {v.bucket_count}
            </summary>
            {v.buckets.map((b) => (
              <p key={b.utc ?? "none"}>
                {b.utc ?? "Time unavailable"} · {b.count}
              </p>
            ))}
          </details>
        )}
        <h5 className="font-medium">
          Showing {v.returned} of {v.filtered} matches{v.capped ? " · display limit reached" : ""}
        </h5>
        {v.returned > 0 && <p>Opening an original reveals its contents and records the source as reviewed.</p>}
        {v.rows.map((row) => (
          <details key={row.start} className="border-b pb-1.5">
            <summary className="cursor-pointer">
              <strong>{row.event_id}</strong> · {row.times.occurred_at?.utc ?? "No event time"}{" "}
              {row.flags.map(label).join(" · ")}
            </summary>
            {Object.entries(row.times).map(([k, t]) => (
              <p key={k}>
                {label(k)} · {t.original} → {t.utc}
              </p>
            ))}
            <p>Supplied lag · {row.supplied_lag_ns === null ? "unknown" : row.supplied_lag_ns + " ns"}</p>
            <CitationLink
              reader={reader}
              digest={row.sha256}
              citation={{ ...source.origin, start: row.start, end: row.end }}
            />
          </details>
        ))}
        {v.excluded.length > 0 && (
          <details>
            <summary>Excluded records · {v.excluded.length}</summary>
            {v.excluded.map((r) => (
              <p key={r.start}>
                {r.event_id ?? "Unparsed"} · [{r.start}, {r.end}) · {label(r.reason)} {r.code && label(r.code)}
              </p>
            ))}
          </details>
        )}
        <p className="text-muted-foreground text-xs">
          Result SHA-256 · <code>{v.receipt.result_sha256}</code>
        </p>
      </section>
    </ScrollTarget>
  );
}

const example = JSON.stringify(
  {
    title: "Local process record",
    id: "69dcd6c6-59bb-4a85-9949-2426aa181c33",
    logsource: { product: "windows", category: "process_creation" },
    detection: { selection: { EventID: 1, ProcessId: 41 }, condition: "selection" },
  },
  null,
  2,
);
export function NumericRule({
  run,
  result,
  clear,
}: {
  run: (text: string) => void;
  result?: Numeric;
  clear: () => void;
}) {
  const [source, set] = useState(example);
  const [confirmed, confirm] = useState(false);
  return (
    <section
      aria-label="Numeric rule preview"
      className="min-w-0 space-y-3 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
    >
      <h4 className="font-semibold">Sysmon · numeric rule preview</h4>
      <p>
        One supplied Event 1, version 5. The JSON selection supports equality on EventID, ProcessId and ParentProcessId.
        All selected values must match.
      </p>
      <Textarea
        aria-label="Numeric JSON rule"
        value={source}
        className="min-h-52 font-mono text-xs"
        onChange={(e) => {
          set(e.target.value);
          confirm(false);
          clear();
        }}
        maxLength={65536}
      />
      <label className="flex items-center gap-2">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(e) => {
            confirm(e.target.checked);
            clear();
          }}
        />
        I own or have permission to use this rule.
      </label>
      <Button type="button" variant="outline" disabled={!source.trim() || !confirmed} onClick={() => run(source)}>
        Check numeric selection
      </Button>
      {result && (
        <div role="status" className="space-y-1 border-l-2 pl-3">
          <strong>
            {label(result.status)} · {label(result.derivation)}
          </strong>
          <p>Missing fields · {result.missing.join(", ") || "None identified"}</p>
          <p>Local only. Native equivalence, alert occurrence and deployment remain unconfirmed.</p>
          <code className="text-xs">{result.compiled_sha256}</code>
        </div>
      )}
    </section>
  );
}
