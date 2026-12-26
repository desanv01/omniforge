import { Copy, Plus, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { Artifact } from "@/features/cases/client";
import { size } from "@/features/cases/common";

import type { Condition, Options, Rule, Selection } from "./api";
import { ruleChanges } from "./rule-changes";

export const selectClass =
  "h-9 min-w-0 max-w-full rounded-md border border-input bg-background px-2 text-sm shadow-xs focus-visible:outline-2 focus-visible:outline-ring";

export function sample() {
  const events = ["P1", "P2", "P3", "P4", "N1", "N2", "N3", "N4"].map((event_id) => ({
    event_id,
    label: event_id.startsWith("P") ? "attack" : "benign",
    fields: {
      service: "svc-" + event_id,
      action: ["P1", "P2", "P3", "N1", "N2"].includes(event_id) ? "start" : "stop",
      approved: !["P1", "P2", "N1"].includes(event_id),
    },
  }));
  return new File([events.map((event) => JSON.stringify(event)).join("\n") + "\n"], "service-events.jsonl", {
    type: "application/x-ndjson",
  });
}

export function draft(origin?: Artifact): Selection {
  const condition: Condition = { field: "action", op: "equals", value: "start", case_sensitive: false };
  return {
    title: "Service start review",
    association_id: origin?.id ?? "",
    association_revision: origin?.revision ?? 0,
    sha256: origin?.sha256 ?? "",
    tuning_association_id: null,
    tuning_association_revision: null,
    tuning_sha256: null,
    baseline: { name: "Service start", any: [{ all: [condition] }] },
    candidate: {
      name: "Unapproved service start",
      any: [{ all: [condition, { field: "approved", op: "equals", value: "false", case_sensitive: false }] }],
    },
    options: { format: "jsonl" },
  };
}

function RuleEditor({
  side,
  rule,
  onChange,
  copy,
}: {
  side: string;
  rule: Rule;
  onChange: (r: Rule) => void;
  copy?: () => void;
}) {
  const empty: Condition = { field: "", op: "equals", value: "", case_sensitive: false };
  function change(branchIndex: number, all: Condition[]) {
    onChange({
      ...rule,
      any: all.length
        ? rule.any.map((b, i) => (i === branchIndex ? { all } : b))
        : rule.any.filter((_, i) => i !== branchIndex),
    });
  }
  return (
    <fieldset className="min-w-0 space-y-3 rounded-xl border bg-card px-4 pb-4">
      <legend className="px-1 text-base font-semibold">{side}</legend>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label={side + " rule name"}
          className="min-w-0 flex-1 basis-40 font-medium"
          required
          maxLength={120}
          value={rule.name}
          onChange={(e) => onChange({ ...rule, name: e.target.value })}
        />
        {copy && (
          <Button type="button" variant="outline" size="sm" onClick={copy}>
            <Copy />
            Copy baseline
          </Button>
        )}
      </div>
      {rule.any.map((branch, b) => (
        <div className="space-y-2" key={"branch" + b}>
          <div className="flex flex-wrap items-center justify-between gap-1">
            <p className="font-medium text-muted-foreground text-xs">{b > 0 ? "OR · " : ""}Match all conditions</p>
            {rule.any.length > 1 && (
              <Button type="button" variant="ghost" size="sm" onClick={() => change(b, [])}>
                Remove group {b + 1}
              </Button>
            )}
          </div>
          {branch.all.map((clause, k) => {
            const prefix = side + " group " + (b + 1) + " condition " + (k + 1);
            function edit(delta: Partial<Condition>) {
              change(
                b,
                branch.all.map((c, i) => (k === i ? { ...c, ...delta } : c)),
              );
            }
            return (
              <div key={"condition" + k} className="space-y-2 rounded-lg bg-muted/60 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Input
                    required
                    aria-label={prefix + " field"}
                    className="h-9 min-w-0 flex-1 basis-24 bg-background font-mono"
                    placeholder="Field"
                    maxLength={128}
                    value={clause.field}
                    onChange={(e) => edit({ field: e.target.value })}
                  />
                  <select
                    className={selectClass}
                    aria-label={prefix + " operator"}
                    value={clause.op}
                    onChange={(e) => edit({ op: e.target.value === "contains" ? "contains" : "equals" })}
                  >
                    <option value="equals">equals</option>
                    <option value="contains">contains</option>
                  </select>
                  <Input
                    required
                    aria-label={prefix + " value"}
                    className="h-9 min-w-0 flex-1 basis-24 bg-background font-mono"
                    placeholder="Value"
                    maxLength={1024}
                    value={clause.value}
                    onChange={(e) => edit({ value: e.target.value })}
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="flex items-center gap-1.5 text-xs">
                    <input
                      type="checkbox"
                      checked={clause.case_sensitive}
                      onChange={(e) => edit({ case_sensitive: e.target.checked })}
                    />
                    Match case
                  </label>
                  {branch.all.length > 1 && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      aria-label={"Remove " + prefix}
                      onClick={() =>
                        change(
                          b,
                          branch.all.filter((_, i) => i !== k),
                        )
                      }
                    >
                      <X />
                      Remove
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={branch.all.length >= 12}
            onClick={() => change(b, [...branch.all, empty])}
          >
            <Plus />
            AND condition
          </Button>
        </div>
      ))}
      <Button
        type="button"
        variant="outline"
        disabled={rule.any.length >= 24}
        onClick={() => onChange({ ...rule, any: [...rule.any, { all: [empty] }] })}
      >
        <Plus />
        OR group
      </Button>
    </fieldset>
  );
}

function clauseText(clause: Condition) {
  const field = clause.field || "(empty field)";
  const sensitivity = clause.case_sensitive ? "match case" : "ignore case";
  return `${field} ${clause.op} ${JSON.stringify(clause.value)} · ${sensitivity}`;
}

export function RuleChanges({ baseline, candidate }: Pick<Selection, "baseline" | "candidate">) {
  const changes = ruleChanges(baseline, candidate);
  return (
    <details className="min-w-0 border-y py-3 text-sm [overflow-wrap:anywhere]">
      <summary className="cursor-pointer font-medium">
        Rule changes ·{" "}
        {changes.length ? `${changes.length} condition ${changes.length === 1 ? "edit" : "edits"}` : "Same conditions"}
      </summary>
      <p className="mt-2 text-muted-foreground">
        Groups are alternatives. All conditions within a group must hold. This view compares groups in order and ignores
        rule names.
      </p>
      <ul className="mt-2 divide-y">
        {changes.map(({ group, before, after }, index) => (
          <li
            className="grid min-w-0 items-start gap-1 py-2 @xl:grid-cols-[9rem_minmax(0,1fr)]"
            key={`${group}-${index}`}
          >
            <span className="font-medium">
              Group {group} · {before ? (after ? "Changed" : "Removed") : "Added"}
            </span>
            <div className="min-w-0 space-y-1">
              {before && (
                <p>
                  Baseline · <code>{clauseText(before)}</code>
                </p>
              )}
              {after && (
                <p>
                  Candidate · <code>{clauseText(after)}</code>
                </p>
              )}
            </div>
          </li>
        ))}
      </ul>
    </details>
  );
}

export function Rules({ value, onChange }: { value: Selection; onChange: (v: Selection) => void }) {
  return (
    <div className="grid min-w-0 gap-4 @3xl:grid-cols-2">
      <RuleEditor side="Baseline" rule={value.baseline} onChange={(baseline) => onChange({ ...value, baseline })} />
      <RuleEditor
        side="Candidate"
        rule={value.candidate}
        copy={() => onChange({ ...value, candidate: { ...value.baseline, name: value.candidate.name } })}
        onChange={(candidate) => onChange({ ...value, candidate })}
      />
      <div className="col-span-full min-w-0">
        <RuleChanges baseline={value.baseline} candidate={value.candidate} />
      </div>
    </div>
  );
}

export function Source({
  origins,
  value,
  onChange,
}: {
  origins: Artifact[];
  value: Selection;
  onChange: (v: Selection) => void;
}) {
  const files = origins.filter((o) => o.publication_status === "committed");
  const selected = files.find((f) => f.id === value.association_id);
  const options = value.options;
  const update = (change: Partial<Options>) => onChange({ ...value, options: { ...options, ...change } });
  const mapping = Object.entries(options.field_map ?? {});
  const fileOptions = files.map((f) => (
    <option key={f.id} value={f.id}>
      {f.original_name} · {size(f.bytes)} · {f.id.slice(0, 8)}
    </option>
  ));
  return (
    <div className="grid min-w-0 gap-3">
      <div className="grid min-w-0 gap-3 @xl:grid-cols-[minmax(0,1fr)_auto]">
        <label className="grid min-w-0 gap-1.5">
          Evaluation file
          <select
            required
            className={selectClass}
            value={selected?.id ?? ""}
            onChange={(e) => {
              const file = files.find((f) => f.id === e.target.value);
              if (file)
                onChange({
                  ...value,
                  association_id: file.id,
                  association_revision: file.revision,
                  sha256: file.sha256,
                });
            }}
          >
            <option value="" disabled>
              Choose a committed attachment
            </option>
            {fileOptions}
          </select>
        </label>
        <label className="grid min-w-0 gap-1.5">
          Format
          <select
            className={selectClass}
            value={options.format ?? "jsonl"}
            onChange={(e) => {
              const format = e.target.value as Options["format"];
              update({ format, ingested_at: format === "sysmon" ? "" : undefined });
            }}
          >
            <option value="jsonl">JSON lines</option>
            <option value="json">JSON array</option>
            <option value="csv">CSV</option>
            <option value="sysmon">Sysmon XML · Event 1 v5</option>
          </select>
        </label>
      </div>
      {selected && (
        <p className="text-muted-foreground text-xs">
          Revision {selected.revision} · SHA-256 <span className="font-mono">{selected.sha256}</span>
        </p>
      )}
      {options.format === "sysmon" && (
        <label htmlFor="detection-ingested" className="grid gap-1.5">
          Ingest time with UTC offset
          <Input
            id="detection-ingested"
            required
            placeholder="2026-01-15T09:00:00Z"
            value={options.ingested_at ?? ""}
            onChange={(e) => update({ ingested_at: e.target.value })}
          />
        </label>
      )}
      <details>
        <summary className="cursor-pointer font-medium">Time window, field mapping and tuning file</summary>
        <div className="mt-3 grid gap-3">
          <p className="text-muted-foreground text-xs">
            Both ends are inclusive. Supply both timestamps with offsets or leave both blank to use the entire file.
          </p>
          <div className="grid gap-3 @xl:grid-cols-2">
            {(["start", "end"] as const).map((key) => (
              <label htmlFor={"detection-" + key} className="grid min-w-0 gap-1.5" key={key}>
                {key === "start" ? "From" : "Through"}
                <Input
                  id={"detection-" + key}
                  placeholder="2026-01-15T09:00:00Z"
                  maxLength={35}
                  value={options[key] ?? ""}
                  onChange={(e) => update({ [key]: e.target.value || undefined })}
                />
              </label>
            ))}
          </div>
          <p className="text-muted-foreground text-xs">
            Without a mapping, rule fields use their original names. If you add mappings, include every field you need.
            Only mapped fields will be available.
          </p>
          {mapping.map(([name, field], index) => {
            function edit(next: string[]) {
              const changed = mapping.map((pair, i) => (i === index ? next : pair));
              if (new Set(changed.map((p) => p[0])).size === changed.length)
                update({ field_map: Object.fromEntries(changed) });
            }
            return (
              <div key={"map" + index} className="flex flex-wrap items-center gap-2">
                <Input
                  required
                  className="min-w-0 flex-1 basis-28"
                  aria-label="Rule field"
                  placeholder="Rule field"
                  value={name}
                  maxLength={128}
                  onChange={(e) => edit([e.target.value, field])}
                />
                <Input
                  required
                  className="min-w-0 flex-1 basis-28"
                  aria-label="Source field"
                  placeholder="Source field"
                  value={field}
                  maxLength={128}
                  onChange={(e) => edit([name, e.target.value])}
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-label={"Remove mapping " + name}
                  onClick={() => update({ field_map: Object.fromEntries(mapping.filter((_, i) => i !== index)) })}
                >
                  <X />
                </Button>
              </div>
            );
          })}
          <Button
            className="justify-self-start"
            type="button"
            variant="outline"
            disabled={mapping.length >= 64 || mapping.some(([name]) => !name)}
            onClick={() => update({ field_map: { ...options.field_map, "": "" } })}
          >
            <Plus />
            Map field
          </Button>
          <label className="grid min-w-0 gap-1.5">
            Tuning file
            <select
              className={selectClass}
              value={value.tuning_association_id ?? ""}
              onChange={(e) => {
                const file = files.find((f) => f.id === e.target.value);
                onChange({
                  ...value,
                  tuning_association_id: file?.id ?? null,
                  tuning_association_revision: file?.revision ?? null,
                  tuning_sha256: file?.sha256 ?? null,
                });
              }}
            >
              <option value="">None</option>
              {fileOptions}
            </select>
          </label>
          <p className="text-muted-foreground text-xs">
            Keep development events separate. Evaluation and tuning files must use the same format and have no
            overlapping events.
          </p>
        </div>
      </details>
    </div>
  );
}
