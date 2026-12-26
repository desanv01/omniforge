import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import type { Rule } from "./api";
import { Field } from "./research";
import type { Entry, Recommendation } from "./revisions-api";
import type { Slot } from "./revisions-state";

export type Persist = (slot: Slot, title: string, reason: string, asNew: boolean) => void;
export function Save({
  slot,
  title,
  previous,
  clean,
  disabled,
  save,
}: {
  slot: Slot;
  title: string;
  previous?: Entry;
  clean: boolean;
  disabled: boolean;
  save: Persist;
}) {
  const [name, rename] = useState(previous?.title ?? title);
  const [why, set] = useState("");
  const ok = !disabled && !!name.trim() && !!why.trim();
  return (
    <section className="min-w-0 space-y-3 rounded-lg border p-3" aria-label={"Save " + slot}>
      <h5 className="font-medium capitalize">
        {slot} · {previous ? (clean ? "Saved v" : "Draft from v") + previous.revision : "Unsaved draft"}
      </h5>
      <Field name="Version title">
        <Input value={name} aria-label={slot + " title"} maxLength={160} onChange={(e) => rename(e.target.value)} />
      </Field>
      <Field name="Why save this version?">
        <Textarea value={why} aria-label={slot + " reason"} maxLength={2000} onChange={(e) => set(e.target.value)} />
      </Field>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          disabled={!ok || (!!previous && (clean || previous.revision >= 256))}
          onClick={() => save(slot, name.trim(), why.trim(), false)}
        >
          {previous ? "Save " + slot + " v" + (previous.revision + 1) : "Save " + slot}
        </Button>
        {previous && (
          <Button
            type="button"
            variant="outline"
            disabled={!ok}
            onClick={() => save(slot, name.trim(), why.trim(), true)}
          >
            Save separate {slot}
          </Button>
        )}
      </div>
      {previous && clean && (
        <p className="text-muted-foreground text-xs">
          This definition already matches the saved version. Edit it to create a revision.
        </p>
      )}
    </section>
  );
}

export function Suggestions({
  available,
  run,
  proposal,
  apply,
  clear,
}: {
  available: boolean;
  run: (fields: string[]) => void;
  proposal?: Recommendation;
  apply: (r: Rule) => void;
  clear: () => void;
}) {
  const [text, change] = useState("");
  const fields = text
    .split("\n")
    .map((v) => v.trim())
    .filter(Boolean);
  const valid =
    fields.length > 0 &&
    fields.length <= 8 &&
    new Set(fields).size === fields.length &&
    fields.every((k) => k.length <= 128);
  return (
    <section aria-label="Tuning suggestions" className="min-w-0 space-y-3 rounded-xl border p-4">
      <h4 className="font-semibold text-base">Suggest from tuning events</h4>
      <p>
        Save a baseline and a dataset with a separate tuning file before viewing evaluation rows. Select up to eight
        non-sensitive mapped fields, one per line. Avoid IDs, timestamps and secrets.
      </p>
      {!available ? (
        <p className="text-muted-foreground">
          Needs a current baseline, separate labelled tuning data with a benign control, and an evaluation set with no
          recorded exposure or pending label changes.
        </p>
      ) : (
        <>
          <Field name="Fields for suggestions">
            <Textarea
              aria-label="Fields for suggestions"
              maxLength={1031}
              placeholder="action"
              value={text}
              onChange={(e) => {
                change(e.target.value);
                clear();
              }}
            />
          </Field>
          <Button type="button" variant="outline" disabled={!valid} onClick={() => run(fields)}>
            Suggest conditions
          </Button>
          {proposal && (
            <div className="space-y-2 border-t pt-3" role="status">
              <p>
                {proposal.tuning_total} tuning events · {proposal.benign_controls} benign controls ·{" "}
                {proposal.missed_or_unknown} positive events missed or unknown · {proposal.unresolved} remaining
              </p>
              <p>
                Exact values can overfit this tuning file. Check a different sample, edit the clauses manually, or keep
                the existing candidate.
              </p>
              {proposal.added_conditions.map((clause, i) => (
                <p key={clause.field + "-" + i}>
                  Add OR ·{" "}
                  <code>
                    {clause.field} equals {JSON.stringify(clause.value)}
                  </code>{" "}
                  · case sensitive · {proposal.supports[i]} supporting
                </p>
              ))}
              {proposal.candidate ? (
                <Button
                  type="button"
                  onClick={() => {
                    if (proposal.candidate) apply(proposal.candidate);
                  }}
                >
                  Replace candidate draft
                </Button>
              ) : (
                <p>No added conditions met the tuning criteria.</p>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function RawRule({
  side,
  rule,
  change,
}: {
  side: "baseline" | "candidate";
  rule: Rule;
  change: (r: Rule, raw: string) => void;
}) {
  const [text, set] = useState("");
  const [error, fail] = useState(false);
  function load() {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      fail(true);
      return;
    }
    // Validate the closed local subset. The service independently admits the
    // exact supplied string, including its duplicate-key and byte checks.
    if (!asRule(parsed)) {
      fail(true);
      return;
    }
    change(parsed, text);
    fail(false);
  }
  return (
    <details className="space-y-2">
      <summary className="cursor-pointer font-medium">Supply {side} as local rule JSON</summary>
      <p>
        Paste your own JSON. Applying it replaces the draft. Editing a condition or name then saves the new definition
        as canonical JSON.
      </p>
      <Textarea
        className="min-h-40 font-mono text-xs"
        aria-label={side + " source JSON"}
        maxLength={65536}
        value={text}
        onChange={(e) => {
          set(e.target.value);
          fail(false);
        }}
      />
      <div className="flex flex-wrap gap-2">
        <Button
          variant="outline"
          type="button"
          onClick={() => {
            set(JSON.stringify(rule, null, 2));
            fail(false);
          }}
        >
          Show draft JSON
        </Button>
        <Button type="button" disabled={!text.trim()} onClick={load}>
          Apply {side} JSON
        </Button>
      </div>
      {error && <p role="alert">Check the JSON against the draft example. Only the local rule fields are supported.</p>}
    </details>
  );
}
function asRule(input: unknown): input is Rule {
  function has(v: unknown, names: string[]): v is Record<string, unknown> {
    return (
      !!v &&
      typeof v === "object" &&
      !Array.isArray(v) &&
      Object.keys(v).length === names.length &&
      names.every((k) => Object.hasOwn(v, k))
    );
  }
  return (
    has(input, ["name", "any"]) &&
    typeof input.name === "string" &&
    input.name.length > 0 &&
    input.name.length <= 120 &&
    Array.isArray(input.any) &&
    input.any.length >= 1 &&
    input.any.length <= 24 &&
    input.any.every(
      (b) =>
        has(b, ["all"]) &&
        Array.isArray(b.all) &&
        b.all.length >= 1 &&
        b.all.length <= 12 &&
        b.all.every(
          (c: unknown) =>
            has(c, ["field", "op", "case_sensitive", "value"]) &&
            typeof c.field === "string" &&
            typeof c.value === "string" &&
            typeof c.case_sensitive === "boolean" &&
            (c.op === "equals" || c.op === "contains"),
        ),
    )
  );
}
