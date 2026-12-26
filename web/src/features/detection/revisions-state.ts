import type { Condition, Selection } from "./api";
import type { Origin } from "./research-contracts";
import type { Entry, Filters, Fix, Source, Summary, Version } from "./revisions-api";

export type Slot = "profile" | "filter" | "dataset" | "baseline" | "candidate";
export type Saved = Partial<Record<Slot, Entry>>;
export type Tab = "source" | "dataset" | "rules" | "compare" | "history";
export const tabs = {
  source: "Source & filters",
  dataset: "Dataset",
  rules: "Rules",
  compare: "Compare saved",
  history: "Version history",
};

export function sourceOf(selection: Selection): Source {
  const { association_id, association_revision, sha256, options } = selection;
  return {
    kind: "profile",
    origin: { association_id, association_revision, sha256 },
    options: { ...options, format: options.format ?? "jsonl", field_map: options.field_map ?? {} },
  };
}
export function tuningOf(s: Selection): Origin | null {
  return s.tuning_association_id && s.tuning_association_revision && s.tuning_sha256
    ? {
        association_id: s.tuning_association_id,
        association_revision: s.tuning_association_revision,
        sha256: s.tuning_sha256,
      }
    : null;
}
export function withTuning(s: Selection, t: Origin | null): Selection {
  return {
    ...s,
    tuning_association_id: t?.association_id ?? null,
    tuning_association_revision: t?.association_revision ?? null,
    tuning_sha256: t?.sha256 ?? null,
  };
}
export function sameData(a: unknown, b: unknown): boolean {
  const sort = (_: string, v: unknown) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.entries(v).sort(([k], [l]) => (k < l ? -1 : k === l ? 0 : 1)))
      : v;
  return JSON.stringify(a, sort) === JSON.stringify(b, sort);
}
function equal(a: Version, b: Version) {
  return a.id === b.id && a.digest === b.digest && a.revision === b.revision;
}
export function live(entry: Entry | undefined, rows: Summary[]) {
  return (
    !!entry &&
    !entry.historical &&
    !entry.stale_profile &&
    rows.some((r) => !r.historical && r.kind === entry.spec.kind && equal(r, entry))
  );
}
export function reviewedAtRead(entry: Entry) {
  return (
    entry.evaluation_reviewed ||
    entry.prior_exposure ||
    entry.spec.kind === "filter" ||
    (entry.spec.kind === "dataset" && entry.spec.corrections.length > 0)
  );
}
export function ready(
  s: Selection,
  saved: Saved,
  rows: Summary[],
  query: Filters,
  changes: Fix[],
  raw: Partial<Record<"baseline" | "candidate", string>> = {},
) {
  const { profile: p, dataset: d, baseline: b, candidate: c, filter: f } = saved;
  const profile =
    live(p, rows) &&
    p?.snapshot.kind === "profile" &&
    p.snapshot.receipt.source_sha256 === s.sha256 &&
    sameData(p.spec, sourceOf(s));
  function bound(e: Entry | undefined) {
    if (
      !profile ||
      p?.snapshot.kind !== "profile" ||
      !e ||
      e.spec.kind === "profile" ||
      !equal(e.spec.profile, p) ||
      !live(e, rows)
    )
      return false;
    const snap = e.snapshot;
    const mapping = p.snapshot.receipt.mapping_sha256;
    return "receipt" in snap
      ? snap.kind === "filter" && snap.receipt.mapping_sha256 === mapping && snap.receipt.source_sha256 === s.sha256
      : snap.mapping_sha256 === mapping;
  }
  const baseline =
    bound(b) &&
    b?.spec.kind === "rule" &&
    sameData(s.baseline, b.spec.rule) &&
    (b.spec.raw_source ?? undefined) === raw.baseline;
  const candidate =
    bound(c) &&
    c?.spec.kind === "rule" &&
    sameData(s.candidate, c.spec.rule) &&
    (c.spec.raw_source ?? undefined) === raw.candidate;
  const dataset =
    bound(d) &&
    d?.spec.kind === "dataset" &&
    sameData(tuningOf(s), d.spec.tuning) &&
    sameData(changes, d.spec.corrections);
  const filter = bound(f) && f?.spec.kind === "filter" && sameData(query, f.spec.query);
  const aligned =
    b?.snapshot.kind === "rule" &&
    c?.snapshot.kind === "rule" &&
    b.snapshot.evaluator === c.snapshot.evaluator &&
    b.snapshot.backend === c.snapshot.backend;
  return {
    profile,
    baseline,
    candidate,
    dataset,
    filter,
    compare: dataset && baseline && candidate && aligned && !equal(b, c),
  };
}
export function valid(condition: Condition) {
  return !!condition.field.trim() && !!condition.value && new TextEncoder().encode(condition.value).byteLength <= 1024;
}
export function sourceValid(s: Selection) {
  const opt = s.options,
    map = Object.entries(opt.field_map ?? {});
  return (
    !!s.association_id &&
    !!opt.start === !!opt.end &&
    (opt.format !== "sysmon" || !!opt.ingested_at?.trim()) &&
    map.every(([a, b]) => !!a.trim() && !!b.trim()) &&
    new Set(map.map(([, b]) => b)).size === map.length
  );
}
