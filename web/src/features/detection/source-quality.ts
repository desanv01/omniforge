import type { Analysis, Entry } from "./revisions-api";

// A saved analysis keeps the full counts but no row locators or observation.
// Comparison scores use a different vocabulary and denominator.
export type SourceReport = Analysis | Extract<Entry["snapshot"], { kind: "profile" | "filter" }>;

const exclusions = {
  rejected: "Rejected input",
  conflicting: "Conflicting identity",
  duplicates: "Duplicate copy",
  missing_time: "Missing time for window",
  out_of_window: "Outside window",
};
const primary = { accepted: "Accepted", ...exclusions };
const flags = {
  partial: "Partial",
  without_timestamp: "No event time",
  clock_disagreement: "Ingest before event",
  late: "Ingest after window",
  future_event: "Event after observation",
  future_ingest: "Ingest after observation",
};

/** Reconcile the complete source counts independently of display limits and filter matches. */
export function sourceQuality(result: SourceReport) {
  const q = result.quality;
  const keys = ["total", ...Object.keys(primary), ...Object.keys(flags)];
  if (
    Object.keys(q).length !== keys.length ||
    !keys.every((k) => Object.hasOwn(q, k) && Number.isInteger(q[k]) && q[k] >= 0 && q[k] <= 1000) ||
    q.total !== result.total ||
    q.accepted !== result.accepted ||
    Object.keys(primary).reduce((sum, k) => sum + q[k], 0) !== q.total ||
    Object.keys(flags).some((k) => q[k] > q.accepted) ||
    Math.max(q.clock_disagreement, q.future_event, q.future_ingest) > q.partial
  )
    return undefined;

  const observed = "observed_at" in result ? result.observed_at : null;
  if (!observed && (q.future_event || q.future_ingest)) return undefined;
  if ("excluded" in result) {
    // Only a full preview can substantiate the reason distribution and unknown count.
    const remaining = { ...q };
    if (result.excluded.length !== q.total - q.accepted || result.unknown > q.partial) return undefined;
    for (const row of result.excluded) {
      if (!Object.hasOwn(exclusions, row.reason) || --remaining[row.reason] < 0) return undefined;
    }
  }

  const counts = (labels: Record<string, string>) =>
    Object.entries(labels).map(([key, label]) => ({ key, label, count: q[key] }));
  return { total: q.total, accepted: q.accepted, primary: counts(primary), flags: counts(flags), observed };
}
