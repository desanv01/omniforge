import type { Scenario } from "./scenario-api";

type Event = Scenario["timeline"][number];
type Review = Scenario["reviews"][number];

export const timeFilters = ["all", "missing_time", "conflicting_times", "recorded_without_conflict"] as const;
export type TimelineFilters = {
  role: "all" | Event["role"];
  scope: "all" | "current" | "historical";
  source: string;
  time: (typeof timeFilters)[number];
};
export const allCitations: TimelineFilters = { role: "all", scope: "all", source: "", time: "all" };

export type Annotation = {
  event: Event;
  review: Review;
  visible: boolean;
};
export type RangeHistory = { annotations: Annotation[]; hidden: number };

// Keep the supplied UTC strings and server conflict flags. Converting to Date
// here would round distinct nanosecond timestamps to the same millisecond.
export function timelineView(s: Pick<Scenario, "timeline" | "reviews">, filters: TimelineFilters) {
  const reviews = new Map(s.reviews.map((r) => [r.revision, r]));
  const inScope = (r: Review) => filters.scope === "all" || r.historical === (filters.scope === "historical");
  const gaps = s.reviews.filter((r) => inScope(r) && r.gaps.length > 0);
  const groups = new Map<string, RangeHistory>();
  const rows: { annotation: Annotation; history: RangeHistory }[] = [];
  let missing = 0;
  let conflicting = 0;

  // Group across the whole admitted investigation before filtering. A missing
  // annotation may itself cite a range with conflicting recorded times.
  for (const event of s.timeline) {
    const review = reviews.get(event.review_revision);
    const ref = review?.evidence[event.evidence_index];
    if (!review || !ref) continue;
    const key = JSON.stringify([ref.association_id, ref.association_revision, ref.sha256, ref.start, ref.end]);
    let history = groups.get(key);
    if (!history) {
      history = { annotations: [], hidden: 0 };
      groups.set(key, history);
    }
    const included =
      inScope(review) &&
      (filters.role === "all" || filters.role === event.role) &&
      (!filters.source || event.association_id === filters.source);
    const unknown = event.occurred_at_utc === null;
    if (included && unknown) missing++;
    if (included && event.time_conflict) conflicting++;
    const visible =
      included &&
      (filters.time === "all" ||
        (filters.time === "missing_time" && unknown) ||
        (filters.time === "conflicting_times" && event.time_conflict) ||
        (filters.time === "recorded_without_conflict" && !unknown && !event.time_conflict));
    const annotation = { event, review, visible };
    history.annotations.push(annotation);
    if (visible) rows.push({ annotation, history });
    else history.hidden++;
  }
  return { rows, gaps, missing, conflicting };
}
