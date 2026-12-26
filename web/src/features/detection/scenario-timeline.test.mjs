import { allCitations, timelineView } from "./scenario-timeline-model.ts";
import assert from "node:assert/strict";
import test from "node:test";

const original = { association_id: "a", association_revision: 2, sha256: "a".repeat(64), start: 4, end: 13 };
const first = "2026-12-26T01:00:00.000000001Z";
const second = "2026-12-26T01:00:00.000000002Z";

function fixture() {
  const reviews = [
    {
      revision: 2,
      historical: true,
      conclusion: "failed",
      gaps: ["No original", "Missing interval"],
      evidence: [],
    },
  ];
  const timeline = [];
  function add(revision, utc, role, historical, conflict, changes = {}) {
    const evidence = { ...original, ...changes, role };
    reviews.push({
      revision,
      historical,
      gaps: revision === 6 ? ["Missing clock"] : [],
      evidence: [evidence],
    });
    timeline.push({
      review_revision: revision,
      evidence_index: 0,
      occurred_at_utc: utc,
      association_id: evidence.association_id,
      time_conflict: conflict,
      role,
      historical,
    });
  }
  add(3, first, "supporting", true, true);
  add(4, second, "contradictory", false, true);
  add(5, second, "supporting", false, false, { association_id: "b" });
  add(6, null, "supporting", false, true);
  add(7, null, "supporting", false, false, { start: 5 });
  add(8, null, "supporting", false, false, { end: 12 });
  add(9, null, "supporting", false, false, { association_revision: 3 });
  add(10, null, "supporting", false, false, { sha256: "b".repeat(64) });
  return { timeline, reviews };
}

const revisions = (v) => v.rows.map((r) => r.annotation.event.review_revision);

test("missing annotations and ranges with conflicting times overlap without rounding or sorting", () => {
  const s = fixture();
  const snapshot = structuredClone(s);
  const missing = timelineView(s, { ...allCitations, time: "missing_time" });
  assert.deepEqual(revisions(missing), [6, 7, 8, 9, 10]);
  assert.equal(missing.missing, 5);
  assert.equal(missing.conflicting, 3);
  const conflicts = timelineView(s, { ...allCitations, time: "conflicting_times" });
  assert.deepEqual(revisions(conflicts), [3, 4, 6]);
  assert.deepEqual(
    conflicts.rows[0].history.annotations.map((a) => a.event.occurred_at_utc),
    [first, second, null],
  );
  assert.deepEqual(revisions(timelineView(s, { ...allCitations, time: "recorded_without_conflict" })), [5]);
  assert.deepEqual(revisions(timelineView(s, allCitations)), [3, 4, 5, 6, 7, 8, 9, 10]);
  assert.deepEqual(s, snapshot);
});

test("context spans historical and hidden roles only for the exact same original, revision and byte range", () => {
  const s = fixture();
  const view = timelineView(s, { source: "a", role: "contradictory", scope: "current", time: "conflicting_times" });
  assert.deepEqual(revisions(view), [4]);
  assert.equal(view.missing, 0);
  assert.equal(view.conflicting, 1);
  const { history, annotation } = view.rows[0];
  assert.equal(history.hidden, 2);
  assert.equal(history.annotations[1], annotation);
  assert.deepEqual(
    history.annotations.map((r) => [r.review.revision, r.visible]),
    [
      [3, false],
      [4, true],
      [6, false],
    ],
  );
  assert.equal(timelineView(s, allCitations).rows[0].history.hidden, 0);
  assert.equal(history.hidden, 2);
  const narrowed = timelineView(s, { ...allCitations, source: "b" });
  assert.deepEqual(revisions(narrowed), [5]);
  assert.equal(narrowed.conflicting, 0);
});

test("reviews without citations retain gaps independently of event filters, scoped by review history", () => {
  const s = fixture();
  const hidden = timelineView(s, { scope: "historical", role: "contradictory", time: "missing_time", source: "b" });
  assert.deepEqual(hidden.rows, []);
  assert.deepEqual(
    hidden.gaps.map((r) => r.revision),
    [2],
  );
  assert.deepEqual(
    timelineView(s, { ...allCitations, scope: "current" }).gaps.map((r) => r.revision),
    [6],
  );
  assert.deepEqual(timelineView({ reviews: [s.reviews[0]], timeline: [] }, allCitations).gaps, [s.reviews[0]]);
});
