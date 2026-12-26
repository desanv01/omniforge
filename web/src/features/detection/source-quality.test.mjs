import { sourceQuality } from "./source-quality.ts";
import assert from "node:assert/strict";
import test from "node:test";

function preview() {
  return {
    total: 10,
    accepted: 4,
    filtered: 2,
    unknown: 1,
    no_match: 1,
    returned: 1,
    capped: true,
    observed_at: "2026-01-01T12:00:00Z",
    quality: {
      total: 10,
      accepted: 4,
      conflicting: 2,
      duplicates: 1,
      rejected: 1,
      missing_time: 1,
      out_of_window: 1,
      partial: 2,
      late: 2,
      clock_disagreement: 1,
      future_event: 1,
      future_ingest: 1,
      without_timestamp: 0,
    },
    excluded: ["conflicting", "duplicates", "missing_time", "out_of_window", "conflicting", "rejected"].map(
      (reason) => ({ reason }),
    ),
  };
}

test("every record has one primary disposition even when flags overlap and matches are capped", () => {
  const data = preview();
  const view = sourceQuality(data);
  assert.equal(
    view.primary.reduce((sum, row) => sum + row.count, 0),
    10,
  );
  assert.equal(view.primary.find((r) => r.key === "accepted").count, 4);
  assert.equal(view.flags.find((r) => r.key === "partial").count, 2);
  assert.equal(
    view.flags.reduce((sum, row) => sum + row.count, 0),
    7,
  );
  assert.equal(view.observed, data.observed_at);
  assert.deepEqual(data, preview());
});

test("saved profiles and filters have counts without row details or an observation", () => {
  const { quality, total, accepted } = preview();
  Object.assign(quality, { future_event: 0, future_ingest: 0, partial: 1 });
  for (const kind of ["profile", "filter"]) {
    const view = sourceQuality({ kind, quality, total, accepted });
    assert.equal(view.observed, null);
    assert.equal(view.primary.find((r) => r.key === "missing_time").count, 1);
    assert.equal(view.flags.find((r) => r.key === "without_timestamp").count, 0);
  }
});

test("inconsistent primary counts, reason substitutions and comparison vocabulary are rejected", () => {
  for (const change of [
    (v) => v.total++,
    (v) => v.quality.accepted++,
    (v) => v.quality.duplicates++,
    (v) => v.excluded.pop(),
    (v) => {
      v.excluded[1].reason = "duplicate";
    },
    (v) => {
      v.excluded[1].reason = "conflicting";
    },
    (v) => {
      v.quality.disputed = 0;
    },
    (v) => {
      delete v.quality.late;
    },
    (v) => {
      v.quality.late = -1;
    },
    (v) => {
      v.quality.late = 0.5;
    },
    (v) => {
      v.quality.late = 5;
    },
    (v) => {
      v.quality.partial = 0;
    },
    (v) => {
      v.unknown = 3;
    },
    (v) => {
      v.observed_at = null;
    },
  ]) {
    const data = preview();
    change(data);
    assert.equal(sourceQuality(data), undefined);
  }
});
