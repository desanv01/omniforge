import { ready, reviewedAtRead, sourceOf, sourceValid, tuningOf, withTuning } from "./revisions-state.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("fresh reads reflect new exposure independently of a dataset's creation-time history", () => {
  const { saved } = sample();
  const original = {
    ...saved.dataset,
    prior_exposure: false,
    evaluation_reviewed: false,
    spec: { ...saved.dataset.spec, corrections: [] },
  };
  assert.equal(reviewedAtRead(original), false);
  assert.equal(reviewedAtRead({ ...original, evaluation_reviewed: true }), true);
  assert.equal(reviewedAtRead({ ...original, prior_exposure: true }), true);
  assert.equal(reviewedAtRead(saved.dataset), true);
  assert.equal(reviewedAtRead(saved.filter), true);
});

function sample() {
  const source = withTuning(
    {
      association_id: "eval",
      association_revision: 1,
      sha256: "held",
      options: { field_map: { operation: "event", service: "name" } },
      baseline: {
        name: "first",
        any: [{ all: [{ field: "operation", value: "start", op: "equals", case_sensitive: false }] }],
      },
      candidate: {
        name: "second",
        any: [{ all: [{ field: "operation", value: "resume", op: "equals", case_sensitive: false }] }],
      },
    },
    { association_id: "tuning", association_revision: 1, sha256: "separate" },
  );
  const query = { filters: [], sort_by: "source", limit: 2 };
  const fix = [{ event_id: "P1", label: "disputed", reason: "Evidence disagrees", sha256: "record" }];
  const profile = { id: "profile", revision: 1, digest: "map pin" };
  const receipt = { source_sha256: source.sha256, mapping_sha256: "map" };
  const saved = {};
  const rows = [];
  function add(id, spec, snapshot) {
    const pin = id === "profile" ? profile : { id, revision: 1, digest: id + " pin" };
    rows.push({ ...pin, kind: spec.kind, historical: false });
    saved[id] = structuredClone({
      ...pin,
      spec,
      snapshot: { kind: spec.kind, ...snapshot },
      historical: false,
      stale_profile: false,
    });
  }
  add("profile", sourceOf(source), { receipt });
  add("filter", { kind: "filter", profile, query }, { receipt });
  add("dataset", { kind: "dataset", profile, tuning: tuningOf(source), corrections: fix }, { mapping_sha256: "map" });
  for (const side of ["baseline", "candidate"]) {
    add(
      side,
      { kind: "rule", profile, rule: source[side], raw_source: null },
      { mapping_sha256: "map", evaluator: "offline", backend: "local" },
    );
  }
  return { source, saved, rows, query, fix, state: (raw) => ready(source, saved, rows, query, fix, raw) };
}

test("field order does not change a source mapping, but a changed selection invalidates every binding", () => {
  const { source, state } = sample();
  source.options.field_map = { service: "name", operation: "event" };
  assert.equal(state().compare, true);
  source.options.field_map.service = "another";
  assert.deepEqual(state(), {
    profile: false,
    dataset: false,
    baseline: false,
    candidate: false,
    filter: false,
    compare: false,
  });
  source.options.field_map.service = "name";
  source.association_revision++;
  assert.equal(state().compare, false);
});

test("filter edits disallow replay without narrowing comparisons, label and tuning edits disable comparison", () => {
  const { query, fix, source, state } = sample();
  query.limit = 1;
  assert.equal(state().filter, false);
  assert.equal(state().compare, true);
  fix[0].label = "unknown";
  assert.equal(state().compare, false);
  fix[0].label = "disputed";
  source.tuning_sha256 = "new";
  assert.equal(state().compare, false);
  assert.equal(tuningOf(withTuning(source, null)), null);
});

test("historical, retired, foreign and incompatible versions cannot be compared", () => {
  for (const invalidate of [
    ({ rows }) => {
      rows[0].historical = true;
    },
    ({ rows }) => {
      rows.find((r) => r.id === "dataset").revision++;
    },
    ({ saved }) => {
      saved.candidate.spec.profile.digest = "other";
    },
    ({ saved }) => {
      saved.baseline.stale_profile = true;
    },
    ({ saved }) => {
      saved.candidate.snapshot.backend = "changed";
    },
    ({ saved }) => {
      saved.baseline.snapshot.mapping_sha256 = "changed";
    },
    ({ saved }) => {
      saved.dataset.snapshot.mapping_sha256 = "changed";
    },
    ({ saved }) => {
      saved.profile.snapshot.receipt.source_sha256 = "foreign";
    },
  ]) {
    const f = sample();
    assert.equal(f.state().compare, true);
    invalidate(f);
    assert.equal(f.state().compare, false);
  }
});

test("even an equivalent rule with different supplied bytes must be saved before comparison", () => {
  const { saved, source, state } = sample();
  const baseline = JSON.stringify(source.baseline, null, 2);
  assert.equal(state({ baseline }).compare, false);
  saved.baseline.spec.raw_source = baseline;
  assert.equal(state({ baseline }).compare, true);
  source.baseline.any[0].all[0].case_sensitive = true;
  assert.equal(state({ baseline }).compare, false);
});

test("incomplete windows, ambiguous fields and absent Sysmon ingest time block source actions", () => {
  const { source } = sample();
  assert.equal(sourceValid(source), true);
  source.options.start = "2026-01-01T00:00:00Z";
  assert.equal(sourceValid(source), false);
  source.options.end = "2026-01-02T00:00:00Z";
  assert.equal(sourceValid(source), true);
  source.options.field_map.service = "event";
  assert.equal(sourceValid(source), false);
  source.options = { format: "sysmon" };
  assert.equal(sourceValid(source), false);
  source.options.ingested_at = "2026-01-01T00:00:00Z";
  assert.equal(sourceValid(source), true);
});
