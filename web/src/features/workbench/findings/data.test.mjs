import { comparison, findings, inspect, snapshot, validText, validValue } from "./data.ts";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";

const caseId = randomUUID();
const hash = "a".repeat(64);
const origin = { id: randomUUID(), revision: 2, bytes: 130, name: "sample.json", sha256: hash };
const pin = {
  association_id: origin.id,
  association_revision: origin.revision,
  bytes: origin.bytes,
  case_id: caseId,
  source_id: randomUUID(),
  sha256: hash,
};
const evidence = {
  origin: pin,
  sha256: hash,
  confidence: "supplied_only",
  version: "workbench-passive-v1",
  unknowns: ["source_coverage", "authenticity"],
};
const observation = { label: "sample", ordinal: 1, id: hash, fields: { status: 200 }, unknowns: [] };
const report = { ...evidence, kind: "exchange", observations: [observation], summary: "1 supplied record" };
const row = (kind, generation, data) => ({
  id: randomUUID(),
  kind,
  case_revision: 2,
  created_at: new Date().toISOString(),
  generation,
  data,
  references: [],
});

test("inspection binds selected source, case, reader and row order", () => {
  assert.equal(inspect(report, caseId, origin, "exchange").observations[0].id, hash);
  assert.throws(() => inspect(report, caseId, { ...origin, id: randomUUID() }, "exchange"));
  assert.throws(() => inspect(report, randomUUID(), origin, "exchange"));
  assert.throws(() => inspect(report, caseId, origin, "inventory"));
  assert.throws(() => inspect({ ...report, observations: [observation, observation] }, caseId, origin, "exchange"));
});

test("a contrary review retains both severities, rejects stale chains and wrong save receipts", () => {
  const common = { title: "Status", finding_key: hash, reason: "Observed" };
  const initial = row("finding", 1, {
    ...common,
    revision: 1,
    severity: "high",
    association_id: origin.id,
    kind: "exchange",
    observation_id: hash,
    evidence: { ...evidence, observation },
  });
  const next = row("finding_review", 2, {
    ...common,
    revision: 2,
    decision: "contradicts",
    finding_id: initial.id,
    previous_id: initial.id,
    previous_severity: "high",
    severity: "low",
  });
  next.references = [initial.id];
  const state = { records: [initial, next], generation: 2, origins: [origin] };
  const data = findings(snapshot(state, 2, { id: next.id, kind: next.kind, after: 1 }), caseId);
  assert.deepEqual(
    data.histories[0].steps.map((step) => step.data.severity),
    ["high", "low"],
  );
  assert.throws(() => snapshot(state, 2, { id: next.id, kind: "finding", after: 1 }));
  assert.throws(() => snapshot(state, 1));
  next.data.previous_id = randomUUID();
  assert.throws(() => findings(state, caseId));
});

test("scenario preview is bound to its exact inputs and missing rows never score as negatives", () => {
  const score = {
    tp: 0,
    fp: 0,
    tn: 0,
    fn: 0,
    unknown: 1,
    comparison_sha256: hash,
    coverage: {
      total: 1,
      evaluated: 0,
      known_labels: 0,
      unknown_labels: 1,
      incomplete: 1,
      unsupported: 0,
      missing_observations: 0,
    },
  };
  const scenario = {
    case_id: caseId,
    kind: "json_logs",
    association_id: origin.id,
    source: pin,
    field: "outcome",
    baseline: "failure",
    candidate: "success",
    mode: "replay",
    previous_id: null,
    filter_field: null,
    filter_value: null,
    scenario_key: hash,
    revision: 1,
    reader: evidence.version,
    mapping: "workbench-supplied-fields-v1",
    rule: "exact-field-v1",
    filter_sha256: hash,
    window: {
      first_utc: null,
      last_utc: null,
      zones: [],
      missing_timestamp: 1,
      missing_arrival: 1,
      unknown_truth: 1,
      coverage: "unknown",
    },
    available_fields: { event_type: 0, entity: 0, outcome: 0 },
    observations: [
      {
        id: hash,
        fields: { event_id: "missing" },
        included: true,
        missing: ["ground_truth"],
        baseline: null,
        candidate: null,
      },
    ],
    dataset_sha256: hash,
    results: { baseline: score, candidate: score },
    filtered_out: 0,
    unknown_filter: 0,
    provenance: {
      method: "replay",
      source: "supplied_only",
      native_output: "not_run",
      actual_alerts: "unknown",
      human_action: "none",
    },
  };
  assert.equal(comparison(scenario, caseId, [origin], [], { mode: "replay" }).results.baseline.unknown, 1);
  assert.throws(() => comparison(scenario, caseId, [origin], [], { mode: "shadow" }));
  assert.throws(() => comparison(scenario, caseId, [origin], [row("scenario", 1, scenario)]));
  score.tn = 1;
  assert.throws(() => comparison(scenario, caseId, [origin], []));
});

test("plain reasons and exact checks reject unsafe or unknown labels", () => {
  assert.ok(validText("One supplied status."));
  for (const input of ["", "a\nb", "a<b", "a;b", "a&b"]) assert.equal(validText(input), false);
  assert.ok(validValue("entity", "example-1"));
  assert.equal(validValue("outcome", "failed"), false);
  assert.equal(validValue("entity", "unknown"), false);
});
