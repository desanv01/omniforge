import { current, preview, validChoices, verifyRanking, versions } from "./data.ts";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";

const base = { version: "exact-v1", previous_id: null };
const caseId = randomUUID();
const eligible = { decision: "eligible", eligible: true, reasons: [] };
const experiment = {
  id: randomUUID(),
  generation: 1,
  data: { scope: "documents", stage: "paired", selected: "lexical-v1", candidates: { "lexical-v1": eligible } },
};

test("tuning preview cannot include held-out responses or belong to a different scope", () => {
  const score = {
    total: 1,
    correct: 0,
    unknown: 1,
    evaluated: 0,
    tp: 0,
    tn: 0,
    fp: 0,
    fn: 0,
    citation_fidelity: { correct: 0, assessed: 0 },
    pairs: [{ input_sha256: "a".repeat(64), citation: null, correct: null }],
  };
  const data = {
    scope: "documents",
    case_id: caseId,
    baseline: "exact-v1",
    selected: null,
    stage: "tuning",
    limits: "case only",
    policy: "strict",
    versions: {},
    budget: {},
    tuning: Object.fromEntries(versions.map((v) => [v, score])),
    measurements: Object.fromEntries(versions.map((v) => [v, [{ latency_us: 0, retained_bytes: 1200 }]])),
  };
  assert.equal(preview(data, caseId, "documents").stage, "tuning");
  assert.throws(() => preview({ ...data, held_out: data.tuning }, caseId, "documents"));
  assert.throws(() => preview(data, caseId, "detection"));
  assert.throws(() => preview(data, randomUUID(), "documents"));
});

test("promotion is scoped and a rollback needs a fresh experiment", () => {
  const rows = [experiment];
  assert.equal(current(rows, "documents").eligible, "lexical-v1");
  rows.push({ id: randomUUID(), generation: 2, data: { scope: "documents", version: "lexical-v1" } });
  assert.equal(current(rows, "documents").eligible, null);
  assert.deepEqual(current(rows, "tasks").pointer, base);
  rows.push({ id: randomUUID(), generation: 3, data: { scope: "documents", version: "exact-v1" } });
  assert.equal(current(rows, "documents").eligible, null);
  rows.push({ ...experiment, id: randomUUID(), generation: 4 });
  assert.equal(current(rows, "documents").eligible, "lexical-v1");
  rows.push({
    id: randomUUID(),
    generation: 5,
    data: { ...experiment.data, candidates: { "lexical-v1": { ...eligible, reasons: ["missing_measurement"] } } },
  });
  assert.equal(current(rows, "documents").eligible, null);
});

test("ranking checks active scope pointer, duplicate indices and UTF-8 byte bounds", () => {
  const choices = ["Draft", "Ready for Review"];
  assert.ok(validChoices("review ready", choices));
  assert.equal(validChoices("é".repeat(129), choices), false);
  assert.equal(validChoices("q", [""]), false);
  assert.equal(validChoices("q", Array(129).fill("a")), false);
  const active = { version: "lexical-v1", previous_id: randomUUID() };
  assert.deepEqual(verifyRanking({ ...active, indices: [1] }, active, choices), [{ index: 1, text: choices[1] }]);
  assert.throws(() => verifyRanking({ ...active, indices: [1] }, base, choices));
  assert.throws(() => verifyRanking({ ...active, indices: [1, 1] }, active, choices));
  assert.throws(() => verifyRanking({ ...active, indices: [2] }, active, choices));
});
