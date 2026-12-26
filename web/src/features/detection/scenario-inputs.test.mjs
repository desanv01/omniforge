import { admissible, blankStage, canDefine, newDefinition, removeStage } from "./scenario-inputs.ts";
import assert from "node:assert/strict";
import test from "node:test";

const citation = {
  association_id: "c4521d83-e524-4356-ab13-060252b82562",
  association_revision: 1,
  sha256: "1".repeat(64),
  start: 7,
  end: 38,
};
const seed = {
  title: "Invented record",
  citation,
  review: {
    id: "CVE-2099-1001",
    item_revision: 1,
    snapshot_id: "42d53f44-c738-442e-92c6-987f5f20e448",
    snapshot_revision: 2,
    snapshot_digest: "c".repeat(64),
    decision_id: "ed46b66c-3829-436e-af97-c74102cec035",
    decision_revision: 3,
    decision_sha256: "d".repeat(64),
    item_digest: "b".repeat(64),
    passage_kind: "record",
    passage_sha256: "a".repeat(64),
  },
};
const step = { ...blankStage([]), question: "Was a record present?", alternative: "An export gap" };
const draft = { ...newDefinition(seed), stages: [step] };
const review = {
  reason: "Example",
  conclusion: "observed",
  gaps: [],
  evidence: [{ ...citation, role: "supporting", profile: "original" }],
  detection: "detected",
  prevention: "untested",
};

test("an advisory draft requires its selected citation and still needs an independent stage", () => {
  assert.equal(canDefine(newDefinition(seed)), false);
  assert.equal(canDefine(draft), true);
  assert.equal(canDefine({ ...draft, basis_citation: null }), false);
  assert.equal(canDefine({ ...draft, basis: "case" }), false);
  const comparison = { ...draft, basis: "comparison", basis_citation: null, advisory: undefined };
  assert.equal(canDefine({ ...comparison, comparison_id: "id" }), false);
  assert.equal(canDefine({ ...comparison, comparison_id: "id", comparison_revision: 2 }), true);
});

test("a verified advisory keeps detached review pins when the owner edits the question", () => {
  const end = 25 * 1024 * 1024;
  const input = structuredClone(seed);
  input.citation = { ...citation, start: end - 20, end };
  const value = { ...newDefinition(input), title: "Independent question", stages: [step] };
  input.review.item_revision++;
  input.citation.end++;
  assert.deepEqual(value.advisory, seed.review);
  assert.equal(value.basis_citation.end, end);
  assert.equal(canDefine(value), true);
  assert.equal(canDefine({ ...value, basis: "finding" }), false);
  assert.equal(canDefine({ ...value, advisory: undefined }), false);
  assert.equal(canDefine({ ...draft, advisory: undefined }), true);
  assert.equal(Object.hasOwn(newDefinition(), "advisory"), false);
});

test("only earlier dependencies qualify and removing a stage retires references", () => {
  const next = { ...step, id: blankStage([step]).id, depends_on: [step.id] };
  const stages = [step, next];
  assert.equal(canDefine({ ...draft, stages }), true);
  assert.equal(canDefine({ ...draft, stages: [next, step] }), false);
  assert.equal(canDefine({ ...draft, stages: [step, step] }), false);
  assert.equal(canDefine({ ...draft, stages: [step, { ...next, depends_on: [step.id, step.id] }] }), false);
  assert.equal(canDefine({ ...draft, stages: [{ ...step, required_fields: ["field", " field "] }] }), false);
  assert.deepEqual(removeStage(stages, step.id), [{ ...next, depends_on: [] }]);
  assert.deepEqual(next.depends_on, [step.id]);
});

test("observations need a supporting citation and cannot skip a blocker or double-count a conflicting range", () => {
  const contradiction = { ...review.evidence[0], role: "contradictory" };
  assert.equal(admissible(review, false), true);
  assert.equal(admissible(review, true), false);
  assert.equal(admissible({ ...review, conclusion: "inferred", evidence: [contradiction] }, false), false);
  assert.equal(admissible({ ...review, evidence: [...review.evidence, contradiction] }, false), false);
  assert.equal(
    admissible({ ...review, evidence: [...review.evidence, { ...contradiction, start: 43, end: 50 }] }, false),
    true,
  );
});

test("failed or insufficient reviews require explicit gaps and cannot imply detection or prevention", () => {
  for (const conclusion of ["failed", "insufficient"]) {
    const pending = { ...review, conclusion, evidence: [], detection: "inconclusive" };
    assert.equal(admissible(pending, true), false);
    const resolved = { ...pending, gaps: ["Missing time interval"] };
    assert.equal(admissible(resolved, true), true);
    assert.equal(admissible({ ...resolved, detection: "not_detected" }, false), false);
    assert.equal(admissible({ ...resolved, prevention: "prevented" }, false), false);
  }
});

test("synthetic correlation never establishes an alert, negative verdict or prevention claim", () => {
  const synthetic = { ...review, evidence: [{ ...review.evidence[0], profile: "synthetic_auth_v1", start: 0 }] };
  assert.equal(admissible(synthetic, false), false);
  assert.equal(admissible({ ...synthetic, detection: "untested", prevention: "not_prevented" }, false), false);
  assert.equal(admissible({ ...synthetic, detection: "untested", prevention: "inconclusive" }, false), true);
});
