import { ruleChanges } from "./rule-changes.ts";
import assert from "node:assert/strict";
import test from "node:test";

const a = { field: "state", op: "equals", value: "Ready", case_sensitive: false };
const b = { ...a, value: "done" };
const c = { ...a, field: "status", op: "contains" };
const make = (...groups) => ({ name: "Example", any: groups.map((all) => ({ all })) });

test("condition edits retain their OR group and exact case options", () => {
  const changed = { ...c, case_sensitive: true };
  const left = make([a, b], [c]);
  const right = make([c, a, b], [changed], [a]);
  assert.deepEqual(ruleChanges(left, right), [
    { group: 1, after: c },
    { group: 2, before: c, after: changed },
    { group: 3, after: a },
  ]);
  assert.deepEqual(ruleChanges(right, left), [
    { group: 1, before: c },
    { group: 2, before: changed, after: c },
    { group: 3, before: a },
  ]);
});

test("duplicate conditions, scalar edits and names are kept separate", () => {
  const same = make([a, a]);
  assert.deepEqual(ruleChanges(same, { ...same, name: "Renamed" }), []);
  assert.deepEqual(ruleChanges(same, make([a])), [{ group: 1, before: a }]);
  const variant = { ...a, value: "ready" };
  assert.deepEqual(ruleChanges(make([a]), make([variant])), [{ group: 1, before: a, after: variant }]);
});
