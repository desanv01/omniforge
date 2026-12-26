import { associationIdentifier, coverage, decision, historical, pinOf, records } from "./contracts.ts";

test("legacy association pins accept canonical nonzero IDs without RFC version or variant bits", () => {
  assert.equal(associationIdentifier.safeParse("00000000-0000-0000-0000-000000000001").success, true);
  assert.equal(associationIdentifier.safeParse("00000000-0000-0000-0000-000000000000").success, false);
  assert.equal(associationIdentifier.safeParse("ABC").success, false);
});

import assert from "node:assert/strict";
import test from "node:test";

test("coverage distinguishes unreviewed files from successful review", () => {
  const row = { planned: 4, eligible: 2, skipped: 2, reviewed: 0, malformed: 1, truncated: 1 };
  assert.equal(coverage.parse(row).reviewed, 0);
  assert.equal(coverage.safeParse({ ...row, reviewed: 1 }).success, false);
  assert.equal(coverage.safeParse({ ...row, planned: 3 }).success, false);
});

test("source history follows repository and sequence, not display order", () => {
  const older = { seq: 1, data: { repository: "A" } };
  const newer = { seq: 2, data: { repository: "A" } };
  const other = { seq: 3, data: { repository: "B" } };
  assert.equal(historical(older, [newer, older, other]), true);
  assert.equal(historical(newer, [other, older]), false);
});

test("contrary evidence retains only immutable pins, reviews keep their own revisions", () => {
  const contradiction = pinOf(crypto.randomUUID(), crypto.randomUUID(), {
    start_byte: 85,
    end_byte: 97,
    text: "Review ready",
    passage_sha256: "f".repeat(64),
  });
  assert.ok(!("text" in contradiction));
  const value = {
    scan_id: crypto.randomUUID(),
    finding_id: crypto.randomUUID(),
    revision: 1,
    status: "disputed",
    severity: "low",
    reason: "Training example",
    contradiction,
  };
  const first = { kind: "decision", seq: 2, data: value };
  const next = { kind: "decision", seq: 3, data: { ...value, revision: 2, status: "retest" } };
  const rows = records([first, next], "decision", decision);
  assert.deepEqual(
    rows.map((row) => row.data.status),
    ["retest", "disputed"],
  );
  assert.equal(rows[1].data.contradiction.start_byte, 85);
});
