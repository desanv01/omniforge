import { noteDifference, reconcileNote } from "./note-receipt.ts";
import assert from "node:assert/strict";
import test from "node:test";

const intent = {
  caseId: "handoff",
  expected: 3,
  passage: {
    origin: { case_id: "handoff", id: "B", revision: 1, sha256: "a".repeat(64), publication_status: "committed" },
    start: 28,
    end: 40,
    digest: "b".repeat(64),
  },
  text: "Second match",
};
const saved = {
  id: "note",
  case_id: "handoff",
  case_revision: 3,
  association_id: "B",
  association_revision: 1,
  sha256: "a".repeat(64),
  passage_sha256: "b".repeat(64),
  start_byte: 28,
  end_byte: 40,
  text: "Second match",
  resolved: true,
};
const receipt = { operation_note_id: "note", case_revision: 4, items: [saved] };

test("only the operation's own committed record confirms a lost reply, even after later case changes", () => {
  assert.deepEqual(reconcileNote(receipt, intent), { saved });
  assert.deepEqual(reconcileNote({ ...receipt, case_revision: 5 }, intent), { saved });
  for (const resolved of [true, false]) {
    const proof = { ...receipt, operation_note_id: null, items: [{ ...saved, resolved }] };
    assert.equal(reconcileNote(proof, intent).advanced, undefined);
  }
  for (const operation_note_id of [null, "other"]) {
    const result = reconcileNote({ ...receipt, operation_note_id }, intent);
    assert.ok(result.conflict);
  }
});

test("a retry requires both verified absence and the original case revision", () => {
  const absent = { items: [], case_revision: 3, operation_note_id: null };
  assert.deepEqual(reconcileNote(absent, intent), { absent: true });
  for (const case_revision of [2, 4]) {
    const result = reconcileNote({ ...absent, case_revision }, intent);
    assert.equal(result.advanced, case_revision > intent.expected);
    assert.match(result.conflict, /expected case revision 3/);
    assert.match(result.conflict, new RegExp(`current revision is ${case_revision}`));
  }
  assert.ok(reconcileNote({ ...absent, operation_note_id: "missing" }, intent).conflict);
});

test("identical content in another file, a different occurrence or any conflicting pin fails closed", () => {
  for (const change of [
    { case_id: "different" },
    { case_revision: 2 },
    { association_id: "A" },
    { association_revision: 2 },
    { sha256: "c".repeat(64) },
    { start_byte: 0, end_byte: 12 },
    { end_byte: 41 },
    { passage_sha256: "d".repeat(64) },
    { text: "Second match " },
    { resolved: false },
  ]) {
    const changed = { ...saved, ...change };
    assert.ok(noteDifference(changed, intent));
    assert.ok(reconcileNote({ ...receipt, items: [changed] }, intent).conflict);
  }
});

test("duplicates, inconsistent revisions and foreign rows never authorize confirmation or retry", () => {
  for (const row of [
    saved,
    { ...saved, id: "other" },
    { ...saved, case_revision: 2 },
    { ...saved, id: "other", case_revision: 4 },
    { ...saved, id: "other", case_revision: 2, case_id: "other" },
  ]) {
    assert.ok(reconcileNote({ ...receipt, items: [saved, row] }, intent).conflict);
  }
});
