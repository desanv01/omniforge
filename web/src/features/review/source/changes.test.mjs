import { changeSpan, displayed, lineChanges, originalBytes, resumeEdits, textLimit } from "./changes.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("detached edits preserve BOM, CRLF and complete Unicode characters", () => {
  const base = "\ufeff💡\r\nfrom math import *\r\n";
  const candidate = originalBytes(displayed(base).replace("*", "sqrt"), true, true);
  assert.equal(candidate, "\ufeff💡\r\nfrom math import sqrt\r\n");
  const span = changeSpan(base, candidate);
  assert.deepEqual(span, { start_byte: 26, end_byte: 27, replacement: "sqrt" });
  assert.equal(resumeEdits(base, [span]), candidate);
  assert.deepEqual(lineChanges(base, candidate), [
    { line: 2, before: "from math import *", after: "from math import sqrt" },
  ]);
});

test("draft resumption rejects split UTF-8, CRLF and overlapping edits", () => {
  const base = "Café\r\n";
  const span = { start_byte: 3, end_byte: 5, replacement: "a" };
  assert.equal(resumeEdits(base, [span]), "Cafa\r\n");
  assert.throws(() => resumeEdits(base, [{ ...span, start_byte: 4 }]));
  assert.throws(() => resumeEdits(base, [{ ...span, end_byte: 6 }]));
  assert.throws(() => resumeEdits(base, [span, span]));
});

test("copy limits use encoded byte and line counts", () => {
  assert.equal(textLimit("é".repeat(32768)), "");
  assert.ok(textLimit("é".repeat(32768) + "a"));
  assert.equal(textLimit("a\n".repeat(1999)), "");
  assert.ok(textLimit("a\n".repeat(2000)));
  assert.ok(textLimit("a\r\nb\n"));
  assert.ok(textLimit(""));
});
