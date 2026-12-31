import { moveRange, nextMatch, selectBytes, trainingFiles, trainingSelection } from "./passages.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("training links select the second phrase after multi-byte characters", () => {
  const [page, source] = trainingFiles.map(({ text }) => trainingSelection(text));
  assert.deepEqual(page, { start_byte: 48, end_byte: 60, text: "Review ready" });
  assert.deepEqual(source, { start_byte: 85, end_byte: 97, text: "Review ready" });
});

test("textarea offsets map to original UTF-8 with a BOM, mixed line endings and surrogate pairs", () => {
  const raw = "\uFEFF💡\r\né\rc\r\nd";
  assert.deepEqual(selectBytes(raw, 4, 9), { start_byte: 9, end_byte: 16, text: "é\rc\r\nd" });
  assert.equal(selectBytes(raw, 1, 2), undefined);
  assert.equal(selectBytes(raw, 2, 4), undefined);
  assert.equal(selectBytes(raw, 9, 10), undefined);
  assert.equal(selectBytes(raw, 5, 5), undefined);
});

test("passage ceiling counts UTF-8 bytes rather than code units", () => {
  const text = `${"é".repeat(2048)}a`;
  assert.equal(selectBytes(text, 0, 2048).end_byte, 4096);
  assert.equal(selectBytes(text, 0, 2049), undefined);
});

const at = (offset) => ({ start: offset, end: offset, direction: "none" });

test("arrows extend, contract, reverse and collapse without splitting graphemes", () => {
  const value = "a💡e\u0301";
  const forward = moveRange(value, at(3), "ArrowRight", true);
  assert.deepEqual(forward, { start: 3, end: 5, direction: "forward" });
  assert.deepEqual(moveRange(value, forward, "ArrowLeft", true), at(3));
  const backward = moveRange(value, at(3), "ArrowLeft", true);
  assert.deepEqual(backward, { start: 1, end: 3, direction: "backward" });
  assert.deepEqual(moveRange(value, backward, "ArrowLeft", false), at(1));
  assert.deepEqual(moveRange(value, backward, "ArrowRight", true), at(3));
  assert.deepEqual(moveRange(value, at(0), "ArrowLeft", true), at(0));
  assert.deepEqual(moveRange(value, at(5), "ArrowRight", false), at(5));
  assert.deepEqual(moveRange(value, forward, "Tab", false), forward);
});

test("logical lines follow normalized offsets but selections include original CRLF bytes", () => {
  const raw = "💡a\r\néb\r\n\nend";
  const text = raw.replaceAll("\r\n", "\n");
  const range = moveRange(text, at(2), "ArrowDown", true);
  assert.deepEqual(range, { start: 2, end: 5, direction: "forward" });
  assert.deepEqual(selectBytes(raw, range.start, range.end), { start_byte: 4, end_byte: 9, text: "a\r\né" });
  assert.deepEqual(moveRange(text, at(5), "ArrowUp", false), at(2));
  assert.deepEqual(moveRange(text, at(5), "Home", false), at(4));
  assert.deepEqual(moveRange(text, at(5), "End", false), at(6));
  assert.deepEqual(moveRange(text, at(6), "ArrowDown", false), at(7));
  assert.deepEqual(moveRange(text, at(7), "ArrowDown", false), at(8));
  assert.deepEqual(moveRange(text, at(8), "ArrowUp", false), at(7));
  assert.deepEqual(moveRange(text, at(8), "ArrowDown", false), at(text.length));
});

test("exact find cycles through duplicates, including overlapping matches", () => {
  assert.equal(nextMatch("aaa", "aa", -1), 0);
  assert.equal(nextMatch("aaa", "aa", 0), 1);
  assert.equal(nextMatch("aaa", "aa", 1), 0);
  assert.equal(nextMatch("aaa", "", -1), -1);
  assert.equal(nextMatch("aaa", "A", -1), -1);
  for (const { text } of trainingFiles) {
    const first = nextMatch(text, "Review ready", -1);
    const second = nextMatch(text, "Review ready", first);
    assert.ok(second > first);
    assert.deepEqual(selectBytes(text, second, second + 12), trainingSelection(text));
  }
});
