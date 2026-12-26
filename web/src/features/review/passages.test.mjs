import { selectBytes, trainingFiles, trainingSelection } from "./passages.ts";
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
