import { counted } from "./count.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("source and research counts use singular only for one", () => {
  for (const unit of ["changed line", "byte", "finding", "location", "original", "passage", "page", "result"]) {
    assert.equal(counted(0, unit), `0 ${unit}s`);
    assert.equal(counted(1, unit), `1 ${unit}`);
    assert.equal(counted(2, unit), `2 ${unit}s`);
  }
});
