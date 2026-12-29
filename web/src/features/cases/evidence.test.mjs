import { containsOriginal, exactTime, filterOrigins, matchedOrigin, originLabel } from "./evidence.ts";
import assert from "node:assert/strict";
import test from "node:test";

const a = {
  id: "11111111-1111-4111-8111-000000000001",
  original_name: "A.txt",
  revision: 3,
  sha256: "e".repeat(64),
  publication_status: "committed",
};
const b = { ...a, id: "11111111-1111-4111-8111-000000000002", original_name: "B.txt" };
const match = { association_id: b.id, revision: 3, sha256: b.sha256, start: 28, end: 40 };

test("identical bytes in reverse order resolve only to the requested association and version", () => {
  for (const order of [
    [a, b],
    [b, a],
  ]) {
    assert.equal(matchedOrigin(match, order), b);
    assert.notEqual(originLabel(a.id, order), originLabel(b.id, order));
  }
  for (const change of [{ revision: 4 }, { sha256: "a".repeat(64) }, { publication_status: "failed" }])
    assert.equal(matchedOrigin(match, [a, { ...b, ...change }]), undefined);
});

test("the source filter searches only available origin metadata without changing the search scope", () => {
  const all = [a, b];
  assert.deepEqual(filterOrigins(all, " b.Txt  v3 "), [b]);
  assert.deepEqual(filterOrigins(all, "000000000001"), [a]);
  assert.deepEqual(filterOrigins(all, "unknown"), []);
  assert.deepEqual(filterOrigins(all, ""), [a, b]);
});

test("a selected original opens only revisions with the same association, version and digest", () => {
  const snapshot = {
    selection: { origins: [{ association_id: b.id, association_revision: b.revision, sha256: b.sha256 }] },
  };
  const pin = { ...b, start: 28, end: 40 };
  assert.equal(containsOriginal(snapshot, pin), true);
  for (const other of [a, { ...b, revision: 4 }, { ...b, sha256: "0".repeat(64) }])
    assert.equal(containsOriginal(snapshot, { ...pin, ...other }), false);
});

test("technical details give exact UTC time and tolerate an unavailable timestamp", () => {
  assert.equal(exactTime("2026-12-29T04:10:23.789+02:00"), "2026-12-29T02:10:23.789Z");
  assert.equal(exactTime("invalid"), "Unknown");
});
