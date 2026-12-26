import { citationFor, project, verifyIndex, verifyPassage, verifySearch } from "./data.ts";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";

const query = "Review ready";
const prefix = "Review ready\r\nCafé · 東京 → handoff\r\n";
const bytes = Buffer.byteLength(prefix + query);
const hash = (text) => createHash("sha256").update(text).digest("hex");
const origin = { id: randomUUID(), name: "notes.txt", revision: 1, bytes, sha256: hash(prefix + query) };
const duplicate = { ...origin, id: randomUUID() };
const selected = [origin, duplicate];
const coverage = selected.map((item) => ({
  association_id: item.id,
  association_revision: item.revision,
  source_id: randomUUID(),
  name: item.name,
  bytes,
  sha256: item.sha256,
  extractor: "text-utf8-v1",
  status: "ready",
  pages: 0,
  passages: 1,
  no_text_pages: [],
  unreadable_pages: [],
}));
const hit = {
  ...coverage[1],
  text: query,
  page: null,
  row: null,
  score: null,
  citable: true,
  start_byte: Buffer.byteLength(prefix),
  end_byte: bytes,
  start_text: Array.from(prefix).length,
  end_text: Array.from(prefix + query).length,
  passage_sha256: hash(query),
};
const page = {
  mode: "exact",
  fallback: true,
  generation: randomUUID(),
  offset: 0,
  total: 1,
  next_offset: null,
  hits: [hit],
  coverage,
};

test("fallback preserves the selected association and UTF-8 range even when bytes repeat", async () => {
  const result = verifySearch(page, selected, query, "full_text", 0);
  const pin = citationFor(result.hits[0]);
  assert.equal(pin.association_id, duplicate.id);
  assert.equal(pin.start_byte, Buffer.byteLength(prefix));
  assert.equal(pin.end_byte, bytes);
  const reply = { text: query, passage_sha256: hash(query) };
  assert.equal(await verifyPassage(reply, pin, query), query);
  await assert.rejects(verifyPassage({ ...reply, text: "Review reedy" }, pin));
  await assert.rejects(verifyPassage(reply, { ...pin, start_byte: pin.start_byte - 1 }));
  assert.throws(() => citationFor({ ...hit, citable: false }));
});

test("rejects changed originals, unsafe revisions, stale pages and invalid counts", () => {
  const index = { generation: page.generation, bytes: bytes * 2, passages: 2, documents: 2, coverage };
  assert.equal(verifyIndex(index, selected).documents, 2);
  assert.throws(() => verifyIndex({ ...index, passages: 1 }, selected));
  for (const changed of [
    { coverage: [coverage[0], coverage[0]] },
    { hits: [{ ...hit, association_revision: 2 ** 53 }] },
    { hits: [{ ...hit, source_id: randomUUID() }] },
    { hits: [{ ...hit, sha256: hash("changed") }] },
    { hits: [{ ...hit, start_byte: hit.start_text }] },
    { generation: randomUUID() },
    { next_offset: 25 },
    { offset: 25 },
  ])
    assert.throws(() => verifySearch({ ...page, ...changed }, selected, query, "exact", 0, page));
});

test("correction chains preserve the exact citation and a tombstone hides all prior text", () => {
  const first = {
    id: randomUUID(),
    kind: "research_note",
    generation: 1,
    created_at: "2026-12-26T03:00:00Z",
    case_revision: 3,
    references: [],
    data: { ...citationFor(hit), text: "first" },
  };
  const next = {
    ...first,
    id: randomUUID(),
    kind: "research_correction",
    generation: 2,
    references: [first.id],
    data: { ...first.data, text: "revision" },
  };
  const snapshot = { origins: selected, generation: 3, records: [first, next] };
  const thread = project(snapshot, 3).threads[0];
  assert.equal(thread.current.id, next.id);
  assert.equal(thread.prior[0].id, first.id);
  assert.throws(() =>
    project({ ...snapshot, records: [first, { ...next, data: { ...next.data, association_id: origin.id } }] }, 3),
  );
  assert.throws(() => project(snapshot, 3, randomUUID()));
  assert.throws(() => project(snapshot, 3, first.id, "research_delete"));
  for (const kind of ["research_expire", "research_delete"]) {
    const last = { ...next, id: randomUUID(), kind, generation: 3, references: [next.id], data: { reason: "retired" } };
    const projection = project({ ...snapshot, records: [first, next, last] }, 3, last.id, last.kind);
    assert.deepEqual(projection.threads, []);
    assert.equal(projection.retired, 1);
  }
});
