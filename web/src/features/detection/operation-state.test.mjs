import {
  activeFirst,
  attempts,
  inputsChanged,
  maxPage,
  pageLinks,
  pagePath,
  resultAvailable,
  steps,
} from "./operation-state.ts";
import { strict as assert } from "node:assert";
import test from "node:test";

const status = {
  draft: { case_revision: 2, comparison_id: "A", comparison_revision: 3, action: "comparison", request_sha256: "seal" },
  state: "previewed",
  external: false,
  abandoned: false,
  current_session: true,
  entry_id: null,
  result_sha256: null,
};
const saved = { id: "A", revision: 3, digest: "seal" };
test("bounded page paths preserve the first endpoint and prohibit invalid pages", () => {
  assert.equal(maxPage, 82);
  assert.equal(pagePath(1), "operations");
  assert.equal(pagePath(2), "operation-pages/2");
  assert.equal(pagePath(82), "operation-pages/82");
  for (const invalid of [0, -1, 1.25, "2", NaN, Infinity, 83]) {
    assert.equal(pagePath(invalid), null);
    assert.deepEqual(pageLinks(invalid, 50), { previous: null, older: null });
  }
});
test("paging reaches a paused operation past 50 and permits returning from an empty last page", () => {
  const history = Array.from({ length: 51 }, (_, i) => ({
    ...status,
    id: String(i),
    state: i === 50 ? "paused" : "committed",
  }));
  const first = history.slice(0, 50);
  assert.deepEqual(pageLinks(1, first.length), { previous: null, older: 2 });
  assert.equal(pagePath(pageLinks(1, first.length).older), "operation-pages/2");
  const second = activeFirst(history.slice(50));
  assert.equal(second[0].state, "paused");
  assert.deepEqual(steps(second[0], true, false), ["resume", "stop"]);
  assert.deepEqual(pageLinks(2, second.length), { previous: 1, older: null });
  assert.deepEqual(pageLinks(2, 0), { previous: 1, older: null });
  assert.deepEqual(pageLinks(81, 50), { previous: 80, older: 82 });
  assert.deepEqual(pageLinks(82, 50), { previous: 81, older: null });
  assert.deepEqual(pageLinks(1, 51), { previous: null, older: null });
});
test("external uncertainty and active work precede terminal rows without mutating the server page", () => {
  const rows = [
    { state: "committed" },
    { state: "paused" },
    { state: "unknown", external: true, abandoned: true },
    { state: "running" },
    { state: "unknown", external: true },
    { state: "reserved" },
  ];
  const sorted = activeFirst(rows);
  assert.deepEqual(sorted, [rows[4], rows[1], rows[3], rows[5], rows[0], rows[2]]);
  assert.equal(rows[0].state, "committed");
});
const states = [
  "previewed",
  "awaiting_confirmation",
  "reserved",
  "running",
  "staged",
  "committed",
  "paused",
  "stopping",
  "canceled",
  "failed",
  "stale",
  "blocked",
  "unknown",
];

test("local replay requires distinct preview, reserve and execute boundaries", () => {
  assert.deepEqual(steps(status, true, false), ["reserve", "stop"]);
  const reserved = { ...status, state: "reserved" };
  assert.deepEqual(steps(reserved, true, false), ["execute", "pause", "stop"]);
  assert.deepEqual(steps({ ...status, state: "paused" }, true, false), ["resume", "stop"]);
  for (const state of ["running", "staged"]) {
    assert.deepEqual(steps({ ...status, state }, true, false), ["pause", "stop", "recover"]);
  }
  assert.deepEqual(steps({ ...status, state: "stopping" }, true, false), ["recover"]);
  for (const state of ["failed", "blocked", "stale", "committed", "unknown", "canceled"]) {
    assert.deepEqual(steps({ ...status, state }, true, false), []);
  }
});
test("read-only and external records never offer local controls", () => {
  for (const state of states) {
    const current = { ...status, state };
    assert.deepEqual(steps(current, false, false), []);
    assert.deepEqual(steps({ ...current, external: true }, true, false), []);
    assert.deepEqual(steps({ ...current, draft: { ...current.draft, action: "splunk_read" } }, true, false), []);
    assert.deepEqual(steps({ ...current, abandoned: true }, true, false), []);
  }
});
test("a new session can recover or pause and then resume but never execute an earlier reservation", () => {
  const previous = { ...status, current_session: false };
  assert.deepEqual(steps(previous, true, false), ["recover", "stop"]);
  assert.deepEqual(steps({ ...previous, state: "reserved" }, true, false), ["pause", "stop"]);
  assert.deepEqual(steps({ ...previous, state: "paused" }, true, false), ["resume", "stop"]);
});
test("changed inputs block reserve, resume, execution and result release", () => {
  assert.equal(inputsChanged(status, 2, [saved]), false);
  assert.equal(inputsChanged(status, 3, [saved]), true);
  for (const records of [[], [{ ...saved, revision: 4 }], [{ ...saved, id: "B" }], [{ ...saved, digest: "other" }]])
    assert.equal(inputsChanged(status, 2, records), true);
  for (const state of states) {
    const allowed = steps({ ...status, state }, true, true);
    for (const step of ["reserve", "resume", "execute"]) assert.equal(allowed.includes(step), false);
  }
  assert.deepEqual(steps({ ...status, state: "running" }, true, true), ["pause", "stop", "recover"]);
});
test("a staged seal is never a committed result and current read access permits historical releases", () => {
  const committed = {
    ...status,
    state: "committed",
    entry_id: "entry",
    result_sha256: "result",
    current_session: false,
  };
  assert.equal(resultAvailable(committed, false), true);
  assert.equal(resultAvailable(committed, true), false);
  for (const changes of [
    { state: "staged" },
    { external: true },
    { abandoned: true },
    { entry_id: null },
    { result_sha256: null },
  ]) {
    assert.equal(resultAvailable({ ...committed, ...changes }, false), false);
  }
});
test("continuous event history splits at resume without inventing attempt IDs", () => {
  const events = [
    "previewed",
    "reserved",
    "running",
    "staged",
    "paused",
    "reserved",
    "running",
    "stopping",
    "canceled",
  ].map((phase, index) => ({ phase, sequence: index + 1 }));
  const groups = attempts(events);
  assert.deepEqual(
    groups.map((g) => g.map((e) => e.sequence)),
    [
      [1, 2, 3, 4, 5],
      [6, 7, 8, 9],
    ],
  );
  assert.deepEqual(groups.flat(), events);
});
