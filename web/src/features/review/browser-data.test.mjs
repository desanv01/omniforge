import { approval, compareExchanges, filters, preflight, submission, trainingHar } from "./browser-data.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("preview explicitly opts into HAR bodies and preserves exact UTF-8 page data", async () => {
  const source = await submission(trainingHar(), false);
  assert.equal(source.retain_bodies, false);
  const { entries } = JSON.parse(source.content).log;
  assert.equal(entries[0].response.redirectURL, entries[1].request.url);
  const raw = "\ufeff<p>💡</p>\r\n";
  const page = await submission(new File([raw], "sample.html"), true);
  assert.equal(page.retain_bodies, false);
  assert.equal(page.content, raw);
  await assert.rejects(submission(new File([new Uint8Array([0xff])], "sample.txt"), false));
});

test("preflight bounds supplied files before reading any bytes", () => {
  for (const [name, size] of [
    ["a.html", 1048576],
    ["a.har", 2097152],
  ]) {
    assert.equal(preflight({ name, size }), "");
    assert.ok(preflight({ name, size: size + 1 }));
  }
  assert.ok(preflight({ name: "empty.txt", size: 0 }));
  assert.ok(preflight({ name: "unsupported.zip", size: 1 }));
});

test("request comparisons preserve duplicate attempts and do not match unlike methods", () => {
  const first = {
    resource: "https://training.invalid/handbook",
    method: "GET",
    occurrence: 1,
    status: 200,
    started_at: null,
  };
  const second = { ...first, occurrence: 2, status: 302, started_at: "2026-12-26T00:00:00Z" };
  const other = { ...first, method: "POST" };
  const pairs = compareExchanges([first, second], [second, other]);
  assert.deepEqual(
    pairs.map(({ left, right }) => [left, right]),
    [
      [first, undefined],
      [second, second],
      [undefined, other],
    ],
  );
  assert.deepEqual(filters([first, second], "", "HANDBOOK", second.started_at, ""), [second]);
  assert.deepEqual(filters([first, second], "200", "", "", ""), [first]);
});

test("a controlled preview accepts only the fixed handbook GET with bounded duration", () => {
  const sha256 = "a".repeat(64);
  const data = { approval_id: crypto.randomUUID(), expires_at: "2026-12-26T00:00:00Z", digest: sha256 };
  const preview = {
    kind: "example",
    method: "GET",
    url: "https://training.invalid/handbook",
    version: "1",
    limit_seconds: 15,
    retention: "case until removed",
    sha256,
  };
  assert.equal(approval.safeParse({ ...data, preview }).success, true);
  for (const changed of [{ method: "POST" }, { url: "https://training.invalid/other" }, { limit_seconds: 16 }]) {
    assert.equal(approval.safeParse({ ...data, preview: { ...preview, ...changed } }).success, false);
  }
});
