import { matchesCase, prepareReport, recoveryDetails, renderReport, report, workbenchDetails } from "./reports-data.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

const counts = { recordings: 2, snapshots: 1, scans: 1, decisions: 1, copies: 1, links: 0 };
const omissions = [
  "Original bytes",
  "Names and identifiers",
  "Owner text",
  "Private drafts",
  "Relationships and locations",
];
const summary = { schema_version: 1, revision: 3, counts, omissions };
const hash = (bytes) => createHash("sha256").update(Buffer.from(bytes)).digest("hex");
const recovery = {
  format: "omniforge-case-v4",
  case_id: crypto.randomUUID(),
  title: "Synthetic private handbook",
  revision: 3,
  artifacts: 2,
  associations: 2,
  notes: 0,
  total_bytes: 200,
  defense_entries: 0,
  defense_exposures: 0,
  defense_operations: 0,
  contains_investigation_history: false,
  package_bytes: 2400,
  base_bytes: 512,
  appendix_bytes: 256,
  review_bytes: 900,
  review_entries: 6,
  review_activity: 8,
  review_links: 1,
  excluded_drafts: 2,
  review_sha256: "a".repeat(64),
  appendix_sha256: "b".repeat(64),
  sha256: "c".repeat(64),
  confirmation: "c".repeat(64),
};

test("both exports contain only approved counts and omissions and pin the exact preview bytes", async () => {
  const json = await prepareReport(summary, "json", hash);
  const md = await prepareReport(summary, "markdown", hash);
  assert.deepEqual(JSON.parse(json.content), summary);
  assert.match(md.content, /Case revision 3/);
  assert.match(md.content, /Browser recordings · 2/);
  assert.match(md.content, /cannot restore a case/);
  for (const file of [md, json]) {
    assert.equal(file.sha256, hash(file.content));
    assert.equal(file.bytes, Buffer.byteLength(file.content));
    assert.ok(file.content.endsWith("\n"));
    assert.match(file.filename, /^review-summary\.(md|json)$/);
    assert.equal(file.content.includes(recovery.case_id), false);
    for (const omitted of omissions) assert.ok(file.content.includes(omitted));
  }
  assert.notEqual(md.sha256, json.sha256);
  assert.notEqual(md.sha256, (await prepareReport({ ...summary, revision: 4 }, "markdown", hash)).sha256);
});

test("reject owner fields, arbitrary names, graph counts and injected omission text", () => {
  for (const change of [
    { filename: "user-notes.txt" },
    { id: recovery.case_id },
    { counts: { ...counts, relationships: 9 } },
    { counts: { ...counts, "owner notes": 1 } },
    { omissions: [...omissions, "synthetic private data"] },
    { omissions: ["synthetic private data", ...omissions.slice(1)] },
    { schema_version: 2 },
  ]) {
    for (const format of ["markdown", "json"]) {
      assert.throws(() => renderReport({ ...summary, ...change }, format));
    }
  }
});

test("safe counts and revisions only", () => {
  assert.ok(report.safeParse({ ...summary, revision: Number.MAX_SAFE_INTEGER }).success);
  for (const value of [-1, 1.5, 2 ** 53, true, "1", NaN]) {
    assert.equal(report.safeParse({ ...summary, revision: value }).success, false);
    assert.equal(report.safeParse({ ...summary, counts: { ...counts, scans: value } }).success, false);
  }
});

test("v4 package needs a complete summary for this case and revision even with no Defense history", () => {
  const checked = recoveryDetails.parse(recovery);
  const item = { id: recovery.case_id, revision: 3, title: recovery.title };
  assert.ok(matchesCase(checked, item));
  for (const change of [{ id: crypto.randomUUID() }, { revision: 4 }, { title: "Other" }]) {
    assert.equal(matchesCase(checked, { ...item, ...change }), false);
  }
  for (const field of [
    "review_bytes",
    "review_entries",
    "review_activity",
    "review_links",
    "review_sha256",
    "excluded_drafts",
  ]) {
    assert.equal(recoveryDetails.safeParse({ ...recovery, [field]: undefined }).success, false);
  }
});

test("refuse legacy, mismatched, excessive or malformed export previews", () => {
  for (const change of [
    { format: "omniforge-case-v3" },
    { review_sha256: "0" },
    { confirmation: "invalid" },
    { review_entries: 479 },
    { review_links: 33 },
    { excluded_drafts: -1 },
    { package_bytes: 1600 },
    { package_bytes: 128 * 1024 * 1024 + 1 },
    { review_bytes: 16 * 1024 * 1024 + 1 },
    { review_activity: 1503 },
    { notes: 1 },
    { artifacts: 3 },
  ]) {
    assert.equal(recoveryDetails.safeParse({ ...recovery, ...change }).success, false);
  }
});

test("Workbench v5 preserves every Review field and identifies excluded drafts separately", () => {
  const summary = {
    ...recovery,
    format: "omniforge-case-v5",
    package_bytes: 5100,
    workbench_entries: 3,
    workbench_generation: 3,
    workbench_bytes: 1800,
    workbench_sha256: "d".repeat(64),
    workbench_excluded_drafts: 4,
  };
  assert.deepEqual(workbenchDetails.parse(summary), summary);
  assert.equal(recoveryDetails.safeParse(summary).success, false);
  assert.equal(workbenchDetails.safeParse(recovery).success, false);
  for (const key of Object.keys(summary)) {
    const candidate = { ...summary };
    delete candidate[key];
    assert.equal(workbenchDetails.safeParse(candidate).success, false, key);
  }
  for (const change of [
    { workbench_generation: 2 },
    { workbench_entries: -1 },
    { workbench_bytes: 0 },
    { workbench_bytes: (8 << 20) + 1, package_bytes: 10 << 20 },
    { package_bytes: 128 * 1024 * 1024 + 1 },
    { package_bytes: 3468 },
    { workbench_sha256: "unverified" },
    { workbench_excluded_drafts: -1 },
    { workbench_excluded_drafts: 2 ** 53 },
    { review_entries: 479 },
    { revision: 4 },
  ]) assert.equal(workbenchDetails.safeParse({ ...summary, ...change }).success, false);
  assert.equal(workbenchDetails.safeParse({ ...summary, workbench_bytes: 8 << 20, package_bytes: 10 << 20 }).success, true);
});
