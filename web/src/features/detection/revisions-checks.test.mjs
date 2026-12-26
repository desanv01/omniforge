import { prepareCheck } from "./revisions-checks.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

const sha = (text) => createHash("sha256").update(text).digest("hex");
const source = sha("event bytes");
const pin = sha("initial result");
const reference = sha("full projection");
const common = {
  operation_id: "12345678-1234-4123-a123-123456789123",
  result_sha256: pin,
  state: "verified",
  settled: true,
  reason: null,
};

function counts() {
  const preview = {
    expected_case_revision: 5,
    profile: { origin: { sha256: source } },
    query: { group_by: "category" },
    observed_at: "2026-12-25T00:00:00Z",
  };
  const grouped = [{ count: 2, group_sha256: sha("review") }];
  const totals = { accepted: 5, filtered: 2, unknown: 1, no_match: 2, group_count: 1 };
  const verification = {
    schema: "omniforge.local-aggregate-verification.v1",
    engine: "duckdb",
    version: "2.0.1",
    profile_sha256: "15490758381bfb03d5eaa3b9a3b8d6aa812e0f9b381ef33690f0760a37b1085f",
    reference_sha256: reference,
    grouped: true,
    ...totals,
    groups_sha256: sha(JSON.stringify(grouped)),
    matched: true,
    closed: true,
  };
  const result = {
    source_sha256: source,
    receipt: { result_sha256: pin },
    reference_sha256: reference,
    ...totals,
    groups_capped: false,
    groups: grouped.map((x) => ({ ...x, value: "review", omitted: false })),
  };
  return { fresh: { engine: "aggregate", preview, result }, receipt: { ...common, engine: "aggregate", verification } };
}
test("aggregate binds exact preview and reference, including grouped counts, status and engine", async () => {
  const { fresh, receipt } = counts();
  const { path, body, schema } = await prepareCheck(fresh);
  assert.equal(path, "analyses/check-aggregate");
  assert.deepEqual(body, { preview: fresh.preview, result_sha256: pin });
  assert.deepEqual(schema.parse(receipt), receipt);
  for (const patch of [
    { engine: "sigma" },
    { result_sha256: reference },
    { settled: false },
    { reason: "tool_exit" },
    { verification: null },
  ]) {
    assert.equal(schema.safeParse({ ...receipt, ...patch }).success, false);
  }
  for (const patch of [
    { reference_sha256: pin },
    { version: "0.0.0" },
    { profile_sha256: pin },
    { grouped: false },
    { group_count: 2 },
    { groups_sha256: reference },
    { unknown: 2 },
    { no_match: 0 },
    { accepted: 4 },
    { filtered: 3 },
    { matched: false },
    { closed: false },
    { unrelated: "omit" },
  ]) {
    assert.equal(schema.safeParse({ ...receipt, verification: { ...receipt.verification, ...patch } }).success, false);
  }
});
test("fixed unavailable and interrupted outcomes never include verification", async () => {
  const { fresh, receipt } = counts();
  const { schema } = await prepareCheck(fresh);
  for (const [state, settled, reason] of [
    ["unknown", false, "tool_unsettled"],
    ["unknown", false, "check_in_progress_or_interrupted"],
    ["unavailable", true, "tool_busy"],
    ["unavailable", true, "tool_canceled"],
  ]) {
    const value = { ...receipt, state, settled, reason, verification: null };
    assert.deepEqual(schema.parse(value), value);
    assert.equal(schema.safeParse({ ...value, settled: !settled }).success, false);
    assert.equal(schema.safeParse({ ...value, verification: receipt.verification }).success, false);
    assert.equal(schema.safeParse({ ...value, reason: "arbitrary backend text" }).success, false);
  }
});

test("Sigma receipt binds numeric fields, exact readable query, statuses, compiler and evidence", async () => {
  const selection = { ProcessId: 22, EventID: 1 };
  const rule_source = JSON.stringify({ detection: { selection } });
  const preview = {
    origin: { sha256: source },
    expected_case_revision: 5,
    owner_supplied_rule: true,
    rule_source,
    ingested_at: "2026-12-25T00:00:00Z",
  };
  const profile_sha256 = "3e7973ed77545ec20e1bcc63f44370b308051bd6882563a4e3e6673cf5954c76";
  const identity = {
    mapping_sha256: "19840f750225cb43bfcf69c1a28316694830be8b1c6879645c0c038e623f8de9",
    source_sha256: source,
    rule_sha256: sha(rule_source),
    rule_identity: sha("identity"),
    compiled_sha256: sha("compiler"),
    evidence_sha256: sha("evidence"),
  };
  const flags = {
    native_equivalence: "not_established",
    source_coverage: "unknown",
    deployed_rule: "not_established",
    actual_alert: "not_established",
  };
  const result = {
    ...identity,
    ...flags,
    start: 0,
    end: 23,
    level: "offline_match",
    derivation: "derived_typed_numeric_fields",
    schema: "omniforge.supplied-numeric-preview.v1",
    profile: "windows-sysmon-process-create-xml-v1",
    status: "match",
    missing: [],
    result_sha256: pin,
  };
  const request_sha256 = sha(
    JSON.stringify(
      { local: result, profile_sha256, schema: "omniforge.sysmon-numeric-translation-request.v1", selection },
      [...Object.keys(result), "local", "profile_sha256", "selection", ...Object.keys(selection)].sort(),
    ),
  );
  const review_query = "EventID=1 EventID=1 ProcessId=22";
  const verification = {
    ...identity,
    ...flags,
    schema: "omniforge.sysmon-splunk-review.v1",
    profile_sha256,
    request_sha256,
    versions: { pysigma: "2.5.0", "pysigma-pipeline-sysmon": "3.1.0", "pysigma-backend-splunk": "3.3.0" },
    license_sha256: "20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331",
    pipeline: "sysmon",
    backend: "splunk.default",
    status: "translated_for_review",
    local_status: "match",
    local_result_sha256: pin,
    diagnostics: ["sysmon_event_id_repeated", "backend_field_mapping_unverified", "native_execution_not_performed"],
    review_query,
    query_sha256: sha(review_query),
    native_result: "not_observed",
    connector_allowed: false,
  };
  const receipt = { ...common, engine: "sigma", verification };
  const { path, body, schema } = await prepareCheck({ engine: "sigma", result, preview });
  assert.equal(path, "analyses/check-sigma");
  assert.deepEqual(body, { preview, result_sha256: pin });
  assert.deepEqual(schema.parse(receipt), receipt);
  const altered = "EventID=1 EventID=1 ProcessId=23";
  for (const patch of [
    { request_sha256: pin },
    { compiled_sha256: pin },
    { local_status: "unknown" },
    { local_result_sha256: source },
    { evidence_sha256: pin },
    { diagnostics: [] },
    { review_query: altered, query_sha256: sha(altered) },
    { query_sha256: pin },
    { connector_allowed: true },
    { native_result: "match" },
  ]) {
    assert.equal(schema.safeParse({ ...receipt, verification: { ...verification, ...patch } }).success, false);
  }
});
