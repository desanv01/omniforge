import { checked, engine, exercise, LeaseChanged, leaseScope } from "./data.ts";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import test from "node:test";

const sha = (text) => createHash("sha256").update(text).digest("hex");
const item = { snapshot_id: randomUUID(), member_id: randomUUID() };
const caseId = randomUUID();
const row = { id: randomUUID(), status: "running", deadline: "2026-12-31T23:59:23.123456+00:00" };
const summary = { generation: 3, tasks: [], leases: [row] };
const raw = {
  id: row.id,
  status: row.status,
  expires_at: row.deadline,
  preview: {
    case_id: caseId,
    workspace_id: randomUUID(),
    owner_id: randomUUID(),
    source: {
      ...item,
      base_sha256: sha(exercise),
      snapshot_sha256: sha("snapshot"),
      parent_snapshot_sha256: sha("parent"),
      version: 1,
      path: "training.txt",
      line: 2,
      parent_id: null,
    },
    engine,
    image: "gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e",
    text: exercise,
    extensions: [],
    seconds: 900,
    permissions: ["open_training", "edit_line_two", "preview_copy"],
    restrictions: "Offline guest. No terminal, tasks, extensions or debugging. No host files.",
    retention: "Discard the guest on close. Only a separately approved Review copy persists.",
  },
  changes: null,
  copy_id: null,
  launch: null,
  approval_digest: null,
};

test("a known lease can be checked while the full storage read fails", async () => {
  const calls = [];
  const request = async (action, payload, write) => {
    calls.push([action, payload, write]);
    if (action === "state") throw new Error("Storage unavailable");
    return summary;
  };
  await assert.rejects(leaseScope(request), /Storage unavailable/);
  const scope = await leaseScope(request, row.id);
  assert.deepEqual(calls, [
    ["state", {}, false],
    ["recovery", {}, false],
  ]);
  assert.equal(scope.generation, summary.generation);
  const { lease } = await checked(raw, "status", caseId, item, row.id);
  scope.verify(lease);
  assert.equal(lease.changes, null);
});

test("a missing, changed or unrelated active lease cannot authorize a stop", async () => {
  const { lease } = await checked(raw, "status", caseId, item, row.id);
  const other = { ...row, id: randomUUID() };
  for (const leases of [
    [],
    [other],
    [{ ...row, deadline: "2027-01-01T00:00:00Z" }],
    [{ ...row, status: "starting" }],
  ]) {
    const scope = await leaseScope(async () => ({ ...summary, leases }), row.id);
    assert.throws(() => scope.verify(lease, summary.generation), LeaseChanged);
  }
  const scope = await leaseScope(async () => ({ ...summary, leases: [other, row] }), row.id);
  scope.verify(lease, summary.generation);
  assert.throws(() => scope.verify({ ...lease, id: other.id }), LeaseChanged);
  assert.throws(() => scope.verify(lease, summary.generation + 1), LeaseChanged);
  assert.throws(() => scope.verify(lease, summary.generation - 1), LeaseChanged);
});

test("recovery never replaces the exact lease, case, member, snapshot or saved bytes", async () => {
  await assert.rejects(checked(raw, "status", caseId, item, randomUUID()));
  await assert.rejects(checked(raw, "status", randomUUID(), item, row.id));
  await assert.rejects(checked(raw, "status", caseId, { ...item, member_id: randomUUID() }, row.id));
  await assert.rejects(checked(raw, "status", caseId, { ...item, snapshot_id: randomUUID() }, row.id));
  const changes = {
    before: exercise,
    after: "Workbench training\nSaved line\n",
    sha256: sha(exercise),
    preview_sha256: sha("preview"),
    changed_lines: 1,
  };
  await assert.rejects(checked({ ...raw, changes }, "changes", caseId, item, row.id));
  changes.sha256 = sha(changes.after);
  await assert.rejects(checked({ ...raw, changes }, "status", caseId, item, row.id));
  const { lease } = await checked({ ...raw, changes }, "changes", caseId, item, row.id);
  assert.deepEqual(lease.changes, changes);
});

test("absence alone cannot prove closure, and invalid summaries fail closed", async () => {
  const scope = await leaseScope(async () => ({ ...summary, leases: [] }), row.id);
  for (const status of ["expired", "interrupted", "closed", "planned"]) {
    const { lease } = await checked({ ...raw, status }, "status", caseId, item, row.id);
    scope.verify(lease);
  }
  for (const invalid of [
    { ...summary, generation: -1 },
    { ...summary, leases: [row, row] },
    { ...summary, leases: [{ ...row, status: "closed" }] },
    { ...summary, leases: [{ ...row, deadline: "missing" }] },
  ]) {
    await assert.rejects(leaseScope(async () => invalid, row.id));
  }
  await assert.rejects(
    leaseScope(async () => {
      throw new Error("Denied");
    }, row.id),
    /Denied/,
  );
});
