import { matchesScope, navigation } from "./navigation.ts";
import { resolveScan, submitScan } from "./source/contracts.ts";
import { scanSession } from "./source/scan-session.ts";
import assert from "node:assert/strict";
import test from "node:test";

const source = { id: "snapshot-1", seq: 7, data: { snapshot_sha256: "a".repeat(64) } };
const saved = {
  id: "saved-1",
  data: { snapshot_id: source.id, findings: [{ id: "finding-1" }], coverage: { reviewed: 1 } },
};
const unrelated = { id: "saved-2", data: { ...saved.data, snapshot_id: "snapshot-2" } };
const target = { snapshotId: source.id, digest: source.data.snapshot_sha256, state: "saved", id: saved.id };

test("a pending access read can mount only the latest selected tab, and writes block tab changes", async () => {
  let selection = { active: "Linked evidence" };
  const read = Promise.resolve().then(() => selection.active);
  selection = navigation(selection.active, "Source");
  assert.equal(selection.active, "Source");
  selection = navigation(selection.active, "Activity");
  assert.equal(await read, "Activity");
  assert.deepEqual(navigation("Source", "Source findings", "write"), { active: "Source" });
  assert.deepEqual(navigation("Source", "Source", "scan"), { active: "Source" });
});

test("replies must match both the current case revision and access grant", () => {
  const reply = { case_revision: 3, access_revision: "grant-a" };
  assert.equal(matchesScope(reply, 3, "grant-a"), true);
  assert.equal(matchesScope(reply, 4, "grant-a"), false);
  assert.equal(matchesScope(reply, 3, "grant-b"), false);
});

for (const timing of ["immediate", "after refresh"]) {
  test(`Findings ${timing} navigates to the original receipt after one submission`, async () => {
    const events = [];
    const states = [];
    let selection = { active: "Source" };
    let release;
    const request = new Promise((resolve) => {
      release = resolve;
    });
    const pending = submitScan(
      source,
      new AbortController().signal,
      (id, key) => {
        events.push([id, key]);
        return request;
      },
      async () => {
        assert.equal(states.at(-1).state, "pending");
        events.push("read");
      },
      (value) => states.push(value),
    );
    if (timing === "immediate") {
      selection = navigation(selection.active, "Activity", "scan");
      selection = navigation(selection.active, "Source findings", "scan");
      assert.deepEqual(selection, { active: "Source", queued: "Source findings" });
    }
    release(saved.id);
    await pending;
    selection = navigation(selection.active, selection.queued ?? "Source findings");
    assert.deepEqual(selection, { active: "Source findings" });
    assert.deepEqual(events, [[source.id, states[0].operation], "read"]);
    assert.equal(states[1].operation, states[0].operation);
    const result = resolveScan(states[1], [source], [unrelated, saved]);
    assert.equal(result.result.id, saved.id);
    assert.match(result.message, /Completed.*1 observation/);
  });
}

test("missing, mismatched, stale, unreviewed and explicit zero are distinct", () => {
  const resolve = (results, current = source) => resolveScan(target, [current], results);
  assert.match(resolve([]).message, /missing/);
  assert.match(resolve([unrelated]).message, /missing/);
  assert.match(resolve([{ ...saved, id: "other" }]).message, /missing/);
  assert.match(resolve([saved], { ...source, data: { snapshot_sha256: "b".repeat(64) } }).message, /changed/);
  const zero = { ...saved, data: { ...saved.data, findings: [] } };
  assert.match(resolve([zero]).message, /Completed.*0 observations/);
  assert.match(resolve([{ ...zero, data: { ...zero.data, coverage: { reviewed: 0 } } }]).message, /No assessment/);
});

test("lost reply, canceled transport, stale revision and validation failure are checked without resubmitting", async () => {
  for (const [failure, expected] of [
    [new Error(), /Receipt unconfirmed/],
    [new DOMException("Stopped", "AbortError"), /Request canceled/],
    [Object.assign(new Error(), { status: 409 }), /changed/],
    [Object.assign(new Error(), { status: 413 }), /storage or transfer limit/],
    [Object.assign(new Error(), { status: 422 }), /failed/],
  ]) {
    const events = [];
    let latest;
    await submitScan(
      source,
      new AbortController().signal,
      async () => {
        events.push("submit");
        throw failure;
      },
      async () => {
        events.push("read");
      },
      (value) => {
        latest = value;
      },
    );
    assert.deepEqual(events, ["submit", "read"]);
    const outcome = resolveScan(latest, [source], []);
    assert.match(outcome.message, expected);
    assert.doesNotMatch(outcome.message, /Completed|0 observations/);
    if (["stale", "capacity", "unconfirmed"].includes(latest.state)) {
      const recovered = resolveScan(latest, [source], [unrelated, saved]);
      assert.equal(recovered.result.id, saved.id);
      assert.match(recovered.message, expected);
      assert.doesNotMatch(recovered.message, /Completed/);
    }
  }
});

test("reload recovers the original operation only for the same source, grant and session", async () => {
  const values = new Map();
  const storage = {
    getItem: (key) => values.get(key),
    setItem: (key, value) => values.set(key, value),
    removeItem: (key) => values.delete(key),
  };
  const signal = new AbortController().signal;
  const session = (grant = "grant-a", revision = 2, sessionId = "session-a") =>
    scanSession("sample-case", revision, grant, sessionId, signal, storage);
  const writer = await session();
  const key = crypto.randomUUID();
  const save = () => writer.save(source.id, source.data.snapshot_sha256, key, 17);
  assert.equal(await save(), true);
  assert.equal(await save(), false);
  const serialized = JSON.stringify([...values]);
  for (const text of ["sample-case", "grant-a", "session-a", source.id, source.data.snapshot_sha256])
    assert.ok(!serialized.includes(text));
  const recovered = await (await session()).recover([{ ...source, id: "wrong" }, source]);
  assert.equal(recovered.snapshotId, source.id);
  assert.equal(recovered.operation, key);
  assert.equal(recovered.version, 17);
  assert.equal(recovered.state, "unconfirmed");
  writer.forget(crypto.randomUUID());
  assert.equal(values.size, 1);
  writer.forget(key);
  assert.equal(values.size, 0);
  await save();
  assert.equal(await (await session("grant-b")).recover([source]), undefined);
  assert.equal(values.size, 0);
  await save();
  assert.equal(await (await session("grant-a", 3)).recover([source]), undefined);
  assert.equal(values.size, 0);
  await save();
  const replaced = await session("grant-a", 2, "session-b");
  assert.equal(await replaced.recover([source]), undefined);
  assert.equal(values.size, 0);
  await save();
  replaced.prune();
  assert.equal(values.size, 0);
  await save();
  const [slot, raw] = [...values][0];
  values.set(slot, JSON.stringify({ ...JSON.parse(raw), expires: Date.now() - 1 }));
  assert.equal(await writer.recover([source]), undefined);
  assert.equal(values.size, 0);
  await save();
  await assert.rejects(writer.recover([{ ...source, id: "wrong" }]), /unavailable/);
  assert.equal(values.size, 0);
});

test("a lost acknowledgment can be confirmed by the original read-only receipt", async () => {
  let writes = 0;
  let key;
  let latest;
  await submitScan(
    source,
    new AbortController().signal,
    async (_, operation) => {
      writes++;
      key = operation;
      throw new Error("lost acknowledgment");
    },
    async (pending) => {
      assert.equal(pending.operation, key);
      assert.equal(pending.version, 9);
      assert.equal(pending.snapshotId, source.id);
      return { ...pending, state: "saved", id: saved.id };
    },
    (value) => {
      latest = value;
    },
    9,
  );
  assert.equal(writes, 1);
  assert.equal(resolveScan(latest, [source], [saved]).result.id, saved.id);
  assert.equal(latest.state, "saved");
});

test("a failed refresh retains its receipt for the next read", async () => {
  const states = [];
  await assert.rejects(
    submitScan(
      source,
      new AbortController().signal,
      async () => saved.id,
      async () => {
        throw new Error("read failed");
      },
      (value) => states.push(value),
    ),
    /read failed/,
  );
  assert.equal(resolveScan(states.at(-1), [source], [saved]).result.id, saved.id);
});

test("late replies and revoked access cannot refresh or publish a result into a new scope", async () => {
  for (const revoked of [true, false]) {
    const owner = new AbortController();
    const emitted = [];
    await assert.rejects(
      submitScan(
        source,
        owner.signal,
        async () => {
          if (revoked) throw Object.assign(new Error("revoked"), { status: 403 });
          owner.abort();
          return saved.id;
        },
        async () => emitted.push("read"),
        (value) => emitted.push(value.state),
      ),
    );
    assert.deepEqual(emitted, ["pending"]);
  }
});
