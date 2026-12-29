import { caseAccess, currentLibraryPage, historicalDestination } from "./access.ts";
import assert from "node:assert/strict";
import test from "node:test";

const write = { session_id: "A", owner_scope: "case-owner", can_write: true };
const read = { ...write, can_write: false };

function fixture(interrupted) {
  const requests = [];
  const views = [];
  const events = [];
  const guard = caseAccess({
    observe(signal) {
      const request = Promise.withResolvers();
      requests.push({ ...request, signal });
      return request.promise;
    },
    hide: () => events.push("hidden"),
    show: () => events.push("shown"),
    admit: (value, signal, sequence) => views.push({ value, signal, sequence }),
    deny: () => events.push("denied"),
    interrupted,
  });
  async function check(value) {
    const pending = guard.refresh();
    requests.at(-1).resolve(value);
    await pending;
  }
  return { guard, requests, views, events, check };
}

test("timeouts and dropped rechecks keep the same editor hidden and writes suspended until retry", async () => {
  for (const failure of [
    new DOMException("deadline", "TimeoutError"),
    new TypeError("dropped"),
    { status: 408 },
    { status: 503 },
  ]) {
    const { guard, requests, views, events, check } = fixture(() => events.push("interrupted"));
    await check(write);
    const original = views[0].signal;
    const pending = guard.refresh();
    const action = guard.permit(original);
    requests.at(-1).reject(failure);
    await pending;
    assert.equal(await action, false);
    assert.equal(await guard.permit(original), false);
    assert.equal(original.aborted, false);
    assert.deepEqual(events.slice(-2), ["hidden", "interrupted"]);
    await check(write);
    assert.equal(views.length, 1);
    assert.equal(await guard.permit(original), true);
    assert.equal(events.at(-1), "shown");
    guard.close();
  }
});

test("access denial after an interruption retires the previous grant", async () => {
  const { guard, requests, views, events, check } = fixture(() => events.push("interrupted"));
  await check(write);
  for (const status of [408, 403]) {
    const pending = guard.refresh();
    requests.at(-1).reject({ status });
    await pending;
  }
  assert.equal(events.at(-1), "denied");
  assert.equal(views[0].signal.aborted, true);
  assert.equal(guard.refresh(), undefined);
});

test("focus after a file dialog hides content and holds upload until the same grant returns", async () => {
  const { guard, requests, views, events, check } = fixture();
  await check(write);
  const original = views[0].signal;
  const pending = guard.refresh();
  assert.equal(events.at(-1), "hidden");
  let sent = false;
  const action = guard.permit(original).then((ok) => {
    sent = ok;
  });
  await Promise.resolve();
  assert.equal(sent, false);
  requests.at(-1).resolve(write);
  await Promise.all([pending, action]);
  assert.equal(events.at(-1), "shown");
  assert.equal(sent, true);
  assert.equal(views.length, 1);
  assert.equal(original.aborted, false);
  guard.close();
});

test("read-only access denies writes and retires an in-flight writer across write/read/write", async () => {
  const { guard, views, check } = fixture();
  await check(write);
  const writer = views[0].signal;
  const downgrade = check(read);
  const queued = guard.permit(writer);
  await downgrade;
  assert.equal(writer.aborted, true);
  assert.equal(await queued, false);
  assert.equal(await guard.permit(views[1].signal), false);
  await check(write);
  assert.equal(await guard.permit(writer), false);
  assert.equal(await guard.permit(views[2].signal), true);
  assert.deepEqual(
    views.map((view) => view.sequence),
    [1, 2, 3],
  );
  guard.close();
});

test("case denial and session replacement cannot be undone by late successful responses", async () => {
  for (const outcome of ["denied", "replaced", "owner"]) {
    const { guard, requests, views, events, check } = fixture();
    await check(write);
    const old = guard.refresh();
    const request = requests.at(-1);
    guard.suspend();
    assert.equal(request.signal.aborted, true);
    assert.equal(await guard.permit(views[0].signal), false);
    const current = guard.refresh();
    if (outcome === "denied") requests.at(-1).reject(new Error("403"));
    if (outcome === "replaced") requests.at(-1).resolve({ ...write, session_id: "B" });
    if (outcome === "owner") requests.at(-1).resolve({ ...write, owner_scope: "other" });
    await current;
    request.resolve(write);
    await old;
    assert.equal(events.at(-1), "denied");
    assert.equal(views[0].signal.aborted, true);
    assert.equal(views.length, 1);
    assert.equal(guard.refresh(), undefined);
  }
});

test("an old case cannot publish a late grant after unmount", async () => {
  const { guard, requests, events, views } = fixture();
  const pending = guard.refresh();
  guard.close();
  requests[0].resolve(write);
  await pending;
  assert.deepEqual(events, ["hidden"]);
  assert.deepEqual(views, []);
});

test("historical links preserve a single decimal ID without forwarding arbitrary parameters", () => {
  const list = "/cases/?source=historical";
  assert.equal(historicalDestination("?case=123&other=data"), list + "&id=123");
  for (const query of ["", "?case=0", "?case=01", "?case=1&case=2", "?case=12%2F..", "?case=99999999999999999999"]) {
    assert.equal(historicalDestination(query), list);
  }
});

test("reconfirmed sessions hide old library pages, including late responses to the same cursor", async () => {
  const pages = [
    { accessVersion: 1, data: { items: [{ title: "Retired", objective: "Old objective" }], next_cursor: "next" } },
    { accessVersion: 2, data: { items: [], next_cursor: null } },
  ];
  let visible = false;
  let version = 0;
  let mounts = 0;
  const guard = caseAccess({
    observe: async () => write,
    hide: () => {
      visible = false;
    },
    admit: () => {
      mounts++;
    },
    show: () => {
      visible = true;
      version++;
    },
    deny: () => assert.fail("unexpected denial"),
  });
  await guard.refresh();
  assert.equal(currentLibraryPage(pages[0], version).items.length, 1);
  guard.suspend();
  assert.equal(visible, false);
  await guard.refresh();
  assert.equal(mounts, 1);
  assert.equal(currentLibraryPage(pages[0], version), undefined);
  assert.deepEqual(currentLibraryPage(pages[1], version).items, []);
  assert.equal(currentLibraryPage(pages[0], version), undefined);
  guard.close();
});
