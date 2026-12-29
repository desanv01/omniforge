import assert from "node:assert/strict";
import test from "node:test";
import { auth } from "./auth.ts";

function fixture(t, workbench) {
  const events = [];
  const requests = [];
  const responses = [Response.json({ initialized: true, integrated: true, defense: true, review: true, workbench })];
  const globals = {
    window: {
      dispatchEvent: (event) => events.push(event.type),
      location: { replace: (path) => events.push(path) },
    },
    localStorage: { removeItem() {} },
    document: {},
    BroadcastChannel: class {
      postMessage(value) { events.push(value); }
      close() {}
    },
    fetch: async (path, options) => {
      requests.push({ path, options });
      return responses.shift();
    },
  };
  for (const [name, value] of Object.entries(globals)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, value });
    t.after(() => {
      if (previous) Object.defineProperty(globalThis, name, previous);
      else delete globalThis[name];
    });
  }
  return { events, requests, responses };
}

test("a focus probe cannot retarget Workbench account actions or retire the newer view", async (t) => {
  const { events, requests, responses } = fixture(t, true);
  await auth.status();
  const controller = new AbortController();
  auth.bindOwnerView("first", controller.signal);
  responses.push(Response.json({
    authenticated: true, session_id: "second", expires_at: new Date(Date.now() + 60_000).toISOString(),
  }));
  assert.equal((await auth.session()).session_id, "second");
  assert.deepEqual(auth.ownerActionHeaders(), { "X-OmniForge-Session": "first" });
  responses.push(new Response(null, { status: 401 }));
  await auth.logout();
  assert.equal(requests.at(-1).path, "/api/auth/logout");
  assert.deepEqual(requests.at(-1).options.headers, { "X-OmniForge-Session": "first" });
  assert.deepEqual(events, ["omniforge:signing-out", "omniforge:logout-failed"]);
  controller.abort();
  assert.throws(() => auth.ownerActionHeaders(), /Refresh/);
  await auth.logout();
  assert.equal(requests.length, 3);
});

for (const workbench of [true, false]) {
  test(`active ${workbench ? "Workbench" : "legacy"} sign-out retires views`, async (t) => {
    const { events, requests, responses } = fixture(t, workbench);
    await auth.status();
    auth.bindOwnerView("active", new AbortController().signal);
    responses.push(new Response(null, { status: workbench ? 200 : 401 }));
    await auth.logout();
    assert.deepEqual(requests.at(-1).options.headers, workbench ? { "X-OmniForge-Session": "active" } : {});
    assert.deepEqual(events, ["omniforge:signing-out", "retire", "/login"]);
  });
}
