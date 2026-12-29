import { guardHistory, installHistoryListener } from "./draft-history.ts";
import assert from "node:assert/strict";
import test from "node:test";

function fixture(modern = true, index = 2) {
  const nav = modern ? Object.assign(new EventTarget(), { currentEntry: { index: 2 } }) : undefined;
  const history = {
    length: 3,
    state: { router: "preserved", ...(index === 2 ? {} : { casePosition: index }) },
    replaceState(state, _title, url) {
      this.state = state;
      if (url) browser.location.href = url;
    },
    go(delta) {
      moves.push(delta);
    },
  };
  const moves = [];
  const prompts = [];
  const replacements = [];
  let dirty = true;
  const browser = Object.assign(new EventTarget(), { history, navigation: nav, location: { href: "/case" } });
  const cleanup = guardHistory(
    browser,
    () => dirty,
    (leave) => prompts.push(leave),
    (url) => replacements.push(url),
  );
  const routed = [];
  browser.addEventListener("popstate", () => routed.push(browser.location.href));
  function begin(index, cancelable = true) {
    const event = Object.assign(new Event("navigate", { cancelable }), {
      navigationType: "traverse",
      destination: { sameDocument: true, index },
    });
    nav.dispatchEvent(event);
    return event.defaultPrevented;
  }
  function pop(index, url = index === 2 ? "/case" : "/elsewhere") {
    if (nav) nav.currentEntry.index = index;
    history.state = { casePosition: index };
    browser.location.href = url;
    browser.dispatchEvent(new Event("popstate"));
  }
  return {
    browser,
    replacements,
    routed,
    prompts,
    moves,
    history,
    begin,
    pop,
    cleanup,
    clean: () => {
      dirty = false;
    },
  };
}

test("a pre-hydration listener protects a later editor before synchronous route restoration", () => {
  const f = fixture(false);
  f.cleanup();
  installHistoryListener(f.browser);
  const prompts = [];
  const release = guardHistory(f.browser, () => true, (leave) => prompts.push(leave), assert.fail);
  f.cleanup();
  f.pop(undefined, "/home");
  assert.deepEqual(f.routed, []);
  assert.equal(f.browser.location.href, "/case");
  assert.equal(prompts.length, 1);
  release();
  f.pop(1, "/library");
  assert.deepEqual(f.routed, ["/library"]);
});

test("Back and Forward stop before the router, then replay the exact intended step only on explicit exit", () => {
  const f = fixture();
  assert.equal(f.begin(1), true);
  assert.equal(f.begin(3), true);
  assert.deepEqual(f.moves, []);
  f.prompts.at(-1)();
  assert.deepEqual(f.moves, [1]);
  assert.equal(f.begin(3), false);
  f.pop(3);
  assert.deepEqual(f.routed, ["/elsewhere"]);
});

test("noncancelable traversal restores the original history entry without pushing a duplicate", () => {
  const f = fixture();
  assert.equal(f.begin(0, false), false);
  f.pop(0);
  assert.deepEqual(f.moves, [2]);
  assert.equal(f.begin(2), false);
  f.pop(2);
  assert.deepEqual(f.routed, []);
  assert.equal(f.prompts.length, 1);
  f.prompts[0]();
  assert.deepEqual(f.moves, [2, -2]);
});

test("without the Navigation API, preserve router state and intercept Back in capture phase", () => {
  const f = fixture(false);
  assert.deepEqual(f.history.state, { router: "preserved", casePosition: 2 });
  f.pop(1);
  f.pop(2);
  assert.deepEqual(f.moves, [1]);
  assert.deepEqual(f.routed, []);
  assert.equal(f.prompts.length, 1);
  f.clean();
  f.pop(1);
  assert.deepEqual(f.routed, ["/elsewhere"]);
});

test("a clean or retired case never traps traversal", () => {
  const f = fixture();
  f.cleanup();
  assert.equal(f.begin(1), false);
  f.pop(1);
  assert.deepEqual(f.routed, ["/elsewhere"]);
  assert.deepEqual(f.prompts, []);
});

test("an unfamiliar entry on either side restores the editor without guessing a direction", () => {
  for (const index of [1, 2]) {
    for (const target of [undefined, null, -1, 99, index]) {
      const f = fixture(false, index);
      f.pop(target, "/elsewhere");
      assert.deepEqual(f.moves, []);
      assert.deepEqual(f.routed, []);
      assert.equal(f.browser.location.href, "/case");
      assert.equal(f.history.state.router, "preserved");
      assert.equal(f.prompts.length, 1);
      assert.deepEqual(f.replacements, []);
      f.prompts[0]();
      f.prompts[0]();
      assert.deepEqual(f.replacements, ["/elsewhere"]);
    }
  }
});

test("a canceled unknown jump cannot leave a fabricated cursor behind for a later jump", () => {
  const f = fixture(false);
  f.pop(undefined, "/older");
  f.pop(1, "/newer");
  assert.deepEqual(f.moves, []);
  assert.deepEqual(f.routed, []);
  f.prompts.at(-1)();
  assert.deepEqual(f.replacements, ["/newer"]);
});

test("unmarked targets are never approved implicitly when a guarded view retires", () => {
  const f = fixture(false);
  f.pop(undefined);
  f.cleanup();
  f.prompts[0]();
  assert.deepEqual(f.moves, []);
  assert.deepEqual(f.replacements, []);
  assert.deepEqual(f.routed, []);
});

test("multiple marked jumps are restored even if a pending save finishes during the return", () => {
  const f = fixture(false);
  f.pop(0);
  f.clean();
  f.pop(2);
  assert.deepEqual(f.routed, []);
  f.prompts[0]();
  f.prompts[0]();
  assert.deepEqual(f.moves, [2, -2]);
  f.pop(0);
  assert.deepEqual(f.routed, ["/elsewhere"]);
});

test("rapid noncancelable jumps produce a single decision only after the original URL is restored", () => {
  const f = fixture(false);
  f.pop(1, "/first");
  f.pop(0, "/second");
  assert.deepEqual(f.prompts, []);
  f.pop(2);
  assert.equal(f.prompts.length, 1);
  assert.deepEqual(f.routed, []);
  f.prompts[0]();
  assert.deepEqual(f.moves, [1, 2, -1]);
  f.pop(1, "/first");
  assert.deepEqual(f.routed, ["/first"]);
});

test("a skip link moves the cursor without asking to discard the draft", () => {
  const f = fixture();
  f.pop(3, "/case#content");
  f.pop(2, "/case");
  assert.deepEqual(f.prompts, []);
  assert.deepEqual(f.moves, []);
  assert.equal(f.begin(1), true);
  assert.equal(f.prompts.length, 1);
});
