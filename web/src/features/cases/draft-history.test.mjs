import { guardHistory } from "./draft-history.ts";
import assert from "node:assert/strict";
import test from "node:test";

function fixture(modern = true, index = 2) {
  const nav = modern ? Object.assign(new EventTarget(), { currentEntry: { index: 2 } }) : undefined;
  const history = {
    length: 3,
    state: { router: "preserved", ...(index === 2 ? {} : { casePosition: index }) },
    replaceState(state) {
      this.state = state;
    },
    go(delta) {
      moves.push(delta);
    },
  };
  const moves = [];
  const prompts = [];
  let dirty = true;
  const browser = Object.assign(new EventTarget(), { history, navigation: nav, location: { href: "/case" } });
  const cleanup = guardHistory(
    browser,
    () => dirty,
    (leave) => prompts.push(leave),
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
  function pop(index) {
    if (nav) nav.currentEntry.index = index;
    history.state = { casePosition: index };
    browser.location.href = index === 2 ? "/case" : "/elsewhere";
    browser.dispatchEvent(new Event("popstate"));
  }
  return {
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

test("an unmarked Forward target above a marked entry is restored by moving back", () => {
  const f = fixture(false, 1);
  f.pop(undefined);
  assert.deepEqual(f.moves, [-1]);
  f.pop(1);
  assert.deepEqual(f.routed, []);
  f.prompts[0]();
  assert.deepEqual(f.moves, [-1, 1]);
});
