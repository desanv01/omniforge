type Navigation = EventTarget & { currentEntry: { index: number } };
type Traversal = Event & {
  navigationType: string;
  destination: { sameDocument: boolean; index: number };
};

// Section changes replace the URL and may drop custom history state. Keep
// only the numeric cursor and which case owns it, never form or file data.
const cursors = new WeakMap<History, { index: number; length: number; id: string | null }>();
function markEntry(browser: Window, index?: number) {
  const { history } = browser;
  const id = new URLSearchParams(browser.location.search).get("id");
  const last = cursors.get(history);
  const replaced = id && last?.id === id && last.length === history.length;
  const cursor = index ?? (replaced ? last.index : history.length - 1);
  if (history.state?.casePosition !== cursor) history.replaceState({ ...history.state, casePosition: cursor }, "");
  cursors.set(history, { index: cursor, length: history.length, id });
  return cursor;
}

// Own the traversal before the router can change the keyed session. A
// noncancelable history move has to be undone in popstate capture, not by
// pushing the case again (which would erase the Forward stack).
export function guardHistory(browser: Window, dirty: () => boolean, ask: (leave: () => void) => void) {
  const { history } = browser;
  const nav = (browser as Window & { navigation?: Navigation }).navigation;
  const position = (): number | undefined => {
    const index = nav?.currentEntry?.index ?? history.state?.casePosition;
    return Number.isSafeInteger(index) && index >= 0 ? index : undefined;
  };
  const origin = nav ? (position() ?? history.length - 1) : markEntry(browser, position());
  let approved: number | undefined;
  let restoring = false;
  let active = true;

  function prompt(target: number) {
    ask(() => {
      if (!active || restoring || approved !== undefined || position() !== origin) return;
      approved = target;
      history.go(target - origin);
    });
  }
  function navigate(event: Event) {
    const { navigationType, destination } = event as Traversal;
    if (
      navigationType !== "traverse" ||
      !destination.sameDocument ||
      destination.index === origin ||
      destination.index === approved ||
      !event.cancelable ||
      !dirty()
    )
      return;
    event.preventDefault();
    event.stopImmediatePropagation();
    prompt(destination.index);
  }
  function pop(event: PopStateEvent) {
    // Old viewers lack entry indexes. Stamp app entries on arrival. If the
    // next slot was created before the guard, use the remaining Forward slot
    // rather than requesting a nonexistent move past the top of the stack.
    const target = position() ?? markEntry(browser, origin + (origin < history.length - 1 ? 1 : -1));
    if (restoring && target === origin) {
      event.stopImmediatePropagation();
      restoring = false;
      return;
    }
    if (approved === target || !dirty()) {
      approved = undefined;
      return;
    }
    if (target === origin) return;
    event.stopImmediatePropagation();
    restoring = true;
    history.go(origin - target);
    prompt(target);
  }
  nav?.addEventListener("navigate", navigate, { capture: true });
  browser.addEventListener("popstate", pop, { capture: true });
  return () => {
    active = false;
    nav?.removeEventListener("navigate", navigate, { capture: true });
    browser.removeEventListener("popstate", pop, { capture: true });
  };
}
