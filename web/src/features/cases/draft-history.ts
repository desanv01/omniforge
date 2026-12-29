type Navigation = EventTarget & { currentEntry: { index: number } };
type Traversal = Event & {
  navigationType: string;
  destination: { sameDocument: boolean; index: number; url: string };
};

// Section changes replace the URL and may drop custom history state. Keep
// only the numeric cursor and which case owns it, never form or file data.
const cursors = new WeakMap<History, { index: number | null; length: number; id: string | null }>();
function markEntry(browser: Window, index: number | undefined) {
  const { history } = browser;
  const id = new URLSearchParams(browser.location.search).get("id");
  const last = cursors.get(history);
  const replaced = id && last?.id === id && last.length === history.length;
  const cursor = history.state?.casePosition === null ? null : (index ?? (replaced ? last.index : history.length - 1));
  if (history.state?.casePosition !== cursor) history.replaceState({ ...history.state, casePosition: cursor }, "");
  cursors.set(history, { index: cursor, length: history.length, id });
  return cursor ?? undefined;
}

type Binding = { pop?: (event: PopStateEvent) => void };
const bindings = new WeakMap<Window, Binding>();

// Keep the native listener in its original position across route changes.
// With no active case it leaves navigation entirely to the router.
export function installHistoryListener(browser: Window) {
  const existing = bindings.get(browser);
  if (existing) return existing;
  const binding: Binding = {};
  browser.addEventListener("popstate", (event) => binding.pop?.(event), { capture: true });
  bindings.set(browser, binding);
  return binding;
}

// Own the traversal before the router can change the keyed session. A
// noncancelable history move has to be undone in popstate capture, not by
// pushing the case again (which would erase the Forward stack).
export function guardHistory(
  browser: Window,
  dirty: () => boolean,
  ask: (leave: () => void) => void,
  replace: (url: string) => void,
) {
  const { history } = browser;
  const nav = (browser as Window & { navigation?: Navigation }).navigation;
  const position = (): number | undefined => {
    const index = nav ? nav.currentEntry?.index : history.state?.casePosition;
    return Number.isSafeInteger(index) && index >= 0 && (nav || index < history.length) ? index : undefined;
  };
  let origin = nav ? position() : markEntry(browser, position());
  const editor = { href: browser.location.href, state: history.state };
  const fragmentOnly = (href: string) =>
    !!href && href !== editor.href && href.split("#", 1)[0] === editor.href.split("#", 1)[0];
  let approved: number | undefined;
  let restoring: { target: number; href: string } | undefined;
  let active = true;

  function prompt(target: number | undefined, href: string) {
    let used = false;
    ask(() => {
      if (used || !active || restoring || approved !== undefined || browser.location.href !== editor.href) return;
      used = true;
      if (origin === undefined || target === undefined || target === origin || position() !== origin) {
        replace(href);
        return;
      }
      approved = target;
      history.go(target - origin);
    });
  }
  function navigate(event: Event) {
    const { navigationType, destination } = event as Traversal;
    if (
      navigationType !== "traverse" ||
      !destination.sameDocument ||
      (!restoring && fragmentOnly(destination.url)) ||
      destination.index === origin ||
      destination.index === approved ||
      !event.cancelable ||
      !dirty()
    )
      return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (restoring) return;
    prompt(destination.index >= 0 ? destination.index : undefined, destination.url);
  }
  function pop(event: PopStateEvent) {
    const target = position();
    const href = browser.location.href;
    if (!restoring && fragmentOnly(href)) {
      origin = target;
      editor.href = href;
      editor.state = history.state;
      approved = undefined;
      return;
    }
    if (restoring && target === origin && href === editor.href) {
      event.stopImmediatePropagation();
      const requested = restoring;
      restoring = undefined;
      prompt(requested.target, requested.href);
      return;
    }
    if ((approved !== undefined && approved === target) || (!restoring && !dirty())) {
      approved = undefined;
      if (!nav && target === undefined) history.replaceState({ ...history.state, casePosition: null }, "");
      return;
    }
    event.stopImmediatePropagation();
    if (target === origin && href === editor.href) return;
    approved = undefined;
    if (origin === undefined || target === undefined || target === origin) {
      // Legacy history exposes neither direction nor distance for an
      // unfamiliar slot. Restore the editor in that slot, leaving Forward
      // intact. Keep the destination in memory for an explicit exit only.
      origin = undefined;
      const requested = restoring ?? { target, href };
      restoring = undefined;
      history.replaceState({ ...editor.state, casePosition: null }, "", editor.href);
      if (!nav) markEntry(browser, undefined);
      prompt(requested.target, requested.href);
    } else {
      // Don't offer Save or Discard against a transient URL. Coalesce
      // repeated jumps until the browser reports the editor again.
      restoring ??= { target, href };
      history.go(origin - target);
    }
  }
  nav?.addEventListener("navigate", navigate, { capture: true });
  const binding = installHistoryListener(browser);
  binding.pop = pop;
  return () => {
    active = false;
    nav?.removeEventListener("navigate", navigate, { capture: true });
    if (binding.pop === pop) binding.pop = undefined;
  };
}
