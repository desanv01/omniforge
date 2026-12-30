import { createContext, type ReactNode, type RefObject, useContext, useLayoutEffect, useRef, useState } from "react";

import { useRouter } from "next/navigation";

import { Button } from "@/components/ui/button";

import { guardHistory } from "./draft-history";

type Actions = {
  signal: AbortSignal;
  dirty: boolean;
  discardable: boolean;
  save?: (confirmed: () => void) => void;
};
const CurrentDraft = createContext<RefObject<Actions | null> | null>(null);

export function useDraftActions(actions: Actions) {
  const ref = useContext(CurrentDraft);
  useLayoutEffect(() => {
    if (!ref) return;
    ref.current = actions;
    return () => {
      ref.current = null;
    };
  });
}

type Decision = { leave: () => void; restoreFocus: () => void; actions?: Actions };

export function returnToField(field: HTMLElement | null) {
  const input = field instanceof HTMLTextAreaElement || field instanceof HTMLInputElement ? field : null;
  const start = input?.selectionStart;
  const end = input?.selectionEnd;
  const direction = input?.selectionDirection;
  return () => {
    if (!field?.isConnected || !field.getClientRects().length || field.matches(":disabled")) return;
    field.focus({ preventScroll: true });
    if (input && input === document.activeElement && typeof start === "number" && typeof end === "number")
      input.setSelectionRange(start, end, direction ?? undefined);
    if (field === document.activeElement) field.scrollIntoView({ block: "nearest", inline: "nearest" });
  };
}

// The decision belongs to the page, outside the session keyed by case ID.
// Text, file objects and citation identity stay in their original editor.
export function DraftGuard({ children, route, enabled }: { children: ReactNode; route: string; enabled: boolean }) {
  const router = useRouter();
  const root = useRef<HTMLDivElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const lastField = useRef<HTMLElement | null>(null);
  const exitVersion = useRef(0);
  const actions = useRef<Actions | null>(null);
  const [decision, setDecision] = useState<Decision>();

  useLayoutEffect(() => {
    if (!enabled) return;
    const dirty = () => !!actions.current?.dirty || !!root.current?.querySelector('[data-case-dirty="true"]');
    const ask = (leave: () => void) => {
      exitVersion.current++;
      window.dispatchEvent(new Event("omniforge:close-navigation"));
      const active = document.activeElement;
      let focus = active instanceof HTMLElement ? active : null;
      if ((!focus || focus === document.body || focus.closest("a[href]")) && lastField.current?.getClientRects().length)
        focus = lastField.current;
      const restoreFocus = returnToField(focus);
      const current = actions.current ?? undefined;
      setDecision((prior) => prior ?? { leave, restoreFocus, actions: current });
    };
    const onClick = (event: MouseEvent) => {
      if (
        event.defaultPrevented ||
        event.ctrlKey ||
        event.metaKey ||
        event.shiftKey ||
        event.altKey ||
        event.button !== 0
      )
        return;
      const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
      if (
        !link ||
        link.target === "_blank" ||
        link.hasAttribute("download") ||
        link.getAttribute("href")?.startsWith("#") ||
        link.hasAttribute("data-case-section") ||
        link.closest("[data-workspace-switch]") ||
        !dirty()
      )
        return;
      const target = new URL(link.href);
      if (target.origin !== location.origin) return; // Native leave warning for cross-document links.
      event.preventDefault();
      event.stopPropagation();
      if (target.pathname === location.pathname && target.searchParams.toString() === route) return;
      ask(() => router.push(target.href));
    };
    const onExit = (event: BeforeUnloadEvent) => {
      if (dirty()) {
        exitVersion.current++;
        event.preventDefault();
        event.returnValue = true;
      }
    };
    const onVisibilityChange = () => {
      if (document.hidden) exitVersion.current++;
    };
    const release = guardHistory(window, dirty, ask, (href) => router.replace(href));
    document.addEventListener("click", onClick, true);
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("beforeunload", onExit);
    return () => {
      release();
      exitVersion.current++;
      lastField.current = null;
      document.removeEventListener("click", onClick, true);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("beforeunload", onExit);
      setDecision(undefined);
    };
  }, [enabled, router, route]);

  useLayoutEffect(() => {
    if (!decision) return;
    const modal = dialog.current;
    const close = () => setDecision(undefined);
    const signal = decision.actions?.signal;
    if (signal?.aborted) return close();
    signal?.addEventListener("abort", close);
    modal?.showModal();
    return () => {
      modal?.close();
      signal?.removeEventListener("abort", close);
    };
  }, [decision]);

  function stay() {
    exitVersion.current++;
    dialog.current?.close();
    setDecision(undefined);
    decision?.restoreFocus();
  }
  function resolve(save: boolean) {
    const current = actions.current;
    if (
      !decision ||
      !current ||
      current.signal.aborted ||
      current.signal !== decision.actions?.signal ||
      document.hidden ||
      root.current?.querySelector("[hidden] [data-case-dirty], [data-case-dirty] [data-case-dirty=true]")
    ) {
      stay();
      return;
    }
    stay();
    if (!current.discardable) return;
    const version = exitVersion.current;
    if (save)
      current.save?.(() => {
        if (version === exitVersion.current && !current.signal.aborted) decision.leave();
      });
    else decision.leave();
  }

  return (
    <CurrentDraft.Provider value={actions}>
      <div
        ref={root}
        className="contents"
        onFocusCapture={(event) => {
          if (event.target.matches("textarea, input") && event.target.closest("[data-case-dirty]"))
            lastField.current = event.target;
        }}
      >
        {children}
      </div>
      {decision && (
        <dialog
          ref={dialog}
          aria-labelledby="draft-exit-title"
          onCancel={stay}
          className="m-auto w-[min(94vw,28rem)] space-y-4 rounded-xl border bg-background p-5 text-foreground shadow-xl backdrop:bg-black/45"
        >
          <h2 id="draft-exit-title" className="font-semibold text-lg">
            Leave this case?
          </h2>
          <p>
            {decision.actions?.discardable
              ? "Leaving will discard your unsaved changes and pending file selections."
              : "Finish pending work or save or discard your edits before leaving this case."}
          </p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" onClick={stay}>
              Stay
            </Button>
            {decision.actions?.save && (
              <Button variant="outline" onClick={() => resolve(true)}>
                Save and leave
              </Button>
            )}
            {decision.actions?.discardable && (
              <Button variant="destructive" onClick={() => resolve(false)}>
                Discard and leave
              </Button>
            )}
          </div>
        </dialog>
      )}
    </CurrentDraft.Provider>
  );
}
