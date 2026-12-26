"use client";

import { useLayoutEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Notice } from "@/features/cases/common";

import { changeLink, type Identity, identity, start } from "./api";

type Props = { session: string; signal: AbortSignal; onLocal?: (local: boolean) => void };

export function LinkedIdentity({ session, signal, onLocal }: Props) {
  const [current, setCurrent] = useState<Identity>();
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);
  const password = useRef<HTMLInputElement>(null);
  const controller = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    const scope = new AbortController();
    controller.current = scope;
    function clear() {
      if (password.current) password.current.value = "";
      scope.abort();
    }
    signal.addEventListener("abort", clear, { signal: scope.signal });
    window.addEventListener("pagehide", clear, { signal: scope.signal });
    document.addEventListener(
      "visibilitychange",
      () => {
        if (document.hidden) clear();
      },
      { signal: scope.signal },
    );
    if (signal.aborted || document.hidden) clear();
    void identity(session, scope.signal)
      .then((result) => {
        if (scope.signal.aborted) return;
        onLocal?.(result.local);
        setCurrent(result);
      })
      .catch(() => {
        if (!scope.signal.aborted) setFailed(true);
      });
    return clear;
  }, [session, signal, onLocal]);

  async function act() {
    const active = controller.current?.signal;
    if (!active || active.aborted || pending.current || !current?.available || !current.local || failed) return;
    pending.current = true;
    setBusy(true);
    setMessage("");
    try {
      if (!current.pending && !current.linked) {
        if (!current.ready) throw new Error();
        await start(active, { session, revision: current.revision });
        return;
      }
      if (!password.current) throw new Error();
      const value = password.current.value;
      password.current.value = "";
      const result = await changeLink(session, current, value, active);
      if (active.aborted) return;
      setCurrent(result);
      setMessage(result.linked ? "Keycloak account linked." : "Link removed. Local sign-in remains available.");
    } catch {
      if (active.aborted) return;
      setCurrent(undefined);
      setFailed(true);
    }
    if (!active.aborted) {
      pending.current = false;
      setBusy(false);
    }
  }

  if (failed)
    return (
      <Notice>
        Keycloak status unconfirmed. Check your local sign-in and reopen Access before trying another change.
      </Notice>
    );
  if (!current) return <p role="status">Checking sign-in options…</p>;
  if (!current.available)
    return <p className="border-t pt-3 text-muted-foreground">Optional Keycloak sign-in is off.</p>;
  const confirm = current.linked || !!current.pending;
  const label = current.linked ? "Unlink account" : "Confirm link";
  return (
    <section aria-labelledby="local-issuer" className="grid min-w-0 gap-3 border-t pt-3">
      <h3 id="local-issuer" className="font-semibold">
        Local Keycloak sign-in
      </h3>
      <p role="status">{message || (current.linked ? "A link is saved." : "No account is linked.")}</p>
      {current.linked && (
        <p>Changing your password or factor breaks sign-in with a saved link. Unlink and link again after a change.</p>
      )}
      {!current.local && <p>Sign in with your local password to manage recovery and account links.</p>}
      {current.local && !current.linked && !current.ready && (
        <p>Linking requires active local recovery and a verified installation backup.</p>
      )}
      {current.local && !confirm && current.ready && (
        <>
          <p>
            Choose a disposable account on this computer. Return to Access to check its identity before approving the
            link.
          </p>
          <Button
            type="button"
            variant="outline"
            className="h-auto max-w-full justify-self-start whitespace-normal"
            disabled={busy}
            onClick={() => void act()}
          >
            Choose Keycloak account
          </Button>
        </>
      )}
      {current.local && confirm && (
        <form
          autoComplete="off"
          className="grid min-w-0 gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            void act();
          }}
        >
          {current.pending && (
            <>
              <p>Confirm only if these identifiers match your selected account. Linking lets it open this workspace.</p>
              <dl className="space-y-1 bg-muted rounded-lg p-3">
                <dt>Issuer</dt>
                <dd dir="ltr" className="break-all font-mono text-xs">
                  {current.pending.issuer}
                </dd>
                <dt>Subject</dt>
                <dd dir="ltr" className="break-all font-mono text-xs">
                  {current.pending.subject}
                </dd>
              </dl>
            </>
          )}
          {current.linked && <p>Unlinking stops Keycloak sign-in here. Your local password and cases stay in place.</p>}
          <label htmlFor="identity-password" className="grid gap-1.5 font-medium">
            Local password for this change
            <Input ref={password} id="identity-password" type="password" required autoComplete="off" disabled={busy} />
          </label>
          <Button className="justify-self-start" type="submit" disabled={busy}>
            {busy ? "Checking…" : label}
          </Button>
        </form>
      )}
    </section>
  );
}
