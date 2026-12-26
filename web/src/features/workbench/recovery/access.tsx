"use client";

import { LinkedIdentity } from "@/features/workbench/access/identity";
import { useLayoutEffect, useRef, useState } from "react";

import { ChevronDown, KeyRound } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { date, Notice } from "@/features/cases/common";

import { enroll, passwordLength, RecoveryFailure, type RecoveryStatus, readStatus } from "./api";

const descriptions = {
  unenrolled: "No recovery factor is active. Enroll while your local password still works.",
  enrolled:
    "Keep your factor separate from this computer and its backups. A password change requires fresh enrollment.",
  locked: "Five checks failed. Wait 15 minutes before recovery, or replace the factor while signed in.",
  stale: "The local password changed. Enroll again to restore recovery.",
  consumed: "The factor was used. Enroll a new one to restore recovery.",
  unavailable: "Check the original Windows account and preserve this installation. Do not repeat setup.",
};

type AccessProps = { session: string; signal: AbortSignal };

function AccessPanel({ session, signal }: AccessProps) {
  const [local, setLocal] = useState(true);
  const [status, setStatus] = useState<RecoveryStatus>();
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const [issued, setIssued] = useState(false);
  const password = useRef<HTMLInputElement>(null);
  const factor = useRef<HTMLElement>(null);
  const done = useRef<HTMLButtonElement>(null);
  const controller = useRef<AbortController | null>(null);
  const pending = useRef(false);

  useLayoutEffect(() => {
    const scope = new AbortController();
    controller.current = scope;
    const input = password.current;
    const output = factor.current;
    function erase() {
      if (input) input.value = "";
      if (password.current) password.current.value = "";
      if (output) output.textContent = "";
      scope.abort();
    }
    // The session view remounts Home only after a successful focus check.
    // Clear the DOM synchronously while a page may enter the back/forward cache.
    signal.addEventListener("abort", erase, { signal: scope.signal });
    for (const event of ["pagehide", "omniforge:signing-out", "omniforge:auth-lost"])
      window.addEventListener(event, erase, { signal: scope.signal });
    document.addEventListener(
      "visibilitychange",
      () => {
        if (document.hidden) erase();
      },
      { signal: scope.signal },
    );
    if (signal.aborted || document.hidden) erase();
    void readStatus(session, scope.signal)
      .then((result) => {
        if (!scope.signal.aborted) setStatus(result);
      })
      .catch(() => {
        if (!scope.signal.aborted)
          setError("Recovery status unavailable. Check your local sign-in and Windows account.");
      })
      .finally(() => {
        if (!scope.signal.aborted) setBusy(false);
      });
    return erase;
  }, [session, signal]);

  useLayoutEffect(() => {
    if (issued) done.current?.focus();
  }, [issued]);

  async function submit() {
    const active = controller.current?.signal;
    if (!active || active.aborted || busy || pending.current || !status || issued || !password.current) return;
    const value = password.current.value;
    password.current.value = "";
    if (!value || passwordLength(value) > 72) {
      setError("Enter your current password, up to 72 UTF-8 bytes.");
      return;
    }
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await enroll(session, status.revision, value, active);
      if (active.aborted || document.hidden || !factor.current) return;
      setStatus(result.current);
      // Keep the one-time text out of component props, live regions and storage.
      factor.current.textContent = result.factor;
      setIssued(true);
    } catch (failure) {
      if (active.aborted) return;
      setStatus(undefined);
      const code = failure instanceof RecoveryFailure ? failure.status : 0;
      if (code === 401 || code === 400)
        setError("Check your local password and session. Reopen Access to check the current status.");
      else if (code === 409)
        setError("Recovery changed. Reopen Access and review the current status before replacing the factor.");
      else if (code === 403)
        setError("Recovery is unavailable. Verify the original Windows account and preserve this installation.");
      else setError("Enrollment is unconfirmed. Restart Workbench and check Access before replacing a missing factor.");
    } finally {
      pending.current = false;
      if (!active.aborted) setBusy(false);
    }
  }

  const replacing = status?.state === "enrolled" || status?.state === "locked";
  return (
    <div id="workbench-access" className="space-y-3 pt-3">
      <h3 className="font-semibold">Local password recovery</h3>
      <p>Recovery requires this installation, the Windows account you enroll with and a single-use factor.</p>
      {busy && <p role="status">{status ? "Verifying enrollment…" : "Checking recovery status…"}</p>}
      {error && <Notice>{error}</Notice>}
      {status && (
        <>
          <p role="status" className="text-muted-foreground">
            <strong className="text-foreground capitalize">{status.state}</strong>
            {status.updated_at && <> · {date(status.updated_at)}</>}
            {replacing && <span className="block">Recovery attempts remaining · {status.attempts_remaining} of 5</span>}
          </p>
          <p>{descriptions[status.state]}</p>
        </>
      )}
      <div hidden={!issued} className="space-y-3 rounded-lg border p-3">
        <p className="font-medium">Save this factor now. It appears only once.</p>
        <p>Keep it offline and private. Leaving this window can clear it. Avoid screenshots or shared notes.</p>
        <code
          id="single-use-factor"
          ref={factor}
          className="block select-all break-all rounded bg-muted p-2 font-mono"
        />
        <Button
          ref={done}
          variant="outline"
          onClick={() => {
            if (factor.current) factor.current.textContent = "";
            setIssued(false);
          }}
        >
          Hide factor
        </Button>
      </div>
      {local && status && !issued && status.state !== "unavailable" && (
        <form
          autoComplete="off"
          className="grid gap-3"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <label htmlFor="recovery-current" className="grid gap-1.5 font-medium">
            Current local password
            <Input id="recovery-current" ref={password} required type="password" autoComplete="off" disabled={busy} />
          </label>
          {replacing && <p>Replacement retires the previous factor immediately.</p>}
          <Button type="submit" disabled={busy} className="justify-self-start">
            {replacing ? "Replace factor" : "Enroll recovery"}
          </Button>
        </form>
      )}
      {!issued && !busy && <LinkedIdentity session={session} signal={signal} onLocal={setLocal} />}
    </div>
  );
}

export function AccessSettings(props: AccessProps) {
  const [open, setOpen] = useState(false);
  return (
    <section aria-labelledby="settings" className="border-t pt-4">
      <h2 id="settings" className="mb-3 font-semibold text-xl tracking-tight">
        Settings
      </h2>
      <Button
        variant="outline"
        className="w-full justify-start"
        aria-expanded={open}
        aria-controls={open ? "workbench-access" : undefined}
        onClick={() => setOpen(!open)}
      >
        <KeyRound aria-hidden /> Access <ChevronDown aria-hidden className={open ? "ms-auto rotate-180" : "ms-auto"} />
      </Button>
      {open && <AccessPanel {...props} />}
    </section>
  );
}
