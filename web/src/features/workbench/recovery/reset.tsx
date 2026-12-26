"use client";

import { useLayoutEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { auth } from "@/lib/auth";

import { passwordLength, RecoveryFailure, reset } from "./api";

type Field = "factor" | "proof" | "replacement" | "confirmation";
const fields: Record<Field, string> = {
  factor: "Saved recovery factor",
  proof: "Console proof",
  replacement: "New local password",
  confirmation: "Confirm new local password",
};

function read(form: HTMLFormElement, field: Field) {
  const input = form.elements.namedItem(`reset-${field}`);
  return input instanceof HTMLInputElement ? input.value : "";
}

export function ResetPassword({ close }: { close: (complete: boolean) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [uncertain, setUncertain] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const pending = useRef<AbortController | null>(null);
  const completed = useRef(false);
  useLayoutEffect(() => {
    const current = form.current;
    current?.querySelector("input")?.focus();
    function clear() {
      current?.reset();
      pending.current?.abort();
    }
    function retire() {
      if (completed.current) return;
      clear();
      window.location.replace("/login/");
    }
    function restored(event: PageTransitionEvent) {
      if (event.persisted) retire();
    }
    const channel = new BroadcastChannel("omniforge-owner");
    channel.onmessage = retire;
    window.addEventListener("pagehide", clear);
    window.addEventListener("pageshow", restored);
    return () => {
      window.removeEventListener("pagehide", clear);
      window.removeEventListener("pageshow", restored);
      channel.close();
      clear();
    };
  }, []);
  async function submit(current: HTMLFormElement) {
    if (pending.current || uncertain) return;
    const factor = read(current, "factor");
    const proof = read(current, "proof");
    const password = read(current, "replacement");
    const bytes = passwordLength(password);
    if (!/^[A-Za-z0-9_-]{43}$/.test(factor) || !/^[A-Z2-7]{16}$/.test(proof)) {
      setError("Enter the 43-character factor and a 16-character console proof in uppercase.");
      return;
    }
    if (!password.trim() || bytes < 12 || bytes > 72 || password !== read(current, "confirmation")) {
      setError("Enter the same nonblank password twice. Use 12 to 72 UTF-8 bytes.");
      return;
    }
    current.reset();
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      await reset(factor, proof, password, controller.signal);
      if (controller.signal.aborted) return;
      completed.current = true;
      auth.retire();
      close(true);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof RecoveryFailure && [400, 401, 403].includes(failure.status)) {
        setError(
          "Recovery could not be verified. Check your Windows account and saved factor. Generate a fresh proof before trying again.",
        );
      } else {
        setUncertain(true);
        setError(
          "Reset unconfirmed. Restart Workbench and try signing in with the new password. Check recovery status before another attempt.",
        );
      }
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <main className="mx-auto grid min-h-dvh max-w-lg content-center gap-5 px-5 py-10 text-sm [overflow-wrap:anywhere]">
      <h1 className="font-semibold text-2xl tracking-tight">Recover local password</h1>
      <ol className="list-decimal space-y-2 ps-5 leading-relaxed">
        <li>Keep Workbench running. Sign in to Windows with the account that enrolled recovery.</li>
        <li>
          Run <code>Recovery-Proof.cmd</code> from this release folder. Enter the console proof within two minutes, then
          close the console.
        </li>
        <li>Use the saved factor once. Resetting ends your local session. Keep the new password private.</li>
      </ol>
      <p>
        Five failed checks lock recovery for 15 minutes. If you lost the factor and password, preserve the installation
        and backups.
      </p>
      <form
        ref={form}
        autoComplete="off"
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit(event.currentTarget);
        }}
      >
        {Object.entries(fields).map(([field, label]) => (
          <label key={field} htmlFor={`reset-${field}`} className="grid gap-1.5 font-medium">
            {label}
            <Input
              id={`reset-${field}`}
              required
              disabled={busy || uncertain}
              type="password"
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="none"
              aria-describedby="recovery-format"
            />
          </label>
        ))}
        <p id="recovery-format" className="text-muted-foreground">
          Factor · 43 characters. Proof · 16 uppercase letters or digits 2–7. Password · 12–72 UTF-8 bytes.
        </p>
        {error && (
          <p role="alert" className="rounded-lg border p-3">
            {error}
          </p>
        )}
        <div className="flex flex-wrap justify-between gap-2">
          <Button type="button" variant="outline" onClick={() => close(false)} disabled={busy}>
            Back to sign in
          </Button>
          <Button type="submit" disabled={busy || uncertain}>
            {busy ? "Checking recovery…" : "Reset password"}
          </Button>
        </div>
      </form>
    </main>
  );
}
