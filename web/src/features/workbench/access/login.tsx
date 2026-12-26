"use client";

import { useLayoutEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";

import { loginAvailable, start } from "./api";

export function KeycloakSignIn({ disabled }: { disabled: boolean }) {
  const [available, setAvailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const request = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    const controller = new AbortController();
    const clear = () => {
      controller.abort();
      request.current?.abort();
      request.current = null;
    };
    window.addEventListener("pagehide", clear, { signal: controller.signal });
    function restored(event: PageTransitionEvent) {
      if (event.persisted) window.location.replace("/login/");
    }
    window.addEventListener("pageshow", restored);
    void loginAvailable(controller.signal)
      .then((enabled) => {
        if (!controller.signal.aborted) setAvailable(enabled);
      })
      .catch(() => {
        if (!controller.signal.aborted) setFailed(true);
      });
    return () => {
      window.removeEventListener("pageshow", restored);
      clear();
    };
  }, []);
  useLayoutEffect(() => {
    if (disabled && request.current) {
      request.current.abort();
      request.current = null;
      setBusy(false);
    }
  }, [disabled]);
  function login() {
    if (disabled || request.current) return;
    const active = new AbortController();
    request.current = active;
    setBusy(true);
    void start(active.signal).catch(() => {
      if (active.signal.aborted) return;
      request.current = null;
      setFailed(true);
      setBusy(false);
    });
  }
  if (failed)
    return (
      <p role="status" className="text-sm">
        Keycloak unavailable. Use your local password or recovery.
      </p>
    );
  if (!available) return null;
  return (
    <div className="space-y-2 border-t pt-4">
      <Button
        type="button"
        className="w-full h-auto whitespace-normal"
        variant="outline"
        disabled={disabled || busy}
        onClick={login}
      >
        {busy ? "Opening local Keycloak…" : "Sign in with local Keycloak"}
      </Button>
      <p className="text-muted-foreground text-sm">
        For an account already linked to this installation. Accept the terms and leave the local password blank.
      </p>
    </div>
  );
}
