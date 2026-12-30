"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { usePathname } from "next/navigation";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { historicalDestination } from "@/features/cases/access";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { cn } from "@/lib/utils";

import { MainContent, WorkspaceSkipLink } from "./_components/main-content";

// Reads a layout-critical preference from the browser cookie (falls back to the
// default during static-export prerender where document is unavailable). Kept
// fully client-side so the app can be statically exported — no Server Actions /
// next/headers.
function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  if (typeof document === "undefined") return fallback;
  const value = getClientCookie(key);
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  const pathname = usePathname();
  const [state, setState] = React.useState<"checking" | "ready" | "failed" | "logout-failed">("checking");
  React.useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let generation: string | undefined;
    let signingOut = false;
    let timer: number | undefined;
    let channel: BroadcastChannel | undefined;
    const leave = () => {
      if (signal.aborted) return;
      controller.abort();
      setState("checking");
      auth.clearToken();
      window.location.replace("/login");
    };
    const verify = async () => {
      try {
        const current = await auth.session(signal);
        if (signal.aborted || signingOut) return;
        if (!current || (generation && generation !== current.session_id)) return leave();
        generation = current.session_id;
        auth.bindOwnerView(generation, signal);
        window.clearTimeout(timer);
        timer = window.setTimeout(leave, Date.parse(current.expires_at) - Date.now());
        setState("ready");
      } catch {
        if (!signal.aborted) setState("failed");
      }
    };
    window.addEventListener("omniforge:auth-lost", leave, { signal });
    window.addEventListener("omniforge:signing-out", () => {
      signingOut = true;
      setState("checking");
    }, { signal });
    window.addEventListener("omniforge:logout-failed", () => {
      controller.abort();
      setState("logout-failed");
    }, { signal });
    auth.status(signal).then(async (mode) => {
      if (signal.aborted) return;
      if (!mode.integrated) {
        if (auth.getToken()) setState("ready");
        else leave();
        return;
      }
      channel = new BroadcastChannel("omniforge-owner");
      channel.onmessage = leave;
      window.addEventListener("focus", verify, { signal });
      window.addEventListener("pageshow", verify, { signal });
      await verify();
    }).catch(() => { if (!signal.aborted) setState("failed"); });
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      channel?.close();
    };
  }, []);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = readPref<SidebarVariant>(
    "sidebar_variant",
    SIDEBAR_VARIANT_VALUES,
    PREFERENCE_DEFAULTS.sidebar_variant,
  );
  const collapsible = readPref<SidebarCollapsible>(
    "sidebar_collapsible",
    SIDEBAR_COLLAPSIBLE_VALUES,
    PREFERENCE_DEFAULTS.sidebar_collapsible,
  );

  if (state === "failed" || state === "logout-failed") {
    return <main className="p-8" role="alert">
      <p>{state === "failed" ? "Could not verify your session." : "Sign-out could not be confirmed."}</p>
      <button type="button" className="underline" onClick={() => window.location.reload()}>Reconnect</button>
    </main>;
  }
  if (state !== "ready") return null;
  if (auth.isDefense() && pathname.replace(/\/+$/, "") === "/defensive") return <HistoricalRedirect />;

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      style={
        {
          "--sidebar-width": "calc(var(--spacing) * 68)",
        } as React.CSSProperties
      }
    >
      <WorkspaceSkipLink />
      <AppSidebar variant={variant} collapsible={collapsible} />
      <SidebarInset
        className={cn(
          "[html[data-content-layout=centered]_&>*]:mx-auto",
          "[html[data-content-layout=centered]_&>*]:w-full",
          "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
          "peer-data-[variant=inset]:border",
          "[--dashboard-header-height:--spacing(12)]",
          "min-w-0 overflow-x-hidden",
        )}
      >
        <MainContent>{children}</MainContent>
      </SidebarInset>
    </SidebarProvider>
  );
}

function HistoricalRedirect() {
  React.useEffect(() => {
    window.location.replace(historicalDestination(window.location.search));
  }, []);
  return <p role="status">Opening historical cases…</p>;
}
