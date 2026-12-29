"use client";

import { type ReactNode, useCallback, useLayoutEffect, useRef, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { FolderKanban, History, House } from "lucide-react";

import { detection } from "@/features/detection/api";
import { Home } from "@/features/workbench/health/home";
import { casesReady } from "@/features/workbench/health/status";
import { auth } from "@/lib/auth";
import { cn } from "@/lib/utils";

import { caseAccess } from "./access";
import { CaseError, type Client, caseIdentifier, client, getSession, type Session } from "./client";
import { Notice, path, type WorkspaceProps } from "./common";
import { HistoricalDetail, HistoricalList } from "./historical";
import { Library } from "./library";
import { QuickSwitch } from "./quick-switch";
import { Workspace } from "./workspace";

type View = { historical: boolean; home: boolean; id: string | null };
export function SessionView({
  historical = false,
  home = false,
  id,
  children,
}: Partial<View> & { children?: (props: WorkspaceProps) => ReactNode }) {
  const [api, setApi] = useState<Client>();
  const [checking, setChecking] = useState(true);
  const [version, setVersion] = useState(0);
  const [accessVersion, setAccessVersion] = useState(0);
  const [destination, setDestination] = useState("");
  const [blockedExit, setBlockedExit] = useState(false);
  const protectedRoute = useRef("");
  useLayoutEffect(() => {
    protectedRoute.current = window.location.href;
  });
  useLayoutEffect(() => {
    if (home || historical || !auth.isWorkbench()) return;
    const dirty = () => content.current?.querySelector('[data-case-dirty="true"]');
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
        !dirty()
      )
        return;
      if (link.hasAttribute("data-case-section") || link.closest("[data-workspace-switch]")) return;
      event.preventDefault();
      event.stopPropagation();
      window.dispatchEvent(new Event("omniforge:close-navigation"));
      setBlockedExit(true);
    };
    const onExit = (event: BeforeUnloadEvent) => {
      if (dirty()) {
        event.preventDefault();
        event.returnValue = true;
      }
    };
    const onTraverse = (event: PopStateEvent) => {
      if (!dirty() || !protectedRoute.current || protectedRoute.current === location.href) return;
      // Next replaces the session subtree on client-side Back. Keep it mounted
      // and return to the exact case URL without storing the draft in history.
      event.stopImmediatePropagation();
      window.history.pushState(null, "", protectedRoute.current);
      setBlockedExit(true);
    };
    window.addEventListener("popstate", onTraverse, true);
    document.addEventListener("click", onClick, true);
    window.addEventListener("beforeunload", onExit);
    return () => {
      document.removeEventListener("click", onClick, true);
      window.removeEventListener("beforeunload", onExit);
      window.removeEventListener("popstate", onTraverse, true);
    };
  }, [home, historical]);
  const content = useRef<HTMLDivElement>(null);
  const [error, setError] = useState("");
  const standalone = !children;
  const deny = useCallback((reason: string) => setError(reason), []);
  useLayoutEffect(() => {
    if (error || !auth.isIntegrated()) return;
    let timer: number | undefined;
    const stop = (reason: string) => {
      access.close();
      if (content.current) content.current.hidden = true;
      setApi(undefined);
      deny(reason);
    };
    const expire = () => {
      stop("Your session has ended. Sign in again.");
    };
    let current: Session | undefined;
    let expectedCopy: string | undefined;
    const defenseWorkspace = auth.isDefense() && !historical && standalone;
    const defenseCase = defenseWorkspace && id;
    const access = caseAccess<Session & { can_write: boolean }>({
      async observe(signal) {
        const session = await getSession(signal);
        signal.throwIfAborted();
        if (current && (session.session_id !== current.session_id || session.owner_scope !== current.owner_scope)) {
          throw new CaseError("The owner session changed. Sign in again.", 401);
        }
        if (!historical && !session.paired)
          throw new CaseError(
            "Pair this owner with a workspace before opening new cases. Historical cases remain available.",
          );
        current = session;
        let can_write = true;
        if (defenseWorkspace && auth.isWorkbench() && !home) {
          const probe = client(signal, session);
          const [status, caps, release] = await Promise.all([
            probe.workbenchStatus(),
            probe.capabilities(),
            probe.releaseStatus(),
          ]);
          signal.throwIfAborted();
          if (
            !casesReady(status) ||
            caps.features.workbench?.status !== "available" ||
            caps.features.cases?.status !== "available"
          )
            throw new CaseError("Case work is paused. Open Home to check System health.");
          const copy = `${release.workspace} · ${release.edition}`;
          if (expectedCopy && expectedCopy !== copy)
            throw new CaseError("The workspace changed. Return Home and check the active copy before continuing.", 403);
          expectedCopy = copy;
          setDestination(copy);
        }
        if (defenseCase) {
          const probe = client(signal, session);
          await probe.getCase(defenseCase);
          can_write = (await detection(probe, defenseCase).overview()).can_write;
        }
        signal.throwIfAborted();
        const until = Date.parse(String(session.expires_at)) - Date.now();
        if (!Number.isFinite(until) || until <= 0) throw new CaseError("Your session has ended. Sign in again.", 401);
        window.clearTimeout(timer);
        timer = window.setTimeout(expire, Math.min(until, 2147483647));
        return { ...session, can_write };
      },
      hide() {
        if (content.current) content.current.hidden = true;
        setChecking(true);
      },
      admit(session, signal, sequence) {
        setApi(
          client(signal, session, defenseCase ? { writable: session.can_write, permit: access.permit } : undefined),
        );
        setVersion(sequence);
      },
      show() {
        if (defenseWorkspace && (!id || auth.isReview())) setAccessVersion((value) => value + 1);
        setChecking(false);
      },
      deny(err) {
        if (err instanceof CaseError && err.status === 401) window.dispatchEvent(new Event("omniforge:auth-lost"));
        stop(err instanceof CaseError ? err.message : "The local session could not be verified.");
      },
    });
    const recheck = () => {
      if (document.hidden && defenseWorkspace) access.suspend();
      else void access.refresh();
    };
    const pageHide = () => (defenseWorkspace ? access.suspend() : stop("Reopen this page to check your session."));
    window.addEventListener("omniforge:auth-lost", expire);
    window.addEventListener("omniforge:signing-out", expire);
    window.addEventListener("focus", recheck);
    window.addEventListener("pagehide", pageHide);
    if (defenseWorkspace) {
      window.addEventListener("pageshow", recheck);
      document.addEventListener("visibilitychange", recheck);
    }
    recheck();
    return () => {
      access.close();
      window.clearTimeout(timer);
      window.removeEventListener("omniforge:auth-lost", expire);
      window.removeEventListener("omniforge:signing-out", expire);
      window.removeEventListener("focus", recheck);
      window.removeEventListener("pagehide", pageHide);
      window.removeEventListener("pageshow", recheck);
      document.removeEventListener("visibilitychange", recheck);
    };
  }, [historical, home, id, deny, error, standalone]);
  useLayoutEffect(() => {
    if (content.current) content.current.hidden = checking;
  });

  if (!auth.isIntegrated())
    return (
      <Notice>
        Cases requires the integrated local profile.{" "}
        <Link className="underline" href="/defensive/">
          Open Defensive
        </Link>{" "}
        to work with historical records.
      </Notice>
    );
  if (error)
    return (
      <Notice
        retry={() => {
          setApi(undefined);
          setError("");
        }}
      >
        {error}
      </Notice>
    );
  if (!api)
    return (
      <p role="status" className="text-muted-foreground text-sm">
        Checking access…
      </p>
    );
  if (children) return children({ api, deny });
  if (historical)
    return id ? <HistoricalDetail api={api} deny={deny} id={id} /> : <HistoricalList api={api} deny={deny} />;
  if (!id && !auth.isDefense()) return <Library api={api} deny={deny} />;
  function view(active: Client) {
    if (home) return <Home key={accessVersion} api={active} deny={deny} />;
    if (id) return <Workspace key={version} api={active} deny={deny} id={id} accessVersion={accessVersion} />;
    return <Library api={active} deny={deny} accessVersion={accessVersion} />;
  }
  return (
    <>
      {checking && <p role="status">Checking case access…</p>}
      <div ref={content} hidden={checking}>
        {!home && destination && (
          <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border-s-4 border-primary bg-muted px-3 py-2 text-sm">
            <span className="font-medium">Active workspace</span>
            <span className="min-w-0 flex-1 tabular-nums">{destination}</span>
            <QuickSwitch key={accessVersion} api={api} id={id ?? null} deny={deny} />
          </div>
        )}
        {blockedExit && (
          <div role="alert" className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded border p-3">
            Finish pending work or save or discard your edits before leaving this case.
            <button className="underline" type="button" onClick={() => setBlockedExit(false)}>
              Dismiss
            </button>
          </div>
        )}
        {view(api)}
      </div>
    </>
  );
}

export function Cases() {
  const params = useSearchParams();
  const source = params.get("source");
  const historical = source === "historical";
  const id = params.get("id");
  const home = auth.isWorkbench() && source === null && id === null && params.get("view") !== "detection";
  const workspaceLabel = auth.isWorkbench() ? "Cases" : "New workspace";
  const valid =
    (historical || source === "core" || (source === null && id === null)) &&
    params.getAll("source").length <= 1 &&
    params.getAll("id").length <= 1 &&
    (id === null || (historical ? /^[1-9]\d{0,18}$/.test(id) : caseIdentifier.safeParse(id).success));
  return (
    <div className="mx-auto max-w-6xl space-y-5 text-sm [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-4">
        <h1 className="font-semibold text-2xl tracking-tight">{home ? "Home" : "Cases"}</h1>
        <nav aria-label="Case source" className="inline-flex flex-wrap gap-1 rounded-lg bg-muted p-1">
          {auth.isWorkbench() && (
            <Link
              href="/cases/"
              aria-current={home ? "page" : undefined}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-2.5 py-2 font-medium text-sm",
                home ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <House className="size-4" aria-hidden />
              Home
            </Link>
          )}
          {[false, true].map((history) => {
            const Icon = history ? History : FolderKanban;
            return (
              <Link
                key={String(history)}
                href={path(history)}
                aria-current={!home && historical === history ? "page" : undefined}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md px-2.5 py-2 font-medium text-sm",
                  !home && history === historical
                    ? "bg-background shadow-sm"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="size-4" aria-hidden />
                {history ? "Historical" : workspaceLabel}
              </Link>
            );
          })}
        </nav>
      </div>
      {valid ? (
        <SessionView key={`${source}/${id}/${home}`} historical={historical} home={home} id={id} />
      ) : (
        <Notice>Invalid case link. Choose a source above to open its library.</Notice>
      )}
    </div>
  );
}
