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
import { DraftGuard, returnToField } from "./draft-guard";
import { HistoricalDetail, HistoricalList } from "./historical";
import { Library } from "./library";
import { QuickSwitch } from "./quick-switch";
import { isCasePanel, Workspace } from "./workspace";

type View = { historical: boolean; home: boolean; id: string | null };
function CheckingAccess({ canReturn }: { canReturn: boolean }) {
  const [seconds, setSeconds] = useState(0);
  useLayoutEffect(() => {
    const start = performance.now();
    const interval = window.setInterval(() => setSeconds(Math.floor((performance.now() - start) / 1000)), 1000);
    return () => window.clearInterval(interval);
  }, []);
  return (
    <div className="flex flex-wrap items-center gap-2">
      <p role="status">Checking case access…</p>
      {seconds > 0 && <span className="tabular-nums">{seconds}s</span>}
      {seconds >= 5 && canReturn && <span>You can return to Cases and reopen this case to retry.</span>}
      {canReturn && (
        <Link href={path()} className="underline">
          Return to Cases
        </Link>
      )}
    </div>
  );
}
export function SessionView({
  historical = false,
  home = false,
  id,
  children,
}: Partial<View> & { children?: (props: WorkspaceProps) => ReactNode }) {
  const [api, setApi] = useState<Client>();
  const [checking, setChecking] = useState(true);
  const [retryCheck, setRetryCheck] = useState<(() => void) | undefined>();
  const [version, setVersion] = useState(0);
  const [accessVersion, setAccessVersion] = useState(0);
  const [destination, setDestination] = useState("");
  const content = useRef<HTMLDivElement>(null);
  const resumeFocus = useRef<(() => void) | undefined>(undefined);
  const [error, setError] = useState("");
  const standalone = !children;
  const deny = useCallback((reason: string) => setError(reason), []);
  useLayoutEffect(() => {
    if (error || !auth.isIntegrated()) return;
    let timer: number | undefined;
    const stop = (reason: string) => {
      resumeFocus.current = undefined;
      access.close();
      if (content.current) content.current.hidden = true;
      setApi(undefined);
      deny(reason);
    };
    const expire = () => {
      stop("Your session has ended. Sign in again.");
    };
    let current: Session | undefined;
    let admitted = false;
    let expectedCopy: string | undefined;
    const defenseWorkspace = auth.isDefense() && !historical && standalone;
    const defenseCase = defenseWorkspace && id;
    const access = caseAccess<Session & { can_write: boolean }>({
      async observe(request) {
        const signal = AbortSignal.any([request, AbortSignal.timeout(30000)]);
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
          try {
            await probe.getCase(defenseCase);
            can_write = (await detection(probe, defenseCase).overview()).can_write;
          } catch (failure) {
            if (failure instanceof CaseError && [403, 404].includes(failure.status))
              throw new CaseError(
                admitted
                  ? "You no longer have permission to open this case. Return to Cases or try again."
                  : "This case is unavailable. Return to Cases or try again.",
                failure.status,
              );
            throw failure;
          }
        }
        signal.throwIfAborted();
        const until = Date.parse(String(session.expires_at)) - Date.now();
        if (!Number.isFinite(until) || until <= 0) throw new CaseError("Your session has ended. Sign in again.", 401);
        window.clearTimeout(timer);
        timer = window.setTimeout(expire, Math.min(until, 2147483647));
        return { ...session, can_write };
      },
      hide() {
        const root = content.current;
        if (root && !root.hidden) {
          root.querySelector<HTMLDialogElement>("dialog[data-workspace-switch][open]")?.close();
          const field = document.activeElement;
          if (defenseCase && field instanceof HTMLElement && root.contains(field))
            resumeFocus.current = returnToField(field);
          root.hidden = true;
        }
        setRetryCheck(undefined);
        setChecking(true);
      },
      interrupted: defenseWorkspace ? () => setRetryCheck(() => recheck) : undefined,
      admit(session, signal, sequence) {
        // Never transfer focus or a selection across a grant change.
        resumeFocus.current = undefined;
        admitted = true;
        const permit = async (writer: AbortSignal) => {
          const allowed = await access.permit(writer);
          if (!allowed && !writer.aborted && session.can_write)
            throw new CaseError("Check access again before submitting your change.", 408);
          return allowed;
        };
        setApi(client(signal, session, defenseCase ? { writable: session.can_write, permit } : undefined));
        setVersion(sequence);
      },
      show() {
        if (defenseWorkspace && (!id || auth.isReview())) setAccessVersion((value) => value + 1);
        setChecking(false);
      },
      deny(err) {
        if (err instanceof CaseError && err.status === 401) window.dispatchEvent(new Event("omniforge:auth-lost"));
        if (err instanceof CaseError) return stop(err.message);
        if (err instanceof DOMException && err.name === "TimeoutError")
          return stop("The access check timed out. Try again or return to Cases.");
        stop("The local session could not be verified.");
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
      resumeFocus.current = undefined;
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
    if (checking || !resumeFocus.current) return;
    const restore = resumeFocus.current;
    resumeFocus.current = undefined;
    if (!document.hidden && document.activeElement === document.body) restore();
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
        {id && !historical && (
          <>
            {" "}
            <Link href={path()} className="underline">
              Return to Cases
            </Link>
          </>
        )}
      </Notice>
    );
  if (!api)
    return id && !historical && standalone ? (
      <CheckingAccess canReturn />
    ) : (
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
      {checking &&
        (retryCheck ? (
          <Notice retry={retryCheck}>
            The access check was interrupted. Your work is hidden until access is verified.
            {id && " Keep this window open. Unsaved changes and queued files are held in memory only."}
          </Notice>
        ) : (
          <CheckingAccess canReturn={!!id} />
        ))}
      <div ref={content} hidden={checking}>
        {home && (
          <div className="mb-2 flex justify-end">
            <QuickSwitch key={accessVersion} api={api} id={null} deny={deny} />
          </div>
        )}
        {!home && destination && (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-md border-primary border-s-4 bg-muted px-3 py-2 text-sm">
            <span className="font-medium">Active workspace</span>
            <span className="order-last min-w-0 basis-full select-text tabular-nums lg:order-none lg:flex-1 lg:basis-80">
              {destination}
            </span>
            <QuickSwitch key={accessVersion} api={api} id={id ?? null} deny={deny} />
          </div>
        )}
        {view(api)}
      </div>
    </>
  );
}

function validWorkbenchView(source: string | null, id: string | null, views: string[]) {
  if (!views.length) return true;
  if (views.length > 1 || source === "historical") return false;
  const [view] = views;
  if (view === "detection") return true;
  if (source === null) return ["activity", "settings", "release"].includes(view);
  return view === "review" || view === "report" || (!!id && isCasePanel(view));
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
    (!auth.isWorkbench() || validWorkbenchView(source, id, params.getAll("view"))) &&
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
      <DraftGuard enabled={auth.isWorkbench()} route={params.toString()}>
        {valid ? (
          <SessionView key={`${source}/${id}/${home}`} historical={historical} home={home} id={id} />
        ) : (
          <Notice>Invalid case link. Choose a source above to open its library.</Notice>
        )}
      </DraftGuard>
    </div>
  );
}
