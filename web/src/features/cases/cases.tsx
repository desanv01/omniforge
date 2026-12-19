"use client";

import { type ReactNode, useCallback, useLayoutEffect, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { FolderKanban, History } from "lucide-react";

import { auth } from "@/lib/auth";
import { cn } from "@/lib/utils";

import { CaseError, type Client, caseIdentifier, client, getSession } from "./client";
import { Notice, path, type WorkspaceProps } from "./common";
import { HistoricalDetail, HistoricalList } from "./historical";
import { Library } from "./library";
import { Workspace } from "./workspace";

type View = { historical: boolean; id: string | null };
export function SessionView({
  historical = false,
  id,
  children,
}: Partial<View> & { children?: (props: WorkspaceProps) => ReactNode }) {
  const [api, setApi] = useState<Client>();
  const [error, setError] = useState("");
  const deny = useCallback((reason: string) => setError(reason), []);
  useLayoutEffect(() => {
    if (error || !auth.isIntegrated()) return;
    const controller = new AbortController();
    const signal = controller.signal;
    let timer: number | undefined;
    const stop = (reason: string) => {
      if (signal.aborted) return;
      controller.abort();
      setApi(undefined);
      deny(reason);
    };
    const expire = () => {
      stop("Your session has ended. Sign in again.");
    };
    let current = "";
    let checking = false;
    async function check() {
      if (signal.aborted || checking) return;
      checking = true;
      try {
        const session = await getSession(signal);
        if (signal.aborted) return;
        if (current && session.session_id !== current) {
          window.dispatchEvent(new Event("omniforge:auth-lost"));
          return;
        }
        if (!historical && !session.paired)
          return stop("Pair this owner with a workspace before opening new cases. Historical cases remain available.");
        const until = Date.parse(String(session.expires_at)) - Date.now();
        if (!Number.isFinite(until) || until <= 0) return expire();
        window.clearTimeout(timer);
        timer = window.setTimeout(expire, Math.min(until, 2147483647));
        if (!current) {
          current = session.session_id;
          setApi(client(signal, session));
        }
      } catch (err) {
        stop(err instanceof CaseError ? err.message : "The local session could not be verified.");
      } finally {
        checking = false;
      }
    }
    const recheck = () => {
      void check();
    };
    const pageHide = () => stop("Reopen this page to check your session.");
    window.addEventListener("omniforge:auth-lost", expire);
    window.addEventListener("omniforge:signing-out", expire);
    window.addEventListener("focus", recheck);
    window.addEventListener("pagehide", pageHide);
    recheck();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      window.removeEventListener("omniforge:auth-lost", expire);
      window.removeEventListener("omniforge:signing-out", expire);
      window.removeEventListener("focus", recheck);
      window.removeEventListener("pagehide", pageHide);
    };
  }, [historical, deny, error]);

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
  return id ? <Workspace api={api} deny={deny} id={id} /> : <Library api={api} deny={deny} />;
}

export function Cases() {
  const params = useSearchParams();
  const source = params.get("source");
  const historical = source === "historical";
  const id = params.get("id");
  const valid =
    (historical || source === "core" || (source === null && id === null)) &&
    params.getAll("source").length <= 1 &&
    params.getAll("id").length <= 1 &&
    (id === null || (historical ? /^[1-9]\d{0,18}$/.test(id) : caseIdentifier.safeParse(id).success));
  return (
    <div className="mx-auto max-w-6xl space-y-5 text-sm [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-4">
        <h1 className="font-semibold text-2xl tracking-tight">Cases</h1>
        <nav aria-label="Case source" className="inline-flex flex-wrap gap-1 rounded-lg bg-muted p-1">
          {[false, true].map((history) => {
            const Icon = history ? History : FolderKanban;
            return (
              <Link
                key={String(history)}
                href={path(history)}
                aria-current={historical === history ? "page" : undefined}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md px-2.5 py-2 font-medium text-sm",
                  history === historical ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="size-4" aria-hidden />
                {history ? "Historical" : "New workspace"}
              </Link>
            );
          })}
        </nav>
      </div>
      {valid ? (
        <SessionView key={`${source}/${id}`} historical={historical} id={id} />
      ) : (
        <Notice>Invalid case link. Choose a source above to open its library.</Notice>
      )}
    </div>
  );
}
