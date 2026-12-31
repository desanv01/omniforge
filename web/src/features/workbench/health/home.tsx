"use client";

import { useEffect, useMemo, useRef, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowRight, CheckCircle2, ChevronDown, CircleAlert, CircleMinus, Folder, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { CaseError, type CaseRecord } from "@/features/cases/client";
import { date, Notice, path, type WorkspaceProps } from "@/features/cases/common";
import { AccessSettings } from "@/features/workbench/recovery/access";
import { ReleasePanel, type ReleaseStatus, ReleaseSummary } from "@/features/workbench/release";
import { SessionRecovery } from "@/features/workbench/tasks/recovery";

import { Operations } from "./operations";
import { casesReady, type Service, type WorkbenchStatus } from "./status";

const stateLabels = {
  ready: "Ready",
  unavailable: "Unavailable",
  unverified: "Unverified",
  parked: "Parked",
  disabled: "Disabled",
  blocked: "Blocked",
};

function ServiceList({ rows }: { rows: Service[] }) {
  return (
    <dl className="divide-y">
      {rows.map(({ id, label, state, detail, action }) => {
        const blocked = state === "blocked" || state === "unavailable";
        const Fallback = blocked ? CircleAlert : CircleMinus;
        return (
          <div key={id} className="space-y-1 py-3">
            <dt className="flex flex-wrap items-center justify-between gap-2 font-medium">
              {label}
              <span className="inline-flex items-center gap-1.5 text-xs">
                {state === "ready" ? (
                  <CheckCircle2 aria-hidden className="size-4 text-emerald-700 dark:text-emerald-400" />
                ) : (
                  <Fallback aria-hidden className="size-4 text-muted-foreground" />
                )}
                {stateLabels[state]}
              </span>
            </dt>
            <dd className="leading-relaxed text-muted-foreground">
              {detail}
              {action && <span className="block text-foreground">{action}</span>}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

function HealthReport({ status, expanded }: { status: WorkbenchStatus; expanded: boolean }) {
  const local = new Set(["history", "core", "storage", "recovery"]);
  return (
    <>
      <p role="status" className="mt-1 text-muted-foreground text-xs">
        Checked <time dateTime={status.checked_at}>{date(status.checked_at)}</time>
        {status.free_mib !== null && <> · {status.free_mib.toLocaleString()} MiB free</>}
      </p>
      <ServiceList rows={status.services.filter((row) => local.has(row.id))} />
      <details open={expanded} className="group border-t pt-3">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-2 rounded font-medium focus-visible:outline-offset-4">
          Tools and integrations
          <ChevronDown aria-hidden className="size-4 shrink-0 group-open:rotate-180" />
        </summary>
        <ServiceList rows={status.services.filter((row) => !local.has(row.id))} />
      </details>
    </>
  );
}

function Interrupted({ api }: Pick<WorkspaceProps, "api">) {
  const [cases, setCases] = useState<{ id: string; revision: number }[]>();
  const [failed, setFailed] = useState(false);
  const [checking, setChecking] = useState(false);
  return (
    <section className="grid min-w-0 gap-3 rounded-xl border bg-card p-4" aria-label="Interrupted sessions">
      <h3 className="font-semibold">Interrupted sessions</h3>
      <p>Find unfinished tasks and editor sessions, even when evidence storage is low.</p>
      <Button
        variant="outline"
        disabled={checking}
        onClick={async () => {
          setFailed(false);
          setChecking(true);
          setCases(undefined);
          try {
            setCases(await api.unsettled());
          } catch {
            setFailed(true);
          } finally {
            setChecking(false);
          }
        }}
      >
        Find unfinished work
      </Button>
      {failed && <Notice>Check owner access and the case database.</Notice>}
      {cases?.length === 0 && <p>No unsettled sessions found.</p>}
      {cases?.map((item) => (
        <Cleanup key={item.id} api={api} item={item} />
      ))}
    </section>
  );
}

function Cleanup({ api, item }: Pick<WorkspaceProps, "api"> & { item: { id: string; revision: number } }) {
  const request = useMemo(() => api.workbench(item.id, item.revision), [api, item.id, item.revision]);
  return (
    <div className="grid min-w-0 gap-2">
      <p className="break-all text-xs">Case {item.id}</p>
      <SessionRecovery
        caseId={item.id}
        revision={item.revision}
        signal={api.signal}
        request={request}
        canWrite={api.canWrite}
      />
    </div>
  );
}

export function Home({ api, deny }: WorkspaceProps) {
  const view = useSearchParams().get("view");
  const [release, setRelease] = useState<ReleaseStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<string | null>(null);
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (view === "release") setOpen(true);
    const id = view === "settings" ? "access-settings" : view === "activity" ? "activity" : null;
    const frame = requestAnimationFrame(() => {
      if (view === "release") panel.current?.focus();
      if (id) document.getElementById(id)?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [view]);
  useEffect(() => {
    if (!loading) return;
    let active = true;
    async function load() {
      try {
        const value = await api.releaseStatus();
        if (active && !api.signal.aborted) setRelease(value);
      } catch (failure) {
        if (!active || api.signal.aborted) return;
        if (failure instanceof CaseError && [401, 403].includes(failure.status)) return deny(failure.message);
        setProblem("Release status unavailable. Check the local controller and try again.");
      } finally {
        if (active && !api.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [loading, api, deny]);
  function reload() {
    setRelease(null);
    setProblem(null);
    setLoading(true);
  }
  const releaseProps = { status: release, error: problem, loading, reload };
  function reveal() {
    setOpen(true);
    requestAnimationFrame(() => panel.current?.focus());
  }
  const [checking, setChecking] = useState(true);
  const healthPanel = useRef<HTMLElement>(null);
  const recentPanel = useRef<HTMLElement>(null);
  const [footprint, setFootprint] = useState<{ health: number; recent: number; expanded: boolean }>();
  const [status, setStatus] = useState<WorkbenchStatus>();
  const [recent, setRecent] = useState<{ items: CaseRecord[]; partial: boolean }>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!checking) return;
    let active = true;
    async function refresh() {
      try {
        // Both reads are session-scoped and independent. Keep case data
        // behind both checks, including on a keyboard-triggered refresh.
        const [report, caps] = await Promise.all([
          api.workbenchStatus().then((value) => {
            if (active && !api.signal.aborted) setStatus(value);
            return value;
          }),
          api.capabilities(),
        ]);
        if (!active || api.signal.aborted) return;
        if (!casesReady(report)) return;
        if (caps.features.workbench?.status !== "available" || caps.features.cases?.status !== "available")
          throw new CaseError("Check the Workbench profile and try again.");
        const page = await api.list();
        if (active && !api.signal.aborted) {
          const items = [...page.items].sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at)).slice(0, 4);
          setRecent({ items, partial: !!page.next_cursor });
        }
      } catch (failure) {
        if (!active || api.signal.aborted) return;
        if (failure instanceof CaseError && [401, 403].includes(failure.status)) return deny(failure.message);
        setError("Check that the local Workbench services are running, then check again.");
      } finally {
        if (active && !api.signal.aborted) setChecking(false);
        // Ignore a late health reply if the capability read failed first.
        active = false;
      }
    }
    void refresh();
    return () => {
      active = false;
    };
  }, [api, deny, checking]);
  const ready = status && casesReady(status) && !error && recent !== undefined;
  return (
    <div className="grid gap-5 lg:grid-cols-2 lg:items-start">
      <div className="min-w-0 lg:col-span-2">
        <ReleaseSummary {...releaseProps} onOpen={reveal} />
        <div ref={panel} tabIndex={-1} className="min-w-0 scroll-mt-16 rounded-lg focus-visible:ring-2">
          {open && (
            <div className="pt-4">
              <ReleasePanel {...releaseProps} />
            </div>
          )}
        </div>
      </div>
      <section
        ref={healthPanel}
        className="min-w-0 rounded-xl border bg-card p-4 text-card-foreground sm:p-5"
        aria-labelledby="health"
        aria-busy={checking && !status}
        style={{ minHeight: checking && !status ? footprint?.health : undefined }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="health" className="font-semibold text-xl tracking-tight">
            System health
          </h2>
          <Button
            variant="outline"
            className="aria-disabled:cursor-wait aria-disabled:opacity-60"
            aria-disabled={checking}
            onClick={() => {
              if (checking || api.signal.aborted) return;
              // Retain only dimensions and disclosure preference during revalidation.
              setFootprint({
                health: healthPanel.current?.getBoundingClientRect().height ?? 0,
                recent: recentPanel.current?.getBoundingClientRect().height ?? 0,
                expanded: !!healthPanel.current?.querySelector("details[open]"),
              });
              setError("");
              setStatus(undefined);
              setRecent(undefined);
              setChecking(true);
            }}
          >
            <RefreshCw aria-hidden /> Check again
          </Button>
        </div>
        {status && <HealthReport status={status} expanded={footprint?.expanded ?? false} />}
        {!status && !error && (
          <p role="status" className="mt-3">
            Checking local services…
          </p>
        )}
        {!status && error && (
          <div className="mt-3">
            <Notice>System health unavailable. {error}</Notice>
          </div>
        )}
      </section>
      <section
        ref={recentPanel}
        className="min-w-0 space-y-3 rounded-xl border bg-card p-4 sm:p-5"
        aria-labelledby="recent"
        aria-busy={checking}
        style={{ minHeight: checking ? footprint?.recent : undefined }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="recent" className="font-semibold text-xl tracking-tight">
            Recent cases
          </h2>
          {ready && (
            <Button asChild>
              <Link href={path()} prefetch={false}>
                Open Cases <ArrowRight aria-hidden />
              </Link>
            </Button>
          )}
        </div>
        <p className="text-muted-foreground">Review originals and save cited notes offline. AI is off.</p>
        {checking && <p role="status">{status ? "Checking case access…" : "Waiting for local checks…"}</p>}
        {status && error && <Notice>Recent cases unavailable. {error}</Notice>}
        {!ready && !checking && (
          <p>
            Case work is paused until the local checks pass.{" "}
            <Link href={path(true)} className="underline">
              View historical cases
            </Link>
          </p>
        )}
        {recent?.items.length === 0 && <p>Open Cases to create your first case or restore a package.</p>}
        {recent?.partial && <p>Showing recent updates from the first library page. Open Cases to see all pages.</p>}
        <ul className="divide-y">
          {recent?.items.map((record) => (
            <li key={record.id}>
              <Link
                href={path(false, record.id)}
                prefetch={false}
                className="flex items-start gap-3 rounded-md px-2 py-3 hover:bg-muted focus-visible:outline-offset-2"
              >
                <Folder aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                <span className="min-w-0 font-medium">
                  <bdi>{record.title}</bdi>
                  <span className="mt-1 block font-normal text-muted-foreground text-xs">
                    Updated {date(record.updated_at)} · <bdi>{record.id}</bdi>
                  </span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </section>
      <div id="activity" tabIndex={-1} className="min-w-0 scroll-mt-16 space-y-5">
        <h2 className="font-semibold text-xl tracking-tight">Activity</h2>
        <Operations api={api} />
        <Interrupted api={api} />
      </div>
      <div id="access-settings" tabIndex={-1} className="min-w-0 scroll-mt-16 space-y-5">
        <h2 className="font-semibold text-xl tracking-tight">Settings</h2>
        <AccessSettings session={api.sessionId} signal={api.signal} />
      </div>
    </div>
  );
}
