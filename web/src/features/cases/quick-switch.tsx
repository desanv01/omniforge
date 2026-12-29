"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import Link from "next/link";

import { Search, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { ReleasePanel, type ReleaseStatus } from "@/features/workbench/release";

import { CaseError, type CaseRecord, type Client } from "./client";
import { date, path } from "./common";

const sections = [
  ["notes", "Evidence and notes"],
  ["review", "Review sources"],
  ["detection", "Detection"],
  ["findings", "Case findings"],
  ["report", "Reports"],
] as const;

// Always query the active grant. Recents and queries never enter browser storage.
export function QuickSwitch({ api, id, deny }: { api: Client; id: string | null; deny: (reason: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const previous = useRef<HTMLElement | null>(null);
  const [request, setRequest] = useState<{ mode: "locations" | "recovery" }>();
  const mode = request?.mode;
  const [query, setQuery] = useState("");
  const [cases, setCases] = useState<CaseRecord[]>();
  const [release, setRelease] = useState<ReleaseStatus | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const open = useCallback((next: "locations" | "recovery") => {
    if (!dialog.current || document.hidden || dialog.current.closest("[hidden]")) return;
    if (!dialog.current.open) {
      previous.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      dialog.current.showModal();
    }
    setRequest({ mode: next });
    setProblem(null);
    setQuery("");
    setCases(undefined);
    setRelease(null);
  }, []);

  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k" || event.altKey) return;
      if (document.querySelector("dialog[open], [role=dialog][data-state=open]")) return;
      event.preventDefault();
      open("locations");
    };
    const recover = () => open("recovery");
    const close = () => dialog.current?.close();
    document.addEventListener("keydown", handle);
    window.addEventListener("omniforge:recovery-status", recover);
    window.addEventListener("pagehide", close);
    api.signal.addEventListener("abort", close);
    return () => {
      document.removeEventListener("keydown", handle);
      window.removeEventListener("omniforge:recovery-status", recover);
      window.removeEventListener("pagehide", close);
      api.signal.removeEventListener("abort", close);
    };
  }, [api, open]);

  useEffect(() => {
    if (!request) return;
    const activeMode = request.mode;
    let active = true;
    const hide = () => {
      if (document.hidden) dialog.current?.close();
    };
    document.addEventListener("visibilitychange", hide);
    dialog.current?.querySelector<HTMLElement>(activeMode === "locations" ? "input" : "h2")?.focus();
    async function read() {
      try {
        if (activeMode === "recovery") {
          const status = await api.releaseStatus();
          if (active && !api.signal.aborted) setRelease(status);
        } else {
          const caps = await api.capabilities();
          if (!active || api.signal.aborted) return;
          if (caps.features.cases?.status !== "available" || caps.features.workbench?.status !== "available") {
            deny("Case access is unavailable. Return Home to check this workspace.");
            return;
          }
          const page = await api.list();
          if (active && !api.signal.aborted)
            setCases([...page.items].sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at)));
        }
      } catch (error) {
        if (active && !api.signal.aborted && error instanceof CaseError && [401, 403].includes(error.status))
          return deny(error.message);
        if (active && !api.signal.aborted) setProblem("Could not check this workspace. Close and recheck access.");
      }
    }
    void read();
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", hide);
    };
  }, [api, request, deny]);

  const matches = (value: string) => value.toLocaleLowerCase().includes(query.trim().toLocaleLowerCase());
  const results = cases?.filter((item) => matches(item.title));
  return (
    <>
      <Button variant="outline" size="sm" onClick={() => open("locations")} aria-keyshortcuts="Control+k Meta+k">
        <Search aria-hidden /> Switch <kbd className="hidden text-muted-foreground text-xs sm:inline">Ctrl K</kbd>
      </Button>
      <dialog
        ref={dialog}
        data-workspace-switch=""
        aria-label="Workspace navigation"
        className="m-auto max-h-[85dvh] w-[min(94vw,45rem)] overflow-auto rounded-xl border bg-background p-4 text-foreground shadow-xl backdrop:bg-black/45"
        onClose={() => {
          setRequest(undefined);
          setCases(undefined);
          setRelease(null);
          setQuery("");
          previous.current?.focus({ preventScroll: true });
        }}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 tabIndex={-1} className="font-semibold text-lg">
            {mode === "recovery" ? "Recovery status" : "Go to"}
          </h2>
          <Button size="icon" variant="ghost" aria-label="Return to workspace" onClick={() => dialog.current?.close()}>
            <X aria-hidden />
          </Button>
        </div>
        {mode === "recovery" && (
          <ReleasePanel
            status={release}
            loading={!release && !problem}
            error={problem}
            reload={() => {
              setProblem(null);
              setRelease(null);
              setRequest({ mode: "recovery" });
            }}
          />
        )}
        {mode === "locations" && (
          <div className="grid gap-1">
            <input
              aria-label="Search current sections and recent cases"
              className="mb-2 w-full rounded-md border bg-transparent px-3 py-2"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search sections and recent cases"
            />
            {id &&
              sections
                .filter(([, label]) => matches(label))
                .map(([section, label]) => (
                  <Button
                    key={section}
                    className="justify-start"
                    variant="ghost"
                    onClick={() => {
                      dialog.current?.close();
                      window.dispatchEvent(new CustomEvent("omniforge:case-section", { detail: section }));
                    }}
                  >
                    {label}
                  </Button>
                ))}
            {matches("Release and recovery") && (
              <Button className="justify-start" variant="ghost" onClick={() => open("recovery")}>
                Release and recovery
              </Button>
            )}
            <h3 className="mt-2 border-t pt-3 font-medium text-muted-foreground text-xs">
              Recent cases · First library page
            </h3>
            {problem && <p role="alert">{problem}</p>}
            {!cases && !problem && <p role="status">Checking case access…</p>}
            {results?.length === 0 && <p>No matching recent cases.</p>}
            {results?.map((item) => (
              <Link
                key={item.id}
                prefetch={false}
                href={path(false, item.id)}
                onClick={(event) => {
                  if (item.id === id || document.querySelector('[data-case-dirty="true"]')) {
                    event.preventDefault();
                    if (item.id !== id) return setProblem("Finish or discard changes before switching cases.");
                  }
                  dialog.current?.close();
                }}
                className="rounded-md p-2 hover:bg-muted focus-visible:outline-2"
              >
                {item.title}{" "}
                <span className="text-muted-foreground text-xs">
                  {" "}
                  · {date(item.updated_at)} · {item.id.slice(0, 8)}
                </span>
              </Link>
            ))}
          </div>
        )}
      </dialog>
    </>
  );
}
