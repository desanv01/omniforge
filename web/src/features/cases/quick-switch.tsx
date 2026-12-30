"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import Link from "next/link";

import { Search, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { ReleasePanel, type ReleaseStatus } from "@/features/workbench/release";

import { CaseError, type CaseRecord, type Client } from "./client";
import { date, path } from "./common";
import { readSwitchCases, switchMatches } from "./switch-cases";

const sections = [
  ["notes", "Evidence and notes"],
  ["review", "Review"],
  ["detection", "Detection"],
  ["findings", "Case findings"],
  ["report", "Review report and package"],
] as const;

function moveChoice(event: KeyboardEvent) {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey)
    return;
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  if (!(event.currentTarget instanceof HTMLElement)) return;
  const choices = Array.from(event.currentTarget.querySelectorAll<HTMLElement>("input, a[href], button:not(:disabled)"));
  const from = choices.findIndex((choice) => choice === event.target);
  if (from < 0) return;
  event.preventDefault();
  choices.at((from + (event.key === "ArrowDown" ? 1 : -1)) % choices.length)?.focus();
}

// Always query the active grant. Recents and queries never enter browser storage.
export function QuickSwitch({ api, id, deny }: { api: Client; id: string | null; deny: (reason: string) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const previous = useRef<HTMLElement | null>(null);
  const [request, setRequest] = useState<{ mode: "locations" | "recovery" }>();
  const mode = request?.mode;
  const [query, setQuery] = useState("");
  const [cases, setCases] = useState<Pick<CaseRecord, "id" | "title" | "updated_at">[]>();
  const [limited, setLimited] = useState(false);
  const [release, setRelease] = useState<ReleaseStatus | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const open = useCallback((next: "locations" | "recovery") => {
    if (!dialog.current || document.hidden || dialog.current.closest("[hidden]")) return;
    if (!dialog.current.open) {
      previous.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      dialog.current.showModal();
    }
    setRequest({ mode: next });
    setLimited(false);
    setProblem(null);
    setQuery("");
    setCases(undefined);
    setRelease(null);
  }, []);

  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.repeat || event.isComposing || event.altKey) return;
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
      if (document.querySelector("dialog[open], [role=dialog], [role=menu], [role=listbox]")) return;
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
    const choices = dialog.current?.querySelector<HTMLElement>("[data-switch-choices]");
    choices?.addEventListener("keydown", moveChoice);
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
          const current = () => active && !api.signal.aborted && !!dialog.current?.open;
          const result = await readSwitchCases(api.switchCases, current);
          if (!result || !current()) return;
          setLimited(result.limited);
          setCases(result.items);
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
      choices?.removeEventListener("keydown", moveChoice);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [api, request, deny]);

  useEffect(() => {
    if (problem && mode === "locations") dialog.current?.querySelector<HTMLElement>('[role="alert"]')?.focus();
  }, [problem, mode]);

  const matches = switchMatches(query);
  const results = cases?.filter((item) => matches(item.title, item.id));
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        onClick={() => open("locations")}
        aria-haspopup="dialog"
        aria-keyshortcuts="Control+k Meta+k"
      >
        <Search aria-hidden /> Switch <kbd className="hidden text-muted-foreground text-xs sm:inline">Ctrl K</kbd>
      </Button>
      <dialog
        ref={dialog}
        data-workspace-switch=""
        aria-label="Workspace navigation"
        className="m-auto max-h-[85dvh] w-[min(94vw,45rem)] overflow-auto rounded-xl border bg-background p-4 text-foreground shadow-xl backdrop:bg-black/45"
        closedby="any"
        onClose={(event) => {
          if (event.currentTarget.open) return;
          setRequest(undefined);
          setCases(undefined);
          setRelease(null);
          setQuery("");
          if (document.activeElement === document.body) previous.current?.focus({ preventScroll: true });
          previous.current = null;
        }}
      >
        <div className="mb-3 flex flex-wrap items-center justify-between">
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
          <div data-switch-choices="" className="grid grid-cols-1 gap-1">
            <input
              aria-label="Search sections and cases"
              className="mb-2 w-full min-w-0 rounded-md border bg-transparent px-3 py-2"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Section, case title or ID"
            />
            {!id &&
              [
                ["Home", "/cases/"],
                ["Cases", path(false)],
                ["Historical cases", path(true)],
                ["Review", path(false) + "&view=review"],
                ["Detection", path(false) + "&view=detection"],
                ["Review report and package", path(false) + "&view=report"],
                ["Activity", "/cases/?view=activity"],
                ["Settings", "/cases/?view=settings"],
              ]
                .filter(([label]) => matches(label))
                .map(([label, href]) => (
                  <Link
                    key={href}
                    prefetch={false}
                    href={href}
                    className="rounded-md p-2 hover:bg-muted focus-visible:outline-2"
                    onClick={(event) => {
                      if (document.querySelector('[data-case-dirty="true"]')) {
                        event.preventDefault();
                        setProblem("Finish or discard changes before switching sections.");
                        return;
                      }
                      dialog.current?.close();
                    }}
                  >
                    {label}
                  </Link>
                ))}
            {id &&
              sections
                .filter(([, label]) => matches(label))
                .map(([section, label]) => (
                  <Button
                    key={section}
                    className="justify-start"
                    variant="ghost"
                    onClick={() => {
                      if (!document.querySelector("[data-case-dirty]")) {
                        setProblem("Wait for the current case to open or recheck access.");
                        return;
                      }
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
              {limited ? "First 500 cases" : "Cases · Recently updated first"}
            </h3>
            {limited && (
              <Link
                href={path(false)}
                prefetch={false}
                className="underline"
                onClick={(event) => {
                  if (document.querySelector('[data-case-dirty="true"]')) {
                    event.preventDefault();
                    setProblem("Finish or discard changes before switching cases.");
                  } else dialog.current?.close();
                }}
              >
                Open Cases to browse further
              </Link>
            )}
            {problem && (
              <p role="alert" tabIndex={-1}>
                {problem}
              </p>
            )}
            {!cases && !problem && <p role="status">Checking case access…</p>}
            {results?.length === 0 && (
              <p role="status">
                {limited ? "No matches in the first 500 cases. Continue in Cases." : "No matching cases."}
              </p>
            )}
            {results?.map((item) => (
              <Link
                key={item.id}
                prefetch={false}
                href={path(false, item.id)}
                aria-current={item.id === id ? "page" : undefined}
                onClick={(event) => {
                  if (item.id === id || document.querySelector('[data-case-dirty="true"]')) {
                    event.preventDefault();
                    if (item.id !== id) return setProblem("Finish or discard changes before switching cases.");
                  }
                  dialog.current?.close();
                }}
                className="rounded-md p-2 [overflow-wrap:anywhere] hover:bg-muted focus-visible:outline-2"
              >
                <bdi>{item.title}</bdi>{" "}
                <span className="text-muted-foreground text-xs">
                  {" "}
                  · {date(item.updated_at)} · <bdi>{item.id}</bdi>
                </span>
              </Link>
            ))}
          </div>
        )}
      </dialog>
    </>
  );
}
