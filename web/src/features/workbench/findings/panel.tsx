"use client";

import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Notice } from "@/features/cases/common";

import type { ResearchProps } from "../research/research";
import { receipt, type Snapshot, snapshot, validText } from "./data";

type Payload = Record<string, unknown>;
export type Actions = {
  read: (action: string, payload: Payload, commit: (value: unknown) => void) => void;
  save: (action: string, payload: Payload, message: string) => void;
  canWrite: boolean;
};
export type View<T> = Actions & {
  caseId: string;
  state: Snapshot;
  data: T;
  saved?: string;
  lockRefresh: (active: boolean) => void;
};
type PanelProps<T> = ResearchProps & {
  title: string;
  project: (state: Snapshot, caseId: string) => T;
  children: (view: View<T>) => ReactNode;
};
type Commit = () => void;
export type PanelBlock = "busy" | "draft" | null;
export const PanelNavigation = createContext<((reason: PanelBlock) => void) | null>(null);

export function usePanelBlock(block: PanelBlock) {
  const reportBlock = useContext(PanelNavigation);
  useLayoutEffect(() => {
    if (!block || !reportBlock) return;
    reportBlock(block);
    return () => reportBlock(null);
  }, [block, reportBlock]);
}

function problem(error: unknown) {
  const status = error && typeof error === "object" && "status" in error ? error.status : null;
  if (status === 401 || status === 403 || status === 404)
    return "Access denied. Check your session and case permissions.";
  if (status === 409) return "The case, access or latest decision changed. Refresh and review the history.";
  if (status === 413) return "Storage limit reached. Workbench records must fit the remaining 8 MiB appendix capacity.";
  if (status === 422 || status === 400)
    return "Request refused. Check the original format, record limits, selected evidence and latest revision. Refresh before trying again.";
  return "Could not verify the result. Refresh to check saved records before submitting another change.";
}

export function Panel<T>({
  caseId,
  revision,
  request,
  signal,
  canWrite = true,
  title,
  project,
  children,
}: PanelProps<T>) {
  const [view, setView] = useState<{ state: Snapshot; data: T; saved?: string }>();
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [draft, lockRefresh] = useState(false);
  const pendingDraft = draft ? "draft" : null;
  const block = busy ? "busy" : pendingDraft;
  usePanelBlock(block);
  const epoch = useRef(0);
  const locked = useRef(false);
  const reader = useRef(request);
  useLayoutEffect(() => {
    reader.current = request;
  }, [request]);
  const retire = useCallback((why: string) => {
    epoch.current++;
    locked.current = false;
    lockRefresh(false);
    setView(undefined);
    setBusy("");
    setError(why);
    setMessage("");
  }, []);
  const run = useCallback(
    (label: string, job: (current: () => boolean) => Promise<Commit>) => {
      if (locked.current || document.hidden || signal.aborted) return;
      const version = ++epoch.current;
      const current = () => !signal.aborted && !document.hidden && epoch.current === version;
      locked.current = true;
      setBusy(label);
      setError("");
      setMessage("");
      void job(current)
        .then((commit) => {
          if (current()) commit();
        })
        .catch((error: unknown) => {
          if (current()) retire(problem(error));
        })
        .finally(() => {
          if (current()) {
            locked.current = false;
            setBusy("");
          }
        });
    },
    [signal, retire],
  );
  const refresh = useCallback(() => {
    lockRefresh(false);
    setView(undefined);
    run("Checking case access…", async () => {
      const state = snapshot(await reader.current("state", {}, false), revision);
      return () => setView({ state, data: project(state, caseId) });
    });
  }, [caseId, project, revision, run]);
  useLayoutEffect(() => {
    const clear = () => retire("Cleared this view. Refresh to check case access again.");
    const hide = () => {
      if (document.hidden) clear();
    };
    signal.addEventListener("abort", clear);
    window.addEventListener("focus", clear);
    window.addEventListener("pagehide", clear);
    document.addEventListener("visibilitychange", hide);
    if (signal.aborted || document.hidden) clear();
    else refresh();
    return () => {
      epoch.current++;
      locked.current = false;
      signal.removeEventListener("abort", clear);
      window.removeEventListener("focus", clear);
      window.removeEventListener("pagehide", clear);
      document.removeEventListener("visibilitychange", hide);
    };
  }, [refresh, retire, signal]);
  const read: Actions["read"] = (action, payload, commit) =>
    run("Checking the selection…", async () => {
      const value = await request(action, payload, false);
      return () => commit(value);
    });
  const save: Actions["save"] = (action, payload, success) => {
    if (!canWrite || !view) return;
    run("Saving and checking the case…", async (current) => {
      const { id } = receipt.parse(await request(action, payload, true));
      if (!current()) throw new Error();
      const state = snapshot(await request("state", {}, false), revision, {
        id,
        kind: action,
        after: view.state.generation,
      });
      return () => {
        setView({ state, data: project(state, caseId), saved: id });
        lockRefresh(false);
        setMessage(success);
      };
    });
  };
  return (
    <section
      aria-label={`Case ${title.toLowerCase()}`}
      data-case-dirty={!!block}
      className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold text-xl">{title === "Findings" ? "Case findings" : title}</h3>
        <Button variant="outline" disabled={draft || !!busy || signal.aborted} onClick={refresh}>
          <RefreshCw aria-hidden /> Refresh {title.toLowerCase()}
        </Button>
      </div>
      <p className="text-muted-foreground">
        Changing windows clears this view and unsaved input.{" "}
        {canWrite ? "" : "Read only. Check storage and case access before saving."}
      </p>
      {error && <Notice>{error}</Notice>}
      <p role="status" className="empty:hidden">
        {busy || message}
      </p>
      <div aria-busy={!!busy} className="empty:hidden">
        {view && (
          <fieldset
            key={`${view.state.generation}/${view.saved ?? ""}`}
            className="min-w-0 space-y-5"
            disabled={!!busy}
          >
            <legend className="sr-only">{title} controls</legend>
            {children({ ...view, caseId, read, save, canWrite, lockRefresh })}
          </fieldset>
        )}
      </div>
    </section>
  );
}

export const box = "min-w-0 space-y-3 rounded-lg border p-3 sm:p-4";
export const grid = "grid min-w-0 gap-3 sm:grid-cols-2";
export function Select({
  label,
  value,
  onChange,
  options,
  placeholder = "Choose…",
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Record<string, string> | readonly string[];
  placeholder?: string;
}) {
  const pairs = Array.isArray(options) ? options.map((v) => [v, v.replaceAll("_", " ")]) : Object.entries(options);
  return (
    <label className="block min-w-0 space-y-1 font-medium">
      <span>{label}</span>
      <select
        value={value}
        className="block h-9 w-full min-w-0 truncate rounded-md border border-input bg-background px-2 text-foreground focus-visible:ring-2 focus-visible:ring-ring"
        onChange={(event) => onChange(event.target.value)}
      >
        <option value="">{placeholder}</option>
        {pairs.map(([key, text]) => (
          <option key={key} value={key}>
            {text}
          </option>
        ))}
      </select>
    </label>
  );
}
export function TextField({
  label,
  value,
  onChange,
  max = 1000,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  max?: number;
}) {
  const id = useId();
  return (
    <label className="block min-w-0 space-y-1 font-medium" htmlFor={id}>
      <span>{label}</span>
      <Input id={id} maxLength={max} value={value} onChange={(e) => onChange(e.target.value)} autoComplete="off" />
    </label>
  );
}
export function Reason({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  return (
    <div className="space-y-1">
      <TextField label="Reason" value={value} onChange={onChange} />
      <p className="text-muted-foreground text-xs">
        Use plain text on one line, up to 1,000 characters.{" "}
        {value && !validText(value) && "Remove special characters or blank input."}
      </p>
    </div>
  );
}
export function Values({ values }: { values: Record<string, unknown> }) {
  return (
    <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
      {Object.entries(values).map(([key, value]) => (
        <div key={key} className="min-w-0 border-b py-1">
          <dt className="text-muted-foreground text-xs">{key.replaceAll("_", " ")}</dt>
          <dd className="font-mono text-xs">
            {value && typeof value === "object" ? JSON.stringify(value) : String(value ?? "unknown")}
          </dd>
        </div>
      ))}
    </dl>
  );
}
