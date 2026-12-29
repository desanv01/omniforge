import { type ReactNode, useCallback, useLayoutEffect, useRef, useState } from "react";

import Link from "next/link";

import { ArrowLeft, CircleAlert, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";

import { CaseError, type Client } from "./client";

export function path(historical = false, id?: string) {
  const params = new URLSearchParams({ source: historical ? "historical" : "core" });
  if (id) params.set("id", id);
  return `/cases/?${params}`;
}

export function date(value: string) {
  return new Date(value).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

export function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const unit = bytes >= 1048576 ? "MiB" : "KiB";
  const n = bytes / (unit === "MiB" ? 1048576 : 1024);
  return `${Number.isInteger(n) ? n : n.toFixed(1)} ${unit}`;
}

export function Notice({ children, retry }: { children: ReactNode; retry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-600/40 bg-amber-500/5 p-3 text-sm"
    >
      <CircleAlert aria-hidden className="size-4 text-amber-700 dark:text-amber-300" />
      <div className="min-w-36 flex-1">{children}</div>
      {retry && (
        <Button variant="outline" type="button" onClick={retry}>
          <RefreshCw />
          Retry
        </Button>
      )}
    </div>
  );
}

export function Back({ historical = false }: { historical?: boolean }) {
  return (
    <Link
      className="inline-flex items-center gap-1.5 text-muted-foreground text-sm hover:text-foreground hover:underline"
      href={path(historical)}
    >
      <ArrowLeft className="size-4" aria-hidden />
      {historical ? "Historical cases" : "All workspace cases"}
    </Link>
  );
}

export type Task = (api: Client) => Promise<void>;
export type WorkspaceProps = { api: Client; deny: (reason: string) => void };

// Actions share a page-level lock, including the post-write read. A new route
// owns a new client and signal. A rejected grant retires the entire view.
export function useWork({ api, deny }: WorkspaceProps) {
  const lock = useRef(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const clear = useCallback(() => {
    setError("");
    setMessage("");
  }, []);
  const run = useCallback(
    (label: string, job: Task) => {
      if (lock.current || api.signal.aborted) return;
      lock.current = true;
      clear();
      setBusy(label);
      void job(api)
        .catch((failure: unknown) => {
          if (api.signal.aborted) return;
          if (failure instanceof CaseError && [401, 403, 404].includes(failure.status)) {
            deny(failure.message);
            return;
          }
          setError(
            failure instanceof CaseError
              ? failure.message
              : "Connection interrupted. Check the local service and try again.",
          );
        })
        .finally(() => {
          lock.current = false;
          if (!api.signal.aborted) setBusy("");
        });
    },
    [api, deny, clear],
  );
  return { busy, error, message, run, clear, setMessage };
}

export function ScrollTarget({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    ref.current?.focus({ preventScroll: true });
    ref.current?.scrollIntoView({ block: "nearest" });
  }, []);
  return (
    <div className="scroll-mt-20 rounded-lg outline-offset-4" ref={ref} tabIndex={-1}>
      {children}
    </div>
  );
}

export function Feedback({ work }: { work: ReturnType<typeof useWork> }) {
  return (
    <>
      {work.error && (
        <ScrollTarget>
          <Notice>{work.error}</Notice>
        </ScrollTarget>
      )}
      <p role="status" className="flex items-center gap-2 text-muted-foreground text-sm empty:hidden">
        {work.busy || work.message}
      </p>
    </>
  );
}
