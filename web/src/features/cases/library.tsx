import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArchiveRestore, ChevronRight, Folder, FolderOpen, Plus, RefreshCw } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { auth } from "@/lib/auth";

import { currentLibraryPage } from "./access";
import type { Capabilities, CaseRecord, Preview } from "./client";
import { date, Feedback, Notice, path, ScrollTarget, size, useWork, type WorkspaceProps } from "./common";

function Services({ caps }: { caps: Capabilities }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-muted-foreground text-xs">
      {["cases", "artifacts", "provider", "scheduler"].map((feature, index) => {
        const status =
          feature === "provider" && auth.isWorkbench() ? "off" : (caps.features[feature]?.status ?? "unknown");
        return (
          <span key={feature} className="inline-flex items-center gap-1.5">
            <span
              aria-hidden
              className={
                "size-1.5 rounded-full" +
                (status === "available" ? "bg-emerald-600 dark:bg-emerald-400" : "bg-muted-foreground/60")
              }
            />
            {["Database", "Files", "AI", "Scheduler"][index]} · {status}
          </span>
        );
      })}
    </div>
  );
}

type Mode = "library" | "create" | "restore";

const packageLabels = {
  "omniforge-case-v1": "Case · v1",
  "omniforge-case-v2": "Investigations · v2",
  "omniforge-case-v3": "Defense recovery · v3",
  "omniforge-case-v4": "Review recovery · v4",
  "omniforge-case-v5": "Workbench recovery · v5",
};

function PackageReview({ review, bytes, reviewEnabled }: { review: Preview; bytes: number; reviewEnabled: boolean }) {
  const v5 = review.format === "omniforge-case-v5";
  const hasReview = v5 || review.format === "omniforge-case-v4";
  const recovery = hasReview || review.format === "omniforge-case-v3";
  const version = review.format ? packageLabels[review.format] : "Earlier case package";
  const history = review.contains_investigation_history ?? review.format === "omniforge-case-v2";
  return (
    <section
      aria-label="Package review"
      className="min-w-0 space-y-3 rounded-lg bg-muted/70 p-4 text-sm [overflow-wrap:anywhere]"
    >
      <div>
        <p className="text-muted-foreground text-xs">
          {version} · {bytes} bytes
        </p>
        <h4 dir="auto" className="whitespace-pre-wrap font-semibold text-base">
          {review.title}
        </h4>
        <p>
          Revision {review.revision} · {review.case_id}
        </p>
      </div>
      <p>
        Origins · {review.associations} · Originals · {review.artifacts} ({review.total_bytes} bytes) · Notes ·{" "}
        {review.notes}
      </p>
      {recovery ? (
        <div className="space-y-1 border-y py-2">
          <p>
            Case data ({review.base_format === "omniforge-case-v2" ? "v2" : "v1"}) · {review.base_bytes} bytes
          </p>
          <p>Defense history · {review.appendix_bytes} bytes</p>
          <p>Saved records · {review.defense_entries}</p>
          <p>Files marked as reviewed · {review.defense_exposures}</p>
          <p>Operation summaries · {review.defense_operations}</p>
          <p className="font-mono text-xs">Defense SHA-256 · {review.appendix_sha256}</p>
        </div>
      ) : (
        <p>This package omits Defense history, including comparisons, decisions and operation summaries.</p>
      )}
      {hasReview && (
        <div className="space-y-1">
          <p>Review history · {review.review_bytes} bytes</p>
          <p>
            Saved records · {review.review_entries} · Evidence links · {review.review_links}
          </p>
          <p>
            Activity receipts · {review.review_activity} · {v5 ? "Review drafts excluded" : "Private drafts excluded"} ·{" "}
            {review.excluded_drafts}
          </p>
          <p className="font-mono text-xs">Review SHA-256 · {review.review_sha256}</p>
        </div>
      )}
      {reviewEnabled && !hasReview && <p>This earlier format contains no Review history.</p>}
      {v5 && (
        <div className="space-y-1">
          <p>Workbench history · {review.workbench_bytes} bytes</p>
          <p>
            Saved records · {review.workbench_entries} · Generation {review.workbench_generation}
          </p>
          <p>Workbench drafts excluded · {review.workbench_excluded_drafts}</p>
          <p className="font-mono text-xs">Workbench SHA-256 · {review.workbench_sha256}</p>
        </div>
      )}
      {auth.isWorkbench() && !v5 && <p>This format has no Workbench section.</p>}
      <p>
        {history
          ? "Saved investigation history is preserved as a record. No AI actions resume."
          : "No saved investigation history is included."}
      </p>
      <p>No profile credentials, access grants or approvals transfer. No jobs restart and no external requests run.</p>
      <p className="font-mono text-xs">Package SHA-256 · {review.sha256}</p>
      <p>
        Check the title, file size and fingerprint against the export you trust. A matching checksum alone cannot
        identify the sender.
      </p>
    </section>
  );
}

export function Library(props: WorkspaceProps & { accessVersion?: number }) {
  const accessVersion = props.accessVersion ?? 0;
  const selectedView = useSearchParams().get("view");
  const detection = selectedView === "detection";
  const section = auth.isWorkbench() && (selectedView === "review" || selectedView === "report") ? selectedView : null;
  const openPath = (id: string) =>
    path(false, id) + (detection ? "&view=detection" : section ? "&view=" + section : "");
  const t = useTranslations("flashInvestigation");
  const router = useRouter();
  const work = useWork(props);
  const { run } = work;
  const [caps, setCaps] = useState<Capabilities>();
  const [page, setPage] = useState<{
    accessVersion: number;
    data: { items: CaseRecord[]; next_cursor: string | null };
  }>();
  const records = currentLibraryPage(page, accessVersion);
  const pageHeading = useRef<HTMLHeadingElement>(null);
  const paging = useRef(false);
  const lastStarted = useRef<number | undefined>(undefined);
  const [cursors, setCursors] = useState<string[]>([]);
  const [mode, setMode] = useState<Mode>("library");
  const [file, setFile] = useState<File>();
  const [review, setReview] = useState<Preview>();
  const [confirmed, setConfirmed] = useState(false);
  const packageRequest = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    if (mode !== "restore") return;
    // Retain the selected file, never the preview or its approval, across
    // access checks. Late reads cannot repopulate the prior destination.
    function retire() {
      packageRequest.current?.abort();
      packageRequest.current = null;
      setReview(undefined);
      setConfirmed(false);
    }
    const hide = () => {
      if (document.hidden) retire();
    };
    window.addEventListener("focus", retire);
    window.addEventListener("pagehide", retire);
    document.addEventListener("visibilitychange", hide);
    props.api.signal.addEventListener("abort", retire);
    return () => {
      packageRequest.current?.abort();
      window.removeEventListener("focus", retire);
      window.removeEventListener("pagehide", retire);
      document.removeEventListener("visibilitychange", hide);
      props.api.signal.removeEventListener("abort", retire);
    };
  }, [mode, props.api.signal]);
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const load = useCallback(
    (stack: string[]) =>
      run("Checking workspace…", async (api) => {
        lastStarted.current = accessVersion;
        // Do not keep old links actionable during a manual refresh or failed page change.
        setPage(undefined);
        setCaps(undefined);
        const state = await api.capabilities();
        setCaps(state);
        if (state.features.cases?.status !== "available") return;
        const result = await api.list(stack.at(-1));
        setPage({ accessVersion, data: result });
        setCursors(stack);
      }),
    [run, accessVersion],
  );
  // Wait out an earlier request. Drafts and file selection retain independent
  // state and refresh the list on return, before any rows can reappear.
  useEffect(() => {
    if (mode === "library" && !work.busy && lastStarted.current !== accessVersion) load(cursors);
  }, [accessVersion, cursors, load, mode, work.busy]);
  // Creating a case needs the current session and storage, independent of
  // permission to list any existing case. A refreshed page gates list actions.
  const ready = caps?.features.cases?.status === "available" && (mode !== "library" || !!records);
  const files = caps?.features.artifacts?.status === "available";
  const defense = caps?.features.defense?.status === "available";
  const reviewEnabled = defense && auth.isReview() && caps?.features.review?.status === "available";
  const workbenchEnabled = reviewEnabled && auth.isWorkbench() && caps?.features.workbench?.status === "available";
  const restoreUnavailable = auth.isWorkbench() && !workbenchEnabled;
  const recoveryFormats = reviewEnabled
    ? "Choose a Review (v4) or Defense (v3) recovery package up to 128 MiB."
    : "Choose a Defense recovery package (v3) up to 128 MiB.";
  const invalidSize = defense && !!file && (file.size === 0 || file.size > 128 * 1024 * 1024);
  const busy = !!work.busy;
  useLayoutEffect(() => {
    if (!paging.current || busy) return;
    paging.current = false;
    if (!document.hidden && document.activeElement === document.body) pageHeading.current?.focus();
  }, [busy]);
  function changePage(stack: string[]) {
    paging.current = true;
    load(stack);
  }
  function change(next: Mode) {
    work.clear();
    setMode(next);
    setFile(undefined);
    setConfirmed(false);
    setReview(undefined);
  }
  return (
    <div className="space-y-5" data-case-dirty={mode !== "library"}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 ref={pageHeading} tabIndex={-1} className="scroll-mt-20 font-semibold text-xl tracking-tight">
            {detection
              ? "Detection"
              : section === "review"
                ? "Choose a case for Review"
                : section === "report"
                  ? "Choose a case for Review report and package"
                  : "Case library"}
          </h2>
          <p className="mt-1 text-muted-foreground">
            {detection
              ? "Choose a case for Case report, saved comparisons or offline rule comparison."
              : "Keep originals and cited notes together. No AI connection required."}
          </p>
        </div>
        {mode === "library" && (
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="icon"
              aria-label="Refresh library"
              className="aria-disabled:cursor-wait aria-disabled:opacity-60"
              aria-disabled={busy}
              onClick={() => !busy && load(cursors)}
            >
              <RefreshCw />
            </Button>
            <Button
              variant="outline"
              disabled={busy || !ready || !files || restoreUnavailable}
              onClick={() => change("restore")}
            >
              <ArchiveRestore />
              Restore package
            </Button>
            <Button disabled={busy || !ready} onClick={() => change("create")}>
              <Plus />
              New case
            </Button>
          </div>
        )}
      </div>
      {caps && <Services caps={caps} />}
      {caps && restoreUnavailable && (
        <Notice>Case recovery is unavailable. Check System health on Home, then refresh the library.</Notice>
      )}
      {caps?.features.cases?.status && caps.features.cases.status !== "available" && (
        <Notice retry={() => load([])}>Case storage is unavailable. Check the local profile or open Historical.</Notice>
      )}
      {work.error && mode === "library" && (
        <Notice retry={() => load(cursors)}>{work.error} Historical cases use a separate service.</Notice>
      )}
      {(!work.error || mode !== "library") && <Feedback work={work} />}
      {mode === "create" && (
        <form
          className="mx-auto grid max-w-2xl gap-4 rounded-xl border bg-card p-5"
          onSubmit={(event) => {
            event.preventDefault();
            run("Creating case…", async (api) => {
              const saved = await api.create(title.trim(), objective.trim());
              if (!api.signal.aborted) router.push(openPath(saved.id));
            });
          }}
        >
          <h3 className="font-semibold text-lg">New case</h3>
          <label htmlFor="case-title" className="grid gap-1.5 font-medium">
            Title
            <Input
              id="case-title"
              required
              maxLength={200}
              placeholder="What are you investigating?"
              className="h-10 font-normal"
              value={title}
              disabled={busy}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>
          <label htmlFor="case-objective" className="grid gap-1.5 font-medium">
            Objective
            <Textarea
              id="case-objective"
              maxLength={4000}
              rows={4}
              placeholder="Describe the question the evidence should answer."
              className="min-h-24 font-normal"
              value={objective}
              disabled={busy}
              onChange={(e) => setObjective(e.target.value)}
            />
          </label>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={busy} onClick={() => change("library")}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy || !ready || !title.trim()}>
              Create case
            </Button>
          </div>
        </form>
      )}
      {mode === "restore" && (
        <section className="mx-auto grid min-w-0 max-w-2xl gap-4 rounded-xl border bg-card p-5 [overflow-wrap:anywhere]">
          <div>
            <h3 className="font-semibold text-lg">Restore a case</h3>
            <p className="mt-1 text-muted-foreground">
              Sign in to a separate, empty destination profile. Preview checks the package before any case is written.
              The destination owner controls access.
            </p>
            {defense && (
              <div className="mt-3 space-y-2 text-sm">
                <p>
                  {workbenchEnabled
                    ? "Choose a Workbench (v5), Review (v4) or Defense (v3) package up to 128 MiB. The Workbench section is limited to 8 MiB."
                    : recoveryFormats}{" "}
                  Case and investigation packages (v1 or v2) can be up to 96 MiB.
                </p>
                <p className="rounded-lg border p-3">
                  Packages are unencrypted and may contain private originals, notes and decisions. Use a trusted file
                  and keep it private.
                </p>
              </div>
            )}
          </div>
          <label htmlFor="case-package" className="grid min-w-0 gap-2 font-medium">
            Case package
            <Input
              id="case-package"
              type="file"
              className="h-10 font-normal"
              accept=".json,application/json"
              disabled={busy}
              onChange={(e) => {
                work.clear();
                setFile(e.target.files?.[0]);
                setConfirmed(false);
                setReview(undefined);
              }}
            />
          </label>
          {file && (
            <p className="text-muted-foreground text-xs">
              <bdi>{file.name}</bdi> · {defense ? file.size + " bytes" : size(file.size) + " of 96 MiB"}
            </p>
          )}
          {invalidSize && <Notice>Choose a nonempty package up to 128 MiB. The v1 and v2 limit is 96 MiB.</Notice>}
          {review && (
            <>
              {defense && file ? (
                <ScrollTarget>
                  <PackageReview review={review} bytes={file.size} reviewEnabled={reviewEnabled} />
                </ScrollTarget>
              ) : (
                <div className="rounded-lg bg-muted/70 p-4">
                  <h4 className="font-medium text-base">{review.title}</h4>
                  <p>
                    Revision {review.revision} · {review.associations}{" "}
                    {review.associations === 1 ? "origin" : "origins"} · {review.artifacts}{" "}
                    {review.artifacts === 1 ? "original" : "originals"} · {review.notes}{" "}
                    {review.notes === 1 ? "note" : "notes"} · {size(review.total_bytes)}
                  </p>
                  <p className="mt-2 font-mono text-xs">SHA-256 {review.sha256}</p>
                  <p className="mt-2 text-muted-foreground text-sm">{t("packageHint")}</p>
                </div>
              )}
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 shrink-0"
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                  disabled={busy}
                />
                {defense
                  ? "I reviewed this unencrypted file, including the case title, size, checksum and omissions. Restore it to this empty destination profile."
                  : "I confirm this is the intended empty destination profile and want to restore the reviewed package."}
              </label>
            </>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => change("library")}>
              Cancel
            </Button>
            {review && file ? (
              <Button
                disabled={busy || !confirmed || invalidSize || restoreUnavailable}
                onClick={() =>
                  run("Restoring and checking case…", async (api) => {
                    const request = new AbortController();
                    packageRequest.current = request;
                    const restored = await api.restore(file, review, request.signal);
                    if (request.signal.aborted) return;
                    const fresh = await api.getCase(restored.id);
                    if (!api.signal.aborted && !request.signal.aborted) router.push(path(false, fresh.id));
                  })
                }
              >
                Restore case
              </Button>
            ) : (
              <Button
                disabled={busy || !file || invalidSize || restoreUnavailable}
                onClick={() =>
                  file &&
                  !invalidSize &&
                  run("Checking package…", async (api) => {
                    const request = new AbortController();
                    packageRequest.current = request;
                    const preview = await api.preview(file, defense, reviewEnabled, request.signal);
                    if (!api.signal.aborted && !request.signal.aborted && !document.hidden) {
                      setConfirmed(false);
                      setReview(preview);
                    }
                  })
                }
              >
                Preview package
              </Button>
            )}
          </div>
        </section>
      )}
      {mode === "library" && records && (
        <>
          <div className="overflow-hidden rounded-xl border bg-card">
            {records.items.length === 0 ? (
              <div className="flex flex-col items-center gap-2 px-4 py-14 text-center">
                <FolderOpen aria-hidden className="mb-2 size-9 text-muted-foreground" strokeWidth={1.4} />
                <h3 className="font-semibold text-base">No cases in this workspace</h3>
                <p className="max-w-sm text-muted-foreground">
                  Create a case to add UTF-8 text or JSONL evidence, search for a passage and save a cited note.
                </p>
              </div>
            ) : (
              <div className="divide-y">
                {records.items.map((row) => (
                  <Link
                    href={openPath(row.id)}
                    key={row.id}
                    className="group flex items-center gap-4 p-4 hover:bg-muted/60 focus-visible:outline-offset-[-3px]"
                  >
                    <Folder
                      aria-hidden
                      className="hidden size-5 shrink-0 text-muted-foreground group-hover:text-foreground sm:block"
                    />
                    <div className="min-w-0 flex-1">
                      <h3 className="font-medium text-base" dir="auto">
                        {row.title}
                      </h3>
                      {row.objective && <p className="mt-0.5 line-clamp-2 text-muted-foreground">{row.objective}</p>}
                      <p className="mt-2 text-muted-foreground text-xs">
                        Revision {row.revision} · Updated {date(row.updated_at)} ·{" "}
                        <bdi className="font-mono">{row.id}</bdi>
                      </p>
                    </div>
                    <ChevronRight aria-hidden className="size-4 shrink-0" />
                  </Link>
                ))}
              </div>
            )}
          </div>
          {(!!records.next_cursor || !!cursors.length) && (
            <div className="flex flex-wrap items-center justify-end gap-2">
              <span className="mr-auto text-muted-foreground">
                Page {cursors.length + 1}
                {records.next_cursor ? " · More cases available" : ""}
              </span>
              <Button
                variant="outline"
                disabled={busy || !cursors.length}
                onClick={() => changePage(cursors.slice(0, -1))}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                disabled={busy || !records.next_cursor}
                onClick={() => records.next_cursor && changePage([...cursors, records.next_cursor])}
              >
                Next
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
