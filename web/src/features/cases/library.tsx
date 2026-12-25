import { useCallback, useEffect, useRef, useState } from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArchiveRestore, ChevronRight, Folder, FolderOpen, Plus, RefreshCw } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import { currentLibraryPage } from "./access";
import type { Capabilities, CaseRecord, Preview } from "./client";
import { date, Feedback, Notice, path, size, useWork, type WorkspaceProps } from "./common";

function Services({ caps }: { caps: Capabilities }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-muted-foreground text-xs">
      {["cases", "artifacts", "provider", "scheduler"].map((feature, index) => {
        const status = caps.features[feature]?.status ?? "unknown";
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

export function Library(props: WorkspaceProps & { accessVersion?: number }) {
  const accessVersion = props.accessVersion ?? 0;
  const detection = useSearchParams().get("view") === "detection";
  const openPath = (id: string) => path(false, id) + (detection ? "&view=detection" : "");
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
  const lastStarted = useRef<number | undefined>(undefined);
  const [cursors, setCursors] = useState<string[]>([]);
  const [mode, setMode] = useState<Mode>("library");
  const [file, setFile] = useState<File>();
  const [review, setReview] = useState<Preview>();
  const [confirmed, setConfirmed] = useState(false);
  const [title, setTitle] = useState("");
  const [objective, setObjective] = useState("");
  const load = useCallback(
    (stack: string[]) =>
      run("Checking workspace…", async (api) => {
        lastStarted.current = accessVersion;
        const state = await api.capabilities();
        setCaps(state);
        if (state.features.cases?.status !== "available") {
          setPage(undefined);
          return;
        }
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
  const busy = !!work.busy;
  function change(next: Mode) {
    work.clear();
    setMode(next);
    setFile(undefined);
    setConfirmed(false);
    setReview(undefined);
  }
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold text-xl tracking-tight">{detection ? "Detection" : "Case library"}</h2>
          <p className="mt-1 text-muted-foreground">
            {detection
              ? "Choose a case to reopen saved comparisons or compare two rules offline."
              : "Keep originals and cited notes together. No AI connection required."}
          </p>
        </div>
        {mode === "library" && (
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="icon"
              aria-label="Refresh library"
              disabled={busy}
              onClick={() => load(cursors)}
            >
              <RefreshCw />
            </Button>
            <Button variant="outline" disabled={busy || !ready || !files} onClick={() => change("restore")}>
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
        <section className="mx-auto grid max-w-2xl gap-4 rounded-xl border bg-card p-5">
          <div>
            <h3 className="font-semibold text-lg">Restore a case</h3>
            <p className="mt-1 text-muted-foreground">
              Sign in to a separate, empty destination profile. Preview checks the package before any case is written.
              The destination owner controls access.
            </p>
          </div>
          <label htmlFor="case-package" className="grid gap-2 font-medium">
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
              {file.name} · {size(file.size)} of 96 MiB
            </p>
          )}
          {review && (
            <>
              <div className="rounded-lg bg-muted/70 p-4">
                <h4 className="font-medium text-base">{review.title}</h4>
                <p>
                  Revision {review.revision} · {review.associations} origins · {review.artifacts} originals ·{" "}
                  {review.notes} notes · {size(review.total_bytes)}
                </p>
                <p className="mt-2 font-mono text-xs">SHA-256 {review.sha256}</p>
                <p className="mt-2 text-muted-foreground text-sm">{t("packageHint")}</p>
              </div>
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 shrink-0"
                  checked={confirmed}
                  onChange={(e) => setConfirmed(e.target.checked)}
                  disabled={busy}
                />
                I confirm this is the intended empty destination profile and want to restore the reviewed package.
              </label>
            </>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => change("library")}>
              Cancel
            </Button>
            {review && file ? (
              <Button
                disabled={busy || !confirmed}
                onClick={() =>
                  run("Restoring and checking case…", async (api) => {
                    const restored = await api.restore(file, review);
                    const fresh = await api.getCase(restored.id);
                    if (!api.signal.aborted) router.push(path(false, fresh.id));
                  })
                }
              >
                Restore case
              </Button>
            ) : (
              <Button
                disabled={busy || !file}
                onClick={() => file && run("Checking package…", async (api) => setReview(await api.preview(file)))}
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
                      <h3 className="font-medium text-base">{row.title}</h3>
                      {row.objective && <p className="mt-0.5 line-clamp-2 text-muted-foreground">{row.objective}</p>}
                      <p className="mt-2 text-muted-foreground text-xs">
                        Revision {row.revision} · Updated {date(row.updated_at)} ·{" "}
                        <span className="font-mono">{row.id.slice(0, 8)}</span>
                      </p>
                    </div>
                    <ChevronRight aria-hidden className="size-4 shrink-0" />
                  </Link>
                ))}
              </div>
            )}
          </div>
          {(!!records.next_cursor || !!cursors.length) && (
            <div className="flex items-center justify-end gap-2">
              <span className="mr-auto text-muted-foreground">
                Page {cursors.length + 1}
                {records.next_cursor ? " · More cases available" : ""}
              </span>
              <Button variant="outline" disabled={busy || !cursors.length} onClick={() => load(cursors.slice(0, -1))}>
                Previous
              </Button>
              <Button
                variant="outline"
                disabled={busy || !records.next_cursor}
                onClick={() => records.next_cursor && load([...cursors, records.next_cursor])}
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
