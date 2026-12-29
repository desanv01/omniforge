import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

import { useSearchParams } from "next/navigation";

import { BookOpen, Download, FileDown, Link2, NotebookPen, RefreshCw, Search, ShieldCheck } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Detection } from "@/features/detection/workspace";
import { Investigation } from "@/features/investigations/investigation";
import { Review } from "@/features/review/workspace";
import { Evaluation } from "@/features/workbench/evaluation/evaluation";
import { Findings } from "@/features/workbench/findings/findings";
import { Integrations } from "@/features/workbench/integrations/integrations";
import { Research } from "@/features/workbench/research/research";
import { SessionRecovery } from "@/features/workbench/tasks/recovery";
import { Tasks } from "@/features/workbench/tasks/tasks";
import { auth } from "@/lib/auth";

import {
  type Artifact,
  CaseError,
  type CaseRecord,
  type Client,
  type Note,
  type Passage,
  type Results,
} from "./client";
import { Back, date, Feedback, Notice, ScrollTarget, useWork, type WorkspaceProps } from "./common";
import { Origins, searchable } from "./origins";

type Snapshot = {
  item: CaseRecord;
  origins: Artifact[];
  partial: boolean;
  notes: Note[];
  limit: number;
  defense: boolean;
  review: boolean;
  workbench: boolean;
};

type OriginRef = Pick<Artifact, "id" | "sha256" | "revision">;
type Draft = Readonly<{
  origin: Readonly<OriginRef>;
  start: number;
  end: number;
  digest: string;
  text: string;
}>;

function editDraft(previous: Draft | undefined, passage: Passage, value: string): Draft {
  if (previous) return Object.freeze({ ...previous, text: value });
  const { id, revision, sha256 } = passage.origin;
  return Object.freeze({
    origin: Object.freeze({ id, revision, sha256 }),
    start: passage.start,
    end: passage.end,
    digest: passage.digest,
    text: value,
  });
}

function sameCitation(draft: Draft, origin: OriginRef, start: number, end: number) {
  return (
    draft.origin.id === origin.id &&
    draft.origin.revision === origin.revision &&
    draft.origin.sha256 === origin.sha256 &&
    draft.start === start &&
    draft.end === end
  );
}

async function snapshot(api: Client, id: string): Promise<Snapshot> {
  const caps = await api.capabilities();
  if (caps.features.cases?.status !== "available")
    throw new CaseError("The case database is unavailable. Check the local profile or open Historical.");
  const item = await api.getCase(id);
  const evidence = await api.evidence(id);
  const notes = await api.notes(id);
  const limit = caps.features.artifacts?.status === "available" ? (caps.upload_limit ?? 0) : 0;
  return {
    item,
    notes,
    origins: evidence.items,
    partial: evidence.partial,
    limit,
    defense: caps.features.defense?.status === "available",
    workbench: auth.isWorkbench() && caps.features.workbench?.status === "available",
    review: auth.isReview() && caps.features.review?.status === "available",
  };
}

const panels = {
  research: { label: "Research", component: Research },
  findings: { label: "Findings", component: Findings },
  recovery: { label: "Session recovery", component: SessionRecovery },
  tasks: { label: "Tasks and Lab", component: Tasks },
  integrations: { label: "Integrations", component: Integrations },
  evaluation: { label: "Evaluation", component: Evaluation },
};
type Panel = keyof typeof panels;

type Relation = { selection: string; root: string };

function CasePanel({
  api,
  item,
  panel,
  openRelation,
}: {
  api: Client;
  item: CaseRecord;
  panel: Panel;
  openRelation: (target: Relation) => void;
}) {
  const request = useMemo(() => api.workbench(item.id, item.revision), [api, item.id, item.revision]);
  const View = panels[panel].component;
  return (
    <View
      openRelation={openRelation}
      caseId={item.id}
      revision={item.revision}
      signal={api.signal}
      request={request}
      canWrite={api.canWrite}
    />
  );
}

export function Workspace(props: WorkspaceProps & { id: string; accessVersion: number }) {
  const t = useTranslations("flashInvestigation");
  const params = useSearchParams();
  const [investigate, setInvestigate] = useState(false);
  const requested = params.get("view") ?? "";
  const panel = auth.isWorkbench() && Object.hasOwn(panels, requested) ? (requested as Panel) : undefined;
  const detect = params.get("view") === "detection";
  const reviewing = params.get("view") === "review" && auth.isReview();
  const [relation, setRelation] = useState<Relation>();
  const [openExports, setOpenExports] = useState(false);
  const reviewStart = openExports ? "Report & recovery" : undefined;
  const reviewButton = useRef<HTMLButtonElement>(null);
  const unsaved = useRef(false);
  const [reviewWriting, setReviewWriting] = useState(false);
  function switchPanel(next: "notes" | "investigate" | "detection" | "review" | Panel, exports = false) {
    if (reviewing && reviewWriting) return;
    if (reviewing && next !== "review" && unsaved.current && !window.confirm("Discard your unsaved Review changes?"))
      return;
    setInvestigate(next === "investigate");
    setOpenExports(exports);
    setRelation(undefined);
    if (
      panel ||
      Object.hasOwn(panels, next) ||
      detect !== (next === "detection") ||
      reviewing !== (next === "review")
    ) {
      const url = new URL(window.location.href);
      if (next === "detection" || next === "review" || Object.hasOwn(panels, next)) url.searchParams.set("view", next);
      else url.searchParams.delete("view");
      window.history.replaceState(null, "", url);
      if (reviewing) reviewButton.current?.focus();
    }
    work.clear();
  }
  const { id } = props;
  const work = useWork(props);
  const { run, setMessage } = work;
  const [state, setState] = useState<Snapshot>();
  const [files, setFiles] = useState<File[]>([]);
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<Results>();
  const [unchecked, setUnchecked] = useState<string[]>([]);
  const [passage, setPassage] = useState<Passage>();
  const [draft, setDraft] = useState<Draft>();
  const [pending, setPending] = useState("");
  const trigger = useRef<HTMLElement | null>(null);
  const restoreFocus = useRef(false);
  const searchField = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    if (!restoreFocus.current || work.busy || passage) return;
    restoreFocus.current = false;
    const source = trigger.current;
    trigger.current = null;
    if (source?.isConnected && !source.matches(":disabled")) source.focus();
    else searchField.current?.focus();
  }, [work.busy, passage]);
  const load = useCallback(
    () =>
      run("Checking case and citations…", async (api) => {
        setResult(undefined);
        const current = await snapshot(api, id);
        if (api.signal.aborted) return;
        setState(current);
        setPending("");
        setPassage((previous) =>
          previous &&
          current.origins.some(
            (a) =>
              a.id === previous.origin.id &&
              a.revision === previous.origin.revision &&
              a.sha256 === previous.origin.sha256 &&
              a.publication_status === "committed",
          )
            ? previous
            : undefined,
        );
      }),
    [id, run],
  );
  useEffect(load, [load]);

  if (!state)
    return (
      <div className="space-y-4">
        <Back />
        <Feedback work={work} />
        {work.error && (
          <Button variant="outline" onClick={load}>
            Retry
          </Button>
        )}
      </div>
    );
  const { item, origins, notes, limit } = state;
  const selected = origins.filter((a) => searchable(a) && !unchecked.includes(a.id));
  const busy = !!work.busy;
  const blocked = busy || !limit;
  const canWrite = props.api.canWrite;
  const reviewPackage = auth.isWorkbench()
    ? "Use Report & recovery to preview a redacted summary or a private v4 or v5 package with saved case history."
    : "Use Report & recovery to preview a redacted summary or a private v4 package with Defense and Review history.";
  const incomplete =
    state.partial || origins.some((a) => a.publication_status !== "committed") || notes.some((n) => !n.resolved);
  function upload() {
    if (!canWrite) return;
    run("Uploading evidence…", async (api) => {
      setResult(undefined);
      setPending("");
      let record = item;
      const added: Artifact[] = [];
      for (const file of files) {
        const { origin, record: fresh } = await api.upload(record, file, limit);
        if (api.signal.aborted) return;
        record = fresh;
        added.push(origin);
        setFiles((previous) => previous.slice(1));
        setState(
          (prev) =>
            prev && { ...prev, item: fresh, origins: [origin, ...prev.origins.filter((a) => a.id !== origin.id)] },
        );
        if (origin.publication_status !== "committed") {
          setPending(
            origin.original_name +
              " is " +
              origin.publication_status +
              ". Refresh to check publication before citing it.",
          );
          return;
        }
      }
      setMessage(added.length === 1 ? "Evidence committed." : `Committed ${added.length} origins.`);
    });
  }
  function search(next: string | null) {
    run("Searching selected evidence…", async (api) => {
      if (!next) setResult(undefined);
      const page = await api.search(id, selected, query, next);
      if (next && result) {
        if (page.snapshot_identity !== result.snapshot_identity)
          throw new CaseError("The evidence changed. Search again.");
        setResult({ ...page, matches: [...result.matches, ...page.matches] });
      } else setResult(page);
    });
  }
  function read(ref: OriginRef, start: number, end: number, expected?: { text?: string; digest?: string }) {
    if (draft && (!sameCitation(draft, ref, start, end) || (expected?.digest && expected.digest !== draft.digest))) {
      setPending("Save or discard the current draft before opening a different citation.");
      return;
    }
    run("Verifying the original bytes…", async (api) => {
      if (auth.isWorkbench() && document.activeElement instanceof HTMLElement) trigger.current = document.activeElement;
      setPending("");
      setPassage(undefined);
      const checked = await api.passage(id, ref, start, end, draft ? { ...expected, digest: draft.digest } : expected);
      if (!api.signal.aborted) setPassage(checked);
    });
  }
  function discard() {
    restoreFocus.current = auth.isWorkbench();
    setDraft(undefined);
    setPassage(undefined);
    setPending("");
    work.clear();
  }
  function save(current: Passage) {
    if (!canWrite) return;
    if (
      !draft?.text.trim() ||
      !sameCitation(draft, current.origin, current.start, current.end) ||
      draft.digest !== current.digest
    ) {
      setPending("Reopen the original draft citation before saving.");
      return;
    }
    run("Saving cited note…", async (api) => {
      const saved = await api.save(item, current, draft.text);
      if (api.signal.aborted) return;
      restoreFocus.current = auth.isWorkbench();
      setDraft(undefined);
      setPassage(undefined);
      setPending("");
      setState((prev) => prev && { ...prev, notes: [saved, ...prev.notes.filter((n) => n.id !== saved.id)] });
      const fresh = await snapshot(api, id);
      if (api.signal.aborted) return;
      setState(fresh);
      setMessage(saved.resolved ? "Note saved." : "Note saved with an unresolved citation.");
    });
  }
  return (
    <div className="space-y-4">
      {reviewing && reviewWriting ? (
        <p role="status" className="text-sm">
          Wait for the Review change to finish before leaving this case or switching tools.
        </p>
      ) : (
        <Back />
      )}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-64">
          <h2 className="font-semibold text-2xl tracking-tight">{item.title}</h2>
          {item.objective && <p className="mt-1 whitespace-pre-wrap">{item.objective}</p>}
          <p className="mt-2 text-muted-foreground text-xs">
            Revision {item.revision} · Updated {date(item.updated_at)} · <span className="font-mono">{id}</span>
          </p>
        </div>
        {reviewing && (
          <p className="text-muted-foreground text-xs">Offline review · {canWrite ? "Write access" : "Read only"}</p>
        )}
        {detect && (
          <Button variant="outline" disabled={busy} onClick={load}>
            <RefreshCw />
            Refresh case
          </Button>
        )}
        {!panel && !detect && !reviewing && (
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="icon" aria-label="Refresh case" disabled={busy} onClick={load}>
              <RefreshCw />
            </Button>
            {auth.isReview() ? (
              <Button disabled={busy || !state.review} onClick={() => switchPanel("review", true)}>
                <FileDown /> Report & recovery
              </Button>
            ) : (
              <>
                <Button
                  variant="outline"
                  disabled={blocked || incomplete}
                  onClick={() => run("Preparing report…", (api) => api.download(id, "report.md", item.revision))}
                >
                  <FileDown />
                  Download report
                </Button>
                <Button
                  disabled={blocked || incomplete}
                  onClick={() => run("Preparing package…", (api) => api.download(id, "package", item.revision))}
                >
                  <Download />
                  Download package
                </Button>
              </>
            )}
          </div>
        )}
      </div>
      {!panel && !detect && !reviewing && (
        <p className="text-muted-foreground text-xs">
          Packages include sensitive originals. Limits are 64 unique files, 128 origins, 128 notes and 64 MiB of
          original data.
          {auth.isDefense() && (
            <strong className="mt-1 block text-foreground">
              {auth.isReview()
                ? reviewPackage
                : "The standard v1 package omits Defense history. Use Detection recovery to preserve it."}
            </strong>
          )}
        </p>
      )}
      {!limit && <Notice retry={load}>File storage is unavailable. Recheck the destination before editing.</Notice>}
      {!canWrite && (
        <p className="rounded-lg bg-muted px-3 py-2 font-medium">
          Read-only access · You can review evidence and saved comparisons.
        </p>
      )}
      {state.partial && <Notice>Showing a partial evidence list. This case exceeds the portable package limit.</Notice>}
      {!panel && !detect && !reviewing && incomplete && (
        <Notice>
          Package export is unavailable. Check publication status, unresolved citations and package limits.
        </Notice>
      )}
      {pending && <Notice>{pending}</Notice>}
      <Feedback work={work} />
      <fieldset
        disabled={reviewing && reviewWriting}
        className="inline-flex min-w-0 flex-wrap gap-1 rounded-lg bg-muted p-1"
        aria-label={t("workspace")}
      >
        <Button
          variant={!investigate && !panel && !detect && !reviewing ? "outline" : "ghost"}
          aria-pressed={!investigate && !panel && !detect && !reviewing}
          disabled={busy}
          onClick={() => switchPanel("notes")}
        >
          {t("notes")}
        </Button>
        {!auth.isDefense() && (
          <Button
            variant={investigate && !detect ? "outline" : "ghost"}
            aria-pressed={investigate && !detect}
            disabled={busy}
            onClick={() => switchPanel("investigate")}
          >
            {t("investigate")}
          </Button>
        )}
        {state.defense && (
          <Button
            variant={detect ? "outline" : "ghost"}
            aria-pressed={detect}
            disabled={busy}
            onClick={() => switchPanel("detection")}
          >
            <ShieldCheck /> Detection
          </Button>
        )}
        {state.review && (
          <Button
            ref={reviewButton}
            variant={reviewing ? "outline" : "ghost"}
            aria-pressed={reviewing}
            disabled={busy}
            onClick={() => switchPanel("review")}
          >
            <Link2 /> Review
          </Button>
        )}
        {state.workbench &&
          (Object.keys(panels) as Panel[]).map((key) => (
            <Button
              key={key}
              variant={panel === key ? "outline" : "ghost"}
              aria-pressed={panel === key}
              disabled={busy}
              onClick={() => switchPanel(key)}
            >
              {panels[key].label}
            </Button>
          ))}
      </fieldset>
      {panel &&
        (state.workbench ? (
          <CasePanel
            key={`${panel}/${item.id}/${item.revision}`}
            api={props.api}
            item={item}
            panel={panel}
            openRelation={(target) => {
              switchPanel("review");
              setRelation(target);
            }}
          />
        ) : (
          <Notice>Workbench is unavailable. Check this installation.</Notice>
        ))}
      {reviewing && !state.review && <Notice>Review is unavailable. Check the local installation.</Notice>}
      {reviewing && state.review && (
        <Review
          {...props}
          relationTarget={relation}
          initialStage={relation ? "Relationships" : reviewStart}
          item={item}
          origins={origins}
          limit={limit}
          unsaved={unsaved}
          setReviewWriting={setReviewWriting}
          close={() => switchPanel("notes")}
          update={(record, origin) =>
            setState(
              (previous) =>
                previous && {
                  ...previous,
                  item: record,
                  origins: [origin, ...previous.origins.filter((a) => a.id !== origin.id)],
                },
            )
          }
        />
      )}
      {detect && !state.defense && (
        <Notice>
          Detection is unavailable on this profile. Open the Defense installation to review local comparisons.
        </Notice>
      )}
      {detect && state.defense && (
        <Detection
          key={item.id}
          work={work}
          canWrite={canWrite}
          item={item}
          origins={origins}
          limit={limit}
          update={(record, origin) =>
            setState(
              (previous) =>
                previous && {
                  ...previous,
                  item: record,
                  origins: [origin, ...previous.origins.filter((a) => a.id !== origin.id)],
                },
            )
          }
        />
      )}
      {!panel &&
        !detect &&
        !reviewing &&
        (investigate ? (
          <Investigation
            key={`${item.id}/${item.revision}`}
            api={props.api}
            deny={props.deny}
            item={item}
            origins={origins}
            passage={passage}
          />
        ) : (
          <div className="grid min-w-0 gap-5 border-t pt-5 lg:grid-cols-[minmax(260px,1fr)_minmax(0,2fr)]">
            <Origins
              canWrite={canWrite}
              review={state.review}
              limit={limit}
              origins={origins}
              files={files}
              selected={selected}
              disabled={blocked}
              choose={(value) => {
                setFiles(value);
                work.clear();
              }}
              toggle={(a) => {
                setResult(undefined);
                setUnchecked((ids) => (ids.includes(a.id) ? ids.filter((v) => v !== a.id) : [...ids, a.id]));
              }}
              upload={upload}
              read={read}
            />
            <div className="min-w-0 space-y-5 lg:border-l lg:pl-5">
              <section className="space-y-3">
                <h3 className="font-semibold text-base">Find a passage</h3>
                <form
                  className="flex items-center gap-2"
                  onSubmit={(e) => {
                    e.preventDefault();
                    search(null);
                  }}
                >
                  <Input
                    ref={searchField}
                    type="search"
                    className="h-9 min-w-0 flex-1"
                    aria-label="Literal search"
                    placeholder="Search exact text"
                    maxLength={256}
                    disabled={blocked || !selected.length}
                    value={query}
                    onChange={(e) => {
                      setQuery(e.target.value);
                      setResult(undefined);
                    }}
                  />
                  <Button type="submit" size="lg" disabled={blocked || !query.trim() || !selected.length}>
                    <Search />
                    Search
                  </Button>
                </form>
                <p className="text-muted-foreground text-xs">
                  {selected.length} selected · Case-sensitive · 32 files, 128 KiB each, 1 MiB combined
                </p>
                {result && (
                  <div className="rounded-lg border">
                    <p role="status" className="bg-muted/50 px-3 py-2 text-sm">
                      {result.matches.length} of {result.total_matches} matches in selected evidence
                      {result.has_more ? " · More available" : ""}
                    </p>
                    <ol className="max-h-64 divide-y overflow-y-auto">
                      {result.matches.map((match, i) => {
                        const a = selected.find((origin) => origin.id === match.association_id);
                        if (!a) return null;
                        return (
                          <li key={match.location_id}>
                            <button
                              type="button"
                              className="flex w-full flex-wrap items-center gap-2 p-3 text-left hover:bg-muted focus-visible:outline-offset-[-3px]"
                              disabled={blocked}
                              aria-pressed={
                                passage?.origin.id === a.id &&
                                passage.start === match.start &&
                                passage.end === match.end
                              }
                              onClick={() => read(a, match.start, match.end, { text: query })}
                            >
                              <span className="min-w-0 flex-1 basis-32">
                                <span className="font-medium">{a.original_name}</span>
                                <span className="mt-1 block font-mono text-muted-foreground text-xs">
                                  {a.id.slice(0, 8)} · bytes [{match.start}, {match.end})
                                </span>
                              </span>
                              <span className="inline-flex items-center gap-1.5 text-sm">
                                <BookOpen className="size-4" aria-hidden />
                                Open match {i + 1}
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ol>
                    {result.has_more && (
                      <Button variant="ghost" disabled={blocked} onClick={() => search(result.next_cursor)}>
                        More matches
                      </Button>
                    )}
                  </div>
                )}
              </section>
              {!passage && draft && !busy && (
                <section aria-label="Unresolved draft" className="space-y-3 rounded-xl border p-4">
                  <h3 className="font-semibold">Draft retained for its original citation</h3>
                  <p className="font-mono text-muted-foreground text-xs">
                    Association {draft.origin.id} · revision {draft.origin.revision} · bytes [{draft.start}, {draft.end}
                    )
                  </p>
                  <p className="whitespace-pre-wrap">{draft.text}</p>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      disabled={blocked}
                      onClick={() => read(draft.origin, draft.start, draft.end, { digest: draft.digest })}
                    >
                      Retry original citation
                    </Button>
                    <Button variant="outline" onClick={discard}>
                      Discard draft
                    </Button>
                  </div>
                </section>
              )}
              {passage && (
                <ScrollTarget key={`${passage.origin.id}/${passage.start}/${passage.end}`}>
                  <section aria-label="Selected passage" className="space-y-3 rounded-xl border bg-card p-4">
                    <div className="space-y-1">
                      <h3 className="font-semibold">{passage.origin.original_name}</h3>
                      <p className="font-mono text-muted-foreground text-xs">
                        Bytes [{passage.start}, {passage.end}) · end excluded · origin {passage.origin.id.slice(0, 8)}
                      </p>
                    </div>
                    <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 font-mono text-sm leading-relaxed [overflow-wrap:anywhere]">
                      {passage.before}
                      <mark className="bg-yellow-200 text-zinc-950">{passage.text}</mark>
                      {passage.after}
                    </pre>
                    <details>
                      <summary className="cursor-pointer text-muted-foreground text-xs">Citation details</summary>
                      <div className="mt-2 space-y-1 font-mono text-xs">
                        <p>
                          Association {passage.origin.id} · revision {passage.origin.revision}
                        </p>
                        <p>File SHA-256 {passage.origin.sha256}</p>
                        <p>Passage SHA-256 {passage.digest}</p>
                      </div>
                    </details>
                    {!auth.isDefense() && passage.end - passage.start <= 4096 && (
                      <Button type="button" variant="outline" disabled={busy} onClick={() => setInvestigate(true)}>
                        {t("usePassage")}
                      </Button>
                    )}
                    <form
                      className="grid gap-3"
                      onSubmit={(e) => {
                        e.preventDefault();
                        save(passage);
                      }}
                    >
                      <label htmlFor="case-note" className="grid gap-1.5 font-medium">
                        Note text
                        <Textarea
                          id="case-note"
                          disabled={blocked || !canWrite}
                          maxLength={4000}
                          required
                          value={draft?.text ?? ""}
                          className="min-h-20 font-normal"
                          placeholder="What does this passage show?"
                          onChange={(e) => {
                            const value = e.target.value;
                            setDraft((previous) => editDraft(previous, passage, value));
                          }}
                        />
                      </label>
                      <div className="flex flex-wrap justify-end gap-2">
                        <Button disabled={busy} type="button" variant="ghost" onClick={discard}>
                          {draft ? "Discard draft" : "Close passage"}
                        </Button>
                        <Button
                          disabled={blocked || !canWrite || !draft?.text.trim() || notes.length >= 128}
                          type="submit"
                        >
                          <NotebookPen />
                          Save note
                        </Button>
                      </div>
                    </form>
                  </section>
                </ScrollTarget>
              )}
              <section className="space-y-3 border-t pt-4">
                <h3 className="font-semibold text-base">
                  Saved notes <span className="font-normal text-muted-foreground">{notes.length}</span>
                </h3>
                {!notes.length && (
                  <p className="text-muted-foreground">Open a match or a byte range to write your first cited note.</p>
                )}
                <div className="divide-y">
                  {notes.map((n) => (
                    <article key={n.id} className="space-y-2 py-3 first:pt-0">
                      <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
                        <span className="rounded bg-muted px-2 py-1 font-medium text-foreground">Unverified</span>
                        <span>
                          {n.author} · {date(n.created_at)} · case revision {n.case_revision}
                        </span>
                      </div>
                      <p className="whitespace-pre-wrap">{n.text}</p>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0 flex-1 basis-40">
                          <p className="text-sm">{origins.find((a) => a.id === n.association_id)?.original_name}</p>
                          <p className="font-mono text-muted-foreground text-xs">
                            {n.association_id.slice(0, 8)} · bytes [{n.start_byte}, {n.end_byte})
                          </p>
                        </div>
                        {n.resolved ? (
                          <Button
                            variant="outline"
                            disabled={blocked}
                            onClick={() =>
                              read(
                                { id: n.association_id, revision: n.association_revision, sha256: n.sha256 },
                                n.start_byte,
                                n.end_byte,
                                { digest: n.passage_sha256 },
                              )
                            }
                          >
                            <BookOpen />
                            Reopen citation
                          </Button>
                        ) : (
                          <span className="font-medium text-amber-700 dark:text-amber-300">Unresolved citation</span>
                        )}
                      </div>
                      <details className="text-muted-foreground text-xs">
                        <summary className="cursor-pointer">Note details</summary>
                        <div className="mt-2 space-y-1 font-mono">
                          <p>Note {n.id}</p>
                          <p>
                            Association {n.association_id} · revision {n.association_revision}
                          </p>
                          <p>File SHA-256 {n.sha256}</p>
                          <p>Passage SHA-256 {n.passage_sha256}</p>
                        </div>
                      </details>
                    </article>
                  ))}
                </div>
              </section>
            </div>
          </div>
        ))}
    </div>
  );
}
