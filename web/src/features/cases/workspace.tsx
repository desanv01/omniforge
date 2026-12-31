import {
  type CSSProperties,
  useCallback,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { useSearchParams } from "next/navigation";

import { BookOpen, Download, FileDown, Link2, NotebookPen, RefreshCw, Search, ShieldCheck } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Detection } from "@/features/detection/workspace";
import { Investigation } from "@/features/investigations/investigation";
import { type StageName, stages } from "@/features/review/stage";
import { Review } from "@/features/review/workspace";
import { Evaluation } from "@/features/workbench/evaluation/evaluation";
import { Findings } from "@/features/workbench/findings/findings";
import { type PanelBlock, PanelNavigation } from "@/features/workbench/findings/panel";
import { Integrations } from "@/features/workbench/integrations/integrations";
import { Research } from "@/features/workbench/research/research";
import { SessionRecovery } from "@/features/workbench/tasks/recovery";
import { Tasks } from "@/features/workbench/tasks/tasks";
import { auth } from "@/lib/auth";

import styles from "./case-layout.module.css";
import {
  AdvancedNoteRevision,
  type Artifact,
  CaseError,
  type CaseRecord,
  type Client,
  type Note,
  type Passage,
  PendingNote,
  type Results,
} from "./client";
import { Back, date, Feedback, Notice, ScrollTarget, useWork, type WorkspaceProps } from "./common";
import { useDraftActions } from "./draft-guard";
import { type EvidencePane, exactTime, matchedOrigin, type OriginalPin, originLabel } from "./evidence";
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
function OpeningCase() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    const interval = window.setInterval(() => setSeconds(Math.floor((performance.now() - start) / 1000)), 1000);
    return () => window.clearInterval(interval);
  }, []);
  return seconds > 0 ? (
    <p className="tabular-nums">
      {seconds}s elapsed. You can return to All workspace cases and reopen this case to retry.
    </p>
  ) : null;
}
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
  const [evidence, notes] = await Promise.all([api.evidence(id), api.notes(id)]);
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
  findings: { label: "Case findings", component: Findings },
  recovery: { label: "Session recovery", component: SessionRecovery },
  tasks: { label: "Tasks and Lab", component: Tasks },
  integrations: { label: "Integrations", component: Integrations },
  evaluation: { label: "Evaluation", component: Evaluation },
};
type Panel = keyof typeof panels;
export function isCasePanel(value: string): value is Panel {
  return Object.hasOwn(panels, value);
}

type Relation = { selection: string; root: string };

const busyPanelNotice = "This section is busy. Try switching again when it’s ready.";
const draftPanelNotice = "Finish or discard the current edit before switching sections.";

function CasePanel({
  api,
  item,
  panel,
  openRelation,
  writing,
}: {
  api: Client;
  item: CaseRecord;
  panel: Panel;
  openRelation: (target: Relation) => void;
  writing: (active: boolean) => void;
}) {
  const request = useMemo(() => {
    const send = api.workbench(item.id, item.revision);
    return async (...args: Parameters<typeof send>) => {
      if (!args[2]) return send(...args);
      writing(true);
      try {
        return await send(...args);
      } finally {
        writing(false);
      }
    };
  }, [api, item.id, item.revision, writing]);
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
  const panel = auth.isWorkbench() && isCasePanel(requested) ? requested : undefined;
  const detect = params.get("view") === "detection";
  const reviewing = (requested === "review" || requested === "report") && auth.isReview();
  const [relation, setRelation] = useState<Relation>();
  const [original, setOriginal] = useState<OriginalPin>();
  const [reviewStage, setReviewStage] = useState<StageName>(
    requested === "report" ? "Review report and package" : "Linked evidence",
  );
  const requestStage = useRef<((name: StageName) => void) | null>(null);
  const reviewButton = useRef<HTMLButtonElement>(null);
  const sectionChooser = useRef<HTMLSelectElement>(null);
  const root = useRef<HTMLDivElement>(null);
  const [navigationError, setNavigationError] = useState("");
  // The shared leave guard protects both reads and edits. Retire only the
  // current panel's advice when that particular reason changes.
  const panelBlock = useRef<PanelBlock>(null);
  const reportPanelBlock = useCallback((reason: PanelBlock) => {
    panelBlock.current = reason;
    setNavigationError((notice) => (notice === busyPanelNotice || notice === draftPanelNotice ? "" : notice));
  }, []);
  const [pane, setPane] = useState<EvidencePane>("sources");
  const [sourceWidth, setSourceWidth] = useState(28);
  const [inspector, setInspector] = useState(true);
  const [panelWriting, setPanelWriting] = useState(false);
  const [reviewDirty, setReviewDirty] = useState(false);
  const unsaved = useRef(false);
  const [reviewLock, setReviewLock] = useState<boolean | "exercise">(false);
  const reviewWriting = !!reviewLock;
  function switchPanel(
    next: "notes" | "investigate" | "detection" | "review" | Panel,
    stage: StageName = "Linked evidence",
    discardResearch = false,
  ) {
    if (!state || props.api.signal.aborted || document.hidden || root.current?.closest("[hidden]")) return;
    if (reviewLock === "exercise") {
      root.current?.querySelector<HTMLElement>("#exercise-navigation")?.focus();
      return;
    }
    if (panelWriting && panelBlock.current === "busy") return setNavigationError(busyPanelNotice);
    if (work.busy || panelWriting || (reviewWriting && next !== "review"))
      return setNavigationError("Wait for the current action to finish before changing sections.");
    if (
      (next === "review" && !state.review) ||
      (next === "detection" && !state.defense) ||
      (Object.hasOwn(panels, next) && !state.workbench)
    )
      return setNavigationError("This section is unavailable in the current case.");
    if (panel && panel !== next && !discardResearch && root.current?.querySelector('[data-case-dirty="true"]'))
      return setNavigationError(panelBlock.current === "busy" ? busyPanelNotice : draftPanelNotice);
    if (detect && next !== "detection" && root.current?.querySelector('[data-case-dirty="true"]'))
      return setNavigationError("Wait for Detection to finish or discard its edits before changing sections.");
    if (reviewing && next !== "review" && unsaved.current && !window.confirm("Discard your unsaved Review changes?"))
      return setNavigationError("Your Review draft is still open.");
    setNavigationError("");
    if (reviewing && next === "review") {
      requestStage.current?.(stage);
      return;
    }
    setInvestigate(next === "investigate");
    if (next === "review") setReviewStage(stage);
    setRelation(undefined);
    setOriginal(undefined);
    if (
      panel ||
      Object.hasOwn(panels, next) ||
      detect !== (next === "detection") ||
      reviewing !== (next === "review")
    ) {
      const url = new URL(window.location.href);
      if (next === "review" && stage === "Review report and package") url.searchParams.set("view", "report");
      else if (next === "detection" || next === "review" || Object.hasOwn(panels, next))
        url.searchParams.set("view", next);
      else url.searchParams.delete("view");
      window.history.replaceState(null, "", url);
      if (reviewing) {
        if (sectionChooser.current?.getClientRects().length) sectionChooser.current.focus();
        else reviewButton.current?.focus();
      }
    }
    work.clear();
    return true;
  }
  const { id } = props;
  const work = useWork(props);
  const { run, setMessage } = work;
  const [state, setState] = useState<Snapshot>();
  const [refreshRequired, setRefreshRequired] = useState("");
  const refreshButton = useRef<HTMLButtonElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [uploadAttempted, setUploadAttempted] = useState(false);
  const [query, setQuery] = useState("");
  const [result, setResult] = useState<Results>();
  const [unchecked, setUnchecked] = useState<string[]>([]);
  const [passage, setPassage] = useState<Passage>();
  const [draft, setDraft] = useState<Draft>();
  const [receipt, setReceipt] = useState<"check" | "retry" | "review">();
  const [pending, setPending] = useState("");
  const trigger = useRef<HTMLElement | null>(null);
  const restoreFocus = useRef(false);
  const searchField = useRef<HTMLInputElement>(null);
  const returnPane = useRef<EvidencePane>("reader");
  const quickSwitch = useEffectEvent((event: Event) => {
    if (refreshRequired || !(event instanceof CustomEvent)) return;
    const name = event.detail;
    if (name === "report") switchPanel("review", "Review report and package");
    else if (name === "notes" || name === "review" || name === "detection" || name === "findings") switchPanel(name);
  });
  useEffect(() => {
    window.addEventListener("omniforge:case-section", quickSwitch);
    return () => window.removeEventListener("omniforge:case-section", quickSwitch);
  }, []);
  useLayoutEffect(() => {
    if (refreshRequired && !work.busy) {
      refreshButton.current?.focus();
      return;
    }
    if (!restoreFocus.current || work.busy || passage) return;
    restoreFocus.current = false;
    const source = trigger.current;
    trigger.current = null;
    if (source?.isConnected && !source.matches(":disabled") && source.getClientRects().length) source.focus();
    else searchField.current?.focus();
  }, [work.busy, passage, refreshRequired]);
  const load = useCallback(
    () =>
      run("Checking case and citations…", async (api) => {
        setResult(undefined);
        const current = await snapshot(api, id);
        if (api.signal.aborted) return;
        setState(current);
        setRefreshRequired("");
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

  const busy = !!work.busy;
  const canWrite = props.api.canWrite;
  const dirty = !!draft || !!files.length || reviewDirty || reviewWriting || panelWriting || (!!state && busy);
  const discardable = !!state && !busy && !reviewWriting && !panelWriting && (!!draft || !!files.length || reviewDirty);
  useDraftActions({
    signal: props.api.signal,
    dirty,
    discardable,
    save:
      discardable &&
      !receipt &&
      state?.limit &&
      canWrite &&
      passage &&
      draft?.text.trim() &&
      !files.length &&
      !reviewDirty &&
      !reviewing &&
      !panel &&
      !detect &&
      state.notes.length < 128
        ? (confirmed) => save(passage, confirmed)
        : undefined,
  });

  if (refreshRequired)
    return (
      <div ref={root} className="space-y-4" data-case-dirty={dirty}>
        <Back />
        <p role="status">{refreshRequired} Refresh this case before continuing with the latest revision.</p>
        <Feedback work={work} />
        <Button ref={refreshButton} variant="outline" disabled={busy} onClick={load}>
          Refresh case
        </Button>
      </div>
    );
  if (!state)
    return (
      <div className="space-y-4">
        <Back />
        <Feedback work={work} />
        {busy && <OpeningCase />}
        {work.error && (
          <Button variant="outline" onClick={load}>
            Retry
          </Button>
        )}
      </div>
    );
  const { item, origins, notes, limit } = state;
  const selected = origins.filter((a) => searchable(a) && !unchecked.includes(a.id));
  const blocked = busy || !limit;
  const reviewPackage = auth.isWorkbench()
    ? "Use Review report and package to preview a redacted summary or a private v4 or v5 package with saved case history."
    : "Use Review report and package to preview a redacted summary or a private v4 package with Defense and Review history.";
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
        // Only the queue head has been attempted. Keep that distinction if verification fails.
        setUploadAttempted(true);
        const { origin, record: fresh } = await api.upload(record, file, limit);
        if (api.signal.aborted) return;
        setUploadAttempted(false);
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
      if (document.activeElement instanceof HTMLElement) {
        trigger.current = document.activeElement;
        const from = trigger.current.closest<HTMLElement>("[data-pane]")?.dataset.pane;
        returnPane.current = from === "sources" || from === "timeline" ? from : "reader";
      }
      setPane("reader");
      setPending("");
      setPassage(undefined);
      const match = origins.find((a) => a.id === ref.id && a.revision === ref.revision && a.sha256 === ref.sha256);
      const checked = await api.passage(
        id,
        ref,
        start,
        end,
        draft ? { ...expected, digest: draft.digest } : expected,
        match,
      );
      if (!api.signal.aborted) setPassage(checked);
    });
  }
  function discard() {
    restoreFocus.current = true;
    setPane(returnPane.current);
    setReceipt(undefined);
    setDraft(undefined);
    setPassage(undefined);
    setPending("");
    work.clear();
  }
  function save(current: Passage, confirmed?: () => void, checkOnly = false) {
    if (!canWrite) return;
    if (
      !draft?.text.trim() ||
      !sameCitation(draft, current.origin, current.start, current.end) ||
      draft.digest !== current.digest
    ) {
      setPending("Reopen the original draft citation before saving.");
      return;
    }
    if (receipt === "review") {
      run("Rechecking the original citation…", async (api) => {
        const fresh = await snapshot(api, id);
        const origin = fresh.origins.find((a) => a.id === current.origin.id);
        if (
          !origin ||
          origin.revision !== current.origin.revision ||
          origin.sha256 !== current.origin.sha256 ||
          origin.publication_status !== "committed"
        ) {
          throw new CaseError("This original has changed. Keep the draft and check the evidence.");
        }
        const verified = await api.passage(id, origin, current.start, current.end, { digest: current.digest });
        api.signal.throwIfAborted();
        setState(fresh);
        setPassage(verified);
        setReceipt(undefined);
        setMessage("Original verified. Review the current notes before choosing Save note.");
      });
      return;
    }
    run(receipt ? "Checking saved notes…" : "Saving cited note…", async (api) => {
      let saved: Note;
      try {
        saved = await api.save(item, current, draft.text, checkOnly ? "check" : receipt);
      } catch (error) {
        if (!api.signal.aborted) {
          if (error instanceof AdvancedNoteRevision) setReceipt("review");
          else if (error instanceof PendingNote) setReceipt(error.retry ? "retry" : "check");
          else if (error instanceof CaseError && [413, 422].includes(error.status)) setReceipt(undefined);
        }
        throw error;
      }
      setReceipt(undefined);
      if (api.signal.aborted) return;
      restoreFocus.current = true;
      setPane(returnPane.current);
      setDraft(undefined);
      setPassage(undefined);
      setPending("");
      const outcome = saved.resolved ? "Note saved." : "Note saved with an unresolved citation.";
      let fresh: Snapshot;
      try {
        fresh = await snapshot(api, id);
      } catch (error) {
        if (api.signal.aborted || (error instanceof CaseError && [401, 403, 404].includes(error.status))) throw error;
        // A durable save advances the case revision. A partial refresh must
        // never enable writes against the previously loaded snapshot.
        setRefreshRequired(outcome);
        throw new CaseError("The case could not be refreshed. Use Refresh case to check the latest notes.");
      }
      if (api.signal.aborted) return;
      setState(fresh);
      setMessage(outcome);
      if (saved.resolved && !document.hidden && !root.current?.closest("[hidden]")) confirmed?.();
    });
  }
  const tools = Object.keys(panels) as Panel[];
  function selectSection(value: string) {
    const stage = stages.find((name) => value === `review/${name}`);
    if (stage) return switchPanel("review", stage);
    const tool = tools.find((key) => key === value);
    if (tool) return switchPanel(tool);
    if (value === "detection" || value === "investigate") return switchPanel(value);
    if (value === "sources" || value === "reader" || value === "timeline") {
      if (!switchPanel("notes")) return;
      if (value === "timeline") setInspector(true);
      setPane(value);
    }
  }
  let section: string = pane;
  if (panel) section = panel;
  else if (detect) section = "detection";
  else if (reviewing) section = `review/${reviewStage}`;
  else if (investigate) section = "investigate";
  return (
    <div ref={root} className={`${styles.workspace} space-y-3`} data-case-dirty={dirty}>
      <a
        className="sr-only focus:not-sr-only focus:inline-block focus:rounded-md focus:border focus:p-2"
        href="#case-content"
      >
        Skip to case content
      </a>
      {reviewWriting || panelWriting ? (
        <p role="status" id="exercise-navigation" tabIndex={-1} className="text-sm">
          {reviewLock === "exercise"
            ? "Case navigation is paused in the trusted workspace. Finish the current action, then use Back to Source. Close or reconcile any active guest first."
            : "Wait for this change to finish before leaving the case or switching tools."}
        </p>
      ) : (
        <Back />
      )}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-64">
          <h2 className="font-semibold text-2xl tracking-tight">{item.title}</h2>
          {item.objective && <p className="mt-1 whitespace-pre-wrap">{item.objective}</p>}
          <details className="mt-1 text-muted-foreground text-xs">
            <summary className="cursor-pointer">
              Revision {item.revision} · Updated <time dateTime={item.updated_at}>{date(item.updated_at)}</time> ·{" "}
              {id.slice(0, 8)}
            </summary>
            <p className="font-mono">Case {id}</p>
            <p>Updated {exactTime(item.updated_at)}</p>
          </details>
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
              <Button
                className={styles.wide}
                disabled={busy || !state.review}
                onClick={() => switchPanel("review", "Review report and package")}
              >
                <FileDown /> Review report and package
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
        <p className={`${styles.wide} flex-wrap gap-x-1 text-muted-foreground text-xs`}>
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
      {navigationError && <Notice>{navigationError}</Notice>}
      <Feedback work={work} />
      <select
        ref={sectionChooser}
        className={`${styles.compact} h-10 w-full min-w-0 rounded-md border border-input bg-background px-2 font-medium text-foreground`}
        aria-label="Case section"
        value={section}
        disabled={busy || panelWriting || reviewLock === "exercise"}
        onChange={(event) => selectSection(event.target.value)}
      >
        <optgroup label="Evidence" disabled={reviewWriting}>
          <option value="sources">Evidence files · {origins.length}</option>
          <option value="reader">Search and passage</option>
          <option value="timeline">Saved notes · {notes.length}</option>
        </optgroup>
        {state.review && (
          <optgroup label="Review">
            {stages.map((name) => (
              <option value={`review/${name}`} key={name}>
                {name}
              </option>
            ))}
          </optgroup>
        )}
        <optgroup label="Case tools" disabled={reviewWriting}>
          {!auth.isDefense() && <option value="investigate">{t("investigate")}</option>}
          {state.defense && <option value="detection">Detection</option>}
          {state.workbench &&
            tools.map((key) => (
              <option value={key} key={key}>
                {panels[key].label}
              </option>
            ))}
        </optgroup>
      </select>
      <fieldset
        disabled={reviewWriting || panelWriting}
        className={`${styles.wide} min-w-0 flex-wrap gap-1 rounded-lg bg-muted p-1`}
        aria-label={t("workspace")}
      >
        <Button
          variant={!investigate && !panel && !detect && !reviewing ? "outline" : "ghost"}
          aria-pressed={!investigate && !panel && !detect && !reviewing}
          disabled={busy}
          onClick={() => switchPanel("notes")}
        >
          {auth.isWorkbench() ? "Evidence and notes" : t("notes")}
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
          tools.map((key) => (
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
      <div
        id="case-content"
        tabIndex={-1}
        className="min-w-0 scroll-mt-20 focus-visible:outline-2 focus-visible:outline-ring"
      >
        {panel &&
          (state.workbench ? (
            <PanelNavigation.Provider value={reportPanelBlock}>
              <CasePanel
                key={`${panel}/${item.id}/${item.revision}`}
                api={props.api}
                item={item}
                panel={panel}
                writing={setPanelWriting}
                openRelation={(target) => {
                  if (switchPanel("review", "Relationships", panel === "research")) setRelation(target);
                }}
              />
            </PanelNavigation.Provider>
          ) : (
            <Notice>Workbench is unavailable. Check this installation.</Notice>
          ))}
        {reviewing && !state.review && <Notice>Review is unavailable. Check the local installation.</Notice>}
        {reviewing && state.review && (
          <Review
            {...props}
            relationTarget={relation}
            initialOriginal={original}
            initialStage={relation ? "Relationships" : reviewStage}
            requestStage={requestStage}
            onStage={setReviewStage}
            setReviewDirty={setReviewDirty}
            item={item}
            origins={origins}
            limit={limit}
            unsaved={unsaved}
            setReviewLock={setReviewLock}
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
            <div className="min-w-0 space-y-3">
              <div className={`${styles.wide} flex-wrap items-center justify-between gap-2 border-b pb-2`}>
                <label className="flex items-center gap-3 text-muted-foreground text-xs">
                  Source list width
                  <input
                    type="range"
                    className="w-28 accent-primary"
                    min={24}
                    max={36}
                    value={sourceWidth}
                    aria-valuetext={`${sourceWidth} percent`}
                    onChange={(event) => setSourceWidth(Number(event.target.value))}
                  />
                </label>
                <Button
                  size="sm"
                  variant="ghost"
                  aria-expanded={inspector}
                  aria-controls="case-note-timeline"
                  onClick={() => {
                    if (inspector && pane === "timeline") setPane("reader");
                    setInspector(!inspector);
                  }}
                >
                  {inspector ? "Hide notes" : "Show notes"} · {notes.length}
                </Button>
              </div>
              <div
                className={styles.grid}
                data-inspector={inspector}
                onFocusCapture={(event) => {
                  // A resize to one column must keep the active editor or list visible.
                  const active = event.target.closest<HTMLElement>("[data-pane]")?.dataset.pane;
                  if (active === "sources" || active === "reader" || active === "timeline") setPane(active);
                }}
                style={{ "--source-width": `${sourceWidth}%` } as CSSProperties}
              >
                <div data-pane="sources" data-inactive={pane !== "sources"}>
                  <Origins
                    canWrite={canWrite}
                    review={state.review}
                    limit={limit}
                    origins={origins}
                    files={files}
                    uploadAttempted={uploadAttempted}
                    selected={selected}
                    activeId={passage?.origin.id}
                    search={(origin) => {
                      if (origin) {
                        setUnchecked(origins.filter((other) => other.id !== origin.id).map((other) => other.id));
                        setResult(undefined);
                      }
                      setPane("reader");
                      requestAnimationFrame(() => searchField.current?.focus());
                    }}
                    disabled={blocked}
                    choose={(value) => {
                      if (value[0] !== files[0]) setUploadAttempted(false);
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
                </div>
                <div data-pane="reader" data-inactive={pane !== "reader"} className="min-w-0 space-y-4">
                  <section className="space-y-3">
                    <h3 className="font-semibold text-base">Find a passage</h3>
                    <form
                      className="flex flex-wrap items-center gap-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        search(null);
                      }}
                    >
                      <Input
                        ref={searchField}
                        type="search"
                        className="h-9 min-w-0 flex-1 basis-36"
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
                          {result.matches.length} of {result.total_matches}{" "}
                          {result.total_matches === 1 ? "match" : "matches"} in selected evidence
                          {result.has_more ? " · More available" : ""}
                        </p>
                        <ol className="max-h-64 divide-y overflow-y-auto">
                          {result.matches.map((match, i) => {
                            const a = matchedOrigin(match, selected);
                            if (!a) return null;
                            return (
                              <li key={match.location_id}>
                                <button
                                  type="button"
                                  className="flex w-full flex-wrap items-center gap-2 p-3 text-start hover:bg-muted focus-visible:outline-offset-[-3px] aria-pressed:bg-accent"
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
                                      {originLabel(a.id, origins)} · v{a.revision} · bytes [{match.start}, {match.end})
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
                        Association {draft.origin.id} · revision {draft.origin.revision} · bytes [{draft.start},{" "}
                        {draft.end})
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
                            Bytes [{passage.start}, {passage.end}) · end excluded · origin{" "}
                            {originLabel(passage.origin.id, origins)} · v{passage.origin.revision}
                          </p>
                          <p className="text-muted-foreground text-xs">
                            Immutable original · {canWrite ? "Notes allowed" : "Read only"} · Imported{" "}
                            <time dateTime={passage.origin.imported_at}>{date(passage.origin.imported_at)}</time>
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
                            <p>Imported {exactTime(passage.origin.imported_at)}</p>
                            <p>Source {passage.origin.source_id}</p>
                            <p>Artifact {passage.origin.artifact_id}</p>
                          </div>
                        </details>
                        {state.review && (
                          <Button
                            type="button"
                            variant="outline"
                            disabled={busy}
                            onClick={() => {
                              if (!switchPanel("review", "Source")) return;
                              const { id, revision, sha256 } = passage.origin;
                              setOriginal({ id, revision, sha256, start: passage.start, end: passage.end });
                            }}
                          >
                            Find source revisions for this original
                          </Button>
                        )}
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
                              readOnly={!!receipt}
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
                          {draft && (
                            <p className="text-muted-foreground text-xs">
                              {receipt
                                ? "Check whether the note was saved before leaving. Closing clears the local draft."
                                : "Unsaved draft · Keep this window open until you save or discard it."}
                            </p>
                          )}
                          <div className="flex flex-wrap justify-end gap-2">
                            <Button disabled={busy} type="button" variant="ghost" onClick={discard}>
                              {draft ? "Discard draft" : "Close passage"}
                            </Button>
                            {receipt === "retry" && (
                              <Button
                                variant="outline"
                                type="button"
                                disabled={blocked}
                                onClick={() => save(passage, undefined, true)}
                              >
                                Check again
                              </Button>
                            )}
                            <Button
                              disabled={
                                blocked || !canWrite || !draft?.text.trim() || (!receipt && notes.length >= 128)
                              }
                              type="submit"
                            >
                              <NotebookPen />
                              {receipt === "review"
                                ? "Review current revision"
                                : receipt === "check"
                                  ? "Check saved note"
                                  : receipt === "retry"
                                    ? "Retry same note"
                                    : "Save note"}
                            </Button>
                          </div>
                        </form>
                      </section>
                    </ScrollTarget>
                  )}
                </div>
                <section
                  id="case-note-timeline"
                  data-pane="timeline"
                  data-inactive={pane !== "timeline"}
                  className="space-y-3"
                >
                  <h3 className="font-semibold text-base">
                    Saved notes <span className="font-normal text-muted-foreground">{notes.length}</span>
                  </h3>
                  {!notes.length && (
                    <p className="text-muted-foreground">
                      Open a match or a byte range to write your first cited note.
                    </p>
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
                              {originLabel(n.association_id, origins)} · v{n.association_revision} · bytes [
                              {n.start_byte}, {n.end_byte})
                            </p>
                          </div>
                          {n.resolved ? (
                            <Button
                              variant="outline"
                              aria-label={`Reopen citation · ${origins.find((a) => a.id === n.association_id)?.original_name ?? "Original"} · ${originLabel(n.association_id, origins)} · revision ${n.association_revision} · bytes [${n.start_byte}, ${n.end_byte}) · ${date(n.created_at)} · note ${n.id.slice(0, 8)}`}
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
                            <p>Saved {exactTime(n.created_at)}</p>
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
    </div>
  );
}
