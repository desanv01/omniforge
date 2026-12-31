import {
  type RefObject,
  useCallback,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { FilePlus2, Link2, RefreshCw, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { type Artifact, CaseError, type CaseRecord, digest, verify } from "@/features/cases/client";
import { date, Notice, type WorkspaceProps } from "@/features/cases/common";
import type { OriginalPin } from "@/features/cases/evidence";
import { TrustedIDE } from "@/features/workbench/ide/ide";
import { auth } from "@/lib/auth";

import { type EvidenceLink, links, type Preview } from "./api";
import { Inspector, Picker } from "./inspector";
import { dismissReview, navigation, type Write } from "./navigation";
import { trainingFiles, trainingSelection } from "./passages";
import type { RelationTarget } from "./relations/workspace";
import type { IntakeDraft } from "./source/catalog";
import type { Scratch } from "./source/changes";
import type { ScanTarget } from "./source/contracts";
import type { ReviewDraft } from "./source/findings";
import { scanSession } from "./source/scan-session";
import { focusTab, ReviewStage, type StageName, StageTabs } from "./stage";
import { relationshipReply, type StageState } from "./stage-client";

type Props = WorkspaceProps & {
  initialStage?: StageName;
  initialOriginal?: OriginalPin;
  relationTarget?: RelationTarget;
  item: CaseRecord;
  origins: Artifact[];
  limit: number;
  accessVersion: number;
  update: (record: CaseRecord, origin: Artifact) => void;
  close: () => void;
  unsaved: RefObject<boolean>;
  setReviewLock: (active: boolean | "exercise") => void;
  setReviewDirty: (active: boolean) => void;
  requestStage: RefObject<((stage: StageName) => void) | null>;
  onStage: (name: StageName) => void;
};
type List = { version: number; accessRevision: string; entries: EvidenceLink[]; initialState?: StageState };
const trainingNotice = "Selected the second “Review ready” in each file. Add a reason to save the link.";

export function Review(props: Props) {
  return <CaseReview key={props.item.id} {...props} />;
}

function CaseReview({
  api,
  deny,
  item,
  origins,
  limit,
  accessVersion,
  update,
  close,
  unsaved,
  setReviewLock,
  setReviewDirty,
  requestStage,
  onStage,
  initialStage,
  initialOriginal,
  relationTarget,
}: Props) {
  const [exercise, setExercise] = useState<{ snapshot_id: string; member_id: string }>();
  const ideRequest = useMemo(
    () => (auth.isWorkbench() ? api.workbench(item.id, item.revision) : null),
    [api, item.id, item.revision],
  );
  const [list, setList] = useState<List>();
  const [opened, setOpened] = useState<string>();
  const [left, setLeft] = useState<Preview>();
  const [right, setRight] = useState<Preview>();
  const [trainingVersion, setTrainingVersion] = useState(0);
  const [reason, setReason] = useState("");
  const [stage, setStage] = useState<StageName>(initialStage ?? "Linked evidence");
  const selected = useRef(stage);
  const [queued, setQueued] = useState<StageName>();
  const [write, setWrite] = useState<Write>();
  const [scanTarget, setScanTarget] = useState<ScanTarget>();
  const [original, setOriginal] = useState(initialOriginal);
  const [recording, setRecording] = useState<File>();
  const [draft, changeDraft] = useState<ReviewDraft>();
  const [intake, setIntake] = useState<IntakeDraft>();
  const [scratch, changeScratch] = useState<Scratch>();
  const [busy, setBusy] = useState("");
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    setElapsed(0);
    if (!busy) return;
    const started = performance.now();
    const interval = window.setInterval(() => setElapsed(Math.floor((performance.now() - started) / 1000)), 1000);
    return () => window.clearInterval(interval);
  }, [busy]);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const active = useRef<AbortController | undefined>(undefined);
  const attaching = useRef(false);
  const revision = useRef(item.revision);
  const returnTo = useRef<string | undefined>(undefined);
  const savedId = useRef<string | undefined>(undefined);
  const priorGrant = useRef<string | undefined>(undefined);
  const heading = useRef<HTMLHeadingElement>(null);
  const entries = list?.version === accessVersion ? list.entries : undefined;
  const detail = entries?.find((entry) => entry.id === opened);
  // The IDE owns its lease and its Back button. A case switch must never
  // unmount it while starting, publishing, or checking cleanup.
  const exerciseActive = !!exercise && !!ideRequest && !error;

  useLayoutEffect(() => {
    if (!list?.accessRevision) return;
    const owner = new AbortController();
    void scanSession(item.id, item.revision, list.accessRevision, api.sessionId, owner.signal)
      .then((session) => session.prune())
      .catch(() => {
        // Storage is optional for reading evidence. A new scan checks it before sending.
      });
    return () => owner.abort();
  }, [item.id, item.revision, list?.accessRevision, api.sessionId]);

  useLayoutEffect(() => {
    if (stage !== "Linked evidence" || busy || detail || !entries || !returnTo.current) return;
    const target = document.getElementById(`open-link-${returnTo.current}`) ?? heading.current;
    target?.focus();
    returnTo.current = undefined;
  }, [busy, detail, entries, stage]);

  useLayoutEffect(() => {
    setReviewLock(exerciseActive ? "exercise" : !!write);
    return () => setReviewLock(false);
  }, [write, exerciseActive, setReviewLock]);

  useLayoutEffect(() => {
    unsaved.current = !!reason.trim() || !!draft || !!scratch || !!intake;
    setReviewDirty(unsaved.current);
    function warn(event: BeforeUnloadEvent) {
      if (unsaved.current || write || exerciseActive) event.preventDefault();
    }
    window.addEventListener("beforeunload", warn);
    return () => {
      unsaved.current = false;
      setReviewDirty(false);
      window.removeEventListener("beforeunload", warn);
    };
  }, [unsaved, reason, draft, scratch, intake, write, exerciseActive, setReviewDirty]);

  const run = useCallback(
    (label: string, action: (signal: AbortSignal) => Promise<void>, mutation = false) => {
      active.current?.abort();
      const request = new AbortController();
      active.current = request;
      const signal = AbortSignal.any([api.signal, request.signal]);
      setWrite(mutation ? "write" : undefined);
      setBusy(label);
      setError("");
      setMessage("");
      void action(signal)
        .catch((failure: unknown) => {
          if (signal.aborted) return;
          if (failure instanceof CaseError && [401, 403, 404].includes(failure.status)) {
            deny(failure.message);
            return;
          }
          setOpened(undefined);
          setList(undefined);
          if (failure instanceof CaseError && failure.status === 409) {
            setLeft(undefined);
            setRight(undefined);
          }
          if (savedId.current) {
            setError("Link saved. The list could not be refreshed. Retry only reloads the list.");
          } else {
            setError(
              failure instanceof CaseError ? failure.message : "Unable to confirm this action. Refresh saved links.",
            );
          }
        })
        .finally(() => {
          if (!signal.aborted) {
            active.current = undefined;
            setWrite(undefined);
            setBusy("");
          }
        });
    },
    [api, deny],
  );

  const acceptList = useCallback(
    (accessRevision: string, items: EvidenceLink[], initialState?: StageState) => {
      const changed = priorGrant.current !== undefined && priorGrant.current !== accessRevision;
      priorGrant.current = accessRevision;
      if (changed) {
        setScanTarget(undefined);
        setOriginal(undefined);
        setIntake(undefined);
        setQueued(undefined);
        setExercise(undefined);
        changeScratch(undefined);
        setRecording(undefined);
        changeDraft(undefined);
        setLeft(undefined);
        setRight(undefined);
        setReason("");
        setOpened(undefined);
        setMessage("Review access changed. Select both passages again.");
      } else {
        setOpened((id) => (items.some((entry) => entry.id === id) ? id : undefined));
        if (savedId.current && items.some((entry) => entry.id === savedId.current)) {
          returnTo.current = savedId.current;
          setMessage("Link saved.");
        }
      }
      savedId.current = undefined;
      setList({ version: accessVersion, accessRevision, entries: items, initialState });
    },
    [accessVersion],
  );

  const refresh = useCallback(() => {
    setList(undefined);
    run("Checking saved links…", async (signal) => {
      const expected = revision.current;
      const client = links(api, item.id, signal);
      if (selected.current === "Relationships") {
        const snapshot = await client.relationships(relationshipReply);
        signal.throwIfAborted();
        const { state } = snapshot;
        if (
          snapshot.case_revision !== expected ||
          state.case_revision !== expected ||
          state.access_revision !== snapshot.access_revision
        ) {
          throw new CaseError("The case changed. Reopen it before continuing.", 409);
        }
        acceptList(snapshot.access_revision, snapshot.items, { ...state.result, version: state.version });
        return;
      }
      const result = await client.list();
      signal.throwIfAborted();
      if (result.case_revision !== expected) throw new CaseError("The case changed. Reopen it before continuing.", 409);
      acceptList(result.access_revision, result.items);
    });
  }, [api, item.id, acceptList, run]);
  useLayoutEffect(() => {
    if (revision.current === item.revision) return;
    revision.current = item.revision;
    setScanTarget(undefined);
    setQueued(undefined);
    // Training uploads advance this case themselves and verify the final revision below.
    if (!attaching.current) refresh();
  }, [item.revision, refresh]);
  useLayoutEffect(() => {
    // Case access alone cannot renew permission to either original.
    setLeft(undefined);
    setRight(undefined);
    setQueued(undefined);
    // A visibility check interrupts the display, not necessarily the server action.
    // A changed grant clears this pin in acceptList before any panel can reopen.
    setScanTarget((target) => (target?.state === "pending" ? { ...target, state: "unconfirmed" } : target));
    refresh();
    return () => {
      active.current?.abort();
      attaching.current = false;
    };
  }, [refresh]);

  const dismiss = useCallback(() => {
    if (!detail) {
      close();
      return;
    }
    returnTo.current = detail.id;
    setOpened(undefined);
  }, [close, detail]);
  useEffect(() => {
    function keyboard(event: KeyboardEvent) {
      if (stage === "Linked evidence" && dismissReview(event)) dismiss();
    }
    window.addEventListener("keydown", keyboard);
    return () => window.removeEventListener("keydown", keyboard);
  }, [dismiss, stage]);

  async function preview(origin: Artifact, signal: AbortSignal, sample = false): Promise<Preview> {
    const value = await api.passage(item.id, origin, 0, origin.bytes, { digest: origin.sha256 });
    signal.throwIfAborted();
    return { origin, raw: value.text, selection: sample ? trainingSelection(value.text) : undefined };
  }
  function choose(kind: "Page" | "Source", origin?: Artifact) {
    const change = kind === "Page" ? setLeft : setRight;
    change(undefined);
    setMessage("");
    if (origin)
      run("Verifying original bytes…", async (signal) => {
        const value = await preview(origin, signal);
        signal.throwIfAborted();
        change(value);
      });
  }
  function selectPassage(kind: "Page" | "Source", next: Preview) {
    setMessage((current) => (current === trainingNotice ? "" : current));
    if (kind === "Page") setLeft(next);
    else setRight(next);
  }
  function attach() {
    attaching.current = true;
    run(
      "Checking and attaching training files…",
      async (signal) => {
        try {
          const committed: Artifact[] = [];
          let record = item;
          for (const { text, name, type } of trainingFiles) {
            const file = new File([text], name, { type });
            const hash = await digest(await file.arrayBuffer());
            signal.throwIfAborted();
            let origin = origins.find(
              (a) => a.original_name === name && a.sha256 === hash && a.publication_status === "committed",
            );
            if (!origin) {
              const result = await api.upload(record, file, limit);
              signal.throwIfAborted();
              record = result.record;
              origin = result.origin;
              update(record, origin);
              if (origin.publication_status !== "committed")
                throw new CaseError("Publication is incomplete. Check Evidence before attaching again.");
            }
            committed.push(origin);
          }
          signal.throwIfAborted();
          revision.current = record.revision;
          // Both uploads must stay ordered by case revision. The fresh
          // passage reads and grant listing are independent after commit.
          const [result, samples] = await Promise.all([
            links(api, item.id, signal).list(),
            Promise.all(committed.map((origin) => preview(origin, signal, true))),
          ]);
          signal.throwIfAborted();
          if (result.case_revision !== record.revision) throw new CaseError("The case changed. Reopen it.", 409);
          acceptList(result.access_revision, result.items);
          if (result.access_revision !== list?.accessRevision) return;
          setLeft(samples[0]);
          setRight(samples[1]);
          // A repeat attachment reuses the same origin IDs but resets both finders and ranges.
          setTrainingVersion((version) => version + 1);
          setMessage(trainingNotice);
        } finally {
          if (!signal.aborted) attaching.current = false;
        }
      },
      true,
    );
  }
  function save() {
    if (list?.version !== accessVersion || !left?.selection || !right?.selection || !reason.trim()) return;
    const page = { ...left, selection: left.selection };
    const member = { ...right, selection: right.selection };
    run(
      "Verifying and saving the link…",
      async (signal) => {
        const service = links(api, item.id, signal);
        const saved = await service.save(item.revision, list.accessRevision, reason.trim(), page, member);
        signal.throwIfAborted();
        // A verified POST is final even if the follow-up list read fails or is interrupted.
        savedId.current = saved.id;
        setReason("");
        setLeft(undefined);
        setRight(undefined);
        setBusy("Link saved. Refreshing the list…");
        const result = await service.list();
        signal.throwIfAborted();
        if (result.case_revision !== item.revision) throw new CaseError("The case changed. Reopen it.", 409);
        if (list.accessRevision === result.access_revision) verify(result.items.some((entry) => entry.id === saved.id));
        acceptList(result.access_revision, result.items);
      },
      true,
    );
  }
  function open(id: string) {
    run("Rechecking both passages…", async (signal) => {
      const value = await links(api, item.id, signal).open(id);
      signal.throwIfAborted();
      verify(value.case_revision <= item.revision);
      setList(
        (previous) =>
          previous && { ...previous, entries: previous.entries.map((entry) => (entry.id === id ? value : entry)) },
      );
      setOpened(id);
    });
  }

  const changeStage = useCallback(
    (next: StageName) => {
      if (exerciseActive) return;
      const selection = navigation(stage, next, write);
      setQueued(selection.queued);
      if (selection.active === stage) return;
      // An access read is shared by every tab. Its result mounts only the latest selection.
      // Other reads are owned by the panel being left.
      if (entries && active.current) {
        active.current.abort();
        active.current = undefined;
        setBusy("");
      }
      returnTo.current = undefined;
      setOpened(undefined);
      setMessage("");
      selected.current = selection.active;
      setStage(selection.active);
      // A rapid traversal can interrupt the grant read itself. Entering the
      // graph must replace it, and leaving must never replay its snapshot.
      if (next === "Relationships" || next === "Linked evidence" || (!entries && stage === "Relationships")) refresh();
      focusTab(selection.active);
    },
    [stage, write, entries, refresh, exerciseActive],
  );
  useLayoutEffect(() => {
    if (queued && !write) changeStage(queued);
  }, [queued, write, changeStage]);
  useImperativeHandle(requestStage, () => changeStage, [changeStage]);
  useLayoutEffect(() => {
    onStage(stage);
    const url = new URL(window.location.href);
    const view = stage === "Review report and package" ? "report" : "review";
    if (url.searchParams.get("view") !== view) {
      url.searchParams.set("view", view);
      window.history.replaceState(null, "", url);
    }
  }, [stage, onStage]);

  if (exerciseActive && exercise && ideRequest && list?.version === accessVersion) {
    return (
      <TrustedIDE
        source={exercise}
        caseId={item.id}
        revision={item.revision}
        signal={api.signal}
        canWrite={api.canWrite}
        request={ideRequest}
        onClose={() => {
          setExercise(undefined);
          refresh();
        }}
      />
    );
  }
  return (
    <section aria-label="Review" className="min-w-0 space-y-4 border-t pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold text-lg tracking-tight" tabIndex={-1} ref={heading}>
          {stage}
        </h3>
        <Button variant="ghost" disabled={!!write} onClick={close}>
          <X /> Close Review
        </Button>
      </div>
      <StageTabs active={stage} change={changeStage} locked={write === "write"} />
      <p id="review-navigation" role="status" className="text-sm empty:hidden">
        {write === "write" && "Review tabs are unavailable while this change is being recorded."}
        {queued && `Opening ${queued} after the Python scan is checked.`}
      </p>
      <div id="review-panel" role="tabpanel" aria-label={stage} className="min-w-0 space-y-4">
        <p role="status" className="text-muted-foreground text-sm empty:hidden">
          {busy || message}
          {busy && elapsed >= 5 && (
            <span>
              {" "}
              {elapsed} s.{" "}
              {write
                ? "Keep this open. Check saved evidence before repeating a change."
                : "You can switch tabs or close Review."}
            </span>
          )}
        </p>
        {error && <Notice retry={refresh}>{error}</Notice>}
        {stage !== "Linked evidence" && list?.version === accessVersion && (
          <ReviewStage
            key={`${stage}/${list.accessRevision}/${accessVersion}/${item.revision}`}
            setWrite={setWrite}
            original={original}
            clearOriginal={() => setOriginal(undefined)}
            intake={intake}
            setIntake={setIntake}
            scanTarget={scanTarget}
            setScanTarget={setScanTarget}
            openScan={(target) => {
              setScanTarget(target);
              changeStage("Source findings");
            }}
            api={api}
            deny={deny}
            item={item}
            origins={origins}
            links={list.entries}
            initialState={stage === "Relationships" ? list.initialState : undefined}
            relationTarget={relationTarget}
            openExercise={ideRequest && api.canWrite ? setExercise : undefined}
            draft={draft}
            scratch={scratch}
            changeScratch={changeScratch}
            changeDraft={changeDraft}
            stage={stage}
            accessRevision={list.accessRevision}
            recording={recording}
            setRecording={setRecording}
            close={close}
            refreshAccess={refresh}
          />
        )}
        {stage === "Linked evidence" && detail && <Inspector link={detail} close={dismiss} />}
        {stage === "Linked evidence" && entries && !detail && (
          <>
            <section aria-label="Saved links" className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="font-medium">Saved links · {entries.length} of 32</h4>
                <Button variant="ghost" size="sm" disabled={!!busy} onClick={refresh}>
                  <RefreshCw /> Refresh links
                </Button>
              </div>
              {!entries.length && <p className="text-muted-foreground">No saved links to show.</p>}
              {!!entries.length && (
                <ul className="max-h-72 divide-y overflow-y-auto rounded-lg border">
                  {entries.map((entry) => (
                    <li key={entry.id} className="flex flex-wrap items-center gap-3 p-3">
                      <div className="min-w-0 flex-1 basis-60 space-y-1">
                        <p className="font-medium">
                          {entry.page.original_name} → {entry.member.original_name}
                        </p>
                        <p>{entry.reason}</p>
                        <p className="text-muted-foreground text-xs">{date(entry.created_at)}</p>
                      </div>
                      <Button
                        variant="outline"
                        id={`open-link-${entry.id}`}
                        disabled={!!busy}
                        onClick={() => open(entry.id)}
                      >
                        Open link
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </section>
            {api.canWrite && (
              <section aria-label="New link" className="min-w-0 space-y-4 border-t pt-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 basis-72 space-y-1">
                    <h4 className="font-semibold text-base">Link two passages</h4>
                    <p className="text-muted-foreground">
                      Choose a committed HTML or text page and a Python file, up to 1 MiB each. Select text in both with
                      the mouse or Shift and arrow keys.
                    </p>
                    <p className="text-muted-foreground text-xs">
                      Training files add a sample page and source to this case. Review displays both as plain text.
                    </p>
                  </div>
                  <Button variant="outline" disabled={!!busy || !limit} onClick={attach}>
                    <FilePlus2 /> Attach training files
                  </Button>
                </div>
                <div key={trainingVersion} className="grid min-w-0 gap-5 lg:grid-cols-2">
                  <Picker
                    kind="Page"
                    origins={origins}
                    preview={left}
                    disabled={!!busy}
                    choose={(origin) => choose("Page", origin)}
                    change={(next) => selectPassage("Page", next)}
                  />
                  <Picker
                    kind="Source"
                    origins={origins}
                    preview={right}
                    disabled={!!busy}
                    choose={(origin) => choose("Source", origin)}
                    change={(next) => selectPassage("Source", next)}
                  />
                </div>
                <div className="grid gap-2">
                  <label htmlFor="link-reason" className="font-medium">
                    Reason for linking
                  </label>
                  <Input
                    id="link-reason"
                    value={reason}
                    disabled={!!busy}
                    maxLength={500}
                    onChange={(event) => setReason(event.target.value)}
                    placeholder="Describe what the two passages have in common"
                  />
                  <p className="text-muted-foreground text-xs">
                    Up to 500 characters. Omit private paths, addresses and secrets.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="min-w-0 flex-1 basis-64 text-muted-foreground text-xs">
                    Use Review report and package to save these links with their original evidence in a private case
                    package.
                  </p>
                  <Button
                    disabled={!!busy || !left?.selection || !right?.selection || !reason.trim() || entries.length >= 32}
                    onClick={save}
                  >
                    <Link2 /> Save link
                  </Button>
                </div>
              </section>
            )}
          </>
        )}
      </div>
    </section>
  );
}
