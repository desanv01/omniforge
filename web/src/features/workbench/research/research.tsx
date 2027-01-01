"use client";

import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { RefreshCw, Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { interruptedRead } from "@/features/cases/access";
import { Notice, ScrollTarget, size } from "@/features/cases/common";
import { counted } from "@/features/cases/count";

import { usePanelBlock } from "../findings/panel";
import {
  type Citation,
  type Coverage,
  changedDraft,
  citationFor,
  type Hit,
  type Mode,
  maxBytes,
  modes,
  type PassageTarget,
  pageSize,
  passageTargets,
  project,
  type Results,
  type researchProof,
  type Scope,
  type Thread,
  verifyIndex,
  verifyPassage,
  verifySearch,
} from "./data";
import { type Change, SavedNote, WriteNote } from "./notes";
import { CoverageList, ResultViews } from "./results";

export type ResearchProps = {
  caseId: string;
  revision: number;
  signal: AbortSignal;
  canWrite?: boolean;
  openRelation?: (target: { selection: string; root: string }) => void;
  request: (action: string, payload: Record<string, unknown>, write: boolean, stop?: AbortSignal) => Promise<unknown>;
};
type Commit = () => void;
type Edit = Parameters<Change>;
type Job = (stop: AbortSignal) => Promise<Commit>;
type Run = (label: string, job: Job, edit?: Edit | "index") => void;
type Proof = ReturnType<typeof researchProof>;
const permissionChanged = "Research cleared. Refresh to check access and select originals again.";
const outcome = {
  research_note: "Research note saved.",
  research_correction: "Correction saved.",
  research_expire: "Note expired.",
  research_delete: "Note deleted from active research.",
};

function statusCode(error: unknown) {
  return error && typeof error === "object" && "status" in error ? error.status : null;
}
function problem(error: unknown) {
  const status = statusCode(error);
  if (status === 401 || status === 403 || status === 404)
    return "Research access denied. Check your session and case permissions.";
  if (status === 409) return "The case, access or index changed. Refresh before reviewing the results again.";
  if (status === 413)
    return "Storage or package limit reached. Workbench records must fit in 8 MiB within the 128 MiB package.";
  if (status === 422) return "The selection or request was refused. Check the document limits, timestamps and text.";
  return "Research interrupted. Refresh to check the saved records before submitting another change.";
}

// After a long submission the disabled field can be far below its status.
// Reveal feedback once without focusing a new action or following the user.
function revealFeedback(node: HTMLElement | null) {
  if (!node?.isConnected || document.hidden || !node.getClientRects().length) return;
  const active = document.activeElement;
  if (active && active !== document.body && !node.closest("section")?.contains(active)) return;
  const { top, bottom } = node.getBoundingClientRect();
  if (top < 64 || bottom > window.innerHeight)
    node.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
}

function Pending({ label, stop, saving }: { label: string; stop?: () => void; saving?: boolean }) {
  const status = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!saving) return;
    const timer = window.setTimeout(() => revealFeedback(status.current), 1200);
    return () => window.clearTimeout(timer);
  }, [saving]);
  const [seconds, setSeconds] = useState(0);
  useLayoutEffect(() => {
    const start = performance.now();
    const timer = window.setInterval(() => setSeconds(Math.floor((performance.now() - start) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <div ref={status} className="flex flex-wrap items-center gap-2">
      <p role="status">
        {label} {seconds >= 15 && "Taking longer than expected."}
      </p>
      <span role="timer">{seconds} s elapsed</span>
      {stop ? (
        <Button type="button" variant="outline" onClick={stop}>
          Stop reading
        </Button>
      ) : (
        seconds >= 15 && <p>Wait for confirmation before submitting another change.</p>
      )}
    </div>
  );
}

function available(scope: Scope) {
  const now = Date.now();
  const active = (expiry?: string | null) => !expiry || Date.parse(expiry) > now;
  const threads = scope.threads
    .filter((thread) => active(thread.current.data.expires_at))
    .map((thread) => ({ ...thread, prior: thread.prior.filter((entry) => active(entry.data.expires_at)) }));
  return { ...scope, threads, retired: scope.retired + scope.threads.length - threads.length };
}

export function Research({ caseId, revision, request, signal, canWrite = true, openRelation }: ResearchProps) {
  const [confirmed, setConfirmed] = useState(0);
  const [scope, setScope] = useState<Scope>();
  const [editor, setEditor] = useState("");
  const editing = editor === "new" || scope?.threads.some((thread) => thread.current.id === editor) ? editor : "";
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [checking, setChecking] = useState(0);
  const [checkFailed, setCheckFailed] = useState(false);
  const [interrupted, setInterrupted] = useState<Edit>();
  const [conflict, setConflict] = useState("");
  const notice = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (interrupted && !busy && !checking && !signal.aborted) revealFeedback(notice.current);
  }, [interrupted, busy, checking, signal]);
  usePanelBlock(editing || conflict ? "draft" : null);
  const draft = useRef("");
  const [retry, setRetry] = useState<{ label: string; job: Job }>();
  const [reading, setReading] = useState(false);
  const activeRead = useRef<AbortController | null>(null);
  const epoch = useRef(0);
  const pending = useRef(false);
  const reader = useRef(request);
  useLayoutEffect(() => {
    reader.current = request;
  }, [request]);
  const retire = useCallback((reason: string) => {
    epoch.current++;
    activeRead.current?.abort();
    activeRead.current = null;
    setReading(false);
    setRetry(undefined);
    pending.current = false;
    setEditor("");
    setScope(undefined);
    setBusy("");
    setMessage("");
    setError(reason);
    setChecking(0);
    setCheckFailed(false);
    setInterrupted(undefined);
    setConflict("");
    draft.current = "";
  }, []);
  const run = useCallback<Run>(
    (label, job, edit) => {
      if (pending.current || signal.aborted || document.hidden) return;
      const version = ++epoch.current;
      const current = () => !signal.aborted && epoch.current === version;
      const read = edit ? null : new AbortController();
      activeRead.current = read;
      setReading(!!read);
      pending.current = true;
      setBusy(label);
      setError("");
      setMessage("");
      void job(read?.signal ?? signal)
        .then((commit) => {
          if (!current()) return;
          setRetry(undefined);
          commit();
        })
        .catch((failure: unknown) => {
          if (!current()) return;
          const status = statusCode(failure);
          if (!edit && interruptedRead(failure)) {
            setRetry({ label, job });
            setError("The read was interrupted. Check the local service and retry.");
            return;
          }
          if (!edit || edit === "index" || status === 401 || status === 403 || status === 404)
            return retire(problem(failure));
          if (status === 409) {
            setChecking((version) => version + 1);
            setError(problem(failure));
            return;
          }
          setInterrupted(edit);
          setError(problem(failure));
        })
        .finally(() => {
          if (!current()) return;
          pending.current = false;
          activeRead.current = null;
          setReading(false);
          setBusy("");
        });
    },
    [signal, retire],
  );
  const refresh = useCallback(() => {
    setEditor("");
    setScope(undefined);
    setRetry(undefined);
    run("Checking research access…", async (stop) => {
      if (!caseId) throw new Error();
      const next = project(await reader.current("state", {}, false, stop), revision);
      return () => setScope(available(next));
    });
  }, [caseId, revision, run]);
  useLayoutEffect(() => {
    const clear = () => retire(permissionChanged);
    const checkAccess = () => {
      if (activeRead.current) retire(permissionChanged);
      else setChecking((version) => version + 1);
    };
    window.addEventListener("focus", checkAccess);
    window.addEventListener("pagehide", clear);
    document.addEventListener("visibilitychange", checkAccess);
    signal.addEventListener("abort", clear);
    if (signal.aborted || document.hidden) clear();
    else refresh();
    return () => {
      epoch.current++;
      activeRead.current?.abort();
      activeRead.current = null;
      pending.current = false;
      window.removeEventListener("focus", checkAccess);
      window.removeEventListener("pagehide", clear);
      document.removeEventListener("visibilitychange", checkAccess);
      signal.removeEventListener("abort", clear);
    };
  }, [signal, refresh, retire]);
  const receive = useCallback(
    (latest: Scope, proof?: Proof, kind?: Edit[0]) => {
      const next = available(latest);
      if (
        !scope ||
        next.generation < scope.generation ||
        JSON.stringify(next.origins) !== JSON.stringify(scope.origins)
      )
        return retire(permissionChanged);
      setScope(next);
      if (proof?.saved && kind) {
        setConflict("");
        draft.current = "";
        setEditor("");
        setConfirmed((count) => count + 1);
        setMessage(outcome[kind]);
      } else if (editing && editing !== "new" && !next.threads.some((thread) => thread.current.id === editing)) {
        setEditor("");
        setConflict(draft.current);
        setMessage("The original note was corrected or retired. Review the latest records before making a new edit.");
      } else if (next.generation > scope.generation || (proof && next.generation !== proof.expected)) {
        setMessage("Research changed. Your draft is still open. Check the latest notes before saving.");
      } else if (proof) {
        setMessage("This change was not found. You can retry the unchanged draft with the same operation key.");
      }
      if (proof) {
        setInterrupted(undefined);
        setError("");
      }
      setChecking(0);
    },
    [editing, scope, retire],
  );
  useLayoutEffect(() => {
    if (!checking || document.hidden || signal.aborted || busy) return;
    if (!conflict && (!editing || !scope)) {
      retire(permissionChanged);
      return;
    }
    // The client binds this read to the original grant and case revision.
    // Keep the editor mounted but hidden until its exact snapshot is current.
    const probe = new AbortController();
    setCheckFailed(false);
    const current = () => !probe.signal.aborted && !signal.aborted && !document.hidden;
    async function recheck() {
      if (scope) {
        try {
          const raw = interrupted
            ? await reader.current(
                "research_receipt",
                { action: interrupted[0], payload: interrupted[1] },
                false,
                probe.signal,
              )
            : await reader.current("state", {}, false, probe.signal);
          if (!current()) return;
          if (interrupted) {
            const proof = raw as Proof;
            receive(proof.scope, proof, interrupted[0]);
          } else receive(project(raw, revision));
          return;
        } catch (failure) {
          if (!current() || statusCode(failure) !== 409) throw failure;
        }
      }
      // A stale case revision and an invalid grant can both return 409.
      // Revalidate the original grant without requesting stale content.
      const latest = await reader.current("research_access", {}, false, probe.signal);
      if (!current()) return;
      setConflict(conflict || draft.current);
      setScope(undefined);
      setEditor("");
      setInterrupted(undefined);
      setError("");
      setMessage(
        `Case revision ${revision} could not be verified. Current revision ${latest}. Reopen the case and check saved notes before submitting again.`,
      );
      setChecking(0);
    }
    void recheck().catch((failure: unknown) => {
      if (probe.signal.aborted || signal.aborted) return;
      if (interruptedRead(failure) || statusCode(failure) === 0) setCheckFailed(true);
      else retire(permissionChanged);
    });
    return () => probe.abort();
  }, [checking, editing, conflict, revision, scope, signal, retire, busy, interrupted, receive]);
  useLayoutEffect(() => {
    if (!scope) return;
    let next = Infinity;
    for (const thread of scope.threads) {
      for (const entry of [thread.current, ...thread.prior]) {
        if (entry.data.expires_at) next = Math.min(next, Date.parse(entry.data.expires_at));
      }
    }
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(
      () => {
        const latest = available(scope);
        if (editing && editing !== "new" && !latest.threads.some((thread) => thread.current.id === editing)) {
          setConflict(draft.current);
          setInterrupted(undefined);
          setEditor("");
          setMessage("This note expired. Review saved records before making another change.");
        }
        setScope(latest);
      },
      Math.min(2147483647, Math.max(0, next - Date.now())),
    );
    return () => window.clearTimeout(timer);
  }, [scope, editing]);
  const change: Change = (kind, payload) => {
    if (!canWrite || !scope || interrupted || checking) return;
    run("Saving and checking the case…", async () => {
      try {
        const proof = (await request(kind, payload, true)) as Proof;
        return () => receive(proof.scope, proof, kind);
      } catch (failure) {
        // A rejected submission has no receipt to reconcile. Keep the
        // rejection visible and allow corrections after any pending access
        // check. A failed read *after* submission still requires verification.
        const status = statusCode(failure);
        if (status === 422 || status === 413) return () => setError(problem(failure));
        throw failure;
      }
    }, [kind, payload]);
  };
  return (
    <section
      aria-label="Case research"
      data-case-dirty={!!editing || !!conflict}
      className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]"
    >
      <div ref={notice} className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="font-semibold text-xl">Research</h3>
          <Button
            variant="outline"
            disabled={!!busy || signal.aborted || !!checking || !!conflict || (!!editing && !interrupted)}
            onClick={() => (interrupted ? setChecking(1) : refresh())}
          >
            <RefreshCw aria-hidden /> Refresh research
          </Button>
        </div>
        <p className="text-muted-foreground">
          Only selected originals in this case are searched. Returning to an edit checks access again.
        </p>
        {error && (
          <Notice retry={retry && !busy && !checking ? () => run(retry.label, retry.job) : undefined}>{error}</Notice>
        )}
        {interrupted && <p>Refresh research to check saved records before editing or submitting again.</p>}
      </div>
      {editing && !interrupted && !busy && !checking && (
        <p>Save or cancel the current edit before opening another note or refreshing.</p>
      )}
      {busy ? (
        <Pending
          label={busy}
          saving={!reading}
          stop={reading ? () => retire("Reading stopped. Refresh research to load the latest records.") : undefined}
        />
      ) : (
        <p role="status" className="empty:hidden">
          {message}
        </p>
      )}
      {!!checking && !busy && !checkFailed && <Pending key={checking} label="Checking research access…" />}
      {checkFailed && (
        <Notice retry={() => setChecking((value) => value + 1)}>
          Research is hidden until access can be verified. Check the local service and retry.
        </Notice>
      )}
      {conflict && !checking && (
        <Notice>
          <p>Copy your unsaved text before discarding it.</p>
          <p className="whitespace-pre-wrap">
            <bdi>{conflict}</bdi>
          </p>
          <Button type="button" variant="outline" onClick={() => setConflict("")}>
            Discard unsaved text
          </Button>
        </Notice>
      )}
      {scope && (
        <fieldset
          hidden={!!checking || !!retry}
          disabled={!!busy || !!checking || !!interrupted || !!conflict}
          className="min-w-0"
          onChangeCapture={(event) => {
            if (!(event.target instanceof HTMLTextAreaElement || event.target instanceof HTMLInputElement)) return;
            const form = event.target.form;
            const text = form?.querySelector("textarea");
            if (!text) return;
            const expiry = form?.querySelector<HTMLInputElement>('input[type="datetime-local"]')?.value;
            const original =
              expiry === undefined
                ? undefined
                : scope.threads.find((thread) => thread.current.id === editing)?.current.data;
            draft.current = changedDraft(text.value, expiry, original);
          }}
        >
          <legend className="sr-only">Documents and saved research notes</legend>
          <Documents
            key={confirmed}
            scope={scope}
            editing={editing}
            setEditor={(id) => {
              draft.current = "";
              if (id) setMessage((previous) => (Object.values<string>(outcome).includes(previous) ? "" : previous));
              setEditor(id);
            }}
            request={request}
            openRelation={openRelation}
            change={change}
            run={run}
            canWrite={canWrite}
          />
        </fieldset>
      )}
    </section>
  );
}

type Reading = { pin: Citation; text: string; name: string; saved?: string; targets: PassageTarget[] };
type Props = {
  scope: Scope;
  canWrite: boolean;
  request: ResearchProps["request"];
  openRelation?: ResearchProps["openRelation"];
  run: Run;
  change: Change;
  editing: string;
  setEditor: (id: string) => void;
};

function PassageActions({
  passage,
  openRelation,
  canWrite,
  change,
  close,
}: Pick<Props, "openRelation" | "canWrite" | "change"> & { passage: Reading; close: () => void }) {
  const [pending, setPending] = useState<PassageTarget>();
  const editor = useRef<HTMLFieldSetElement>(null);
  const draft = canWrite && !passage.saved;
  function keepEditing() {
    setPending(undefined);
    requestAnimationFrame(() => editor.current?.querySelector("textarea")?.focus());
  }
  function open({ selection, root }: PassageTarget) {
    openRelation?.({ selection, root });
  }
  return (
    <>
      {openRelation && (
        <section aria-label="Passage relationships" className="min-w-0 space-y-2 border-t pt-3">
          <h5 className="font-medium">Review relationships</h5>
          {!passage.targets.length && (
            <p className="text-muted-foreground">No matching selection is available for this passage.</p>
          )}
          {pending ? (
            <ScrollTarget>
              <div className="space-y-2 rounded-md border border-amber-600/40 bg-amber-500/5 p-3">
                <p>
                  Opening <bdi className="font-medium">{pending.label}</bdi> in Review will discard any unsaved note and
                  expiry for this passage.
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button type="button" variant="outline" onClick={keepEditing}>
                    Keep editing
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    className="h-auto max-w-full whitespace-normal"
                    onClick={() => open(pending)}
                  >
                    Discard draft and open Review
                  </Button>
                </div>
              </div>
            </ScrollTarget>
          ) : (
            <div className="max-h-60 space-y-2 overflow-y-auto empty:hidden">
              {passage.targets.map((target) => (
                <Button
                  key={`${target.selection}/${target.root}`}
                  type="button"
                  variant="outline"
                  className="h-auto w-full min-w-0 justify-start whitespace-normal text-left"
                  onClick={() => (draft ? setPending(target) : open(target))}
                >
                  <span className="min-w-0">
                    Open relationships · <bdi>{target.label}</bdi>
                    <span className="block font-mono text-muted-foreground text-xs">
                      Selection {target.selection.slice(0, 8)} · Start item {target.root.slice(0, 8)}
                    </span>
                  </span>
                </Button>
              ))}
            </div>
          )}
        </section>
      )}
      {draft ? (
        <fieldset ref={editor} disabled={!!pending} className="min-w-0">
          <legend className="sr-only">New research note</legend>
          <WriteNote change={change} pin={passage.pin} cancel={close} />
        </fieldset>
      ) : (
        <Button type="button" variant="outline" onClick={close}>
          Close passage
        </Button>
      )}
    </>
  );
}

function Documents({ scope, canWrite, request, run, change, editing, setEditor, openRelation }: Props) {
  const [ids, setIds] = useState<string[]>([]);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<Mode>("exact");
  const [coverage, setCoverage] = useState<Coverage>();
  const [indexed, setIndexed] = useState("");
  const [results, setResults] = useState<Results>();
  const [reading, setReading] = useState<Reading>();
  const generation = useRef(scope.generation);
  useLayoutEffect(() => {
    if (generation.current === scope.generation) return;
    generation.current = scope.generation;
    setResults(undefined);
    setCoverage(undefined);
    setIndexed("");
    setReading((previous) => previous && { ...previous, targets: [] });
  }, [scope.generation]);
  const trigger = useRef<HTMLElement | null>(null);
  const search = useRef<HTMLInputElement>(null);
  const selected = scope.origins.filter((row) => ids.includes(row.id));
  const total = selected.reduce((sum, origin) => sum + origin.bytes, 0);
  const exceeds = total > maxBytes || selected.length > 32;
  const invalid = exceeds || !ids.length;
  const tooLong = new TextEncoder().encode(query).length > 256;
  const passage =
    !reading?.saved || scope.threads.some((thread) => thread.current.id === reading.saved) ? reading : undefined;

  function select(id: string) {
    setIds(ids.includes(id) ? ids.filter((item) => item !== id) : [...ids, id]);
    setCoverage(undefined);
    setResults(undefined);
    setIndexed("");
  }
  function build() {
    if (invalid || !canWrite) return;
    run(
      "Building and verifying the selected index…",
      async () => {
        const state = verifyIndex(await request("index", { association_ids: ids }, true), selected);
        return () => {
          setCoverage(state.coverage);
          setResults(undefined);
          setIndexed(
            `Index verified · ${counted(state.documents, "original")} · ${counted(state.passages, "passage")} · ${state.generation}`,
          );
        };
      },
      "index",
    );
  }
  function find(offset: number, previous?: Results) {
    if (invalid || !query.trim() || tooLong) return;
    run("Searching selected documents…", async (stop) => {
      const raw = await request(
        "search",
        { association_ids: ids, query, mode, offset, limit: pageSize, generation: previous?.generation ?? null },
        false,
        stop,
      );
      const page = verifySearch(raw, selected, query, mode, offset, previous);
      return () => {
        setIndexed("");
        setResults(page);
        setCoverage(page.coverage);
      };
    });
  }
  function open(pin: Citation, name: string, expected?: string, saved?: string) {
    trigger.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    run("Verifying original bytes…", async (stop) => {
      const { association_id, start_byte, end_byte } = pin;
      const raw = await request("passage", { association_id, start_byte, end_byte }, false, stop);
      const text = await verifyPassage(raw, pin, expected);
      const targets = openRelation ? passageTargets(raw) : [];
      return () => {
        if (!saved && canWrite) setEditor("new");
        setReading({ pin, name, text, saved, targets });
      };
    });
  }
  function close() {
    setEditor("");
    setReading(undefined);
    const element = trigger.current;
    requestAnimationFrame(() => {
      if (element?.isConnected) element.focus();
      else search.current?.focus();
    });
  }
  function reopen({ current, origin }: Thread) {
    open(current.data, origin.name, undefined, current.id);
  }
  return (
    <div className="grid min-w-0 gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <fieldset disabled={!!passage || !!editing} className="min-w-0 space-y-3">
        <legend className="font-semibold text-base">Select originals</legend>
        <p>UTF-8 text, Markdown, CSV and text-bearing PDFs. Up to 32 originals and 8 MiB combined.</p>
        {!scope.origins.length && <p>Attach originals in the notes view to start research.</p>}
        <div className="max-h-96 divide-y overflow-y-auto rounded-lg border empty:hidden">
          {scope.origins.map((origin) => (
            <label
              key={origin.id}
              htmlFor={`research-origin-${origin.id}`}
              className="flex cursor-pointer items-start gap-2 p-3 hover:bg-muted"
            >
              <input
                id={`research-origin-${origin.id}`}
                type="checkbox"
                checked={ids.includes(origin.id)}
                className="mt-0.5 size-4 shrink-0"
                onChange={() => select(origin.id)}
              />
              <span className="min-w-0">
                <bdi className="font-medium">{origin.name}</bdi>
                <span className="block text-muted-foreground text-xs">
                  Revision {origin.revision} · {size(origin.bytes)}
                </span>
                <span className="mt-1 block font-mono text-xs">{origin.id}</span>
              </span>
            </label>
          ))}
        </div>
        <p className="font-medium">
          {selected.length} selected · {size(total)}
        </p>
        {exceeds && <p role="alert">Reduce the selection to fit both limits.</p>}
        {canWrite && (
          <>
            <Button type="button" variant="outline" disabled={invalid} onClick={build}>
              Build index
            </Button>
            <p className="text-muted-foreground text-xs">
              Replaces the case search index after verification. Originals stay unchanged.
            </p>
          </>
        )}
        {indexed && <p role="status">{indexed}</p>}
      </fieldset>
      <div className="min-w-0 space-y-5">
        <fieldset disabled={!!passage || !!editing} className="min-w-0 space-y-3">
          <legend className="font-semibold text-base">Find evidence</legend>
          <form
            className="grid min-w-0 gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              find(0);
            }}
          >
            <div className="flex flex-wrap gap-3">
              {(Object.keys(modes) as Mode[]).map((key) => (
                <label className="inline-flex items-center gap-1.5" key={key}>
                  <input
                    type="radio"
                    name="research-mode"
                    value={key}
                    checked={mode === key}
                    onChange={() => {
                      setMode(key);
                      setResults(undefined);
                    }}
                  />
                  {modes[key]}
                </label>
              ))}
            </div>
            <Input
              type="search"
              ref={search}
              value={query}
              aria-label="Research query"
              maxLength={256}
              onChange={(event) => {
                setQuery(event.target.value);
                setResults(undefined);
              }}
              placeholder={mode === "id" ? "Association or source ID" : "Words to find"}
            />
            {tooLong && <p role="alert">Use up to 256 UTF-8 bytes.</p>}
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={invalid || tooLong || !query.trim()}>
                <Search aria-hidden /> Search documents
              </Button>
              {mode === "full_text" && <p>Without a matching index, search uses exact text.</p>}
            </div>
          </form>
          {coverage && <CoverageList rows={coverage} />}
          {results && (
            <ResultViews
              data={results}
              turn={(offset) => find(offset, results)}
              open={(hit: Hit) => open(citationFor(hit), hit.name, hit.text)}
            />
          )}
        </fieldset>
        {passage && (
          <ScrollTarget>
            <section aria-label="Verified research passage" className="space-y-3 rounded-lg border bg-card p-3">
              <h4 className="font-semibold">
                <bdi>{passage.name}</bdi> · Bytes [{passage.pin.start_byte}, {passage.pin.end_byte})
              </h4>
              <p className="font-mono text-xs">
                {passage.pin.association_id} · Revision {passage.pin.association_revision}
              </p>
              <blockquote className="whitespace-pre-wrap rounded bg-muted p-3">
                <bdi>{passage.text}</bdi>
              </blockquote>
              <div className="font-mono text-muted-foreground text-xs">
                <p>Original SHA-256 {passage.pin.sha256}</p>
                <p>Passage SHA-256 {passage.pin.passage_sha256}</p>
              </div>
              <PassageActions
                passage={passage}
                canWrite={canWrite}
                openRelation={openRelation}
                change={change}
                close={close}
              />
            </section>
          </ScrollTarget>
        )}
        <fieldset disabled={!!passage} className="min-w-0 space-y-2 border-t pt-4">
          <legend className="font-semibold text-base">Saved research notes · {scope.threads.length}</legend>
          <p>Manual notes stay in this case. Expired and deleted notes are hidden. Retired · {scope.retired}</p>
          <div className="divide-y">
            {scope.threads.map((thread) => (
              <fieldset
                className="min-w-0"
                key={thread.current.id}
                disabled={!!editing && editing !== thread.current.id}
              >
                <legend className="sr-only">Note {thread.current.generation}</legend>
                <SavedNote thread={thread} change={change} reopen={reopen} canWrite={canWrite} setEditor={setEditor} />
              </fieldset>
            ))}
          </div>
        </fieldset>
      </div>
    </div>
  );
}
