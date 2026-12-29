"use client";

import { useCallback, useLayoutEffect, useRef, useState } from "react";

import { RefreshCw, Search } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { interruptedRead } from "@/features/cases/access";
import { Notice, ScrollTarget, size } from "@/features/cases/common";

import {
  type Citation,
  type Coverage,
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
  receipt,
  type Scope,
  samePassage,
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
  request: (action: string, payload: Record<string, unknown>, write: boolean) => Promise<unknown>;
};
type Commit = () => void;
type Edit = Parameters<Change>;
type Run = (label: string, job: (check: () => void) => Promise<Commit>, edit?: Edit) => void;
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

function matchingEdit([kind, payload]: Edit, scope: Scope, next: Scope, raw: unknown) {
  if (kind === "research_delete" || kind === "research_expire") {
    // The active projection also loses a note after correction or natural
    // expiry. Only the actual later journal entry confirms this operation.
    if (!raw || typeof raw !== "object" || !("records" in raw) || !Array.isArray(raw.records)) return false;
    return raw.records.some(
      (row) =>
        row.kind === kind &&
        row.generation > scope.generation &&
        row.references.length === 1 &&
        row.references[0] === payload.previous_id &&
        row.data?.reason === payload.reason,
    );
  }
  return next.threads.some(({ current }) => {
    if (current.kind !== kind || current.generation <= scope.generation || current.data.text !== payload.text)
      return false;
    const expiry = current.data.expires_at ? Date.parse(current.data.expires_at) : null;
    if (expiry !== (typeof payload.expires_at === "string" ? Date.parse(payload.expires_at) : null)) return false;
    return kind === "research_note"
      ? samePassage(current.data, payload as Citation)
      : current.references[0] === payload.previous_id;
  });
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
  const epoch = useRef(0);
  const pending = useRef(false);
  const reader = useRef(request);
  useLayoutEffect(() => {
    reader.current = request;
  }, [request]);
  const retire = useCallback((reason: string) => {
    epoch.current++;
    pending.current = false;
    setEditor("");
    setScope(undefined);
    setBusy("");
    setMessage("");
    setError(reason);
    setChecking(0);
    setCheckFailed(false);
    setInterrupted(undefined);
  }, []);
  const run = useCallback<Run>(
    (label, job, edit) => {
      if (pending.current || signal.aborted || document.hidden) return;
      const version = ++epoch.current;
      const current = () => !signal.aborted && epoch.current === version;
      pending.current = true;
      setBusy(label);
      setError("");
      setMessage("");
      void job(() => {
        if (!current()) throw new Error();
      })
        .then((commit) => {
          if (current()) commit();
        })
        .catch((failure: unknown) => {
          if (!current()) return;
          const status = statusCode(failure);
          if (!edit || status === 401 || status === 403 || status === 404) return retire(problem(failure));
          setInterrupted(edit);
          if (status === 409) setChecking((version) => version + 1);
          setError(problem(failure));
        })
        .finally(() => {
          if (!current()) return;
          pending.current = false;
          setBusy("");
        });
    },
    [signal, retire],
  );
  const refresh = useCallback(() => {
    setEditor("");
    setScope(undefined);
    run("Checking research access…", async () => {
      if (!caseId) throw new Error();
      const next = project(await reader.current("state", {}, false), revision);
      return () => setScope(available(next));
    });
  }, [caseId, revision, run]);
  useLayoutEffect(() => {
    const clear = () => retire(permissionChanged);
    const checkAccess = () => setChecking((version) => version + 1);
    window.addEventListener("focus", checkAccess);
    window.addEventListener("pagehide", clear);
    document.addEventListener("visibilitychange", checkAccess);
    signal.addEventListener("abort", clear);
    if (signal.aborted || document.hidden) clear();
    else refresh();
    return () => {
      epoch.current++;
      pending.current = false;
      window.removeEventListener("focus", checkAccess);
      window.removeEventListener("pagehide", clear);
      document.removeEventListener("visibilitychange", checkAccess);
      signal.removeEventListener("abort", clear);
    };
  }, [signal, refresh, retire]);
  useLayoutEffect(() => {
    if (!checking || document.hidden || signal.aborted || busy) return;
    if (!editing || !scope) {
      retire(permissionChanged);
      return;
    }
    // The client binds this read to the original grant and case revision.
    // Keep the editor mounted but hidden until its exact snapshot is current.
    let active = true;
    setCheckFailed(false);
    void reader
      .current("state", {}, false)
      .then((raw) => {
        if (!active || signal.aborted || document.hidden) return;
        const next = available(project(raw, revision));
        if (interrupted && matchingEdit(interrupted, scope, next, raw)) {
          setEditor("");
          setScope(next);
          setConfirmed((value) => value + 1);
          setMessage("The saved research records reflect this change.");
        } else if (
          next.generation > scope.generation &&
          editing === "new" &&
          JSON.stringify(scope.origins) === JSON.stringify(next.origins)
        ) {
          setScope(next);
          setMessage("Research changed. Your draft is still open. Check the latest notes before saving.");
        } else if (JSON.stringify(next) !== JSON.stringify(scope)) return retire(permissionChanged);
        if (interrupted) {
          setError("");
          setInterrupted(undefined);
        }
        setChecking(0);
      })
      .catch((failure: unknown) => {
        if (!active || signal.aborted) return;
        if (interruptedRead(failure)) setCheckFailed(true);
        else retire(permissionChanged);
      });
    return () => {
      active = false;
    };
  }, [checking, editing, revision, scope, signal, retire, busy, interrupted]);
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
      () => setScope((current) => (current === scope ? available(current) : current)),
      Math.min(2147483647, Math.max(0, next - Date.now())),
    );
    return () => window.clearTimeout(timer);
  }, [scope]);
  const change: Change = (kind, payload) => {
    if (!canWrite || !scope || interrupted || checking) return;
    run(
      "Saving and checking the case…",
      async (check) => {
        let reply: unknown;
        try {
          reply = await request(kind, payload, true);
        } catch (failure) {
          // A rejected submission has no receipt to reconcile. Keep the
          // rejection visible and allow corrections after any pending access
          // check. A failed read *after* submission still requires verification.
          const status = statusCode(failure);
          if (status === 422 || status === 413) return () => setError(problem(failure));
          throw failure;
        }
        const saved = receipt.parse(reply);
        check();
        const next = project(await request("state", {}, false), revision, saved.id, kind);
        if (next.generation < scope.generation) throw new Error();
        return () => {
          setEditor("");
          setScope(available(next));
          setConfirmed((count) => count + 1);
          setMessage(outcome[kind]);
        };
      },
      [kind, payload],
    );
  };
  return (
    <section
      aria-label="Case research"
      data-case-dirty={!!editing}
      className="min-w-0 space-y-4 border-t pt-5 text-sm [overflow-wrap:anywhere]"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="font-semibold text-xl">Research</h3>
        <Button
          variant="outline"
          disabled={!!busy || signal.aborted || !!checking || (!!editing && !interrupted)}
          onClick={() => (interrupted ? setChecking(1) : refresh())}
        >
          <RefreshCw aria-hidden /> Refresh research
        </Button>
      </div>
      <p className="text-muted-foreground">
        Only selected originals in this case are searched. Returning to an edit checks access again.
      </p>
      {error && <Notice>{error}</Notice>}
      {interrupted && <p>Refresh research to check saved records before editing or submitting again.</p>}
      {editing && !interrupted && <p>Save or cancel the current edit before opening another note or refreshing.</p>}
      <p role="status" className="empty:hidden">
        {busy || message}
      </p>
      {!!checking && !checkFailed && <p role="status">Checking research access…</p>}
      {checkFailed && (
        <Notice retry={() => setChecking((value) => value + 1)}>
          Research is hidden until access can be verified. Check the local service and retry.
        </Notice>
      )}
      {scope && (
        <fieldset hidden={!!checking} disabled={!!busy || !!checking || !!interrupted} className="min-w-0">
          <legend className="sr-only">Documents and saved research notes</legend>
          <Documents
            key={confirmed}
            scope={scope}
            editing={editing}
            setEditor={setEditor}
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
    run("Building and verifying the selected index…", async () => {
      const state = verifyIndex(await request("index", { association_ids: ids }, true), selected);
      return () => {
        setCoverage(state.coverage);
        setResults(undefined);
        setIndexed(`Index verified · ${state.documents} originals · ${state.passages} passages · ${state.generation}`);
      };
    });
  }
  function find(offset: number, previous?: Results) {
    if (invalid || !query.trim() || tooLong) return;
    run("Searching selected documents…", async () => {
      const raw = await request(
        "search",
        { association_ids: ids, query, mode, offset, limit: pageSize, generation: previous?.generation ?? null },
        false,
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
    run("Verifying original bytes…", async () => {
      const { association_id, start_byte, end_byte } = pin;
      const raw = await request("passage", { association_id, start_byte, end_byte }, false);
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
