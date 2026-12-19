"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import Link from "next/link";

import { Archive, Download, Eye, History, Plus, RefreshCw, Settings2, ShieldCheck, Trash2 } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { type Artifact, CaseError, type CaseRecord, type Client, type Passage } from "@/features/cases/client";
import { date, Feedback, Notice, useWork, type WorkspaceProps } from "@/features/cases/common";

import {
  type Approval,
  active,
  approve,
  type Citation,
  type Control,
  type Edit,
  editThread,
  type Index,
  loadEvents,
  loadMemory,
  type Memory,
  money,
  type Operation,
  observe,
  openThread,
  original,
  prepare,
  type Role,
  reconcileHold,
  refreshStatus,
  restoreDraft,
  type Selection,
  type Status,
  sameRange,
  selectionOf,
  type Thread,
  threads,
  unexpired,
} from "./api";
import { Disclosure, Evidence, PassageView, selected } from "./disclosure";
import { emptyFilters, filterTurns, laterTurns, localDay, TurnFilters } from "./history";
import { MemoryEditor, SavedSelections } from "./saved-context";
import { Turn } from "./turn";

type Props = WorkspaceProps & { item?: CaseRecord; origins?: Artifact[]; passage?: Passage; settings?: boolean };
type Intent = { role: Role; parent_id: string | null; branch: boolean };

function Privacy({ status, busy, reconcile }: { status: Status; busy: boolean; reconcile: (holdId: string) => void }) {
  const t = useTranslations("flashInvestigation");
  return (
    <section className="space-y-3 border-b pb-4">
      <h2 className="font-semibold text-lg">{t("privacy")}</h2>
      <p>{t("warning")}</p>
      <p>{t("manual")}</p>
      {!!status.holds?.length && (
        <section className="space-y-3">
          <h3 className="font-medium">
            {t("held")} · {money(status.reserved_microusd)}
          </h3>
          <Notice>{t("unresolved")}</Notice>
          {status.holds.map((row) => (
            <div key={row.id} className="space-y-1 border-t pt-2">
              <p className="font-medium">
                {t(row.role)} · {money(row.reserved_microusd)}
              </p>
              <p className="text-xs text-muted-foreground">{date(row.created_at)}</p>
              <p className="font-mono text-xs">{row.id}</p>
              <Button
                variant="outline"
                disabled={busy}
                onClick={() => {
                  if (window.confirm(`${t("reconcilePrompt")} ${money(row.reserved_microusd)}`)) reconcile(row.id);
                }}
              >
                {t("reconcile")}
              </Button>
            </div>
          ))}
        </section>
      )}
      <details className="rounded-lg border p-3">
        <summary className="cursor-pointer font-medium">{t("enroll")}</summary>
        <p className="my-2">{t("console")}</p>
        <code className="block whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
          python -m infra.core.flash_key --profile PATH enroll
        </code>
        <p className="mt-2">{t("rotate")}</p>
      </details>
      <p className="text-muted-foreground text-xs">
        {t("generation")} {status.generation} · {t("rates")} {status.price_revision}
      </p>
    </section>
  );
}

function Ledger({ items }: { items: Operation[] }) {
  const t = useTranslations("flashInvestigation");
  const groups = Array.from(new Set(items.map((op) => op.role)));
  return (
    <details className="rounded-lg border p-3">
      <summary className="cursor-pointer font-medium">
        {t("usage")} · {items.length}
      </summary>
      <ul className="mt-2 divide-y">
        {groups.map((role) => {
          const ops = items.filter((op) => op.role === role);
          const subtotal = ops.reduce((sum, o) => sum + (o.cost_microusd ?? 0), 0);
          const held = ops
            .filter((op) => active(op) || op.status === "uncertain")
            .reduce((sum, o) => sum + o.reserved_microusd, 0);
          return (
            <li className="space-y-1 py-2 text-xs tabular-nums" key={role}>
              <strong>
                {t(role)} · {ops.length}
              </strong>
              <p>
                {t("cost")} {money(subtotal)} · {t("unknown")} {ops.filter((o) => o.cost_microusd === null).length} ·{" "}
                {t("held")} {money(held)}
              </p>
            </li>
          );
        })}
      </ul>
    </details>
  );
}

export function Investigation({ api, deny, item, origins = [], passage, settings = false }: Props) {
  const t = useTranslations("flashInvestigation");
  const work = useWork({ api, deny });
  const { run, setMessage } = work;
  const busy = !!work.busy;
  const caseId = item?.id ?? null;
  const first: Intent = {
    role: settings ? "diagnostic" : item ? "investigator" : "chat",
    parent_id: null,
    branch: false,
  };
  const [intent, setIntent] = useState(first);
  const [draft, setDraft] = useState("");
  const [scope, setScope] = useState<Selection[]>(
    passage && passage.end - passage.start <= 4096 ? [selected(passage)] : [],
  );
  const [citation, setCitation] = useState<Passage>();
  const [approval, setApproval] = useState<Approval>();
  const [status, setStatus] = useState<Status>();
  const [index, setIndex] = useState<Index>([]);
  const [thread, setThread] = useState<Thread>();
  const [lost, setLost] = useState(false);
  const [offline, setOffline] = useState(false);
  const [filter, setFilter] = useState("");
  const [updatedSince, setUpdatedSince] = useState("");
  const [filters, setFilters] = useState(emptyFilters);
  const [resumed, setResumed] = useState<string>();
  const [archive, setArchive] = useState(false);
  const [memory, setMemory] = useState<Memory>([]);
  const [selectedMemory, setSelectedMemory] = useState<string[]>([]);
  const editor = useRef<HTMLTextAreaElement>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const disclosureGeneration = useRef(0);
  const previewButton = useRef<HTMLButtonElement>(null);
  const focus = () => requestAnimationFrame(() => (editor.current ?? previewButton.current)?.focus());
  const showEvidence = !!item && intent.role === "investigator";
  const planned = intent.role === "verifier" || intent.role === "reporter";
  const restored = thread?.restored || thread?.items.some((op) => op.restored);
  const activeOp = thread?.items.find(active);
  const parent = thread?.items.find((op) => op.id === intent.parent_id);

  const reload = useCallback(
    async (client: Client, threadId?: string) => {
      const current = await refreshStatus(client);
      const summaries = settings ? [] : await threads(client, caseId);
      const data = threadId && !settings ? await openThread(client, caseId, threadId) : undefined;
      const saved = caseId ? await loadMemory(client, caseId) : [];
      client.signal.throwIfAborted();
      setStatus(current);
      setIndex(summaries);
      if (!settings) setThread(data);
      setMemory(saved);
      setSelectedMemory((prev) => prev.filter((id) => saved.some((m) => m.id === id)));
      setOffline(false);
    },
    [caseId, settings],
  );

  useEffect(() => {
    run(t("checking"), (client) => reload(client));
  }, [run, reload, t]);

  useEffect(() => {
    const expiries = memory.flatMap((row) => (row.expires_at ? [Date.parse(row.expires_at)] : []));
    if (!expiries.length) return;
    let timer: number;
    const check = () => {
      const now = Date.now();
      const activeRows = memory.filter((row) => unexpired(row, now));
      if (activeRows.length === memory.length) {
        timer = window.setTimeout(check, Math.min(2147483647, Math.max(1, Math.min(...expiries) - now)));
        return;
      }
      disclosureGeneration.current++;
      setApproval(undefined);
      setMemory(activeRows);
      setSelectedMemory((prev) => prev.filter((id) => activeRows.some((row) => row.id === id)));
    };
    check();
    return () => window.clearTimeout(timer);
  }, [memory]);

  useEffect(() => {
    const retireDisclosure = () => {
      if (document.visibilityState === "hidden") {
        disclosureGeneration.current++;
        setApproval(undefined);
        setCitation(undefined);
      }
    };
    document.addEventListener("visibilitychange", retireDisclosure);
    return () => document.removeEventListener("visibilitychange", retireDisclosure);
  }, []);

  // Poll only for observations. A lost write never leads to a second approval.
  useEffect(() => {
    if (!activeOp || busy || offline) return;
    let retired = false;
    let timer: number;
    async function poll(op: Operation) {
      try {
        const now = await observe(api, op);
        if (retired || api.signal.aborted) return;
        const current = active(now) ? null : await refreshStatus(api);
        if (retired || api.signal.aborted) return;
        setThread((prev) =>
          prev?.id === now.thread_id ? { ...prev, items: prev.items.map((o) => (o.id === now.id ? now : o)) } : prev,
        );
        if (current) setStatus(current);
      } catch (error) {
        if (retired || api.signal.aborted) return;
        if (error instanceof CaseError && [401, 403, 404].includes(error.status)) deny(error.message);
        else setOffline(true);
      }
    }
    timer = window.setTimeout(() => void poll(activeOp), 1000);
    return () => {
      retired = true;
      window.clearTimeout(timer);
    };
  }, [activeOp, busy, api, deny, offline]);

  const refresh = () => run(t("checking"), (client) => reload(client, thread?.id));
  const clearDraft = () => {
    setResumed(undefined);
    setDraft("");
    setIntent(first);
    setScope([]);
    setSelectedMemory([]);
    setApproval(undefined);
  };
  function open(id?: string) {
    if (draft.trim() && !window.confirm(t("discard"))) return;
    run(t("checking"), async (client) => {
      clearDraft();
      setThread(undefined);
      setFilters(emptyFilters);
      await reload(client, id);
      if (!id) focus();
    });
  }
  function change(action: Edit) {
    if (!thread) return;
    const title = action === "rename" ? window.prompt(t("rename"), thread.title)?.trim() : undefined;
    if ((action === "rename" && !title) || (action === "delete" && !window.confirm(t("deletePrompt")))) return;
    run(t("saving"), async (client) => {
      await editThread(client, thread.id, action, title);
      if (action === "delete") {
        clearDraft();
        setThread(undefined);
      }
      await reload(client, action === "delete" ? undefined : thread.id);
      setArchive(action === "archive");
    });
  }
  function inspect(p: Selection | Citation, add = false) {
    if (!item) return;
    const generation = disclosureGeneration.current;
    trigger.current = document.activeElement as HTMLElement;
    run(t("reading"), async (client) => {
      const value =
        "alias" in p
          ? await original(client, item.id, p)
          : await client.passage(
              item.id,
              { id: p.association_id, revision: p.revision, sha256: p.sha256 },
              p.start,
              p.end,
            );
      client.signal.throwIfAborted();
      if (generation !== disclosureGeneration.current) return;
      setCitation(value);
      if (add) setScope((prev) => [...prev, p]);
    });
  }
  async function validateMemory(client: Client, ids: string[] = []) {
    if (!caseId || !ids.length) return;
    const fresh = await loadMemory(client, caseId);
    if (
      !ids.every((id) =>
        fresh.some(
          (entry) =>
            entry.id === id &&
            unexpired(entry, Date.now()) &&
            memory.some((prev) => prev.id === id && prev.text === entry.text && prev.expires_at === entry.expires_at),
        ),
      )
    ) {
      setMemory(fresh);
      setSelectedMemory([]);
      throw new CaseError(t("memoryChanged"));
    }
  }
  function preview() {
    const generation = disclosureGeneration.current;
    trigger.current = document.activeElement as HTMLElement;
    run(t("reading"), async (client) => {
      const current = await refreshStatus(client);
      setStatus(current);
      if (current.credential !== "ready") throw new CaseError(t("unavailable"));
      if (showEvidence) await validateMemory(client, selectedMemory);
      const data = await prepare(
        client,
        {
          ...intent,
          question: draft.trim(),
          case_id: caseId,
          case_revision: item?.revision ?? null,
          passages: showEvidence ? scope : [],
          ...(showEvidence ? { memory_ids: selectedMemory } : {}),
        },
        parent,
      );
      client.signal.throwIfAborted();
      if (generation === disclosureGeneration.current) setApproval(data);
    });
  }
  function send(value: Approval) {
    setApproval(undefined);
    run(t("sending"), async (client) => {
      await validateMemory(client, value.input.memory_ids);
      setLost(true);
      let op: Operation;
      try {
        op = await approve(client, value);
      } catch (error) {
        if (error instanceof CaseError && [409, 413, 422, 429].includes(error.status)) setLost(false);
        throw error;
      }
      client.signal.throwIfAborted();
      clearDraft();
      setFilters(emptyFilters);
      setLost(false);
      setArchive(false);
      setThread({ id: op.thread_id, title: op.question, archived: false, items: [op], promotions: [] });
      await reload(client, op.thread_id);
    });
  }
  function control(op: Operation, action: Control, body?: unknown) {
    run(t("saving"), async (client) => {
      const updated = await observe(client, op, action, body);
      setThread((prev) => prev && { ...prev, items: prev.items.map((v) => (v.id === updated.id ? updated : v)) });
      await reload(client, op.thread_id);
      setMessage(t("saved"));
    });
  }
  function restore(op: Operation) {
    if (draft.trim() && !window.confirm(t("discard"))) return;
    run(t("reading"), async (client) => {
      const data = await restoreDraft(client, op, item);
      clearDraft();
      setIntent(data.intent);
      setDraft(data.question);
      setScope(data.passages);
      setResumed(op.id);
      focus();
    });
  }
  function supersede(op: Operation, later: Operation, text: string) {
    if (!item || !thread || restored || thread.archived) return;
    run(t("saving"), async (client) => {
      // The review endpoint stores one owner decision per turn. Re-read the
      // thread just before appending to avoid overwriting a review already changed.
      const current = await openThread(client, item.id, thread.id);
      const source = current.items.find((row) => row.id === op.id);
      if (
        !source ||
        current.restored ||
        current.archived ||
        source.review?.decision !== op.review?.decision ||
        source.review?.text !== op.review?.text ||
        !laterTurns(current.items, source).some(
          (row) => row.id === later.id && row.result?.summary === later.result?.summary,
        )
      ) {
        setThread(current);
        throw new CaseError(t("reviewChanged"));
      }
      await observe(client, source, "review", {
        decision: source.review?.decision ?? "comment",
        text,
        prior: source.review,
      });
      await reload(client, thread.id);
      setMessage(t("saved"));
    });
  }
  function next(op: Operation, role: Role, branch = false, claim?: string) {
    if (draft.trim() && !window.confirm(t("discard"))) return;
    setResumed(undefined);
    setIntent({ role, branch, parent_id: op.id });
    setDraft((claim ?? "").slice(0, 2000));
    setScope(op.passages.map(selectionOf));
    setSelectedMemory([]);
    focus();
  }
  const ready = status?.credential === "ready";
  const allowed = ready && !busy && !lost && !offline && !activeOp && !thread?.archived && !restored;
  const valid =
    (planned || settings || !!draft.trim()) && (!showEvidence || scope.length > 0) && draft.trim().length <= 2000;
  const { matches, pinned } = filterTurns(thread?.items ?? [], filters);
  const lastCompleted = thread?.items.reduce((id, op) => (op.status === "completed" ? op.id : id), "");
  const display = index.filter(
    (i) =>
      i.archived === archive &&
      i.title.toLowerCase().includes(filter.trim().toLowerCase()) &&
      (!updatedSince || localDay(i.updated_at) >= updatedSince),
  );
  return (
    <div className="min-w-0 space-y-4 text-sm [overflow-wrap:anywhere] [&_button]:max-w-full [&_button]:whitespace-normal">
      <div className="flex flex-wrap items-center justify-between gap-2 border-y py-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 font-medium">
            <ShieldCheck className="size-4" aria-hidden />
            DeepSeek Flash
            {status?.transport === "fixture" && <span className="font-medium text-xs">{t("fixture")}</span>}
            {status && (
              <span className="rounded bg-muted px-2 py-1 text-xs">
                {ready ? t("ready") : status.credential.replaceAll("_", " ")}
              </span>
            )}
          </div>
          {status && (
            <p className="text-muted-foreground text-xs tabular-nums">
              {t("spent")} {money(status.spent_microusd)} · {t("held")} {money(status.reserved_microusd)} · {t("limit")}{" "}
              {money(status.daily_limit_microusd)}
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-1">
          {!settings && (
            <Button asChild variant="ghost">
              <Link href="/system/llm/">
                <Settings2 />
                {t("privacy")}
              </Link>
            </Button>
          )}
          <Button variant="outline" disabled={busy} onClick={refresh}>
            <RefreshCw />
            {t("refresh")}
          </Button>
        </div>
      </div>
      <Feedback work={work} />
      {offline && <Notice retry={refresh}>{t("offline")}</Notice>}
      {lost && !busy && (
        <Notice>
          {t("lost")}{" "}
          <Button
            variant="outline"
            onClick={() =>
              run(t("checking"), async (client) => {
                await reload(client);
                clearDraft();
                setLost(false);
              })
            }
          >
            {t("checkHistory")}
          </Button>
        </Notice>
      )}
      {status && !ready && <Notice>{t("unavailable")}</Notice>}
      {status && (
        <div className="grid min-w-0 gap-5 lg:grid-cols-[minmax(14rem,1fr)_minmax(0,2fr)]">
          <aside className="min-w-0 space-y-5">
            {settings && (
              <Privacy
                status={status}
                busy={busy}
                reconcile={(holdId) => {
                  run(t("saving"), async (client) => {
                    await reconcileHold(client, holdId);
                    if (thread?.items.some((op) => op.id === holdId)) setThread(undefined);
                    await reload(client);
                    setMessage(t("saved"));
                  });
                }}
              />
            )}
            {showEvidence && (
              <Evidence
                origins={origins}
                selected={scope}
                busy={busy}
                add={(p) => inspect(p, true)}
                inspect={inspect}
                remove={(p) => setScope((prev) => prev.filter((s) => !sameRange(s, p)))}
              />
            )}
            {item && showEvidence && !restored && (
              <>
                <SavedSelections item={item} work={work} scope={scope} apply={setScope} />
                <MemoryEditor
                  item={item}
                  work={work}
                  memory={memory}
                  update={setMemory}
                  selected={selectedMemory}
                  select={setSelectedMemory}
                />
              </>
            )}
            {!settings && (
              <section className="space-y-2">
                <h3 className="flex items-center gap-2 font-semibold">
                  <History className="size-4" aria-hidden />
                  {t("history")}
                </h3>
                <p className="text-xs text-muted-foreground">{t(item ? "caseHistory" : "chatHistory")}</p>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" disabled={busy} onClick={() => open()}>
                    <Plus />
                    {t("new")}
                  </Button>
                  <Button variant="ghost" disabled={busy} aria-pressed={archive} onClick={() => setArchive(!archive)}>
                    <Archive />
                    {t(archive ? "current" : "archived")}
                  </Button>
                </div>
                <Input
                  type="search"
                  aria-label={t("find")}
                  placeholder={t("find")}
                  value={filter}
                  onChange={(e) => setFilter(e.target.value)}
                />
                <div className="flex flex-wrap items-end gap-2">
                  <div className="grid min-w-0 flex-1 gap-1 text-xs">
                    <label htmlFor="thread-updated">{t("updatedSince")}</label>
                    <Input
                      id="thread-updated"
                      type="date"
                      value={updatedSince}
                      onChange={(e) => setUpdatedSince(e.target.value)}
                    />
                  </div>
                  {(updatedSince || filter) && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setUpdatedSince("");
                        setFilter("");
                      }}
                    >
                      {t("reset")}
                    </Button>
                  )}
                </div>
                <p className="text-xs text-muted-foreground" role="status">
                  {t(archive ? "archived" : "current")} · {display.length}/{index.length} · {t("coverage")}
                </p>
                <div className="max-h-64 overflow-y-auto">
                  {!display.length && <p className="py-2 text-muted-foreground text-xs">{t("empty")}</p>}
                  {display.map((row) => (
                    <button
                      key={row.id}
                      type="button"
                      disabled={busy}
                      aria-current={row.id === thread?.id}
                      className="block w-full rounded-lg p-2 text-left hover:bg-muted aria-current:bg-muted"
                      onClick={() => open(row.id)}
                    >
                      <span className="line-clamp-2">{row.title}</span>
                      <span className="text-muted-foreground text-xs">{date(row.updated_at)}</span>
                    </button>
                  ))}
                </div>
              </section>
            )}
            {item && (
              <div className="space-y-2">
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() =>
                    run(t("saving"), (client) => client.download(item.id, "investigation-package", item.revision))
                  }
                >
                  <Download />
                  {t("package")}
                </Button>
                <p className="text-xs text-muted-foreground">{t("sensitive")}</p>
              </div>
            )}
          </aside>
          <div className="min-w-0 space-y-5 lg:border-l lg:pl-5">
            {restored && <Notice>{t("restored")}</Notice>}
            {!thread?.archived && !restored && (
              <section className="space-y-3">
                <h3 className="font-semibold text-base">
                  {t(intent.role)}
                  {intent.branch ? " · " + t("branch") : ""}
                  {thread && !settings && !intent.parent_id && ` · ${t("newRequest")}`}
                </h3>
                {resumed && (
                  <div className="space-y-1 rounded-lg border p-3 text-sm" role="status">
                    <p className="font-medium">{t("restoredDraft")}</p>
                    <p className="font-mono text-xs">{resumed}</p>
                    <p>{t("freshConsent")}</p>
                  </div>
                )}
                <p className="text-muted-foreground">
                  {t(settings ? "diagnosticHint" : planned ? "reviewHint" : item ? "caseHint" : "standalone")}
                </p>
                {thread && !settings && !intent.parent_id && (
                  <p className="text-xs text-muted-foreground">{t("threadHint")}</p>
                )}
                {intent.parent_id && (
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-mono">
                      {t("parent")} {intent.parent_id}
                    </span>
                    <Button size="sm" variant="ghost" disabled={busy} onClick={clearDraft}>
                      {t("unlink")}
                    </Button>
                  </div>
                )}
                {!settings && !planned && (
                  <Textarea
                    ref={editor}
                    aria-label={t("question")}
                    placeholder={t("question")}
                    maxLength={2000}
                    className="min-h-28"
                    value={draft}
                    disabled={busy}
                    onChange={(e) => setDraft(e.target.value)}
                  />
                )}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-muted-foreground text-xs">{t("localOnly")}</p>
                  <Button ref={previewButton} size="lg" disabled={!allowed || !valid} onClick={preview}>
                    <Eye />
                    {t(settings ? "test" : "preview")}
                  </Button>
                </div>
              </section>
            )}
            {thread && (
              <section className="space-y-3">
                <h3 className="font-semibold text-base">{thread.title}</h3>
                {!restored && !settings && (
                  <div className="flex flex-wrap gap-1.5">
                    <Button variant="outline" disabled={busy} onClick={() => change("rename")}>
                      {t("rename")}
                    </Button>
                    <Button
                      variant="outline"
                      disabled={busy}
                      onClick={() => change(thread.archived ? "unarchive" : "archive")}
                    >
                      {t(thread.archived ? "unarchive" : "archive")}
                    </Button>
                    <Button variant="ghost" disabled={busy} onClick={() => change("delete")}>
                      <Trash2 />
                      {t("delete")}
                    </Button>
                  </div>
                )}
                <Ledger items={thread.items} />
                {thread.promotions.map((p) => (
                  <p key={p.operation_id} className="text-xs">
                    {t("promoted")} {p.operation_id}
                    {p.created_at ? ` · ${date(p.created_at)}` : ""}
                  </p>
                ))}
                {!settings && (
                  <TurnFilters
                    query={filters}
                    change={setFilters}
                    count={matches.length - pinned}
                    total={thread.items.length}
                    pinned={pinned}
                    isCase={!!item}
                  />
                )}
                {matches.map((op) => (
                  <Turn
                    key={op.id}
                    op={op}
                    turns={op.id === lastCompleted ? [] : thread.items}
                    supersede={(later, text) => supersede(op, later, text)}
                    busy={busy}
                    locked={thread.archived || settings || !!restored}
                    inspect={inspect}
                    events={(complete) => run(t("checking"), async (client) => complete(await loadEvents(client, op)))}
                    next={(role, branch, claim) => next(op, role, branch, claim)}
                    retry={() => restore(op)}
                    reuse={() => {
                      setResumed(undefined);
                      setScope(op.passages.map(selectionOf));
                      setIntent(first);
                      focus();
                    }}
                    control={(action, data) => control(op, action, data)}
                    exportReport={() => run(t("saving"), (client) => client.ai.report(op.id))}
                  />
                ))}
              </section>
            )}
          </div>
        </div>
      )}
      {approval && status && (
        <Disclosure
          value={approval}
          status={status}
          close={() => {
            setApproval(undefined);
            requestAnimationFrame(() => trigger.current?.focus());
          }}
          send={() => send(approval)}
        />
      )}
      {citation && (
        <Dialog
          open
          onOpenChange={(open) => {
            if (!open) setCitation(undefined);
          }}
        >
          <DialogContent
            className="grid-cols-[minmax(0,1fr)] sm:max-w-2xl [overflow-wrap:anywhere]"
            onCloseAutoFocus={(e) => {
              e.preventDefault();
              trigger.current?.focus();
            }}
          >
            <DialogTitle>{t("original")}</DialogTitle>
            <DialogDescription>{t("originalHint")}</DialogDescription>
            <PassageView value={citation} />
          </DialogContent>
        </Dialog>
      )}
    </div>
  );
}
