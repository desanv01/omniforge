import { useRef, useState } from "react";

import { BookOpen, Pencil, RefreshCw, Trash2 } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { CaseError, type CaseRecord } from "@/features/cases/client";
import { date, type useWork } from "@/features/cases/common";

import {
  checkRevision,
  loadMemory,
  loadSets,
  type Memory,
  removeMemory,
  removeSet,
  type SavedSet,
  type Selection,
  saveMemory,
  saveSet,
  unexpired,
  verifySet,
} from "./api";

type Local = { item: CaseRecord; work: ReturnType<typeof useWork> };

export function SavedSelections({
  item,
  work,
  scope,
  apply,
}: Local & { scope: Selection[]; apply: (ranges: Selection[]) => void }) {
  const t = useTranslations("flashInvestigation");
  const [title, setTitle] = useState("");
  const [sets, setSets] = useState<SavedSet[]>();
  const busy = !!work.busy;
  function refresh() {
    work.run(t("checking"), async (api) => setSets(await loadSets(api, item.id)));
  }
  function save() {
    if (!title.trim() || !scope.length) return;
    work.run(t("saving"), async (api) => {
      await saveSet(api, item, title.trim(), scope);
      setTitle("");
      setSets(await loadSets(api, item.id));
      work.setMessage(t("saved"));
    });
  }
  function remove(row: SavedSet) {
    if (!window.confirm(t("deleteSet") + " · " + row.title)) return;
    work.run(t("saving"), async (api) => {
      await checkRevision(api, item);
      await removeSet(api, row.id);
      setSets(await loadSets(api, item.id));
      work.setMessage(t("saved"));
    });
  }
  return (
    <details
      className="rounded-lg border p-3"
      onToggle={(event) => {
        if (event.currentTarget.open && !busy) refresh();
      }}
    >
      <summary className="cursor-pointer font-medium">{t("sets")}</summary>
      <div className="mt-3 space-y-2">
        <p className="text-muted-foreground text-xs">{t("setHint")}</p>
        <Input
          maxLength={120}
          aria-label={t("setName")}
          placeholder={t("setName")}
          disabled={busy}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={busy || !title.trim() || !scope.length} onClick={save}>
            {t("saveSet")}
          </Button>
          <Button size="icon" variant="ghost" aria-label={t("refreshSets")} disabled={busy} onClick={refresh}>
            <RefreshCw />
          </Button>
        </div>
        {sets?.length === 0 && <p className="text-muted-foreground text-xs">{t("noSets")}</p>}
        {sets?.map((row) => (
          <div className="space-y-1 border-t pt-2" key={row.id}>
            <p className="font-medium">{row.title}</p>
            <p className="text-xs text-muted-foreground">
              {date(row.created_at)} · r{row.case_revision} · {row.passages.length}/8
            </p>
            {item.revision !== row.case_revision && <p className="text-xs">{t("oldRevision")}</p>}
            <div className="flex flex-wrap items-center gap-1">
              <Button
                variant="outline"
                size="sm"
                disabled={busy || item.revision !== row.case_revision}
                onClick={() =>
                  work.run(t("reading"), async (api) => {
                    const ranges = await verifySet(api, item, row);
                    apply(ranges);
                    work.setMessage(t("setLoaded"));
                  })
                }
              >
                <BookOpen />
                {t("useSet")}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                disabled={busy}
                aria-label={t("deleteSet") + " " + row.title}
                onClick={() => remove(row)}
              >
                <Trash2 />
              </Button>
            </div>
          </div>
        ))}
      </div>
    </details>
  );
}

type Entries = Local & {
  memory: Memory;
  selected: string[];
  select: (ids: string[]) => void;
  update: (entries: Memory) => void;
};
export function MemoryEditor({ item, work, memory, selected, select, update }: Entries) {
  const t = useTranslations("flashInvestigation");
  const editor = useRef<HTMLTextAreaElement>(null);
  const [value, setValue] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [days, setDays] = useState("");
  const [temporary, setTemporary] = useState(false);
  const duration = Number(days);
  const busy = !!work.busy;
  const allowed =
    (!temporary || (Number.isInteger(duration) && duration >= 1 && duration <= 365)) &&
    (!editing || memory.some((row) => row.id === editing));
  function reset() {
    setValue("");
    setDays("");
    setEditing(null);
    setTemporary(false);
  }
  function edit(row: Memory[number]) {
    if (value.trim() && !window.confirm(t("discard"))) return;
    select(selected.filter((id) => id !== row.id));
    setValue(row.text);
    setEditing(row.id);
    setTemporary(!!row.expires_at);
    setDays("");
    editor.current?.focus();
  }
  function persist(removeId?: string) {
    if (removeId && !window.confirm(t("forgetPrompt"))) return;
    if (!removeId && (!allowed || !value.trim())) return;
    work.run(t("saving"), async (api) => {
      await checkRevision(api, item);
      if (removeId) await removeMemory(api, removeId);
      else {
        if (editing) {
          const current = (await loadMemory(api, item.id)).find((row) => row.id === editing);
          if (!current || !unexpired(current, Date.now())) throw new CaseError(t("memoryChanged"));
        }
        await saveMemory(api, item.id, value.trim(), temporary ? duration : null, editing);
      }
      select([]);
      if (!removeId || removeId === editing) reset();
      const entries = await loadMemory(api, item.id);
      await checkRevision(api, item);
      update(entries);
      work.setMessage(t("saved"));
    });
  }
  return (
    <details className="rounded-lg border p-3">
      <summary className="cursor-pointer font-medium">
        {t("memory")} · {selected.length}/4
      </summary>
      <p className="my-2 text-xs text-muted-foreground">{t("rememberHint")}</p>
      {memory.map((row) => (
        <div className="space-y-1 border-t py-2" key={row.id}>
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              className="mt-1"
              disabled={busy || !!editing || (selected.length >= 4 && !selected.includes(row.id))}
              checked={selected.includes(row.id)}
              onChange={(e) =>
                select(e.target.checked ? [...selected, row.id] : selected.filter((id) => id !== row.id))
              }
            />
            <span className="whitespace-pre-wrap">{row.text}</span>
          </label>
          <p className="text-xs text-muted-foreground">
            {date(row.created_at)} · {row.expires_at ? t("expires") + " " + date(row.expires_at) : t("noExpiry")}
          </p>
          {row.supersedes && (
            <p className="text-xs text-muted-foreground">
              {t("supersedes")} {row.supersedes}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-1">
            <Button variant="outline" size="sm" disabled={busy || !!editing} onClick={() => edit(row)}>
              <Pencil />
              {t("edit")}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              disabled={busy}
              aria-label={t("forget")}
              onClick={() => persist(row.id)}
            >
              <Trash2 />
            </Button>
          </div>
        </div>
      ))}
      <div className="space-y-2 border-t pt-2">
        {editing && (
          <p className="text-xs" role="status">
            {t("newVersion")}
          </p>
        )}
        <Textarea
          ref={editor}
          aria-label={t("memory")}
          maxLength={2000}
          value={value}
          disabled={busy}
          onChange={(e) => setValue(e.target.value)}
        />
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" disabled={busy} checked={temporary} onChange={(e) => setTemporary(e.target.checked)} />
          {t("useExpiry")}
        </label>
        {temporary ? (
          <Input
            type="number"
            min={1}
            max={365}
            step={1}
            required
            value={days}
            disabled={busy}
            onChange={(e) => setDays(e.target.value)}
            aria-label={t("days")}
            placeholder={t("days")}
          />
        ) : (
          <p className="text-muted-foreground text-xs">{t("noExpiry")}</p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={!value.trim() || busy || !allowed} onClick={() => persist()}>
            {t(editing ? "replace" : "saveMemory")}
          </Button>
          {editing && (
            <Button variant="ghost" disabled={busy} onClick={reset}>
              {t("cancel")}
            </Button>
          )}
        </div>
      </div>
    </details>
  );
}
