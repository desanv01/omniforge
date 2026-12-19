"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { SessionView } from "@/features/cases/cases";
import { date, Feedback, useWork, type WorkspaceProps } from "@/features/cases/common";
import { api } from "@/lib/api";
import type { Activity, Conversation } from "@/lib/types";

import { Investigation } from "./investigation";

export function LegacyNotice() {
  const t = useTranslations("flashInvestigation");
  return (
    <div className="border-y bg-muted/30 p-3 text-muted-foreground text-sm">
      {t("legacy")}{" "}
      <Link className="underline" href="/chat/">
        {t("chat")}
      </Link>
    </div>
  );
}

function HistoricalConversations(props: WorkspaceProps) {
  const t = useTranslations("flashInvestigation");
  const [items, setItems] = useState<Conversation[]>([]);
  const [current, setCurrent] = useState<Conversation>();
  const [records, setRecords] = useState<Activity[]>([]);
  const [more, setMore] = useState(false);
  const work = useWork(props);
  const { run } = work;
  useEffect(() => {
    run(t("checking"), async (client) => {
      const data = await api.conversations();
      if (client.signal.aborted) return;
      setItems(data);
      const linked = new URLSearchParams(window.location.search).get("c");
      const found = data.find((c) => String(c.id) === linked);
      if (found) {
        const rows = await api.conversationHistory(found.id);
        if (client.signal.aborted) return;
        setCurrent(found);
        setRecords(rows.items);
        setMore(rows.hasMore);
      }
    });
  }, [run, t]);
  function load(item: Conversation, before = 0) {
    run(t("checking"), async (client) => {
      const rows = await api.conversationHistory(item.id, before);
      if (client.signal.aborted) return;
      setCurrent(item);
      setRecords((prev) => (before ? [...rows.items, ...prev] : rows.items));
      setMore(rows.hasMore);
    });
  }
  return (
    <section className="space-y-3">
      <LegacyNotice />
      <Feedback work={work} />
      <div className="grid gap-4 md:grid-cols-[minmax(12rem,1fr)_minmax(0,2fr)]">
        <div className="max-h-80 overflow-auto">
          {!items.length && <p>{t("empty")}</p>}
          {items.map((c) => (
            <button
              key={c.id}
              type="button"
              className="block w-full rounded-md p-2 text-left hover:bg-muted aria-current:bg-muted"
              aria-current={current?.id === c.id}
              disabled={!!work.busy}
              onClick={() => load(c)}
            >
              {c.title}
            </button>
          ))}
        </div>
        <div className="space-y-3">
          <h2 className="font-semibold text-lg">{current?.title}</h2>
          {current && more && records.length > 0 && (
            <Button variant="outline" disabled={!!work.busy} onClick={() => load(current, records[0].seq)}>
              {t("earlier")}
            </Button>
          )}
          {records.map((row) => (
            <article key={row.seq} className="space-y-2 border-t pt-3">
              <h3 className="text-muted-foreground text-xs">
                {row.worker} · {date(row.ts)}
              </h3>
              <p className="whitespace-pre-wrap">{row.detail || row.summary}</p>
              {current && !row.detail && (
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={!!work.busy}
                  onClick={() =>
                    run(t("checking"), async (client) => {
                      const detail = await api.conversationMsgDetail(current.id, row.seq);
                      if (!client.signal.aborted)
                        setRecords((prev) => prev.map((r) => (r.seq === row.seq ? { ...r, detail } : r)));
                    })
                  }
                >
                  {t("details")}
                </Button>
              )}
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}

export function PersonalAI({ settings = false }: { settings?: boolean }) {
  const t = useTranslations("flashInvestigation");
  const [history, setHistory] = useState(
    () => !settings && typeof window !== "undefined" && new URLSearchParams(window.location.search).has("c"),
  );
  return (
    <div className="mx-auto max-w-6xl space-y-4 text-sm [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="font-semibold text-2xl tracking-tight">{t(settings ? "privacy" : "chat")}</h1>
        {settings ? (
          <Button asChild variant="outline">
            <Link href="/chat/">{t("chat")}</Link>
          </Button>
        ) : (
          <Button variant="outline" onClick={() => setHistory(!history)}>
            {t(history ? "chat" : "historical")}
          </Button>
        )}
      </div>
      <SessionView key={String(history)}>
        {(props) =>
          history ? <HistoricalConversations {...props} /> : <Investigation {...props} settings={settings} />
        }
      </SessionView>
    </div>
  );
}
