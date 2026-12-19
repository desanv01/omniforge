import { useEffect, useRef, useState } from "react";

import { ArrowUpRight, BookOpen, Files, ShieldCheck, Trash2 } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import type { Artifact, Passage } from "@/features/cases/client";
import { date, Notice, size } from "@/features/cases/common";

import { type Approval, money, type Selection, type Status, sameRange } from "./api";

export function selected(p: Passage): Selection {
  return {
    association_id: p.origin.id,
    revision: p.origin.revision,
    sha256: p.origin.sha256,
    start: p.start,
    end: p.end,
  };
}

export function PassageView({ value: p }: { value: Passage }) {
  const t = useTranslations("flashInvestigation");
  return (
    <div className="min-w-0 space-y-2">
      <div className="font-medium">{p.origin.original_name}</div>
      <div className="font-mono text-muted-foreground text-xs">
        {p.origin.id} · r{p.origin.revision} · [{p.start}, {p.end})
      </div>
      <pre className="max-h-60 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-sm [overflow-wrap:anywhere]">
        {p.before}
        <mark className="bg-yellow-200 text-zinc-950">{p.text}</mark>
        {p.after}
      </pre>
      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">{t("digests")}</summary>
        <p className="mt-1 font-mono">{p.origin.sha256}</p>
        <p className="font-mono">{p.digest}</p>
      </details>
    </div>
  );
}

type EvidenceProps = {
  origins: Artifact[];
  selected: Selection[];
  add: (p: Selection) => void;
  remove: (p: Selection) => void;
  inspect: (p: Selection) => void;
  busy: boolean;
};

function OriginRange({
  origin: a,
  add,
  selected,
  busy,
}: Pick<EvidenceProps, "add" | "selected" | "busy"> & { origin: Artifact }) {
  const t = useTranslations("flashInvestigation");
  const [from, setFrom] = useState("0");
  const [to, setTo] = useState(String(Math.min(4096, a.bytes)));
  const start = Number(from),
    end = Number(to);
  const candidate = { association_id: a.id, revision: a.revision, sha256: a.sha256, start, end };
  const included = selected.some((p) => sameRange(p, candidate));
  const total = selected.reduce((n, p) => n + p.end - p.start, 0);
  const valid =
    from !== "" &&
    Number.isSafeInteger(start) &&
    Number.isSafeInteger(end) &&
    start >= 0 &&
    start < end &&
    end <= a.bytes &&
    end - start <= 4096 &&
    total + end - start <= 12000;
  return (
    <div className="space-y-2 py-2">
      <div className="grid grid-cols-2 gap-2 text-xs">
        <label htmlFor={`start-${a.id}`}>
          {t("start")}
          <Input
            id={`start-${a.id}`}
            type="number"
            min={0}
            max={a.bytes - 1}
            value={from}
            onChange={(e) => setFrom(e.target.value)}
          />
        </label>
        <label htmlFor={`end-${a.id}`}>
          {t("end")}
          <Input
            id={`end-${a.id}`}
            type="number"
            min={1}
            max={a.bytes}
            value={to}
            onChange={(e) => setTo(e.target.value)}
          />
        </label>
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={!valid || included || busy || selected.length >= 8}
        onClick={() => add(candidate)}
      >
        <BookOpen />
        {t(included ? "added" : "add")}
      </Button>
      {!valid && <p className="text-xs">{t("rangeError")}</p>}
    </div>
  );
}

export function Evidence({ origins, selected, add, remove, inspect, busy }: EvidenceProps) {
  const t = useTranslations("flashInvestigation");
  const total = selected.reduce((sum, p) => sum + p.end - p.start, 0);
  return (
    <section className="min-w-0 space-y-3" aria-label={t("evidence")}>
      <div>
        <h3 className="flex items-center gap-2 font-semibold">
          <Files className="size-4" aria-hidden />
          {t("evidence")}
        </h3>
        <p className="mt-1 text-muted-foreground text-xs">{t("limits")}</p>
      </div>
      <p className="font-medium text-xs tabular-nums" role="status">
        {selected.length} / 8 · {total.toLocaleString()} / 12,000 B
      </p>
      {selected.length > 0 && (
        <ul className="divide-y rounded-lg border bg-muted/30">
          {selected.map((p) => (
            <li key={[p.association_id, p.start, p.end].join("-")} className="flex items-center gap-1 px-2 py-2">
              <button
                type="button"
                className="min-w-0 flex-1 text-left text-sm hover:underline"
                disabled={busy}
                onClick={() => inspect(p)}
              >
                <span className="block">{origins.find((a) => a.id === p.association_id)?.original_name}</span>
                <span className="font-mono text-muted-foreground text-xs">
                  {p.association_id.slice(0, 8)} · [{p.start}, {p.end})
                </span>
              </button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                disabled={busy}
                aria-label={t("remove") + " " + p.association_id + " [" + p.start + ", " + p.end + ")"}
                onClick={() => remove(p)}
              >
                <Trash2 />
              </Button>
            </li>
          ))}
        </ul>
      )}
      {!origins.length && <p>{t("emptyEvidence")}</p>}
      <div className="max-h-80 overflow-y-auto border-y">
        {origins.map((a) => (
          <details key={a.id} className="border-b px-1 py-2 last:border-b-0">
            <summary className="cursor-pointer text-sm">
              <span className="font-medium">{a.original_name}</span>
              <span className="block pl-4 font-mono text-muted-foreground text-xs">
                {a.id.slice(0, 8)} · {size(a.bytes)}
              </span>
              {origins.some((b) => b.id !== a.id && b.sha256 === a.sha256) && (
                <span className="pl-4 text-xs">{t("duplicate")}</span>
              )}
            </summary>
            <div className="mt-2 font-mono text-muted-foreground text-xs">{a.id}</div>
            {a.publication_status === "committed" && a.bytes > 0 ? (
              <OriginRange key={a.revision} origin={a} add={add} selected={selected} busy={busy} />
            ) : (
              <p>{t("ineligible")}</p>
            )}
          </details>
        ))}
      </div>
    </section>
  );
}

export function Disclosure({
  value: p,
  status,
  close,
  send,
}: {
  value: Approval;
  status: Status;
  close: () => void;
  send: () => void;
}) {
  const t = useTranslations("flashInvestigation");
  const [expired, setExpired] = useState(Date.parse(p.expires_at) <= Date.now());
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const handle = window.setTimeout(() => setExpired(true), Math.max(0, Date.parse(p.expires_at) - Date.now()));
    return () => window.clearTimeout(handle);
  }, [p]);
  const left = status.daily_limit_microusd - status.spent_microusd - status.reserved_microusd;
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <DialogContent
        className="grid-cols-[minmax(0,1fr)] sm:max-w-3xl [overflow-wrap:anywhere]"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          heading.current?.focus();
        }}
      >
        <DialogHeader className="pr-8">
          <DialogTitle>
            <span className="block" ref={heading} tabIndex={-1}>
              {t("reviewTitle")} · {t(p.role)}
            </span>
          </DialogTitle>
          <DialogDescription>DeepSeek · deepseek-flash · https://api.deepseek.com/chat/completions</DialogDescription>
        </DialogHeader>
        <Notice>{t(status.transport === "fixture" ? "simulation" : "warning")}</Notice>
        {p.originals.length > 0 && (
          <details className="rounded-lg border p-3">
            <summary className="cursor-pointer font-medium">
              {t("localOriginals")} · {p.originals.length}
            </summary>
            {p.originals.map((orig, i) => (
              <div key={p.passages[i].alias} className="mt-3 border-t pt-3">
                <p className="font-mono text-muted-foreground text-xs">
                  {p.passages[i].alias} · {orig.origin.original_name} · {orig.origin.id} · [{orig.start}, {orig.end})
                </p>
                <pre className="mt-2 whitespace-pre-wrap text-sm">{orig.text}</pre>
              </div>
            ))}
          </details>
        )}
        <section>
          <h3 className="font-semibold">
            {t("outbound")} · {t("redactions")} {p.redactions}
          </h3>
          <ol className="mt-2 divide-y rounded-lg border bg-muted/30">
            {p.messages.map((m, i) => (
              <li key={m.role + "-" + i} className="space-y-1.5 p-3">
                <div className="font-medium text-muted-foreground text-xs uppercase">
                  {i + 1} · {m.role}
                </div>
                <pre className="whitespace-pre-wrap font-sans leading-relaxed">{m.content}</pre>
              </li>
            ))}
          </ol>
        </section>
        <details>
          <summary className="cursor-pointer font-medium">{t("exactBody")}</summary>
          <pre className="mt-2 select-all whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">{p.body}</pre>
          <p className="mt-2 font-mono text-xs">SHA-256 · {p.sha256}</p>
        </details>
        <div className="grid gap-1 text-sm">
          <p>
            {t("estimated")} {p.estimated_input.toLocaleString()} · {t("maxOutput")} {p.max_tokens.toLocaleString()}
          </p>
          <p className="font-medium">
            {t("reserve")} {money(p.reserved_microusd)} · {t("remaining")} {money(Math.max(0, left))}
          </p>
          <p className="text-muted-foreground text-xs">
            {status.price_revision} · {t("expires")} {date(p.expires_at)}
          </p>
        </div>
        {expired && <Notice>{t("expired")}</Notice>}
        {p.reserved_microusd > left && <Notice>{t("over")}</Notice>}
        <DialogFooter>
          <Button type="button" variant="outline" onClick={close}>
            {t("decline")}
          </Button>
          <Button type="button" disabled={expired || p.reserved_microusd > left} onClick={send}>
            <ShieldCheck />
            {t("send")}
            <ArrowUpRight />
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
