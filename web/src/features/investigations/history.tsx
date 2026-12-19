import { useState } from "react";

import { ListFilter } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { date } from "@/features/cases/common";

import { active, type Operation } from "./api";

export const emptyFilters = { role: "", review: "", state: "", from: "", through: "", text: "" };
type Filters = typeof emptyFilters;

// Date controls use the same local calendar as the displayed timestamps.
// UTC midnight and fixed 24-hour windows break in local time around DST.
export function localDay(timestamp: string) {
  const value = new Date(timestamp);
  return [
    String(value.getFullYear()).padStart(4, "0"),
    String(value.getMonth() + 1).padStart(2, "0"),
    String(value.getDate()).padStart(2, "0"),
  ].join("-");
}

export function filterTurns(items: Operation[], query: Filters) {
  const text = query.text.trim().toLocaleLowerCase();
  const matches: Operation[] = [];
  let pinned = 0;
  for (const op of items) {
    const day = localDay(op.created_at);
    const state = op.settling ? "settling" : op.status;
    const review = op.review?.decision ?? "unreviewed";
    const included =
      (!query.role || op.role === query.role) &&
      (!query.state || query.state === state) &&
      (!query.review || review === query.review || (query.review === "reviewed" && !!op.review)) &&
      (!query.from || day >= query.from) &&
      (!query.through || day <= query.through) &&
      (!text || op.question.toLocaleLowerCase().includes(text));
    if (!included) {
      if (!active(op) && (op.status !== "uncertain" || op.restored)) continue;
      pinned++;
    }
    matches.push(op);
  }
  return { matches, pinned };
}

export function TurnFilters({
  query,
  change,
  count,
  total,
  pinned,
  isCase,
}: {
  query: Filters;
  change: (filters: Filters) => void;
  count: number;
  total: number;
  pinned: number;
  isCase: boolean;
}) {
  const t = useTranslations("flashInvestigation");
  function choice(field: "role" | "review" | "state", values: readonly string[]) {
    return (
      <label className="grid min-w-0 gap-1 text-xs">
        {t(field + "Filter")}
        <select
          className="h-9 min-w-0 rounded-lg border bg-background px-2 text-sm"
          value={query[field]}
          aria-label={t(field + "Filter")}
          onChange={(e) => change({ ...query, [field]: e.target.value })}
        >
          <option value="">{t("any")}</option>
          {values.map((value) => (
            <option value={value === "expiredRun" ? "expired" : value} key={value}>
              {t(value)}
            </option>
          ))}
        </select>
      </label>
    );
  }
  return (
    <details className="rounded-lg border bg-muted/20 p-3">
      <summary className="cursor-pointer font-medium">
        <ListFilter className="mr-1 inline size-4" aria-hidden />
        {t("filterTurns")} · {count}/{total}
      </summary>
      <p className="my-2 text-muted-foreground text-xs">{t("turnScope")}</p>
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
        {choice("role", isCase ? ["investigator", "verifier", "reporter"] : ["chat"])}
        {choice("state", [
          "queued",
          "leased",
          "running",
          "completed",
          "uncertain",
          "failed",
          "settling",
          "canceled",
          "paused",
          "interrupted",
          "expiredRun",
          "reconciled",
        ])}
        {isCase && choice("review", ["unreviewed", "reviewed", "agree", "disagree", "comment"])}
        {(["from", "through"] as const).map((key) => (
          <div key={key} className="grid min-w-0 gap-1 text-xs">
            <label htmlFor={`turn-${key}`}>{t(key)}</label>
            <Input
              type="date"
              id={`turn-${key}`}
              value={query[key]}
              onChange={(e) => change({ ...query, [key]: e.target.value })}
            />
          </div>
        ))}
        <div className="grid min-w-0 gap-1 text-xs">
          <label htmlFor="turn-query">{t("questionFilter")}</label>
          <Input
            id="turn-query"
            type="search"
            value={query.text}
            onChange={(e) => change({ ...query, text: e.target.value })}
          />
        </div>
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs" role="status">
          {count} / {total} {t("matchingTurns")}
        </span>
        <Button variant="outline" size="sm" onClick={() => change(emptyFilters)}>
          {t("clearFilters")}
        </Button>
      </div>
      {query.through && query.from > query.through && <p role="alert">{t("dateError")}</p>}
      {pinned > 0 && <p className="text-xs">{t("pinned")}</p>}
    </details>
  );
}

export function laterTurns(items: Operation[], source: Operation) {
  if (!source.case_id || source.restored || source.status !== "completed") return [];
  const index = items.findIndex((row) => row.id === source.id);
  if (index < 0) return [];
  return items
    .slice(index + 1)
    .filter(
      (row) =>
        row.case_id === source.case_id &&
        row.thread_id === source.thread_id &&
        row.id !== source.id &&
        row.status === "completed" &&
        !row.restored &&
        !!row.result,
    );
}

export function Supersession({
  op,
  items,
  busy,
  save,
}: {
  op: Operation;
  items: Operation[];
  busy: boolean;
  save: (later: Operation, text: string) => void;
}) {
  const t = useTranslations("flashInvestigation");
  const [target, setTarget] = useState("");
  const [expanded, setExpanded] = useState(false);
  // A long thread should not render a copy of every later option per turn.
  const candidates = expanded ? laterTurns(items, op) : [];
  const later = candidates.find((row) => row.id === target);
  if (!items.length) return null;
  const annotation = later ? t("supersededNote", { id: later.id }) : "";
  const text = [op.review?.text, annotation].filter(Boolean).join("\n");
  const duplicate = !!later && !!op.review?.text.includes(annotation);
  return (
    <details className="rounded-lg border p-3" onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">{t("supersede")}</summary>
      <p className="my-2 text-muted-foreground text-xs">{t("supersedeHint")}</p>
      <label className="grid min-w-0 gap-1 text-xs">
        {t("later")}
        <select
          className="h-9 min-w-0 rounded-lg border bg-background px-2 text-sm"
          disabled={busy}
          aria-label={t("later")}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        >
          <option value="">{t("chooseTurn")}</option>
          {candidates.map((row) => (
            <option key={row.id} value={row.id}>
              {t(row.role)} · {date(row.created_at)} · {row.id.slice(0, 8)}
            </option>
          ))}
        </select>
      </label>
      {later && (
        <div className="mt-3 space-y-2">
          <p className="whitespace-pre-wrap">{later.result?.summary}</p>
          <p className="text-xs font-medium">
            {t("ownerReview")} · {t(op.review?.decision ?? "comment")}
          </p>
          <p className="rounded-lg bg-muted p-3 whitespace-pre-wrap">{text}</p>
          {text.length > 2000 && <p role="alert">{t("reviewLimit")}</p>}
          <Button
            variant="outline"
            disabled={busy || duplicate || text.length > 2000}
            onClick={() => {
              save(later, text);
              setTarget("");
            }}
          >
            {t("saveAnnotation")}
          </Button>
        </div>
      )}
    </details>
  );
}
