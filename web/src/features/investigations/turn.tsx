import { useState } from "react";

import { BookOpen, Download, GitBranch, Pause, ShieldCheck, Square } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { date, Notice } from "@/features/cases/common";

import {
  active,
  type Citation,
  type Control,
  type Decision,
  type Events,
  money,
  type Operation,
  type Role,
  recoverable,
} from "./api";
import { Supersession } from "./history";

type Actions = {
  op: Operation;
  busy: boolean;
  locked: boolean;
  inspect: (p: Citation) => void;
  control: (action: Control, data?: unknown) => void;
  exportReport: () => void;
  next: (role: Role, branch?: boolean, claim?: string) => void;
  reuse: () => void;
  retry: () => void;
  turns: Operation[];
  supersede: (later: Operation, text: string) => void;
  events: (complete: (items: Events) => void) => void;
};

export function Usage({ op }: { op: Operation }) {
  const t = useTranslations("flashInvestigation");
  const amount = (n?: number | null) => n?.toLocaleString() ?? t("unknown");
  return (
    <div className="space-y-1 text-muted-foreground text-xs leading-relaxed tabular-nums">
      <p>
        {t("input")} {amount(op.usage?.input_tokens)} · {t("cached")} {amount(op.usage?.cached_tokens)} · {t("output")}{" "}
        {amount(op.usage?.output_tokens)}
      </p>
      <p>
        {t("cost")} {op.cost_microusd === null ? t("unknown") : money(op.cost_microusd)} · {t("reserve")}{" "}
        {money(op.reserved_microusd)}
      </p>
    </div>
  );
}

export function Turn({
  op,
  busy,
  locked,
  inspect,
  control,
  next,
  reuse,
  retry,
  exportReport,
  events,
  turns,
  supersede,
}: Actions) {
  const t = useTranslations("flashInvestigation");
  const [decision, setDecision] = useState<Decision>("comment");
  const [note, setNote] = useState("");
  const [log, setLog] = useState<Events>();
  const result = op.result;
  const evidence = (aliases: string[], kind: "supports" | "disputes") =>
    aliases.length > 0 && (
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-muted-foreground">{t(kind)}</span>
        {aliases.map((alias) => {
          const p = op.passages.find((item) => item.alias === alias);
          return (
            p && (
              <Button key={alias} variant="outline" size="sm" disabled={busy} onClick={() => inspect(p)}>
                <BookOpen />
                {alias} · [{p.start}, {p.end})
              </Button>
            )
          );
        })}
      </div>
    );
  const followup = op.case_id ? "investigator" : "chat";
  return (
    <article className="min-w-0 space-y-3 border-t py-4">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <h4 className="font-semibold text-sm">{t(op.role)}</h4>
        {op.branch && (
          <span className="inline-flex items-center gap-1">
            <GitBranch aria-hidden className="size-3.5" />
            {t(op.promoted ? "promoted" : "branch")}
          </span>
        )}
        <span className="rounded bg-muted px-2 py-1 font-medium" role="status">
          {t(op.settling ? "settling" : op.status === "expired" ? "expiredRun" : op.status)}
        </span>
        <span className="text-muted-foreground">{date(op.created_at)}</span>
      </div>
      <p className="whitespace-pre-wrap rounded-lg bg-muted/50 p-3">{op.question}</p>
      {active(op) && !op.settling && !op.restored && (
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={busy} onClick={() => control("pause")}>
            <Pause />
            {t("pause")}
          </Button>
          <Button variant="destructive" disabled={busy} onClick={() => control("cancel")}>
            <Square />
            {t("cancel")}
          </Button>
        </div>
      )}
      {op.reason && <Notice>{op.reason.replaceAll("_", " ")}</Notice>}
      {op.status === "uncertain" && !op.restored && (
        <div className="space-y-2">
          <Notice>{t("unresolved")}</Notice>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => {
              if (window.confirm(t("reconcilePrompt") + " " + money(op.reserved_microusd)))
                control("reconcile", { confirm: true });
            }}
          >
            {t("reconcile")}
          </Button>
        </div>
      )}
      {result && (
        <>
          <section className="space-y-2">
            <h5 className="font-medium">{t(result.outcome)}</h5>
            <p className="whitespace-pre-wrap leading-relaxed">{result.summary}</p>
            <p className="text-muted-foreground text-xs">{t(op.case_id ? "judgment" : "standalone")}</p>
          </section>
          {result.claims.map((claim, i) => (
            <section key={i + "-" + claim.text} className="space-y-2 border-l-2 border-primary/40 pl-3">
              <h5 className="font-medium text-xs">
                {t("claim")} {i + 1}
              </h5>
              <p className="whitespace-pre-wrap">{claim.text}</p>
              {evidence(claim.supporting, "supports")}
              {evidence(claim.contradicting, "disputes")}
              {claim.uncertainty && (
                <p className="text-muted-foreground">
                  <strong>{t("uncertainty")}</strong> {claim.uncertainty}
                </p>
              )}
              {!locked && (
                <Button variant="ghost" size="sm" disabled={busy} onClick={() => next(followup, true, claim.text)}>
                  <GitBranch />
                  {t("askClaim")}
                </Button>
              )}
            </section>
          ))}
          {!!result.gaps.length && (
            <div className="space-y-1">
              <h5 className="font-medium">{t("gaps")}</h5>
              <ul className="list-disc pl-5">
                {result.gaps.map((line, i) => (
                  <li key={i + "-" + line}>{line}</li>
                ))}
              </ul>
            </div>
          )}
          {op.review && (
            <section className="space-y-1 rounded-lg border p-3">
              <h5 className="font-medium">
                {t("ownerReview")} · {t(op.review.decision)}
              </h5>
              <p className="whitespace-pre-wrap">{op.review.text}</p>
            </section>
          )}
          {op.case_id && !locked && !op.review && (
            <details>
              <summary className="cursor-pointer font-medium">{t("ownerReview")}</summary>
              <form
                className="mt-2 space-y-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (note.trim()) control("review", { decision, text: note.trim() });
                }}
              >
                <div className="flex flex-wrap gap-3">
                  {(["agree", "disagree", "comment"] as const).map((value) => (
                    <label key={value} className="flex items-center gap-1">
                      <input
                        type="radio"
                        name="decision"
                        checked={decision === value}
                        onChange={() => setDecision(value)}
                      />
                      {t(value)}
                    </label>
                  ))}
                </div>
                <Textarea
                  aria-label={t("ownerReview")}
                  required
                  value={note}
                  maxLength={1000}
                  onChange={(e) => setNote(e.target.value)}
                />
                <Button type="submit" variant="outline" disabled={busy || !note.trim()}>
                  {t("saveReview")}
                </Button>
              </form>
            </details>
          )}
          {op.case_id && !locked && <Supersession op={op} items={turns} busy={busy} save={supersede} />}
          {!locked && op.role !== "diagnostic" && (
            <div className="flex flex-wrap gap-2">
              {op.role === "investigator" && (
                <Button disabled={busy} onClick={() => next("verifier")}>
                  <ShieldCheck />
                  {t("verify")}
                </Button>
              )}
              {op.role === "verifier" && (
                <Button disabled={busy} onClick={() => next("reporter")}>
                  {t("report")}
                </Button>
              )}
              <Button variant="outline" disabled={busy} onClick={() => next(followup)}>
                {t("follow")}
              </Button>
              <Button variant="outline" disabled={busy} onClick={() => next(followup, true)}>
                <GitBranch />
                {t("branch")}
              </Button>
              {op.branch && !op.promoted && (
                <details className="basis-full">
                  <summary className="cursor-pointer font-medium">{t("promote")}</summary>
                  <p className="mt-2">
                    {t("promotionPrompt")} {op.parent_id}
                  </p>
                  <pre className="my-3 max-h-60 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 text-xs">
                    {JSON.stringify(result, null, 2)}
                  </pre>
                  <Button variant="outline" disabled={busy} onClick={() => control("promote")}>
                    {t("confirmPromotion")}
                  </Button>
                </details>
              )}
            </div>
          )}
          <Button variant="outline" disabled={busy} onClick={exportReport}>
            <Download />
            {t("localReport")}
          </Button>
        </>
      )}
      {!locked && recoverable(op) && (
        <div className="space-y-2">
          <p className="text-muted-foreground text-xs">{t("resumeHint")}</p>
          <Button variant="outline" disabled={busy} onClick={retry}>
            {t("restoreDraft")}
          </Button>
        </div>
      )}
      <Usage op={op} />
      <details>
        <summary className="cursor-pointer text-muted-foreground text-xs">{t("details")}</summary>
        <div className="mt-2 space-y-2 font-mono text-xs">
          <p>{op.id}</p>
          {!op.restored && (
            <>
              <Button variant="outline" size="sm" disabled={busy} onClick={() => events(setLog)}>
                {t("events")}
              </Button>
              {log && (
                <ol>
                  {log.map((row) => (
                    <li key={row.sequence}>
                      {row.sequence} · {row.type} · {date(row.created_at)}
                    </li>
                  ))}
                </ol>
              )}
            </>
          )}
          {op.parent_id && (
            <p>
              {t("parent")} {op.parent_id}
            </p>
          )}
          {op.passages.map((p) => (
            <button
              type="button"
              key={p.alias}
              disabled={busy}
              className="block text-left underline"
              onClick={() => inspect(p)}
            >
              {p.alias} · {p.association_id} · r{p.revision} · [{p.start}, {p.end})
            </button>
          ))}
          {!!op.passages.length && !locked && (
            <Button size="sm" variant="outline" disabled={busy} onClick={reuse}>
              {t("reuse")}
            </Button>
          )}
        </div>
      </details>
    </article>
  );
}
