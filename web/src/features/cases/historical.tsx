import { useEffect, useState } from "react";

import Link from "next/link";

import { ArrowUpRight, ChevronRight, Download, LockKeyhole } from "lucide-react";

import { Button } from "@/components/ui/button";
import { auth } from "@/lib/auth";
import type { DefensiveCase } from "@/lib/defensive-api";

import type { HistoryPage } from "./client";
import { Back, date, Feedback, Notice, path, useWork, type WorkspaceProps } from "./common";

export function HistoricalList(props: WorkspaceProps) {
  const work = useWork(props);
  const { run } = work;
  const [page, setPage] = useState(0);
  const [data, setData] = useState<HistoryPage>();
  const load = () =>
    run("Opening historical records…", async (api) => {
      setData(await api.history());
      setPage(0);
    });
  useEffect(() => {
    run("Opening historical records…", async (api) => setData(await api.history()));
  }, [run]);
  const items = data?.cases ?? [];
  const start = page * 20;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-semibold text-lg">
            <LockKeyhole aria-hidden className="size-4" />
            Historical cases
          </h2>
          <p className="text-muted-foreground">
            Read-only records from Defensive. Original files stay with each investigation.
          </p>
        </div>
        {!auth.isDefense() && (
          <Button variant="outline" asChild>
            <Link href="/defensive/">
              Open Defensive
              <ArrowUpRight />
            </Link>
          </Button>
        )}
      </div>
      <Feedback work={work} />
      {work.error && (
        <Button variant="outline" onClick={load} disabled={!!work.busy}>
          Retry
        </Button>
      )}
      {data && (
        <>
          {(data.history_truncated || data.total > items.length) && (
            <Notice>
              Partial history. The service returned {items.length} of {data.total} records.
            </Notice>
          )}
          <div className="divide-y overflow-hidden rounded-xl border bg-card">
            {items.length === 0 && <p className="p-6 text-muted-foreground">No historical cases were returned.</p>}
            {items.slice(start, start + 20).map((row) => (
              <Link
                key={row.id}
                className="flex items-center gap-3 px-4 py-4 hover:bg-muted/60 focus-visible:outline-offset-[-3px]"
                href={path(true, row.id)}
              >
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-base">{row.title || `Historical case ${row.id}`}</div>
                  <p className="line-clamp-2 text-muted-foreground">{row.summary || row.question}</p>
                  <p className="mt-2 text-muted-foreground text-xs">
                    #{row.id} · {row.source_kind} · {row.finding_id ? `Finding #${row.finding_id}` : "Independent"} ·{" "}
                    {date(row.created_at)}
                  </p>
                </div>
                <span className="hidden text-muted-foreground text-xs sm:inline">
                  {row.complete ? "Complete" : "Partial"}
                </span>
                <ChevronRight className="size-4 shrink-0" aria-hidden />
              </Link>
            ))}
          </div>
          {items.length > 0 && (
            <div className="flex flex-wrap items-center justify-end gap-2">
              <p className="mr-auto text-muted-foreground">
                {start + 1}–{Math.min(items.length, start + 20)} of {items.length} returned
              </p>
              <Button variant="outline" disabled={!page} onClick={() => setPage(page - 1)}>
                Previous
              </Button>
              <Button variant="outline" disabled={start + 20 >= items.length} onClick={() => setPage(page + 1)}>
                Next
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function HistoricalDetail(props: WorkspaceProps & { id: string }) {
  const { id } = props;
  const work = useWork(props);
  const { run } = work;
  const [row, setRow] = useState<DefensiveCase>();
  useEffect(() => {
    run("Opening historical case…", async (api) => setRow(await api.historical(id)));
  }, [run, id]);
  return (
    <div className="space-y-5">
      <Back historical />
      <Feedback work={work} />
      {row && (
        <>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1 basis-60">
              <p className="mb-1 font-medium text-muted-foreground text-xs">HISTORICAL · READ ONLY · #{row.id}</p>
              <h2 className="font-semibold text-2xl">{row.title}</h2>
              <p className="mt-1 whitespace-pre-wrap">{row.question}</p>
            </div>
            {!auth.isDefense() && (
              <Button variant="outline" asChild>
                <Link href={`/defensive/?case=${id}`}>
                  Open original
                  <ArrowUpRight />
                </Link>
              </Button>
            )}
            <Button
              disabled={!!work.busy}
              onClick={() => run("Preparing original export…", (api) => api.download(id, "historical"))}
            >
              <Download />
              Export original
            </Button>
          </div>
          <dl className="grid gap-4 rounded-xl border bg-card p-4 sm:grid-cols-2 lg:grid-cols-3">
            {[
              ["Source", row.source_kind + (row.source_id && row.source_id !== "0" ? ` #${row.source_id}` : "")],
              ["Created", date(row.created_at)],
              ["Collection", row.collection.complete ? "Complete" : "Partial"],
              ["Scope", [row.scope.target, row.scope.path_prefix].filter(Boolean).join(" · ") || "Unspecified"],
              ["Time window", `${row.scope.start} – ${row.scope.end}`],
              ["Finding", row.finding_id ? `#${row.finding_id}` : "Independent case"],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-muted-foreground text-xs">{label}</dt>
                <dd className="mt-1 font-medium">{value}</dd>
              </div>
            ))}
          </dl>
          <section className="space-y-3">
            <h3 className="font-semibold text-lg">Stored analysis</h3>
            <p className="whitespace-pre-wrap">{row.analysis.summary || "No stored summary."}</p>
            {row.analysis.hypotheses?.map((h) => (
              <div key={h.hypothesis_id} className="border-l-2 pl-3">
                <p className="font-medium">{h.status.replaceAll("_", " ")}</p>
                <p>{h.summary}</p>
              </div>
            ))}
            {row.analysis.limitations?.length ? (
              <p className="text-muted-foreground">{row.analysis.limitations.join(" · ")}</p>
            ) : null}
            {row.finding_snapshot && (
              <details className="rounded-lg border p-3">
                <summary className="cursor-pointer font-medium">Finding snapshot</summary>
                <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap text-xs">
                  {JSON.stringify(row.finding_snapshot, null, 2)}
                </pre>
              </details>
            )}
            <p className="text-muted-foreground">
              This preview omits original file contents. Export the original for the full record, which may contain
              sensitive information.
            </p>
          </section>
        </>
      )}
    </div>
  );
}
