import { useLayoutEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { CaseError } from "@/features/cases/client";

import type { ResearchProps } from "./research";
import { diagnostic, type FreshPreview, type LocalReceipt, prepareCheck, reasons } from "./revisions-checks";

function Receipt({ receipt: r }: { receipt: LocalReceipt }) {
  const v = r.verification;
  return (
    <section
      aria-label="Local check receipt"
      className="min-w-0 space-y-2 rounded-lg border p-3 [overflow-wrap:anywhere]"
    >
      {!v && r.reason ? (
        <div role="status">
          <strong>{r.state === "unknown" ? "Outcome unknown" : "Check unavailable"}</strong>
          <p>{reasons[r.reason]} The original preview is still available.</p>
          {!r.settled && <p>Confirm the operation stopped before starting another check.</p>}
        </div>
      ) : null}
      {v && "engine" in v && (
        <>
          <strong role="status">DuckDB {v.version} confirmed the preview counts.</strong>
          <p>
            {v.accepted} accepted · {v.filtered} matches · {v.no_match} nonmatches · {v.unknown} unknown
            {v.grouped ? " · " + v.group_count + " groups" : ""}
          </p>
          <p>
            This checks counts over the supplied records. It does not establish source coverage or verify the labels.
          </p>
          <p className="font-mono text-xs">Reference SHA-256 · {v.reference_sha256}</p>
          {v.grouped && <p className="font-mono text-xs">Groups SHA-256 · {v.groups_sha256}</p>}
        </>
      )}
      {v && "pipeline" in v && (
        <>
          <strong role="status">Translated for review only</strong>
          <p>
            pySigma {v.versions.pysigma} · Sysmon {v.versions["pysigma-pipeline-sysmon"]} · Splunk{" "}
            {v.versions["pysigma-backend-splunk"]} · default mapping
          </p>
          <pre className="min-w-0 whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs">{v.review_query}</pre>
          <ul className="list-disc space-y-1 pl-5">
            {v.diagnostics.map((d) => (
              <li key={d}>{diagnostic[d]}</li>
            ))}
          </ul>
          <p>
            The local result remains {v.local_status.replaceAll("_", " ")}. Native equivalence, alerts and deployment
            are unconfirmed. Source coverage remains unknown.
          </p>
          <p className="font-mono text-xs">Query SHA-256 · {v.query_sha256}</p>
        </>
      )}
      <details className="text-xs">
        <summary>Operation and fingerprints</summary>
        <p>Operation · {r.operation_id}</p>
        <p>{r.settled ? "Local check settled" : "Settlement unknown"}</p>
        <p className="font-mono">Preview SHA-256 · {r.result_sha256}</p>
        {v && <p className="font-mono">Profile SHA-256 · {v.profile_sha256}</p>}
        {v && "pipeline" in v && (
          <>
            <p className="font-mono">Mapping SHA-256 · {v.mapping_sha256}</p>
            <p className="font-mono">Rule SHA-256 · {v.rule_sha256}</p>
            <p className="font-mono">Evidence SHA-256 · {v.evidence_sha256}</p>
          </>
        )}
      </details>
    </section>
  );
}

type State = LocalReceipt | "canceled" | "failed" | "stale";
export function OptionalCheck({ fresh, reader }: { fresh: FreshPreview; reader: ResearchProps }) {
  const { item, canEdit } = reader;
  if (!canEdit || fresh.caseId !== item.id || fresh.preview.expected_case_revision !== item.revision) return null;
  return <Check fresh={fresh} reader={reader} />;
}
function Check({ fresh, reader }: { fresh: FreshPreview; reader: ResearchProps }) {
  const { work, item } = reader;
  const [last, store] = useState<{ source: FreshPreview; value: State }>();
  const outcome = last?.source === fresh ? last.value : undefined;
  const show = (value?: State) => store(value === undefined ? undefined : { source: fresh, value });
  const [checking, pending] = useState(false);
  const active = useRef<AbortController | null>(null);
  const focus = useRef<HTMLElement>(null);
  useLayoutEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );
  const aggregate = fresh.engine === "aggregate";
  function check() {
    if (active.current) return;
    work.run("Running optional local check…", async (api) => {
      const stop = new AbortController();
      active.current = stop;
      pending(true);
      show(undefined);
      const signal = AbortSignal.any([api.signal, stop.signal]);
      try {
        const { path, body, schema } = await prepareCheck(fresh);
        signal.throwIfAborted();
        const result = await api.defense(item.id, stop.signal).post(path, body, schema);
        signal.throwIfAborted();
        if (active.current === stop) show(result);
      } catch (error) {
        if (api.signal.aborted || active.current !== stop) return;
        if (error instanceof CaseError && [401, 403, 404].includes(error.status)) throw error;
        show(
          stop.signal.aborted ? "canceled" : error instanceof CaseError && error.status === 409 ? "stale" : "failed",
        );
      } finally {
        if (active.current === stop && !api.signal.aborted) {
          active.current = null;
          pending(false);
        }
      }
    });
  }
  return (
    <section
      ref={focus}
      tabIndex={-1}
      aria-label="Optional local verification"
      className="space-y-2 rounded-lg border p-3 text-sm"
    >
      <h5 className="font-medium">{aggregate ? "Verify counts with DuckDB" : "Review a Sigma translation"}</h5>
      <p>
        {aggregate
          ? "Compare the preview totals and any group counts using the local DuckDB checker."
          : "Use the optional local pySigma tools to translate this numeric selection for review. No query will run."}{" "}
        This records a check in this case. No external service is contacted.
      </p>
      <Button
        type="button"
        variant="outline"
        onClick={check}
        disabled={
          checking ||
          outcome === "stale" ||
          (typeof outcome === "object" && (!outcome.settled || outcome.state === "verified"))
        }
      >
        {aggregate ? "Check aggregate counts" : "Check Sigma translation"}
      </Button>
      {typeof outcome === "object" && <Receipt receipt={outcome} />}
      {typeof outcome === "string" && (
        <p role="status">
          {outcome === "canceled"
            ? "Stopped waiting. The local check may still be running."
            : outcome === "stale"
              ? "This preview is no longer eligible. Refresh the case and run a new preview."
              : "The optional check could not be confirmed. The original preview remains available."}
        </p>
      )}
      <Dialog
        open={checking}
        onOpenChange={(open) => {
          if (!open) active.current?.abort();
        }}
      >
        <DialogContent
          showCloseButton={false}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            focus.current?.focus();
          }}
        >
          <DialogTitle>{aggregate ? "Checking aggregate counts" : "Checking Sigma translation"}</DialogTitle>
          <DialogDescription>
            Cancel to stop waiting and request that the local check stop. Cancellation does not confirm that the worker
            exited.
          </DialogDescription>
          <Button type="button" variant="outline" onClick={() => active.current?.abort()}>
            Cancel check
          </Button>
        </DialogContent>
      </Dialog>
    </section>
  );
}
