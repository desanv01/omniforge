import { useId, useLayoutEffect, useRef, useState } from "react";

import { Download, FileText, ShieldCheck, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { CaseError, digest } from "@/features/cases/client";
import { size } from "@/features/cases/common";

import { filename, type Report, type Request, reportResponse, verifyReport } from "./case-report-checks";
import type { ResearchProps } from "./research";

function download(report: Report) {
  const type = report.format === "markdown" ? "text/markdown" : "application/json";
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([report.content], { type: `${type};charset=utf-8` }));
  try {
    link.href = url;
    link.download = filename(report);
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

export function CaseReport(props: ResearchProps) {
  const { item, overview, canEdit } = props;
  if (item.id !== overview.case_id) return null;
  return <Review key={[item.id, item.revision, canEdit, overview.can_write].join("/")} {...props} />;
}

function Review({ item, work }: ResearchProps) {
  const [format, setFormat] = useState<Report["format"]>("markdown");
  const [privateText, setPrivate] = useState(false);
  const [preview, setPreview] = useState<Report>();
  const help = useId();
  const options = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const active = useRef<AbortController | null>(null);
  useLayoutEffect(() => {
    const retire = () => {
      active.current?.abort();
      active.current = null;
      setPreview(undefined);
      setPrivate(false);
    };
    const hide = () => {
      if (document.hidden) retire();
    };
    window.addEventListener("pagehide", retire);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("pagehide", retire);
      document.removeEventListener("visibilitychange", hide);
      active.current?.abort();
      active.current = null;
    };
  }, []);

  function reset() {
    active.current?.abort();
    active.current = null;
    setPreview(undefined);
    work.clear();
  }

  function prepare(previous?: Report) {
    if (active.current || document.hidden) return;
    const request: Request = {
      format,
      expected_case_revision: item.revision,
      include_owner_text: privateText,
    };
    work.run(previous ? "Rechecking access and report bytes…" : "Checking the case report…", async (api) => {
      const stop = new AbortController();
      active.current = stop;
      const signal = AbortSignal.any([stop.signal, api.signal]);
      try {
        const response = await api.defense(item.id, stop.signal).inspect("case-report", request, reportResponse);
        signal.throwIfAborted();
        const report = await verifyReport(item.id, request, response, digest);
        signal.throwIfAborted();
        if (active.current !== stop || document.hidden || !trigger.current || trigger.current.closest("[hidden]")) {
          setPreview(undefined);
          return;
        }
        if (!report) throw new CaseError("Report verification failed. Refresh the case and preview again.");
        if (!previous) {
          setPreview(report);
          return;
        }
        if (report.sha256 !== previous.sha256 || report.content !== previous.content)
          throw new CaseError("The report changed. Preview the new version before downloading.");
        download(report);
        work.setMessage("Download requested. Keep the file in a private location.");
      } catch (error) {
        if (signal.aborted || active.current !== stop) return;
        setPreview(undefined);
        if (error instanceof CaseError && error.status === 409)
          throw new CaseError("The case changed or a saved record could not be verified. Refresh and preview again.");
        throw error;
      } finally {
        if (active.current === stop) active.current = null;
      }
    });
  }

  return (
    <section className="min-w-0 space-y-4 text-sm [overflow-wrap:anywhere]" aria-label="Case report">
      <div className="space-y-1">
        <h3 className="font-semibold text-base">Review saved case history</h3>
        <p className="max-w-prose text-muted-foreground">
          Summarize comparisons, evidence library revisions, investigations and advisory reviews. For recovery, keep the
          full case package. The report omits original files and connection settings.
        </p>
      </div>
      <div className="space-y-4 rounded-lg border bg-card p-4">
        <fieldset className="flex min-w-0 flex-wrap gap-4">
          <legend className="mb-2 font-medium">Report format</legend>
          {(["markdown", "json"] as const).map((option) => (
            <label key={option} className="inline-flex items-center gap-2">
              <input
                type="radio"
                name={options}
                checked={format === option}
                onChange={() => {
                  reset();
                  setFormat(option);
                }}
              />
              {option === "markdown" ? "Markdown" : "JSON"}
            </label>
          ))}
        </fieldset>
        <div className="max-w-prose space-y-1">
          <label className="inline-flex items-center gap-2 font-medium">
            <input
              type="checkbox"
              aria-describedby={help}
              checked={privateText}
              onChange={(event) => {
                reset();
                setPrivate(event.target.checked);
              }}
            />
            Include owner text
          </label>
          <p id={help} className="text-muted-foreground">
            {privateText
              ? "Private report. Your questions, reasons and follow-up notes may reveal sensitive details. Review them before saving."
              : "Redacted by default. Owner text is omitted. Case IDs, times and evidence fingerprints remain visible."}
          </p>
        </div>
        <Button ref={trigger} type="button" onClick={() => prepare()}>
          <FileText aria-hidden />
          Preview report
        </Button>
      </div>
      {preview && (
        <section className="min-w-0 space-y-3" aria-label="Verified report preview">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div role="status">
              <h4 className="font-medium">{preview.include_owner_text ? "Private owner text" : "Redacted report"}</h4>
              <span className="inline-flex items-center gap-1 text-muted-foreground text-xs">
                <ShieldCheck className="size-4" aria-hidden />
                File digest verified · revision {preview.case_revision} · {size(new Blob([preview.content]).size)}
              </span>
            </div>
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                reset();
                setPrivate(false);
                trigger.current?.focus();
              }}
            >
              <X aria-hidden />
              Clear preview
            </Button>
          </div>
          <textarea
            readOnly
            autoComplete="off"
            spellCheck={false}
            rows={14}
            aria-label="Report text"
            className="w-full min-w-0 resize-y overflow-auto whitespace-pre-wrap rounded-lg border bg-muted/30 p-3 font-mono text-xs leading-relaxed"
            value={preview.content}
          />
          <p className="font-mono text-muted-foreground text-xs">File SHA-256 · {preview.sha256}</p>
          <div className="flex flex-wrap items-center gap-3">
            <Button type="button" onClick={() => prepare(preview)}>
              <Download aria-hidden />
              Download {preview.format === "markdown" ? "Markdown" : "JSON"}
            </Button>
            <p className="text-muted-foreground text-xs">Saving rechecks access and requires an unchanged preview.</p>
          </div>
        </section>
      )}
    </section>
  );
}
