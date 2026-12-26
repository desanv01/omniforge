import { useId, useLayoutEffect, useRef, useState } from "react";

import { Download, FileArchive, FileText, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  CaseError,
  type CaseRecord,
  type Client,
  digest,
  type RecoveryPreview,
  saveFile,
} from "@/features/cases/client";
import { size } from "@/features/cases/common";
import { auth } from "@/lib/auth";

import {
  type Details,
  type Format,
  matchesCase,
  prepareReport,
  type ReportFile,
  recoveryDetails,
  report,
  workbenchDetails,
} from "./reports-data";
import type { Stage } from "./stage-client";

type Props = { stage: Stage; api: Client; item: CaseRecord; accessRevision: string };
type Preview =
  | { kind: "report"; file: ReportFile }
  | { kind: "package"; checked: RecoveryPreview; details: Details; scope: string };

function changed(): never {
  throw new CaseError("The case or export changed. Refresh Review and preview again.", 409);
}

function PackageContents({ value }: { value: Details }) {
  const v5 = value.format === "omniforge-case-v5";
  const rows = [
    ["Original files", value.artifacts],
    ["File associations", value.associations],
    ["Case notes", value.notes],
    ["Defense records", value.defense_entries],
    ["Evidence exposures", value.defense_exposures],
    ["Defense operations", value.defense_operations],
    ["Review records", value.review_entries],
    ["Review links", value.review_links],
    ["Activity receipts", value.review_activity],
    ["Review section", size(value.review_bytes)],
    ...(v5
      ? [
          ["Workbench records", value.workbench_entries],
          ["Workbench generation", value.workbench_generation],
          ["Workbench section", size(value.workbench_bytes)],
        ]
      : []),
  ] as const;
  return (
    <>
      <div className="space-y-1">
        <h4 className="font-semibold text-base">{value.title}</h4>
        <p>
          Revision {value.revision} · Package {v5 ? "v5" : "v4"} · {size(value.package_bytes)} (
          {value.package_bytes.toLocaleString()} bytes)
        </p>
      </div>
      <dl className="grid @2xl:grid-cols-2 gap-x-6 gap-y-1">
        {rows.map(([label, count]) => (
          <div key={label} className="flex flex-wrap justify-between gap-2 border-b py-1">
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="font-medium tabular-nums">{count}</dd>
          </div>
        ))}
      </dl>
      <div className="max-w-prose space-y-2">
        <p>
          Saved records can include original evidence, filenames, owner notes, browser observations, source versions,
          review decisions, relationships and Defense history.{" "}
          {value.contains_investigation_history
            ? "Saved investigation history is included."
            : "There is no saved investigation history in this package."}
        </p>
        {v5 && (
          <p>Includes committed Workbench records and their references. Only Workbench can restore this format.</p>
        )}
        <p className="font-medium">
          {v5 ? "Review drafts excluded" : "Private drafts excluded"} · {value.excluded_drafts}.{" "}
          {v5 && <>Workbench drafts excluded · {value.workbench_excluded_drafts}. </>}
          Unsaved edits, credentials, active grants and pending approvals stay out of the package. Restoring activity
          receipts cannot restart work.
        </p>
      </div>
      <div className="space-y-1 font-mono text-muted-foreground text-xs">
        <p>Review SHA-256 · {value.review_sha256}</p>
        {v5 && <p>Workbench SHA-256 · {value.workbench_sha256}</p>}
        <p>Package SHA-256 · {value.sha256}</p>
      </div>
    </>
  );
}

export function Reports(props: Props) {
  const { item, stage, accessRevision } = props;
  const scope = [item.id, item.revision, stage.data.version, accessRevision, stage.canWrite].join("/");
  return <Panel key={scope} {...props} />;
}

function Panel({ stage, api, item }: Props) {
  const [format, setFormat] = useState<Format>("markdown");
  const [preview, setPreview] = useState<Preview>();
  const [approved, setApproved] = useState<Preview>();
  const [notice, setNotice] = useState("");
  const reportButton = useRef<HTMLButtonElement>(null);
  const packageButton = useRef<HTMLButtonElement>(null);
  const active = useRef<AbortController | null>(null);
  const help = useId();
  const options = useId();
  const busy = !!stage.busy;
  const action = "h-auto min-h-8 max-w-full whitespace-normal";

  useLayoutEffect(() => {
    const retire = () => {
      active.current?.abort();
      active.current = null;
      setPreview(undefined);
      setApproved(undefined);
      setNotice("");
    };
    const hide = () => {
      if (document.hidden) retire();
    };
    retire();
    api.signal.addEventListener("abort", retire);
    document.addEventListener("visibilitychange", hide);
    window.addEventListener("pagehide", retire);
    return () => {
      api.signal.removeEventListener("abort", retire);
      document.removeEventListener("visibilitychange", hide);
      window.removeEventListener("pagehide", retire);
      active.current?.abort();
      active.current = null;
    };
  }, [api]);

  function clear() {
    setPreview(undefined);
    setApproved(undefined);
    setNotice("");
    const button = preview?.kind === "package" ? packageButton : reportButton;
    button.current?.focus();
  }

  function run(kind: Preview["kind"], previous?: Preview) {
    const trigger = kind === "package" ? packageButton : reportButton;
    const button = trigger.current;
    if (busy || active.current || document.hidden || !button?.isConnected || button.closest("[hidden]")) return;
    if (previous && (previous !== preview || previous.kind !== kind)) return;
    if (previous?.kind === "package" && approved !== previous) return;
    const label = previous ? "Verifying access and file contents…" : "Preparing the preview…";
    stage.inspect(label, async (request, owner) => {
      const stop = new AbortController();
      active.current = stop;
      const signal = AbortSignal.any([owner, api.signal, stop.signal]);
      const current = () =>
        !signal.aborted &&
        active.current === stop &&
        !document.hidden &&
        trigger.current === button &&
        button.isConnected &&
        !button.closest("[hidden]");
      const read = async () => {
        const summary = await request("report", {}, report);
        if (summary.revision !== item.revision) changed();
        return summary;
      };
      setPreview(undefined);
      setApproved(undefined);
      setNotice("");
      try {
        if (kind === "report") {
          const value = await read();
          if (!current()) return;
          const file = await prepareReport(value, format, digest);
          if (!current()) return;
          if (previous?.kind === "report") {
            if (file.sha256 !== previous.file.sha256 || file.content !== previous.file.content) changed();
            saveFile(new Blob([file.content], { type: `${file.mime};charset=utf-8` }), file.filename);
            setNotice("Redacted report verified. Download requested.");
          } else {
            setPreview({ kind, file });
            setNotice("Redacted report ready to check.");
          }
        } else if (previous?.kind === "package") {
          if (JSON.stringify(await read()) !== previous.scope) changed();
          if (!current()) return;
          // The client verifies the header, file size and digest against the
          // approved preview. Recheck the grant after the potentially large read.
          const { blob } = await api.downloadRecovery(previous.checked, signal);
          if (!current()) return;
          if (auth.isWorkbench()) {
            // Workbench records may change without moving the parent case
            // revision or the redacted report. Recheck the whole approval.
            const fresh = await api.reviewRecovery(item.id, item.revision, signal, "review");
            if (!current()) return;
            if (
              fresh.format !== previous.checked.format ||
              fresh.sha256 !== previous.checked.sha256 ||
              fresh.confirmation !== previous.checked.confirmation
            )
              changed();
          }
          if (JSON.stringify(await read()) !== previous.scope) changed();
          if (!current()) return;
          saveFile(
            blob,
            previous.checked.format === "omniforge-case-v5"
              ? "omniforge-recovery-v5.json"
              : "omniforge-recovery-v4.json",
          );
          setNotice("Package digest verified. Download requested. Keep the file private.");
        } else {
          const checked = await api.reviewRecovery(item.id, item.revision, signal, "review");
          if (!current()) return;
          const schema =
            auth.isWorkbench() && checked.format === "omniforge-case-v5" ? workbenchDetails : recoveryDetails;
          const parsed = schema.safeParse(checked);
          if (!parsed.success || !matchesCase(parsed.data, item)) changed();
          const scope = JSON.stringify(await read());
          if (!current()) return;
          setPreview({ kind, checked: Object.freeze({ ...checked }), details: parsed.data, scope });
          setNotice("Private package ready to check. Review the contents and exclusions.");
        }
      } catch (error) {
        if (!signal.aborted) throw error;
      } finally {
        if (active.current === stop) active.current = null;
      }
    });
  }

  return (
    <div className="min-w-0 space-y-6 text-sm [overflow-wrap:anywhere]">
      <p role="status" className="text-muted-foreground empty:hidden">
        {notice}
      </p>
      <section aria-label="Redacted report" className="space-y-3">
        <div className="max-w-prose space-y-1">
          <h3 className="font-semibold text-base">Redacted report</h3>
          <p>
            Export the case revision and visible, unarchived record counts. This summary omits names, identifiers, owner
            text, evidence contents and relationships. It cannot restore a case.
          </p>
        </div>
        <fieldset disabled={busy} className="flex min-w-0 flex-wrap gap-x-5 gap-y-2">
          <legend className="mb-1 font-medium">Report format</legend>
          {(["markdown", "json"] as const).map((value) => (
            <label key={value} className="inline-flex items-center gap-2">
              <input
                type="radio"
                name={options}
                value={value}
                checked={format === value}
                onChange={() => {
                  setFormat(value);
                  setPreview(undefined);
                  setApproved(undefined);
                  setNotice("");
                }}
              />
              {value === "markdown" ? "Markdown" : "JSON"}
            </label>
          ))}
        </fieldset>
        <Button ref={reportButton} type="button" className={action} disabled={busy} onClick={() => run("report")}>
          <FileText aria-hidden /> Preview redacted report
        </Button>
        {preview?.kind === "report" && (
          <section aria-label="Report preview" className="min-w-0 space-y-3 rounded-lg border bg-card p-3">
            <h4 className="font-medium">
              Revision {item.revision} · {preview.file.bytes} bytes
            </h4>
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 text-xs">
              {preview.file.content}
            </pre>
            <p className="font-mono text-muted-foreground text-xs">SHA-256 · {preview.file.sha256}</p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" className={action} disabled={busy} onClick={() => run("report", preview)}>
                <Download aria-hidden /> Download {format === "markdown" ? "Markdown" : "JSON"}
              </Button>
              <Button type="button" variant="ghost" disabled={busy} onClick={clear}>
                <X aria-hidden /> Clear preview
              </Button>
            </div>
          </section>
        )}
      </section>
      <section aria-label="Private recovery" className="min-w-0 space-y-3 border-t pt-5">
        <div className="max-w-prose space-y-1">
          <h3 className="font-semibold text-base">Private recovery package</h3>
          <p>
            <strong>This file is unencrypted.</strong> Anyone with the file can read the original evidence and private
            case history. Save it only to a trusted location.
          </p>
          {auth.isWorkbench() && (
            <p>
              Workbench uses v5 for committed Workbench records and v4 when it preserves all saved history. The
              Workbench section can use up to 8 MiB within the 128 MiB package limit.
            </p>
          )}
        </div>
        <Button
          ref={packageButton}
          type="button"
          variant="outline"
          className={action}
          disabled={busy}
          onClick={() => run("package")}
        >
          <FileArchive aria-hidden /> Preview recovery package
        </Button>
        {preview?.kind === "package" && (
          <section aria-label="Recovery package contents" className="min-w-0 space-y-4 rounded-lg border bg-card p-3">
            <PackageContents value={preview.details} />
            <div className="space-y-2 border-t pt-3">
              <label className="inline-flex items-start gap-2 font-medium">
                <input
                  type="checkbox"
                  className="mt-1"
                  aria-describedby={help}
                  disabled={busy}
                  checked={approved === preview}
                  onChange={(event) => setApproved(event.target.checked ? preview : undefined)}
                />
                I will keep this unencrypted package private
              </label>
              <p id={help} className="max-w-prose text-muted-foreground text-xs">
                Keep the package SHA-256 separately so you can verify this file during restore.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                className={action}
                disabled={busy || approved !== preview}
                onClick={() => run("package", preview)}
              >
                <Download aria-hidden /> Download recovery package
              </Button>
              <Button type="button" variant="ghost" disabled={busy} onClick={clear}>
                <X aria-hidden /> Clear preview
              </Button>
            </div>
          </section>
        )}
        <p className="max-w-prose text-muted-foreground">
          To restore, sign in to a separate, empty {auth.isWorkbench() ? "Workbench" : "Review"} profile. Open Cases,
          choose Restore package and preview the file. Compare the size and package SHA-256 with your trusted copy
          before confirming.
        </p>
      </section>
    </div>
  );
}
