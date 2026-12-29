import { useId, useLayoutEffect, useRef, useState } from "react";

import { Download, FileArchive, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { CaseError, type RecoveryPreview, saveFile } from "@/features/cases/client";
import { size } from "@/features/cases/common";
import { auth } from "@/lib/auth";

import type { ResearchProps } from "./research";

function totals(bytes: number) {
  return bytes < 1024 ? size(bytes) : `${size(bytes)} (${bytes.toLocaleString()} bytes)`;
}

function Contents({ checked: p }: { checked: RecoveryPreview }) {
  const rows = [
    ["Original files", p.artifacts],
    ["Evidence links", p.associations],
    ["Original file bytes", p.total_bytes.toLocaleString()],
    ["Case notes", p.notes],
    ["Defense records", p.defense_entries],
    ["Evidence exposure records", p.defense_exposures],
    ["Operation summaries", p.defense_operations],
    ["Case section", totals(p.base_bytes)],
    ["Defense section", totals(p.appendix_bytes)],
  ] as const;
  return (
    <>
      <div role="status" className="space-y-1">
        <h4 className="font-semibold text-base">{p.title}</h4>
        <p>
          Revision {p.revision} · Package v3 · {totals(p.package_bytes)}
        </p>
      </div>
      <dl className="grid min-w-0 @2xl:grid-cols-2 gap-x-6 gap-y-2">
        {rows.map(([name, value]) => (
          <div key={name} className="flex flex-wrap justify-between gap-x-3 border-b pb-2">
            <dt className="text-muted-foreground">{name}</dt>
            <dd className="font-medium tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="max-w-prose space-y-2">
        <p>
          <strong>Case data.</strong> Includes the case details, original files and filenames, timestamps, citations and
          notes. Original content and owner text are unredacted and may contain sensitive data.
        </p>
        <p>
          {p.contains_investigation_history
            ? "This case includes v2 investigation history with saved questions, responses and reviews."
            : "This case uses the v1 case format. No v2 investigation history is included."}
        </p>
        <p>
          <strong>Defense history.</strong> Includes saved comparisons, rules, labels, revisions, owner decisions,
          investigations, source observations and advisory records where present. Exposure records track prior evidence
          use. Operation summaries are historical and cannot restart work.
        </p>
        <p>
          <strong>Left out.</strong> Vault credentials, cookies, sessions, live permissions, connection settings, active
          approvals, machine identity and runnable queues. Generated reports are separate.
        </p>
      </div>
      <div className="space-y-1 font-mono text-muted-foreground text-xs">
        <p>Case ID · {p.case_id}</p>
        <p>Defense SHA-256 · {p.appendix_sha256}</p>
        <p>Package SHA-256 · {p.sha256}</p>
      </div>
    </>
  );
}

export function Recovery(props: ResearchProps) {
  const { item, overview, canEdit } = props;
  if (overview.case_id !== item.id) return null;
  if (auth.isReview()) {
    return (
      <section aria-label="Private case recovery" className="max-w-prose space-y-2 text-sm">
        <h3 className="font-semibold text-base">Private recovery package</h3>
        <p>
          Open Review and choose Review report and package to preview the unencrypted case package. It includes this
          case, Defense history and saved Review records. Private drafts stay on this profile.
        </p>
      </section>
    );
  }
  return <Export key={[item.id, item.revision, canEdit, overview.can_write].join("/")} {...props} />;
}

function Export({ item, work }: ResearchProps) {
  const [review, setReview] = useState<RecoveryPreview>();
  const [confirmed, setConfirmed] = useState<RecoveryPreview>();
  const active = useRef<AbortController | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const help = useId();
  useLayoutEffect(() => {
    const retire = () => {
      active.current?.abort();
      active.current = null;
      setReview(undefined);
      setConfirmed(undefined);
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

  function run(checked?: RecoveryPreview) {
    const button = trigger.current;
    if (active.current || document.hidden || !button?.isConnected || button.closest("[hidden]")) return;
    if (checked && (checked !== review || confirmed !== checked)) return;
    work.run(checked ? "Verifying the recovery package…" : "Reviewing saved case data…", async (api) => {
      const stop = new AbortController();
      active.current = stop;
      const signal = AbortSignal.any([api.signal, stop.signal]);
      // Focus revalidation can hide the workspace without aborting this session.
      const canRelease = () =>
        active.current === stop &&
        !api.signal.aborted &&
        !stop.signal.aborted &&
        !signal.aborted &&
        !document.hidden &&
        trigger.current === button &&
        button.isConnected &&
        !button.closest("[hidden]");
      setConfirmed(undefined);
      setReview(undefined);
      try {
        if (checked) {
          const { blob, filename } = await api.downloadRecovery(checked, signal);
          if (!canRelease()) return;
          saveFile(blob, filename);
          work.setMessage("Package digest verified. Download requested. Keep the file private.");
        } else {
          const preview = await api.reviewRecovery(item.id, item.revision, signal);
          if (!canRelease()) return;
          if (
            preview.title !== item.title ||
            preview.defense_exposures > 128 ||
            preview.associations > 128 ||
            preview.notes > 128 ||
            preview.total_bytes > preview.base_bytes ||
            preview.artifacts > preview.associations ||
            preview.revision !== preview.associations + preview.notes + 1
          )
            throw new CaseError("The package summary does not match the case. Refresh and preview again.");
          setReview(Object.freeze({ ...preview }));
        }
      } catch (error) {
        if (signal.aborted || active.current !== stop) return;
        if (error instanceof CaseError && error.status === 409)
          throw new CaseError("The package changed or could not be verified. Refresh and preview again.");
        throw error;
      } finally {
        if (active.current === stop) active.current = null;
      }
    });
  }

  return (
    <section aria-label="Private case recovery" className="min-w-0 space-y-4 text-sm [overflow-wrap:anywhere]">
      <div className="max-w-prose space-y-1">
        <h3 className="font-semibold text-base">Private recovery package</h3>
        <p>
          Save this case with its original evidence and defense history. The package is unencrypted. For a redacted
          summary, use Case report. To restore a package, use Restore in Cases on a compatible profile.
        </p>
      </div>
      <Button ref={trigger} type="button" className="h-auto min-h-8 max-w-full whitespace-normal" onClick={() => run()}>
        <FileArchive aria-hidden />
        Preview recovery package
      </Button>
      {review && (
        <section aria-label="Recovery package contents" className="min-w-0 space-y-4 rounded-lg border bg-card p-3">
          <Contents checked={review} />
          <div className="space-y-2 border-t pt-3">
            <label className="inline-flex items-start gap-2 font-medium">
              <input
                type="checkbox"
                className="mt-1"
                aria-describedby={help}
                checked={confirmed === review}
                onChange={(event) => setConfirmed(event.target.checked ? review : undefined)}
              />
              I will keep this unencrypted package private
            </label>
            <p id={help} className="max-w-prose text-muted-foreground text-xs">
              Anyone with the file can read it. The browser checks that the file matches this preview before download. A
              matching digest cannot identify the file’s creator.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              className="h-auto min-h-8 max-w-full whitespace-normal"
              disabled={confirmed !== review}
              onClick={() => run(review)}
            >
              <Download aria-hidden />
              Download recovery package
            </Button>
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setConfirmed(undefined);
                setReview(undefined);
                work.clear();
                trigger.current?.focus();
              }}
            >
              <X aria-hidden />
              Clear preview
            </Button>
          </div>
        </section>
      )}
    </section>
  );
}
