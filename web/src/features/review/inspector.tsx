import { ArrowLeft, CodeXml, FileText } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import type { Artifact } from "@/features/cases/client";
import { date, ScrollTarget, size } from "@/features/cases/common";

import { type EvidenceLink, eligible, type Preview } from "./api";
import { selectBytes } from "./passages";

type PickerProps = {
  kind: "Page" | "Source";
  origins: Artifact[];
  preview?: Preview;
  disabled: boolean;
  choose: (origin?: Artifact) => void;
  change: (next: Preview) => void;
};

export function Picker({ kind, origins, preview, disabled, choose, change }: PickerProps) {
  const available = origins.filter((origin) => eligible(origin, kind));
  const Icon = kind === "Page" ? FileText : CodeXml;
  const selection = preview?.selection;
  return (
    <section aria-label={kind} className="min-w-0 space-y-2">
      <label htmlFor={`review-${kind}`} className="flex items-center gap-2 font-medium">
        <Icon className="size-4 text-muted-foreground" aria-hidden />
        {kind} file
      </label>
      <select
        id={`review-${kind}`}
        className="h-9 w-full min-w-0 truncate rounded-lg border border-input bg-background px-2 focus-visible:outline-ring"
        disabled={disabled || !available.length}
        value={preview?.origin.id ?? ""}
        onChange={(event) => choose(available.find((origin) => origin.id === event.target.value))}
      >
        <option value="">{available.length ? "Choose a file" : "No eligible file"}</option>
        {available.map((origin) => (
          <option key={origin.id} value={origin.id}>
            {origin.original_name} · {size(origin.bytes)} · {origin.id.slice(0, 8)}
          </option>
        ))}
      </select>
      {preview && (
        <>
          <Textarea
            aria-label={`${kind} text`}
            spellCheck={false}
            readOnly
            disabled={disabled}
            className="h-36 resize-y bg-muted/40 font-mono text-sm leading-6"
            value={preview.raw}
            onSelect={({ currentTarget }) => {
              const { selectionStart, selectionEnd } = currentTarget;
              change({ ...preview, selection: selectBytes(preview.raw, selectionStart, selectionEnd) });
            }}
          />
          <div className="space-y-1 border-primary/50 border-l-2 pl-3 text-xs">
            {selection ? (
              <>
                <p className="text-muted-foreground">
                  Selected bytes [{selection.start_byte}, {selection.end_byte})
                </p>
                <p className="max-h-24 overflow-auto whitespace-pre-wrap font-mono">{selection.text}</p>
              </>
            ) : (
              <p>Select a passage of 1–4,096 UTF-8 bytes.</p>
            )}
          </div>
        </>
      )}
    </section>
  );
}

function Citation({ label, value }: { label: string; value: EvidenceLink["page"] }) {
  return (
    <section className="min-w-0 space-y-2 border-t pt-3">
      <h5 className="font-medium">
        {label} · {value.original_name}
      </h5>
      <p className="font-mono text-muted-foreground text-xs">
        Revision {value.association_revision} · bytes [{value.start_byte}, {value.end_byte})
      </p>
      <blockquote className="max-h-60 overflow-auto whitespace-pre-wrap rounded-lg bg-muted/60 p-3 font-mono">
        {value.text}
      </blockquote>
      <details className="text-muted-foreground text-xs">
        <summary className="cursor-pointer">Evidence identifiers</summary>
        <dl className="mt-2 grid gap-1">
          <dt>Origin</dt>
          <dd className="font-mono">{value.association_id}</dd>
          <dt>Original SHA-256</dt>
          <dd className="font-mono">{value.sha256}</dd>
          <dt>Passage SHA-256</dt>
          <dd className="font-mono">{value.passage_sha256}</dd>
        </dl>
      </details>
    </section>
  );
}

export function Inspector({ link, close }: { link: EvidenceLink; close: () => void }) {
  return (
    <ScrollTarget>
      <section aria-label="Linked evidence" className="space-y-4">
        <Button variant="outline" onClick={close}>
          <ArrowLeft /> Close link
        </Button>
        <div>
          <h4 className="font-semibold text-base">Verified passages</h4>
          <p className="text-muted-foreground text-xs">
            {date(link.created_at)} · Case revision {link.case_revision}
          </p>
        </div>
        <p>{link.reason}</p>
        <div className="grid min-w-0 gap-5 lg:grid-cols-2">
          <Citation label="Page" value={link.page} />
          <Citation label="Source" value={link.member} />
        </div>
      </section>
    </ScrollTarget>
  );
}
