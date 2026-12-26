import { useState } from "react";

import { ChevronDown, FileText, Upload } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { auth } from "@/lib/auth";

import { type Artifact, searchMax } from "./client";
import { date, size } from "./common";

export function searchable(a: Artifact) {
  return (
    !(auth.isWorkbench() && /\.(pdf|pcap)$/i.test(a.original_name)) &&
    a.publication_status === "committed" &&
    a.bytes > 0 &&
    a.bytes <= searchMax
  );
}

type EvidenceProps = {
  canWrite: boolean;
  review: boolean;
  origins: Artifact[];
  limit: number;
  files: File[];
  disabled: boolean;
  selected: Artifact[];
  toggle: (value: Artifact) => void;
  choose: (value: File[]) => void;
  upload: () => void;
  read: (origin: Artifact, start: number, end: number) => void;
};

export function Origins({
  canWrite,
  review,
  origins,
  limit,
  files,
  disabled,
  selected,
  toggle,
  choose,
  upload,
  read,
}: EvidenceProps) {
  const over = files.some((file) => file.size > limit);
  return (
    <section aria-label="Evidence" className="min-w-0 space-y-4">
      <div className="flex items-baseline justify-between">
        <h3 className="font-semibold text-base">Evidence</h3>
        <p className="text-muted-foreground text-xs">{origins.length} origins</p>
      </div>
      {canWrite && (
        <div className="space-y-3 rounded-lg border border-dashed bg-muted/30 p-3">
          <label htmlFor="evidence-files" className="grid gap-2 font-medium">
            Choose evidence files
            <Input
              id="evidence-files"
              type="file"
              multiple
              disabled={disabled}
              accept={
                auth.isWorkbench()
                  ? ".txt,.md,.markdown,.csv,.pdf,.pcap,.log,.jsonl,.ndjson,.json,.html,.htm,.py"
                  : review
                    ? ".txt,.log,.jsonl,.ndjson,.json,.html,.htm,.py,text/plain,application/json"
                    : ".txt,.log,.jsonl,.ndjson,.json,text/plain,application/json"
              }
              className="h-10 bg-background font-normal"
              onChange={(event) => {
                choose(Array.from(event.target.files ?? []));
                event.target.value = "";
              }}
            />
          </label>
          <p className="text-muted-foreground text-xs leading-relaxed">
            {auth.isWorkbench()
              ? "UTF-8 text, Markdown, CSV, PDF, PCAP metadata, JSON, HTML or Python. Use Research for document search"
              : review
                ? "UTF-8 text, JSONL, JSON source bundles, HTML or Python"
                : "UTF-8 text or JSONL"}{" "}
            · {size(limit)} per file. Capture time remains unknown. Each upload creates a distinct origin.
          </p>
          {!!files.length && (
            <>
              <ul className="max-h-44 space-y-1 overflow-auto text-xs">
                {files.map((file, index) => (
                  <li className="flex gap-2" key={[file.name, file.size, file.lastModified, index].join("-")}>
                    <span className="min-w-0 flex-1">{file.name}</span>
                    <span className={file.size > limit ? "text-destructive" : ""}>{size(file.size)}</span>
                  </li>
                ))}
              </ul>
              {over && <p role="alert">Select files within the upload limit.</p>}
              <div className="flex flex-wrap gap-2">
                <Button type="button" disabled={disabled || over} onClick={upload}>
                  <Upload />
                  Upload evidence
                </Button>
                <Button type="button" variant="ghost" disabled={disabled} onClick={() => choose([])}>
                  Clear
                </Button>
              </div>
            </>
          )}
        </div>
      )}
      {origins.length > 0 && (
        <div className="space-y-2">
          <p className="text-muted-foreground text-xs">
            Select files to search. Expand a file for its identity and byte range.
          </p>
          <div className="max-h-[55vh] divide-y overflow-y-auto rounded-lg border">
            {origins.map((a) => (
              <Origin
                key={a.id}
                item={a}
                busy={disabled}
                checked={selected.some((s) => s.id === a.id)}
                toggle={() => toggle(a)}
                read={read}
              />
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

function Origin({
  item: a,
  busy,
  checked,
  toggle,
  read,
}: {
  item: Artifact;
  busy: boolean;
  checked: boolean;
  toggle: () => void;
  read: EvidenceProps["read"];
}) {
  const [start, setStart] = useState("0");
  const [end, setEnd] = useState(String(Math.min(a.bytes, 1024)));
  const committed = a.publication_status === "committed";
  return (
    <div className="relative p-3">
      <input
        type="checkbox"
        aria-label={`Search ${a.original_name} origin ${a.id.slice(0, 8)}`}
        disabled={busy || !searchable(a)}
        checked={checked}
        onChange={toggle}
        className="absolute top-4 left-3 size-4"
      />
      <details className="group">
        <summary className="ml-6 flex cursor-pointer list-none items-start gap-2 rounded">
          <div className="min-w-0 flex-1">
            <span className="font-medium">{a.original_name}</span>
            <span className="mt-1 block text-muted-foreground text-xs">
              {size(a.bytes)} · <span className="font-mono">{a.id.slice(0, 8)}</span> · {a.publication_status}
            </span>
          </div>
          <ChevronDown className="mt-1 size-4 shrink-0 text-muted-foreground group-open:rotate-180" aria-hidden />
        </summary>
        <dl className="mt-3 grid gap-2 text-xs">
          {[
            ["Association", a.id],
            ["Source", a.source_id],
            ["SHA-256", a.sha256],
            ["Revision", a.revision],
            ["Imported", date(a.imported_at)],
            ["Captured", a.captured_at_original ?? "Unknown"],
          ].map(([name, value]) => (
            <div key={name}>
              <dt className="text-muted-foreground">{name}</dt>
              <dd className="font-mono">{value}</dd>
            </div>
          ))}
        </dl>
        {committed && a.bytes > 0 && (
          <form
            className="mt-3 space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              read(a, Number(start), Number(end));
            }}
          >
            <p className="flex items-center gap-1 text-xs">
              <FileText className="size-3" aria-hidden />
              {a.bytes} bytes · end excluded
            </p>
            <div className="grid grid-cols-2 gap-2">
              <label htmlFor={`start-${a.id}`} className="grid gap-1 text-xs">
                Start byte
                <Input
                  id={`start-${a.id}`}
                  type="number"
                  min="0"
                  max={a.bytes - 1}
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                  required
                  disabled={busy}
                />
              </label>
              <label htmlFor={`end-${a.id}`} className="grid gap-1 text-xs">
                End byte
                <Input
                  id={`end-${a.id}`}
                  type="number"
                  min={Number(start) + 1}
                  max={a.bytes}
                  value={end}
                  onChange={(e) => setEnd(e.target.value)}
                  required
                  disabled={busy}
                />
              </label>
            </div>
            <Button type="submit" variant="outline" disabled={busy}>
              Open byte range
            </Button>
          </form>
        )}
      </details>
      {!searchable(a) && (
        <p className="mt-2 text-muted-foreground text-xs">
          {committed
            ? "Literal search requires 1 byte to 128 KiB."
            : "Unavailable for citation. Refresh to check publication."}
        </p>
      )}
    </div>
  );
}
