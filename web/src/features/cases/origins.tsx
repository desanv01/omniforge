import { useRef, useState } from "react";

import { ChevronDown, FileText, Upload } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { auth } from "@/lib/auth";

import { type Artifact, searchMax } from "./client";
import { date, size } from "./common";
import { exactTime, filterOrigins, originLabel } from "./evidence";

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
  uploadAttempted: boolean;
  disabled: boolean;
  selected: Artifact[];
  activeId?: string;
  search: (origin?: Artifact) => void;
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
  uploadAttempted,
  disabled,
  selected,
  activeId,
  search,
  toggle,
  choose,
  upload,
  read,
}: EvidenceProps) {
  const [filter, setFilter] = useState("");
  const visible = filterOrigins(origins, filter);
  const picker = useRef<HTMLInputElement>(null);
  const dropArea = useRef<HTMLDivElement>(null);
  const queue = (selection: FileList | null) => {
    if (canWrite && !disabled && selection?.length) choose([...files, ...Array.from(selection)]);
  };
  const over = files.some((file) => file.size > limit);
  const checkResult = files.length > 1 ? "Check first upload result" : "Check upload result";
  const uploadStatus = uploadAttempted ? checkResult : "Not uploaded";
  let accepted = ".txt,.log,.jsonl,.ndjson,.json,text/plain,application/json";
  let types = "UTF-8 text or JSONL";
  if (auth.isWorkbench()) {
    accepted = ".txt,.md,.markdown,.csv,.pdf,.pcap,.log,.jsonl,.ndjson,.json,.html,.htm,.py";
    types = "Text, Markdown, CSV, PDF, PCAP, JSON, HTML or Python. Use Research for documents";
  } else if (review) {
    accepted = ".txt,.log,.jsonl,.ndjson,.json,.html,.htm,.py,text/plain,application/json";
    types = "UTF-8 text, JSONL, JSON source bundles, HTML or Python";
  }
  return (
    <section
      aria-label="Evidence"
      className="min-w-0 space-y-3"
      onDragOver={(event) => {
        if (event.dataTransfer.types.includes("Files")) {
          event.preventDefault();
          const allowed = canWrite && !disabled && dropArea.current?.contains(event.target as Node);
          event.dataTransfer.dropEffect = allowed ? "copy" : "none";
        }
      }}
      onDrop={(event) => {
        if (!event.dataTransfer.types.includes("Files")) return;
        event.preventDefault();
        if (dropArea.current?.contains(event.target as Node)) queue(event.dataTransfer.files);
      }}
    >
      <div className="flex items-baseline justify-between">
        <h3 className="font-semibold text-base">Evidence</h3>
        <p className="text-muted-foreground text-xs">
          {origins.length} {origins.length === 1 ? "origin" : "origins"}
        </p>
      </div>
      {canWrite && (
        <div ref={dropArea} className="space-y-3 rounded-lg border border-dashed bg-muted/30 p-3">
          <Button type="button" variant="outline" disabled={disabled} onClick={() => picker.current?.click()}>
            {files.length ? "Add files" : "Choose evidence files"}
          </Button>
          <input
            ref={picker}
            aria-label="Choose evidence files"
            hidden
            id="evidence-files"
            type="file"
            multiple
            disabled={disabled}
            accept={accepted}
            onChange={(event) => {
              queue(event.target.files);
              event.target.value = "";
            }}
          />
          <p role="status" className="text-sm">
            {files.length
              ? `${files.length} selected · ${size(files.reduce((sum, file) => sum + file.size, 0))} · ${uploadStatus}`
              : "No files selected"}
          </p>
          <p className="text-muted-foreground text-xs leading-relaxed">
            Choose files or drop them here, then select Upload evidence. {types} · {size(limit)} per file. Each upload
            has its own origin. Capture time is unknown.
          </p>
          {!!files.length && (
            <>
              <ul className="max-h-44 space-y-1 overflow-auto text-xs">
                {files.map((file, index) => (
                  <li className="flex gap-2" key={[file.name, file.size, file.lastModified, index].join("-")}>
                    <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{file.name}</span>
                    <span className={file.size > limit ? "text-destructive" : ""}>{size(file.size)}</span>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={disabled}
                      aria-label={`Remove ${file.name} from selection`}
                      onClick={() => choose(files.filter((_, i) => i !== index))}
                    >
                      Remove
                    </Button>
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
          <Input
            type="search"
            aria-label="Filter evidence files"
            placeholder="Name, origin or version"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
            maxLength={256}
          />
          <p role="status" className="text-muted-foreground text-xs">
            {visible.length} shown · {selected.length} selected across all files
          </p>
          <Button variant="outline" size="sm" disabled={disabled || !selected.length} onClick={() => search()}>
            Search selected files
          </Button>
          <div className="max-h-[55vh] divide-y overflow-y-auto rounded-lg border">
            {!visible.length && <p className="p-3">No matching files. Change the filter to see other origins.</p>}
            {visible.map((a) => (
              <Origin
                key={a.id}
                item={a}
                label={originLabel(a.id, origins)}
                active={a.id === activeId}
                search={search}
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
  label,
  active,
  search,
  busy,
  checked,
  toggle,
  read,
}: {
  item: Artifact;
  label: string;
  active: boolean;
  search: EvidenceProps["search"];
  busy: boolean;
  checked: boolean;
  toggle: () => void;
  read: EvidenceProps["read"];
}) {
  const [start, setStart] = useState("0");
  const [end, setEnd] = useState(String(Math.min(a.bytes, 1024)));
  const committed = a.publication_status === "committed";
  return (
    <div
      aria-current={active ? "true" : undefined}
      className="relative p-3 aria-current:border-primary aria-current:border-s-2 aria-current:bg-accent"
    >
      <input
        type="checkbox"
        aria-label={`Search ${a.original_name} origin ${label} version ${a.revision}`}
        disabled={busy || !searchable(a)}
        checked={checked}
        onChange={toggle}
        className="absolute start-2 top-3 size-5 accent-primary"
      />
      <details className="group">
        <summary className="ms-6 flex cursor-pointer list-none items-start gap-2 rounded">
          <div className="min-w-0 flex-1">
            <span className="font-medium">{a.original_name}</span>
            <span className="mt-1 block text-muted-foreground text-xs">
              {size(a.bytes)} · <span className="font-mono">{label}</span> · v{a.revision} · {a.publication_status}
            </span>
          </div>
          <ChevronDown className="mt-1 size-4 shrink-0 text-muted-foreground group-open:rotate-180" aria-hidden />
        </summary>
        {searchable(a) && (
          <Button
            variant="outline"
            size="sm"
            className="mt-2"
            disabled={busy}
            aria-label={`Search only ${a.original_name} origin ${label}`}
            onClick={() => search(a)}
          >
            Search only this file
          </Button>
        )}
        <dl className="mt-3 grid gap-2 text-xs">
          {[
            ["Association", a.id],
            ["Source", a.source_id],
            ["Artifact", a.artifact_id],
            ["SHA-256", a.sha256],
            ["Revision", a.revision],
            ["Imported", date(a.imported_at)],
            ["Exact import time", exactTime(a.imported_at)],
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
              <FileText className="size-3 shrink-0" aria-hidden />
              {a.bytes} {a.bytes === 1 ? "byte" : "bytes"} · end excluded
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
            ? "Use Research for PDF or PCAP. Literal text search covers 1 byte to 128 KiB."
            : "Unavailable for citation. Refresh to check publication."}
        </p>
      )}
    </div>
  );
}
