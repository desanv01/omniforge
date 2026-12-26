import { type ReactNode, useLayoutEffect, useRef, useState } from "react";

import { BookOpen, Check, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { type Artifact, CaseError, type CaseRecord, type Passage } from "@/features/cases/client";
import { date, ScrollTarget, size, type useWork } from "@/features/cases/common";

import type { Overview } from "./api";
import { selectClass } from "./editor";
import { type Citation, matches, type Origin, pin } from "./research-contracts";

export type ResearchProps = {
  item: CaseRecord;
  origins: Artifact[];
  work: ReturnType<typeof useWork>;
  canEdit: boolean;
  overview: Overview;
};
export type Reader = Pick<ResearchProps, "item" | "origins" | "work">;
export function label(value: string) {
  return value.replaceAll("_", " ");
}
export function Time({ value }: { value: string }) {
  return (
    <time dateTime={value}>
      {Number.isFinite(Date.parse(value)) ? date(value) + " · " : ""}
      {value}
    </time>
  );
}
export function Field({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid min-w-0 gap-1.5">
      <span className="font-medium text-sm">{name}</span>
      {children}
    </div>
  );
}
export function Choice<T extends string>({
  name,
  values,
  value,
  change,
  disabled = false,
}: {
  name: string;
  values: readonly T[];
  value: T;
  change: (next: T) => void;
  disabled?: boolean;
}) {
  return (
    <label className="grid min-w-0 gap-1.5">
      {name}
      <select className={selectClass} disabled={disabled} value={value} onChange={(e) => change(e.target.value as T)}>
        {values.map((v) => (
          <option key={v} value={v}>
            {label(v)}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Attachment({
  origins,
  selected,
  onChange,
  name,
  max = 25 << 20,
  empty = "Select a committed file",
}: {
  origins: Artifact[];
  selected?: Origin | null;
  onChange: (o: Artifact | undefined) => void;
  name: string;
  max?: number;
  empty?: string;
}) {
  const available = origins.filter((o) => o.publication_status === "committed" && o.bytes > 0 && o.bytes <= max);
  return (
    <label className="grid min-w-0 gap-1.5">
      {name}
      <select
        className={selectClass}
        value={available.find((o) => selected && matches(pin(o), selected))?.id ?? ""}
        onChange={(e) => onChange(available.find((o) => o.id === e.target.value))}
      >
        <option value="">{empty}</option>
        {available.map((o) => (
          <option key={o.id} value={o.id}>
            {o.original_name} · {size(o.bytes)} · {o.id.slice(0, 8)}
          </option>
        ))}
      </select>
    </label>
  );
}

function read(reader: Reader, c: Citation, show: (p: Passage) => void, expected?: string, required?: string) {
  reader.work.run("Checking original bytes…", async (api) => {
    const passage = await api.passage(
      reader.item.id,
      { id: c.association_id, revision: c.association_revision, sha256: c.sha256 },
      c.start,
      c.end,
      expected ? { digest: expected } : undefined,
    );
    api.signal.throwIfAborted();
    if (required && !passage.text.includes(JSON.stringify(required)))
      throw new CaseError("Include the exact advisory ID and its enclosing JSON quotes in your range.");
    show(passage);
  });
}
function PassageView({ passage, close }: { passage: Passage; close: () => void }) {
  return (
    <ScrollTarget>
      <section className="space-y-2 rounded-lg border bg-card p-3" aria-label="Verified source passage">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong>Verified original · {passage.origin.original_name}</strong>
          <Button type="button" variant="ghost" onClick={close}>
            <X />
            Close passage
          </Button>
        </div>
        <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">
          {passage.text}
        </pre>
        <p className="font-mono text-muted-foreground text-xs">
          [{passage.start}, {passage.end}) · SHA-256 {passage.digest}
        </p>
      </section>
    </ScrollTarget>
  );
}
export function CitationLink({ reader, citation, digest }: { reader: Reader; citation: Citation; digest?: string }) {
  const [passage, setPassage] = useState<Passage>();
  const button = useRef<HTMLButtonElement>(null);
  const source = reader.origins.find((o) => matches(pin(o), citation));
  return (
    <div className="min-w-0 space-y-2">
      <p>
        {source?.original_name ?? "Original"} · revision {citation.association_revision} · bytes [{citation.start},{" "}
        {citation.end})
      </p>
      <Button
        type="button"
        ref={button}
        variant="outline"
        onClick={() => {
          setPassage(undefined);
          read(reader, citation, setPassage, digest);
        }}
      >
        <BookOpen />
        Open original
      </Button>
      {passage &&
        matches(pin(passage.origin), citation) &&
        passage.start === citation.start &&
        passage.end === citation.end &&
        (!digest || passage.digest === digest) && (
          <PassageView
            passage={passage}
            close={() => {
              setPassage(undefined);
              button.current?.focus();
            }}
          />
        )}
    </div>
  );
}

// Deliberately requires a separate affirmative action after the verified read.
// Changing either bound, the selected file or the caller's context drops the preview.
export function CitationPicker({
  reader,
  locked,
  required,
  accept,
  button = "Use passage",
}: {
  reader: Reader;
  locked?: Origin;
  required?: string;
  accept: (citation: Citation, digest: string, whole: boolean) => void;
  button?: string;
}) {
  const [origin, setOrigin] = useState<Origin | undefined>(locked);
  const file = reader.origins.find((o) => origin && matches(pin(o), origin) && o.publication_status === "committed");
  const [start, setStart] = useState("0");
  const [end, setEnd] = useState(file && file.bytes <= 65536 ? String(file.bytes) : "");
  const [passage, setPassage] = useState<Passage>();
  const trigger = useRef<HTMLButtonElement>(null);
  const live = useRef(0);
  useLayoutEffect(
    () => () => {
      live.current++;
    },
    [],
  );
  function reset() {
    live.current++;
    setPassage(undefined);
  }
  const ok =
    file &&
    file.bytes <= 2097152 &&
    /^\d+$/.test(start) &&
    /^\d+$/.test(end) &&
    +end > +start &&
    +end - +start <= 65536 &&
    +end <= file.bytes;
  return (
    <div className="min-w-0 space-y-3 rounded-lg border bg-muted/20 p-3">
      {locked ? (
        <p className="font-medium">{file?.original_name ?? "Original attachment unavailable"}</p>
      ) : (
        <Attachment
          name="Citation file"
          origins={reader.origins}
          max={2097152}
          selected={origin}
          onChange={(f) => {
            reset();
            setOrigin(f ? pin(f) : undefined);
            setStart("0");
            setEnd(f && f.bytes <= 65536 ? String(f.bytes) : "");
          }}
        />
      )}
      <p className="text-muted-foreground text-xs">
        {file ? file.bytes + " bytes · " : ""}Choose a UTF-8 range of up to 65,536 bytes in a file up to 2 MiB. The end
        byte is excluded.
      </p>
      {file && file.bytes > 2097152 ? (
        <p>This attachment is too large for a scenario. Attach a smaller original and cite it separately.</p>
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 flex-1 basis-24">
              <Field name="Start byte">
                <Input
                  aria-label="Start byte"
                  inputMode="numeric"
                  value={start}
                  onChange={(e) => {
                    reset();
                    setStart(e.target.value);
                  }}
                />
              </Field>
            </div>
            <div className="min-w-0 flex-1 basis-24">
              <Field name="End byte">
                <Input
                  aria-label="End byte"
                  inputMode="numeric"
                  value={end}
                  onChange={(e) => {
                    reset();
                    setEnd(e.target.value);
                  }}
                />
              </Field>
            </div>
            <Button
              type="button"
              ref={trigger}
              variant="outline"
              disabled={!ok}
              onClick={() => {
                if (!ok || !origin) return;
                reset();
                const ticket = live.current;
                read(
                  reader,
                  { ...origin, start: +start, end: +end },
                  (p) => {
                    if (ticket === live.current) setPassage(p);
                  },
                  undefined,
                  required,
                );
              }}
            >
              <BookOpen />
              Verify range
            </Button>
          </div>
          {passage &&
            ok &&
            origin &&
            matches(origin, pin(passage.origin)) &&
            passage.start === +start &&
            passage.end === +end && (
              <>
                <PassageView
                  passage={passage}
                  close={() => {
                    reset();
                    trigger.current?.focus();
                  }}
                />
                <Button
                  type="button"
                  onClick={() => {
                    accept(
                      { ...origin, start: passage.start, end: passage.end },
                      passage.digest,
                      passage.start === 0 && passage.end === passage.origin.bytes,
                    );
                    reset();
                  }}
                >
                  <Check />
                  {button}
                </Button>
              </>
            )}
        </>
      )}
    </div>
  );
}
