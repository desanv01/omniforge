import { useState } from "react";

import { ArrowLeft } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, digest, verify } from "@/features/cases/client";
import { ScrollTarget, size } from "@/features/cases/common";
import { counted } from "@/features/cases/count";

import type { Stage } from "../stage-client";
import { type Citation, type Member, type Passage, passage, pinOf, type Scan } from "./contracts";

type Request = Parameters<Parameters<Stage["inspect"]>[1]>[0];
type Locator = { text: string; occurrence: number } | { line: number } | { start_byte?: number; end_byte?: number };
export async function readSource(
  request: Request,
  signal: AbortSignal,
  snapshot_id: string,
  member: Member,
  locator: Locator,
) {
  const locate = "text" in locator || "line" in locator;
  const result = await request(
    locate ? "source_locate" : "source_read",
    { snapshot_id, member_id: member.id, ...locator },
    passage,
  );
  signal.throwIfAborted();
  const bytes = new TextEncoder().encode(result.text);
  verify(
    result.end_byte <= member.bytes &&
      bytes.length === result.end_byte - result.start_byte &&
      bytes.length > 0 &&
      bytes.length <= 65536 &&
      result.passage_sha256 === (await digest(bytes.buffer)),
  );
  if ("text" in locator) verify(result.text === locator.text);
  else if ("line" in locator) verify(result.line === locator.line);
  else
    verify(
      result.start_byte === (locator.start_byte ?? 0) &&
        (locator.end_byte === undefined || result.end_byte === locator.end_byte),
    );
  signal.throwIfAborted();
  return result;
}

export function Excerpt({ value }: { value: Passage }) {
  return (
    <div className="min-w-0 space-y-2">
      <p className="font-mono text-xs">
        Line {value.line} · bytes [{value.start_byte}, {value.end_byte})
      </p>
      <pre className="max-h-[28rem] overflow-auto whitespace-pre-wrap rounded-md border bg-muted/30 p-3 font-mono text-sm leading-6 [overflow-wrap:anywhere]">
        {value.text}
      </pre>
      <p className="font-mono text-muted-foreground text-xs">Passage SHA-256 {value.passage_sha256}</p>
    </div>
  );
}

export function TextLookup({
  disabled,
  lookup,
}: {
  disabled: boolean;
  lookup: (query: { text: string; occurrence: number }) => void;
}) {
  const [text, setText] = useState("");
  const [occurrence, setOccurrence] = useState("1");
  return (
    <form
      className="flex min-w-0 flex-wrap items-end gap-2"
      onSubmit={(event) => {
        event.preventDefault();
        lookup({ text, occurrence: Number(occurrence) });
      }}
    >
      <label className="grid min-w-0 flex-1 basis-44 gap-1" htmlFor="lookup-text">
        Exact text
        <Input
          id="lookup-text"
          required
          value={text}
          maxLength={4096}
          onChange={(event) => setText(event.target.value)}
        />
      </label>
      <label className="grid w-28 gap-1" htmlFor="lookup-occurrence">
        Occurrence
        <Input
          id="lookup-occurrence"
          type="number"
          min="1"
          max="1048576"
          required
          value={occurrence}
          onChange={(event) => setOccurrence(event.target.value)}
        />
      </label>
      <Button
        variant="outline"
        type="submit"
        disabled={disabled || !text || !occurrence || new TextEncoder().encode(text).length > 4096}
      >
        Find passage
      </Button>
    </form>
  );
}

export function MemberInfo({ member }: { member: Member }) {
  return (
    <div className="space-y-1">
      <p className="font-medium">{member.path}</p>
      <p className="text-muted-foreground text-xs">
        {size(member.bytes)} · {member.encoding.toUpperCase()} · {member.newline.toUpperCase()}
        {member.encoding === "binary" && " · Binary or unsupported encoding"}
        {!member.bytes && " · Empty file"}
        {member.newline === "mixed" && " · Mixed line endings"} {!member.editable && " · Read only"}
      </p>
    </div>
  );
}

export function Reader({
  stage,
  member,
  snapshotId,
  initial,
  scan,
  close,
  onCite,
}: {
  stage: Stage;
  member: Member;
  snapshotId: string;
  initial?: Passage;
  scan?: Scan;
  close: () => void;
  onCite?: (pin: Citation) => void;
}) {
  const [value, setValue] = useState(initial);
  const [line, setLine] = useState("1");
  const [start, setStart] = useState("0");
  const [end, setEnd] = useState("");
  const [error, setError] = useState("");
  const detail = scan?.members.find((item) => item.member_id === member.id);
  function read(locator: Locator) {
    setError("");
    setValue(undefined);
    stage.inspect("Checking source bytes…", async (request, signal) => {
      try {
        const result = await readSource(request, signal, snapshotId, member, locator);
        signal.throwIfAborted();
        setValue(result);
      } catch (failure) {
        if (signal.aborted) return;
        if (!(failure instanceof CaseError && failure.status === 422)) throw failure;
        setError("No complete passage at that location. Check the occurrence, line or UTF-8 byte boundaries.");
      }
    });
  }
  return (
    <ScrollTarget>
      <section
        aria-label="Source reader"
        className="min-w-0 space-y-4"
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            close();
          }
        }}
      >
        <Button variant="outline" onClick={close}>
          <ArrowLeft /> Back to members
        </Button>
        <MemberInfo member={member} />
        <p className="font-mono text-muted-foreground text-xs">
          Member {member.id} · SHA-256 {member.sha256}
        </p>
        {detail && (
          <p>
            Passive review · {detail.outcome.replaceAll("_", " ")} {detail.reason?.replaceAll("_", " ")}
          </p>
        )}
        {detail && detail.locations.length > 0 && (
          <details>
            <summary className="cursor-pointer">
              Source structure · {counted(detail.locations.length, "location")}
            </summary>
            <ul className="max-h-52 divide-y overflow-y-auto">
              {detail.locations.map((item) => (
                <li key={`${item.kind}/${item.start_byte}/${item.end_byte}`}>
                  <button
                    type="button"
                    className="w-full py-2 text-left hover:underline"
                    disabled={!!stage.busy}
                    onClick={() => read({ start_byte: item.start_byte, end_byte: item.end_byte })}
                  >
                    {item.kind} · {item.label} · [{item.start_byte}, {item.end_byte})
                  </button>
                </li>
              ))}
            </ul>
          </details>
        )}
        {member.encoding !== "binary" && member.bytes > 0 && (
          <>
            <TextLookup disabled={!!stage.busy} lookup={read} />
            <div className="flex min-w-0 flex-wrap gap-4">
              <form
                className="flex min-w-0 flex-wrap items-end gap-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  read({ line: Number(line) });
                }}
              >
                <label htmlFor="lookup-line" className="grid w-28 gap-1">
                  Line
                  <Input
                    id="lookup-line"
                    type="number"
                    min="1"
                    required
                    value={line}
                    onChange={(event) => setLine(event.target.value)}
                  />
                </label>
                <Button variant="outline" disabled={!!stage.busy} type="submit">
                  Go to line
                </Button>
              </form>
              <form
                className="flex min-w-0 flex-wrap items-end gap-2"
                onSubmit={(event) => {
                  event.preventDefault();
                  read({ start_byte: Number(start), ...(end ? { end_byte: Number(end) } : {}) });
                }}
              >
                <label htmlFor="source-start" className="grid w-28 gap-1">
                  Start byte
                  <Input
                    id="source-start"
                    type="number"
                    min="0"
                    required
                    max={member.bytes - 1}
                    value={start}
                    onChange={(event) => setStart(event.target.value)}
                  />
                </label>
                <label htmlFor="source-end" className="grid w-28 gap-1">
                  End exclusive
                  <Input
                    id="source-end"
                    type="number"
                    min={Number(start) + 1}
                    max={Math.min(member.bytes, Number(start) + 65536)}
                    value={end}
                    onChange={(event) => setEnd(event.target.value)}
                  />
                </label>
                <Button variant="outline" disabled={!!stage.busy} type="submit">
                  Read bytes
                </Button>
              </form>
            </div>
            {error && <p role="alert">{error}</p>}
            {value && (
              <>
                <Excerpt value={value} />
                <div className="flex flex-wrap gap-2">
                  {!!value.start_byte && (
                    <Button variant="ghost" onClick={() => read({})} disabled={!!stage.busy}>
                      First page
                    </Button>
                  )}
                  {value.next_byte !== null && (
                    <Button
                      variant="outline"
                      disabled={!!stage.busy}
                      onClick={() => read({ start_byte: value.end_byte })}
                    >
                      Next page
                    </Button>
                  )}
                  {onCite && (
                    <Button disabled={!!stage.busy} onClick={() => onCite(pinOf(snapshotId, member.id, value))}>
                      Cite passage
                    </Button>
                  )}
                </div>
              </>
            )}
          </>
        )}
      </section>
    </ScrollTarget>
  );
}
