import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { size } from "@/features/cases/common";

import { compareExchanges, type Exchange, filters, type Session } from "./browser-data";
import { type Selection, selectBytes } from "./passages";

function Omitted({ codes }: { codes: string[] }) {
  if (!codes.length) return null;
  return (
    <p className="text-muted-foreground text-xs">
      Omitted or incomplete · {codes.map((value) => value.replaceAll("_", " ")).join(", ")}
    </p>
  );
}

function TextPassage({ text, exact }: { text: string; exact: boolean }) {
  const [query, setQuery] = useState("");
  const [position, setPosition] = useState(-1);
  const [selected, setSelected] = useState<Selection>();
  const normalized = text.replace(/\r\n?/g, "\n");
  const next = normalized.indexOf(query, position + 1);
  const match = next < 0 ? normalized.indexOf(query) : next;
  return (
    <div className="min-w-0 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label="Find in passage"
          className="min-w-0 flex-1 basis-44"
          maxLength={256}
          placeholder="Find exact text"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setPosition(-1);
            setSelected(undefined);
          }}
        />
        <Button
          variant="outline"
          disabled={!query || match < 0}
          onClick={() => {
            setPosition(match);
            setSelected(selectBytes(text, match, match + query.length));
          }}
        >
          Next match
        </Button>
      </div>
      {query && match < 0 && <p>No exact match.</p>}
      <Textarea
        readOnly
        spellCheck={false}
        aria-label={exact ? "Original page text" : "Retained response text"}
        value={normalized}
        className="h-40 resize-y bg-muted/40 font-mono text-sm leading-6"
        onSelect={({ currentTarget }) => {
          setPosition(-1);
          setSelected(selectBytes(text, currentTarget.selectionStart, currentTarget.selectionEnd));
        }}
      />
      {selected ? (
        <div className="space-y-1 border-primary/50 border-l-2 pl-3">
          <p className="text-muted-foreground text-xs">
            {exact ? "Original page" : "Decoded response"} bytes [{selected.start_byte}, {selected.end_byte})
          </p>
          <p className="max-h-28 overflow-auto whitespace-pre-wrap font-mono">{selected.text}</p>
        </div>
      ) : (
        <p className="text-muted-foreground text-xs">Select up to 4,096 UTF-8 bytes or find a passage.</p>
      )}
    </div>
  );
}

function ExchangeRow({ row }: { row: Exchange }) {
  return (
    <li className="min-w-0 px-3 py-2">
      <details>
        <summary className="cursor-pointer py-1">
          <span className="font-mono text-xs">
            #{row.sequence} · {row.method} · {row.status || "No response"}
          </span>
          <span className="ml-2 font-medium">{row.resource}</span>
        </summary>
        <div className="mt-2 space-y-2">
          <p>
            Occurrence {row.occurrence} · <span className="font-mono">{row.path}</span>
          </p>
          <p>
            {row.started_at ?? "Start unknown"} ·{" "}
            {row.duration_ms === null ? "Duration unknown" : `${row.duration_ms} ms`} · {row.mime ?? "Type unknown"}
          </p>
          {row.redirect && (
            <p>
              Redirect to {row.redirect} ·{" "}
              {row.redirect_sequence ? `next matching entry #${row.redirect_sequence}` : "No verified next entry"}
            </p>
          )}
          <Omitted codes={row.omissions} />
          {row.body !== null && (
            <>
              <p className="font-mono text-xs">
                Retained body · {row.body_bytes} B · SHA-256 {row.body_sha256}
              </p>
              <TextPassage text={row.body} exact={false} />
            </>
          )}
        </div>
      </details>
    </li>
  );
}

function Traffic({ entries }: { entries: Exchange[] }) {
  const [asset, setAsset] = useState("");
  const [status, setStatus] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const shown = filters(entries, status, asset, from, to);
  if (!entries.length) return <p>No exchanges were supplied.</p>;
  return (
    <section aria-label="Ordered exchanges" className="min-w-0 space-y-3">
      <div className="grid min-w-0 gap-3 md:grid-cols-2 xl:grid-cols-4">
        <label htmlFor="review-asset" className="grid min-w-0 gap-1">
          Asset filter
          <Input
            id="review-asset"
            value={asset}
            onChange={(event) => setAsset(event.target.value)}
            placeholder="Origin or path"
          />
        </label>
        <label className="grid min-w-0 gap-1">
          Response status
          <select
            className="h-8 min-w-0 rounded-lg border bg-background px-2"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
          >
            <option value="">Any status</option>
            {Array.from(new Set(entries.map((row) => row.status))).map((value) => (
              <option key={value} value={value}>
                {value || "No response"}
              </option>
            ))}
          </select>
        </label>
        <label htmlFor="review-from" className="grid min-w-0 gap-1">
          From (local)
          <Input
            id="review-from"
            type="datetime-local"
            step="1"
            value={from}
            onChange={(event) => setFrom(event.target.value)}
          />
        </label>
        <label htmlFor="review-until" className="grid min-w-0 gap-1">
          Until (local)
          <Input
            id="review-until"
            type="datetime-local"
            step="1"
            value={to}
            onChange={(event) => setTo(event.target.value)}
          />
        </label>
      </div>
      <p className="text-muted-foreground text-xs">
        {shown.length} of {entries.length} exchanges · Time filters exclude unknown times. Redirect matches cannot prove
        navigation.
      </p>
      {shown.length > 0 && (
        <ol className="max-h-[32rem] divide-y overflow-auto rounded-lg border">
          {shown.map((row) => (
            <ExchangeRow row={row} key={row.sequence} />
          ))}
        </ol>
      )}
    </section>
  );
}

export function Recording({ entry }: { entry: Session }) {
  return (
    <section aria-label="Recording details" className="min-w-0 space-y-3">
      <h4 className="font-semibold text-base">{entry.name}</h4>
      <p>
        {entry.origin === "supplied" ? "Supplied recording" : "Controlled example"} · {entry.original} ·{" "}
        {size(entry.bytes)} · Time basis {entry.time_basis}
      </p>
      <p className="font-mono text-muted-foreground text-xs">SHA-256 {entry.sha256}</p>
      {entry.original === "sanitized" && (
        <p className="font-mono text-muted-foreground text-xs">
          Supplied input · {size(entry.input_bytes)} · SHA-256 {entry.input_sha256}
        </p>
      )}
      {entry.receipt && (
        <p>
          Browser {entry.receipt.version} · {entry.receipt.duration_ms} ms · Cleanup confirmed
        </p>
      )}
      <Omitted codes={entry.omissions} />
      {entry.text !== null && <TextPassage text={entry.text} exact={entry.original === "exact"} />}
      {(entry.kind === "har" || entry.kind === "example") && <Traffic entries={entry.exchanges} />}
    </section>
  );
}

function summary(value?: Exchange) {
  if (!value) return "Absent";
  const redirect = value.redirect ? ` → ${value.redirect}` : "";
  return `#${value.sequence} · ${value.status || "No response"}${redirect} · ${value.body_sha256 ?? "Body unavailable"}`;
}
export function Comparison({ left, right }: { left: Session; right: Session }) {
  const pairs = compareExchanges(left.exchanges, right.exchanges);
  return (
    <section aria-label="Recording comparison" className="space-y-2">
      <p className="font-medium">
        {left.name} → {right.name} · {left.sha256 === right.sha256 ? "Same admitted bytes" : "Different admitted bytes"}
      </p>
      <p className="font-mono text-xs">
        {size(right.bytes)} · SHA-256 {right.sha256}
      </p>
      {!!pairs.length && (
        <ol className="max-h-80 divide-y overflow-y-auto rounded-lg border">
          {pairs.map(({ key, left: first, right: next }) => {
            const row = first ?? next;
            if (!row) return null;
            return (
              <li key={key} className="space-y-1 p-3">
                <p className="font-medium">
                  {row.method} {row.resource} · occurrence {row.occurrence}
                </p>
                <p className="font-mono text-xs">Selected · {summary(first)}</p>
                <p className="font-mono text-xs">Comparison · {summary(next)}</p>
              </li>
            );
          })}
        </ol>
      )}
      {right.text !== null && <TextPassage text={right.text} exact={right.original === "exact"} />}
    </section>
  );
}
