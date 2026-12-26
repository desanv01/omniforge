import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { date, ScrollTarget } from "@/features/cases/common";

import type { Citation, Thread } from "./data";

export type Change = (
  action: "research_note" | "research_correction" | "research_expire" | "research_delete",
  payload: Record<string, unknown>,
) => void;

function localExpiry(value?: string | null) {
  if (!value) return "";
  const time = new Date(value);
  return new Date(time.getTime() - time.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

export function WriteNote({
  change,
  pin,
  previous,
  cancel,
}: {
  change: Change;
  pin: Citation;
  previous?: Thread;
  cancel: () => void;
}) {
  const [text, setText] = useState(previous?.current.data.text ?? "");
  const [expiry, setExpiry] = useState(localExpiry(previous?.current.data.expires_at));
  const [error, setError] = useState("");
  const field = previous ? previous.current.id : "new";
  return (
    <form
      className="grid min-w-0 gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        const until = expiry ? Date.parse(expiry) : null;
        if (until !== null && (!Number.isFinite(until) || until <= Date.now())) {
          setError("Choose an expiry in the future or leave it blank.");
          return;
        }
        const data = {
          text: text.trim(),
          expires_at: until === null ? null : new Date(until).toISOString().replace(".000Z", "+00:00"),
        };
        if (previous) change("research_correction", { previous_id: previous.current.id, ...data });
        else change("research_note", { ...pin, ...data });
      }}
    >
      <label htmlFor={`research-${field}`} className="grid min-w-0 gap-1.5 font-medium">
        {previous ? "Corrected note" : "Research note"}
        <Textarea
          id={`research-${field}`}
          required
          value={text}
          maxLength={4000}
          className="font-normal"
          onChange={(event) => setText(event.target.value)}
        />
      </label>
      <label className="grid min-w-0 gap-1.5" htmlFor={`expiry-${field}`}>
        Expires at local time (optional)
        <Input
          id={`expiry-${field}`}
          type="datetime-local"
          value={expiry}
          className="min-w-0 max-w-full"
          onChange={(event) => setExpiry(event.target.value)}
        />
      </label>
      {error && <p role="alert">{error}</p>}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" onClick={cancel}>
          {previous ? "Cancel" : "Close passage"}
        </Button>
        <Button disabled={!text.trim()} type="submit">
          {previous ? "Save correction" : "Save research note"}
        </Button>
      </div>
    </form>
  );
}

type Props = {
  thread: Thread;
  change: Change;
  reopen: (thread: Thread) => void;
  canWrite: boolean;
  setEditor: (id: string) => void;
};

export function SavedNote({ thread, change, reopen, canWrite, setEditor }: Props) {
  const [edit, setMode] = useState<"correct" | "delete" | "expire">();
  function setEdit(next: typeof edit) {
    setEditor(next ? thread.current.id : "");
    setMode(next);
  }
  const [reason, setReason] = useState("");
  const { current, prior, origin } = thread;
  const data = current.data;
  return (
    <article className="min-w-0 space-y-3 py-4">
      <div className="text-muted-foreground text-xs">
        <p>
          {date(current.created_at)} · Case revision {current.case_revision} · Record {current.generation}
        </p>
        {data.expires_at && <p>Expires {date(data.expires_at)}</p>}
      </div>
      <p className="whitespace-pre-wrap">
        <bdi>{data.text}</bdi>
      </p>
      <div>
        <p className="font-medium">
          <bdi>{origin.name}</bdi> · Bytes [{data.start_byte}, {data.end_byte})
        </p>
        <p className="font-mono text-muted-foreground text-xs">
          {origin.id} · Revision {origin.revision}
        </p>
      </div>
      <details>
        <summary className="cursor-pointer">Provenance and corrections · {prior.length}</summary>
        <div className="mt-2 space-y-2 text-xs">
          <p className="font-mono">Note {current.id}</p>
          <p className="font-mono">Original SHA-256 {origin.sha256}</p>
          <p className="font-mono">Passage SHA-256 {data.passage_sha256}</p>
          {prior.map((entry) => (
            <div key={entry.id} className="space-y-1 border-s-2 ps-3">
              <p>
                Superseded · {date(entry.created_at)} · {entry.id}
              </p>
              <p className="whitespace-pre-wrap text-sm">{entry.data.text}</p>
            </div>
          ))}
        </div>
      </details>
      {!edit && (
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={() => reopen(thread)}>
            Reopen original
          </Button>
          {canWrite && (
            <>
              <Button type="button" variant="outline" onClick={() => setEdit("correct")}>
                Correct
              </Button>
              <Button type="button" variant="ghost" onClick={() => setEdit("expire")}>
                Expire now
              </Button>
              <Button type="button" variant="ghost" onClick={() => setEdit("delete")}>
                Delete note
              </Button>
            </>
          )}
        </div>
      )}
      {edit === "correct" && (
        <ScrollTarget>
          <WriteNote change={change} previous={thread} pin={data} cancel={() => setEdit(undefined)} />
        </ScrollTarget>
      )}
      {(edit === "delete" || edit === "expire") && (
        <ScrollTarget>
          <form
            className="grid gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              change(edit === "delete" ? "research_delete" : "research_expire", {
                previous_id: current.id,
                reason: reason.trim(),
              });
            }}
          >
            <p>
              This removes the note and its corrections from active use. The case history and existing exports retain
              prior versions.
            </p>
            <label htmlFor={`reason-${current.id}`} className="grid gap-1.5">
              Reason
              <Textarea
                id={`reason-${current.id}`}
                required
                maxLength={500}
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
            </label>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                onClick={() => {
                  setReason("");
                  setEdit(undefined);
                }}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={!reason.trim()}>
                {edit === "delete" ? "Confirm deletion" : "Confirm expiry"}
              </Button>
            </div>
          </form>
        </ScrollTarget>
      )}
    </article>
  );
}
