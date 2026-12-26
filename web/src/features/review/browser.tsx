import { useEffect, useLayoutEffect, useRef, useState } from "react";

import { ArrowLeft, Download, FilePlus2, ShieldCheck } from "lucide-react";
import { z } from "zod";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, digest, saveFile, verify } from "@/features/cases/client";
import { date, Notice, ScrollTarget, size } from "@/features/cases/common";

import { type Approval, approval, preflight, recordingType, session, submission, trainingHar } from "./browser-data";
import { Comparison, Recording } from "./recording";
import type { Stage } from "./stage-client";

type BrowserProps = { stage: Stage; recording?: File; setRecording: (file?: File) => void };
const redacted = z.object({
  har: z
    .object({ log: z.object({ version: z.literal("1.2"), entries: z.array(z.unknown()).max(100) }).passthrough() })
    .passthrough(),
});

function Consent({
  stage,
  value,
  clear,
  open,
}: {
  stage: Stage;
  value: Approval;
  clear: () => void;
  open: (id: string) => void;
}) {
  const decline = useRef<HTMLButtonElement>(null);
  const { approval_id, digest, preview, expires_at } = value;
  const deadline = Date.parse(expires_at);
  const example = "url" in preview;
  useLayoutEffect(() => {
    decline.current?.focus();
  }, []);
  useEffect(() => {
    const expiry = window.setTimeout(clear, Math.max(0, deadline - Date.now()));
    return () => window.clearTimeout(expiry);
  }, [deadline, clear]);
  function refuse() {
    if (Date.now() < deadline) stage.commit("decline", { approval_id }, "Declining preview…");
    clear();
  }
  function accept() {
    if (Date.now() < deadline) {
      if (example) stage.commit("observe", { approval_id, digest }, "Observing the isolated example…", open);
      else stage.commit("admit", { approval_id, digest, submission: value.submission }, "Admitting recording…", open);
    }
    clear();
  }
  return (
    <section
      aria-label="One-time approval"
      className="min-w-0 space-y-3 rounded-lg border p-4"
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.preventDefault();
          refuse();
        }
      }}
    >
      <h4 className="flex flex-wrap items-center gap-2 font-semibold text-base">
        <ShieldCheck aria-hidden className="size-4" /> Review one-time approval
      </h4>
      <p>
        {stage.item.title} · Revision {stage.item.revision} · Signed-in owner · Expires{" "}
        {new Date(expires_at).toLocaleTimeString()}
      </p>
      {example ? (
        <>
          <p>
            Record one training exchange in an isolated browser. A fixed document serves the response from memory. No
            external navigation, credentials or saved browser profile.
          </p>
          <p className="font-mono">
            {preview.method} {preview.url}
          </p>
          <p>
            Browser {preview.version} · Up to {preview.limit_seconds} seconds · Retention {preview.retention}
          </p>
          <p className="font-mono text-xs">Fixture SHA-256 {preview.sha256}</p>
          <p>
            Keep the supplied text, method, resource, status, timing and cleanup receipt. Cancel before commit to stop
            publication. Check Activity for the outcome.
          </p>
        </>
      ) : (
        <>
          <p>
            Keep the reviewed evidence in this case until removal. Declining retains no recording. Review the free text
            for sensitive details before continuing.
          </p>
          <Recording entry={preview} />
        </>
      )}
      <p className="font-medium">
        Review history requires recovery format v4 or later. Keep this local profile until you verify a restore.
      </p>
      <p className="font-mono text-muted-foreground text-xs">Approval SHA-256 {digest}</p>
      <div className="flex flex-wrap gap-2">
        <Button ref={decline} variant="outline" disabled={!!stage.busy} onClick={refuse}>
          Decline
        </Button>
        <Button disabled={!!stage.busy || !stage.data.remaining_records} onClick={accept}>
          {example ? "Approve once" : "Admit recording"}
        </Button>
      </div>
    </section>
  );
}

function Intake({ stage, recording, setRecording, open }: BrowserProps & { open: (id: string) => void }) {
  const [retain, setRetain] = useState(false);
  const [pending, setPending] = useState<Approval>();
  const [message, setMessage] = useState("");
  const validation = recording && preflight(recording);
  const har = recording && recordingType(recording) === "har";
  function choose(file?: File) {
    setRecording(file);
    setRetain(false);
    setMessage("");
  }
  function preview(file?: File) {
    stage.inspect("Preparing a local preview…", async (request, signal) => {
      const source = file
        ? await submission(file, retain).catch(() => {
            throw new CaseError("Choose a complete UTF-8 recording within the file limit.");
          })
        : undefined;
      signal.throwIfAborted();
      const result = await request("preview", source ?? { kind: "example" }, approval);
      signal.throwIfAborted();
      const value = result.preview;
      if (source && file) {
        verify(
          "input_sha256" in value &&
            value.kind === source.kind &&
            value.name === file.name &&
            value.input_bytes === file.size &&
            value.retain_bodies === source.retain_bodies &&
            value.input_sha256 === (await digest(new TextEncoder().encode(source.content).buffer)),
        );
      } else verify("url" in value);
      signal.throwIfAborted();
      choose();
      setPending({ ...result, submission: source });
    });
  }
  if (pending)
    return (
      <Consent
        value={pending}
        stage={stage}
        open={open}
        clear={() => {
          if (Date.now() >= Date.parse(pending.expires_at)) setMessage("Approval expired. Prepare a fresh preview.");
          setPending(undefined);
        }}
      />
    );
  return (
    <section
      aria-label="Add recording"
      className="grid min-w-0 gap-5 border-t pt-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]"
    >
      <div className="min-w-0 space-y-3">
        <h4 className="font-semibold text-base">Supplied page or recording</h4>
        <p className="text-muted-foreground">
          Choose sanitized UTF-8 HTML or text up to 1 MiB, or HAR 1.2 up to 2 MiB and 100 exchanges. Pages are kept
          exactly. HAR excludes headers, cookies, queries and form data.
        </p>
        <label htmlFor="browser-recording" className="grid min-w-0 gap-2 font-medium">
          Choose recording
          <Input
            id="browser-recording"
            type="file"
            accept=".htm,.html,.txt,.har,.json"
            disabled={!!stage.busy}
            className="h-10 font-normal"
            onChange={(event) => {
              choose(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </label>
        <Button variant="outline" disabled={!!stage.busy} onClick={() => choose(trainingHar())}>
          <FilePlus2 /> Load training HAR
        </Button>
        {recording && (
          <div className="space-y-2">
            <p>
              {recording.name} · {size(recording.size)} · Supplied {recordingType(recording)?.toUpperCase()}
            </p>
            {validation && <Notice>{validation}</Notice>}
            {har && (
              <label className="flex flex-wrap items-center gap-2">
                <input
                  type="checkbox"
                  disabled={!!stage.busy}
                  checked={retain}
                  onChange={(event) => setRetain(event.target.checked)}
                />
                Retain response bodies
              </label>
            )}
            {har && (
              <p className="text-muted-foreground text-xs">
                Text only · up to 64 KiB each and 1 MiB total. Remove sensitive text from the input first.
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button disabled={!!stage.busy || !!validation} onClick={() => preview(recording)}>
                Preview import
              </Button>
              <Button variant="ghost" disabled={!!stage.busy} onClick={() => choose()}>
                Clear recording
              </Button>
            </div>
          </div>
        )}
        {message && <p role="status">{message}</p>}
      </div>
      <div className="min-w-0 space-y-3 lg:border-l lg:pl-5">
        <h4 className="font-semibold text-base">Controlled example</h4>
        <p className="text-muted-foreground">
          Review a fixed, offline handbook request. Only one approved observation can run. No external website is
          contacted.
        </p>
        <Button variant="outline" disabled={!!stage.busy || !stage.data.example_available} onClick={() => preview()}>
          Preview example
        </Button>
        {!stage.data.example_available && (
          <p>Isolated observation is unavailable on this installation. Supplied files remain available.</p>
        )}
      </div>
    </section>
  );
}

const currentItems = z.object({
  items: z
    .array(
      z.object({
        id: z.string().uuid(),
        kind: z.string(),
        at: z.string(),
        seq: z.int().nonnegative(),
        archived: z.boolean(),
        data: z.record(z.string(), z.unknown()),
      }),
    )
    .max(512),
});

export function Browser(props: BrowserProps) {
  const { stage } = props;
  const [selected, setSelected] = useState<string>();
  const [comparison, setComparison] = useState("");
  const [archived, setArchived] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [limit, setLimit] = useState(25);
  const [fresh, setFresh] = useState<{ state: Stage["data"]; items: Stage["data"]["items"] }>();
  const [checking, setChecking] = useState(false);
  const [needsReload, setNeedsReload] = useState(false);
  const generation = useRef(0);
  useLayoutEffect(
    () => () => {
      generation.current++;
    },
    [],
  );
  const returnId = useRef<string | undefined>(undefined);
  const title = useRef<HTMLHeadingElement>(null);
  const parsed = (fresh?.state === stage.data ? fresh.items : stage.data.items)
    .filter((item) => item.kind === "browser")
    .map((item) => ({ ...item, checked: session.safeParse(item.data) }));
  const rows = parsed.filter((row) => row.archived === archived);
  const current = rows.find((row) => row.id === selected);
  const other = rows.find((row) => row.id === comparison && row.id !== selected);
  const entry = current?.checked.data;
  const exit = () => {
    generation.current++;
    if (checking) setNeedsReload(true);
    setChecking(false);
    returnId.current = selected;
    setSelected(undefined);
    setComparison("");
    setConfirm(false);
  };
  function authorize(id: string, compare = "") {
    const ticket = ++generation.current;
    setChecking(true);
    stage.inspect("Rechecking recording access…", async (request, signal) => {
      const { items } = await request("state", {}, currentItems);
      signal.throwIfAborted();
      if (ticket !== generation.current) return;
      for (const target of [id, compare].filter(Boolean)) {
        const row = items.find((item) => item.id === target && item.kind === "browser" && item.archived === archived);
        verify(row && session.safeParse(row.data).success);
      }
      setFresh({ state: stage.data, items });
      setSelected(id);
      setComparison(compare);
      setChecking(false);
    });
  }
  useLayoutEffect(() => {
    if (stage.busy || current || !returnId.current) return;
    (document.getElementById(`browser-${returnId.current}`) ?? title.current)?.focus();
    returnId.current = undefined;
  }, [stage.busy, current]);
  if (needsReload)
    return <Notice>Inspection closed before access was confirmed. Choose Refresh review to reload recordings.</Notice>;
  if (checking)
    return (
      <Button variant="outline" onClick={exit}>
        Close inspection
      </Button>
    );
  if (current && entry) {
    const id = current.id;
    function download() {
      const ticket = ++generation.current;
      stage.inspect("Checking redactions…", async (request, signal) => {
        const output = await request("redacted", { id }, redacted);
        signal.throwIfAborted();
        if (ticket !== generation.current) return;
        const { items } = await request("state", {}, currentItems);
        signal.throwIfAborted();
        if (ticket !== generation.current) return;
        verify(items.some((row) => row.kind === "browser" && row.id === id && !row.archived));
        setFresh({ state: stage.data, items });
        saveFile(new Blob([JSON.stringify(output.har)], { type: "application/json" }), `redacted-${id}.har`);
      });
    }
    return (
      <ScrollTarget>
        <section
          className="min-w-0 space-y-4"
          aria-label="Inspect recording"
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              if (confirm) setConfirm(false);
              else exit();
            }
          }}
        >
          <Button variant="outline" onClick={exit}>
            <ArrowLeft /> Back to recordings
          </Button>
          <Recording entry={entry} />
          {rows.length > 1 && (
            <label className="grid min-w-0 gap-1">
              Compare with
              <select
                value={comparison}
                disabled={!!stage.busy}
                onChange={(event) => authorize(id, event.target.value)}
                className="h-9 w-full min-w-0 truncate rounded-lg border bg-background px-2"
              >
                <option value="">Choose another recording</option>
                {rows
                  .filter((row) => row.id !== id && row.checked.success)
                  .map((row) => (
                    <option key={row.id} value={row.id}>
                      #{row.seq} · {row.checked.data?.name}
                    </option>
                  ))}
              </select>
            </label>
          )}
          {other?.checked.data && <Comparison key={other.id} left={entry} right={other.checked.data} />}
          {entry.kind === "har" && !archived && (
            <div className="space-y-2 border-t pt-3">
              <p className="text-muted-foreground text-xs">
                Redacted HAR omits response bodies, headers, cookies, query values and form data. Review resource labels
                before sharing.
              </p>
              <Button variant="outline" disabled={!!stage.busy} onClick={download}>
                <Download /> Download redacted HAR
              </Button>
            </div>
          )}
          {stage.canWrite && (
            <div className="space-y-2 border-t pt-3">
              <p className="text-muted-foreground text-xs">
                Archiving hides this recording from the active list and keeps its data.
              </p>
              {confirm ? (
                <div className="space-y-2">
                  <p>
                    Remove this recording from the case? Exported copies remain. Removal may be blocked by other records
                    that use this evidence.
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button variant="outline" onClick={() => setConfirm(false)}>
                      Keep recording
                    </Button>
                    <Button
                      variant="destructive"
                      disabled={!!stage.busy}
                      onClick={() => stage.commit("remove", { id }, "Removing recording…", exit)}
                    >
                      Confirm removal
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    disabled={!!stage.busy}
                    onClick={() => stage.commit(archived ? "unarchive" : "archive", { id }, "Updating archive…", exit)}
                  >
                    {archived ? "Unarchive" : "Archive"}
                  </Button>
                  <Button variant="destructive" disabled={!!stage.busy} onClick={() => setConfirm(true)}>
                    Remove
                  </Button>
                </div>
              )}
            </div>
          )}
        </section>
      </ScrollTarget>
    );
  }
  return (
    <>
      <section aria-label="Browser recordings" className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 tabIndex={-1} ref={title} className="font-semibold text-base">
            {archived ? "Archived recordings" : "Recordings"} · {rows.length}
          </h4>
          <Button
            variant="ghost"
            disabled={!!stage.busy}
            onClick={() => {
              setSelected(undefined);
              setArchived(!archived);
              setLimit(25);
            }}
          >
            {archived ? "Show active" : "Show archive"}
          </Button>
        </div>
        {rows.length === 0 && (
          <p className="text-muted-foreground">No {archived ? "archived" : "active"} recordings in this case.</p>
        )}
        {!!rows.length && (
          <ol className="max-h-80 divide-y overflow-y-auto rounded-lg border">
            {rows.slice(0, limit).map(({ id, seq, checked, at }) => (
              <li key={id} className="flex flex-wrap items-center gap-3 p-3">
                {checked.success ? (
                  <>
                    <div className="min-w-0 flex-1 basis-52">
                      <p className="font-medium">
                        #{seq} · {checked.data.name}
                      </p>
                      <p className="text-muted-foreground text-xs">
                        {date(at)} · {checked.data.origin} · {checked.data.kind.toUpperCase()} ·{" "}
                        {size(checked.data.bytes)}
                      </p>
                    </div>
                    <Button
                      variant="outline"
                      id={`browser-${id}`}
                      disabled={!!stage.busy}
                      onClick={() => authorize(id)}
                    >
                      Open recording
                    </Button>
                  </>
                ) : (
                  <Notice>Recording format unavailable. Refresh Review to recheck.</Notice>
                )}
              </li>
            ))}
          </ol>
        )}
        {rows.length > limit && (
          <Button variant="outline" onClick={() => setLimit(limit + 25)}>
            More recordings
          </Button>
        )}
      </section>
      {stage.canWrite && !archived && <Intake {...props} open={setSelected} />}
    </>
  );
}
