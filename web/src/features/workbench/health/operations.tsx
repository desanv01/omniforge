"use client";

import { useLayoutEffect, useRef, useState } from "react";

import { Download, RefreshCw } from "lucide-react";
import { z } from "zod";

import { Button } from "@/components/ui/button";
import { type Client, digest, saveFile } from "@/features/cases/client";
import { date, Notice, ScrollTarget } from "@/features/cases/common";

const labels = {
  checked: "Local counters checked",
  storage_unknown: "Storage check unavailable",
  reserve_low: "Free space below reserve",
  backup_unverified: "No verified backup receipt",
  queues_unknown: "Queue check unavailable",
  cleanup_pending: "Cleanup pending",
  preview_prepared: "Support preview prepared",
  download_released: "Support download released",
};
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const instant = z.iso.datetime({ offset: true });
const count = z.int().nonnegative();
const report = z.strictObject({
  format: z.literal("workbench-diagnostics-v1"),
  checked_at: instant,
  versions: z.strictObject({
    schema: z.literal("0019_workbench_sessions"),
    portable: z.literal(5),
    python: z.string().regex(/^\d{1,3}\.\d{1,3}\.\d{1,3}$/),
  }),
  ai_enabled: z.literal(false),
  telemetry_enabled: z.literal(false),
  resources: z.strictObject({ cpu_seconds: count, threads: count }),
  last_clean_stop: instant.nullable(),
  storage: z
    .strictObject({
      free_mib: count,
      used_mib: count,
      reserve_mib: z.literal(256),
      sample_mib: z.literal(128),
      remaining_samples: count,
    })
    .nullable(),
  backup: z.strictObject({ verified_at: instant, age_hours: count }).nullable(),
  queues: z.strictObject({ active: count, cleanup: count, planned: count, capped: z.boolean() }).nullable(),
  events: z
    .array(z.strictObject({ at: instant, code: z.enum(Object.keys(labels) as (keyof typeof labels)[]) }))
    .max(12),
});
const ticket = z.strictObject({
  nonce: hash,
  sha256: hash,
  expires_at: instant,
  bytes: z.int().positive().max(16384),
  content: z.string().min(1).max(16384),
});
type Report = z.infer<typeof report>;
type Ticket = z.infer<typeof ticket>;
function requireValid(valid: boolean) {
  if (!valid) throw new Error("Check the support preview again.");
}
async function inspect(value: unknown) {
  const preview = ticket.parse(value);
  const data: unknown = JSON.parse(preview.content);
  const checked = report.parse(data);
  const encoded = new TextEncoder().encode(preview.content);
  requireValid(
    `${JSON.stringify(data, null, 2)}\n` === preview.content &&
      encoded.length === preview.bytes &&
      (await digest(encoded.buffer)) === preview.sha256 &&
      Date.parse(preview.expires_at) > Date.now(),
  );
  return { preview, checked };
}
function Snapshot({ data }: { data: Report }) {
  const { storage, backup, queues, resources, versions } = data;
  return (
    <div className="min-w-0 space-y-3">
      <p className="text-muted-foreground">Checked {date(data.checked_at)} · AI and telemetry off</p>
      <dl className="divide-y rounded-lg border px-3">
        <div className="space-y-1 py-3">
          <dt className="font-medium">Storage forecast</dt>
          {storage ? (
            <dd>
              <p>
                {storage.free_mib.toLocaleString()} MiB free · {storage.used_mib.toLocaleString()} MiB used on this
                volume
              </p>
              <p>
                {storage.remaining_samples.toLocaleString()} more blocks of {storage.sample_mib} MiB after the{" "}
                {storage.reserve_mib} MiB reserve. Other writes and database growth reduce this estimate.
              </p>
              {storage.free_mib < storage.reserve_mib && (
                <Notice>Free space outside the managed stores and recheck before saving.</Notice>
              )}
            </dd>
          ) : (
            <dd>Unavailable. Check the evidence volume and folder permissions.</dd>
          )}
        </div>
        <div className="space-y-1 py-3">
          <dt className="font-medium">Recovery</dt>
          <dd>
            {backup ? (
              <p>
                Restore verified {date(backup.verified_at)} · {backup.age_hours} full hours ago
              </p>
            ) : (
              <p>Unverified. Keep the installation intact and verify a backup in a separate profile.</p>
            )}
            <p>Last clean stop · {data.last_clean_stop ? date(data.last_clean_stop) : "Unconfirmed"}</p>
          </dd>
        </div>
        <div className="space-y-1 py-3">
          <dt className="font-medium">Local queues</dt>
          {queues ? (
            <dd>
              <p>
                {queues.planned} planned · {queues.active} active or stopping · {queues.cleanup} awaiting cleanup
              </p>
              <p className="text-muted-foreground text-xs">
                Review, tasks and editor leases under current access.{queues.capped && " Limited to 10,000 entries."}
              </p>
              {queues.cleanup > 0 && <p>Reconcile outstanding work from its original case before starting more.</p>}
            </dd>
          ) : (
            <dd>Unavailable. Check local services before resuming work.</dd>
          )}
        </div>
        <div className="space-y-1 py-3">
          <dt className="font-medium">Core process</dt>
          <dd>
            {resources.threads} threads · {resources.cpu_seconds} CPU seconds since launch
          </dd>
          <dd className="text-muted-foreground text-xs">
            Python {versions.python} · {versions.schema} · Case format v{versions.portable}
          </dd>
        </div>
      </dl>
      <details>
        <summary className="cursor-pointer font-medium">Recent operations · {data.events.length}</summary>
        <p className="pt-1 text-muted-foreground text-xs">
          Up to 12 local diagnostic events for this session, newest first.
        </p>
        <ol className="divide-y">
          {data.events
            .slice()
            .reverse()
            .map((entry, index) => (
              <li key={entry.at + entry.code + String(index)} className="flex flex-wrap justify-between gap-1 py-2">
                <span>{labels[entry.code]}</span>
                <time className="text-muted-foreground text-xs" dateTime={entry.at}>
                  {date(entry.at)}
                </time>
              </li>
            ))}
        </ol>
      </details>
    </div>
  );
}
type Job = "check" | "preview" | "download";
const messages = {
  check: "Reading local counters…",
  preview: "Verifying the exact preview…",
  download: "Checking the authorized bytes…",
};

function Elapsed({ job }: { job: Job }) {
  const [seconds, setSeconds] = useState(0);
  useLayoutEffect(() => {
    const started = performance.now();
    const timer = window.setInterval(() => setSeconds(Math.floor((performance.now() - started) / 1000)), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return (
    <div className="flex flex-wrap items-center gap-3 border-s-2 border-primary ps-3">
      <span role="status">{messages[job]}</span>
      <span className="text-muted-foreground tabular-nums">{seconds} s</span>
      <span className="text-muted-foreground text-xs">
        {job === "check" ? "Read only. No tasks will start." : "Wait for the receipt before trying again."}
      </span>
    </div>
  );
}
export function Operations({ api }: { api: Client }) {
  const [data, setData] = useState<Report>();
  const [preview, setPreview] = useState<Ticket>();
  const [busy, setBusy] = useState<Job>();
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const epoch = useRef(0);
  const pending = useRef(false);
  useLayoutEffect(() => {
    function clear() {
      epoch.current++;
      pending.current = false;
      setBusy(undefined);
      setPreview(undefined);
      setData(undefined);
      setMessage("");
      setError("");
    }
    function hide() {
      if (document.hidden) clear();
    }
    clear();
    window.addEventListener("focus", clear);
    window.addEventListener("pagehide", clear);
    document.addEventListener("visibilitychange", hide);
    api.signal.addEventListener("abort", clear);
    return () => {
      epoch.current++;
      pending.current = false;
      window.removeEventListener("focus", clear);
      window.removeEventListener("pagehide", clear);
      document.removeEventListener("visibilitychange", hide);
      api.signal.removeEventListener("abort", clear);
    };
  }, [api]);
  useLayoutEffect(() => {
    if (!preview) return;
    const timer = window.setTimeout(
      () => {
        setPreview(undefined);
        setMessage("Approval expired. Review a fresh preview before downloading.");
      },
      Math.max(0, Date.parse(preview.expires_at) - Date.now()),
    );
    return () => window.clearTimeout(timer);
  }, [preview]);
  function run(job: Job) {
    if (pending.current || api.signal.aborted || document.hidden || (job !== "check" && !api.canWrite)) return;
    const token = ++epoch.current;
    const current = () => token === epoch.current && !api.signal.aborted && !document.hidden;
    pending.current = true;
    setBusy(job);
    setError("");
    setMessage("");
    setPreview(undefined);
    if (job === "check") setData(undefined);
    async function execute() {
      if (job === "check") {
        const next = report.parse(await api.workbenchDiagnostics());
        if (current()) setData(next);
      } else if (job === "preview") {
        const next = await inspect(await api.workbenchSupportPreview());
        if (current()) {
          setData(next.checked);
          setPreview(next.preview);
        }
      } else if (preview) {
        const { nonce, sha256, expires_at } = preview;
        requireValid(Date.parse(expires_at) > Date.now());
        const bytes = await api.workbenchSupportDownload({ nonce, sha256 });
        requireValid(
          bytes.byteLength === preview.bytes &&
            (await digest(bytes)) === sha256 &&
            new TextDecoder("utf-8", { fatal: true }).decode(bytes) === preview.content &&
            Date.parse(expires_at) > Date.now(),
        );
        if (current()) {
          saveFile(new Blob([bytes], { type: "application/json" }), "workbench-support.json");
          setMessage("Download requested. Check your browser for the file.");
        }
      }
    }
    void execute()
      .catch(() => {
        if (current()) {
          setData(undefined);
          setError(
            job === "download"
              ? "Download unconfirmed. Check your browser, then review a new preview before retrying."
              : "Check your current session, storage and local services, then check operations again.",
          );
        }
      })
      .finally(() => {
        if (current()) {
          pending.current = false;
          setBusy(undefined);
        }
      });
  }
  return (
    <section
      aria-label="Operations"
      className="min-w-0 space-y-3 rounded-xl border bg-card p-4 text-card-foreground text-sm [overflow-wrap:anywhere] sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold text-xl tracking-tight">Operations</h2>
        <Button type="button" variant="outline" disabled={!!busy || api.signal.aborted} onClick={() => run("check")}>
          <RefreshCw aria-hidden />
          Check operations
        </Button>
      </div>
      <p className="text-muted-foreground">Review local storage, recovery and pending work. Checks run on demand.</p>
      {error && <Notice>{error}</Notice>}
      {busy ? (
        <Elapsed key={busy} job={busy} />
      ) : (
        <p role="status" className="empty:hidden">
          {message}
        </p>
      )}
      {data && (
        <>
          <Snapshot data={data} />
          {api.canWrite && (
            <div className="min-w-0 space-y-3 border-t pt-4">
              <h3 className="font-semibold">Local support file</h3>
              <p>
                Includes the counters above and recent diagnostic events. Excludes case contents, identifiers, paths,
                credentials and raw logs. Nothing is sent to support.
              </p>
              <p className="text-muted-foreground text-xs">
                Use the browser to save this file. The desktop viewer blocks downloads. Keep or remove the file locally.
              </p>
              {preview ? (
                <ScrollTarget>
                  <div className="min-w-0 space-y-3">
                    <p className="font-medium">Exact preview · workbench-support.json · {preview.bytes} bytes</p>
                    <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded bg-muted p-3 font-mono text-xs">
                      {preview.content}
                    </pre>
                    <p className="font-mono text-xs">SHA-256 · {preview.sha256}</p>
                    <p>
                      Approve once before {new Date(preview.expires_at).toLocaleTimeString()}. The preview expires after
                      90 seconds.
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        className="h-auto min-h-8 max-w-full whitespace-normal"
                        onClick={() => run("download")}
                        disabled={!!busy}
                      >
                        <Download aria-hidden />
                        Approve download
                      </Button>
                      <Button type="button" variant="outline" disabled={!!busy} onClick={() => setPreview(undefined)}>
                        Dismiss preview
                      </Button>
                    </div>
                  </div>
                </ScrollTarget>
              ) : (
                <Button type="button" variant="outline" disabled={!!busy} onClick={() => run("preview")}>
                  Preview support file
                </Button>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
