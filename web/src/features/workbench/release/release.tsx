"use client";

import { useId } from "react";

import { ArrowRight, ChevronDown, CircleAlert, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";

import { type ReleaseStatus, stages } from "./status";

type Props = {
  status: ReleaseStatus | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
};

const stepLabels = {
  source: "Source",
  inventory: "Inventory",
  dry_run: "Dry run",
  differences: "Differences",
  recovery: "Recovery",
  decision: "Decision",
};
const categories = ["converted", "archived", "excluded", "unsupported", "conflicting"] as const;
const frame =
  "min-w-0 space-y-4 rounded-xl border bg-card p-4 text-card-foreground text-sm [overflow-wrap:anywhere] sm:p-5";
const action = "h-auto max-w-full whitespace-normal py-2";
const grid = "grid gap-x-4 gap-y-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr))]";

function when(value: string | null) {
  return value ? (
    <time dateTime={value}>{new Date(value).toLocaleString(undefined, { timeZoneName: "short" })}</time>
  ) : (
    "Unknown"
  );
}

function available(bytes: number | null) {
  if (bytes === null) return "Unknown";
  if (bytes < 1024 ** 2) return bytes.toLocaleString() + (bytes === 1 ? " byte" : " bytes");
  const gib = bytes >= 1024 ** 3;
  return (
    (bytes / 1024 ** (gib ? 3 : 2)).toLocaleString(undefined, { maximumFractionDigits: 2 }) + (gib ? " GiB" : " MiB")
  );
}

function Installation({ status }: { status: ReleaseStatus }) {
  return (
    <>
      <dl className={grid}>
        <div>
          <dt className="text-muted-foreground">Running edition</dt>
          <dd className="font-medium">{status.edition}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Workspace</dt>
          <dd>{status.workspace}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Storage available</dt>
          <dd>{available(status.free_bytes)}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Last clean stop</dt>
          <dd>{when(status.last_clean_stop)}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Last independently verified backup</dt>
          <dd>{when(status.verified_backup)}</dd>
        </div>
      </dl>
      <div className="space-y-1 rounded-lg bg-muted p-3">
        <p className="font-medium">{status.synthetic ? "Synthetic rehearsal" : "Local installation"} · Next action</p>
        <p>{status.next_action}</p>
      </div>
    </>
  );
}

function Refresh({ reload, loading }: Pick<Props, "reload" | "loading">) {
  return (
    <Button
      className={action}
      type="button"
      variant="outline"
      aria-disabled={loading}
      onClick={() => {
        if (!loading) reload();
      }}
    >
      <RefreshCw aria-hidden /> Refresh release status
    </Button>
  );
}

function Update({ loading, status }: Pick<Props, "loading" | "status">) {
  let message = "Release status unavailable. Check the local controller and refresh.";
  if (loading) message = "Checking release status…";
  else if (status)
    message = "Current stage " + stepLabels[status.stage] + ". Blockers reported " + status.blockers.length + ".";
  return (
    <p role="status" aria-atomic="true" className={status ? "sr-only" : "text-muted-foreground"}>
      {message}
    </p>
  );
}

export function ReleaseSummary({ onOpen, ...props }: Props & { onOpen: () => void }) {
  const heading = useId();
  const status = props.loading || props.error !== null ? null : props.status;
  return (
    <section aria-labelledby={heading} className={frame}>
      <h2 id={heading} className="font-semibold text-xl tracking-tight">
        Release summary
      </h2>
      <Update status={status} loading={props.loading} />
      {status && <Installation status={status} />}
      <div className="flex flex-wrap gap-2">
        <Button className={action} type="button" variant="outline" onClick={onOpen}>
          Release and recovery <ArrowRight aria-hidden />
        </Button>
        {!status && !props.loading && <Refresh {...props} />}
      </div>
    </section>
  );
}

function Progress({ status }: { status: ReleaseStatus }) {
  return (
    <div className="space-y-3 border-t pt-4">
      <h3 className="font-semibold">Current stage · {stepLabels[status.stage]}</h3>
      <ol
        aria-label="Release stages"
        className="grid gap-1 [grid-template-columns:repeat(auto-fit,minmax(min(100%,8.5rem),1fr))] [overflow-wrap:normal]"
      >
        {stages.map((stage, index) => (
          <li
            key={stage}
            aria-current={stage === status.stage ? "step" : undefined}
            className={
              stage === status.stage
                ? "rounded-md bg-primary px-3 py-2 font-medium text-primary-foreground"
                : "rounded-md bg-muted px-3 py-2 text-muted-foreground"
            }
          >
            <span aria-hidden>{index + 1}. </span>
            {stepLabels[stage]}
          </li>
        ))}
      </ol>
      <dl className={grid}>
        <div>
          <dt className="text-muted-foreground">Source installation</dt>
          <dd>{status.source ?? "Unknown"}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Separate destination</dt>
          <dd>{status.destination ?? "Unknown"}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">Last reliable checkpoint</dt>
          <dd>{status.checkpoint ?? "Unknown"}</dd>
        </div>
      </dl>
      <h3 className="flex items-center gap-2 font-semibold">
        {status.blockers.length > 0 && (
          <CircleAlert aria-hidden className="size-4 text-amber-700 dark:text-amber-400" />
        )}
        Blockers
      </h3>
      {status.blockers.length ? (
        <ul className="list-disc space-y-1 pl-5">
          {Array.from(new Set(status.blockers)).map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
      ) : (
        <p>None reported.</p>
      )}
      <h3 className="font-semibold">Recovery route</h3>
      <p>{status.return_route}</p>
      <h3 className="font-semibold">Record counts</h3>
      <dl className="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,7rem),1fr))]">
        {categories.map((category) => (
          <div key={category}>
            <dt className="text-muted-foreground capitalize">{category}</dt>
            <dd className="font-semibold text-base tabular-nums">
              {status.counts?.[category].toLocaleString() ?? "Unknown"}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Preview({ status }: { status: ReleaseStatus }) {
  const redacted = {
    synthetic: status.synthetic,
    stage: status.stage,
    checkpoint_recorded: status.checkpoint !== null,
    clean_stop_recorded: status.last_clean_stop !== null,
    independent_backup_verification_recorded: status.verified_backup !== null,
    counts: status.counts,
    blocker_count: status.blockers.length,
  };
  return (
    <details className="group border-t pt-4">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 rounded font-medium focus-visible:outline-offset-4">
        Redacted report preview
        <ChevronDown aria-hidden className="size-4 shrink-0 group-open:rotate-180" />
      </summary>
      <p className="mt-2 text-muted-foreground">Labels, timestamps and instructions are omitted. Nothing is sent.</p>
      <pre className="mt-2 whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">
        {JSON.stringify(redacted, null, 2)}
      </pre>
    </details>
  );
}

export function ReleasePanel(props: Props) {
  const heading = useId();
  const status = props.loading || props.error !== null ? null : props.status;
  return (
    <section aria-labelledby={heading} className={frame}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id={heading} className="font-semibold text-xl tracking-tight">
          Release and recovery
        </h2>
        <Refresh {...props} />
      </div>
      <p className="text-muted-foreground">
        Read only. Refresh checks status without starting or resuming work. Use the trusted local controller for backups
        and installation changes.
      </p>
      <Update status={status} loading={props.loading} />
      {status && (
        <>
          <Installation status={status} />
          <Progress status={status} />
          <Preview status={status} />
        </>
      )}
    </section>
  );
}
