"use client";

import { useId, useState } from "react";

import { ExternalLink, RefreshCw, ShieldCheck } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { date, Notice } from "@/features/cases/common";

import type { ResearchProps } from "../research/research";
import { type Action, active, engine, exercise, type Lease, leaseId, localOwner, type Source, selected } from "./data";
import { type Props, useLease } from "./use-lease";

export type TrustedIDEProps = ResearchProps & { source?: Source; onClose?: () => void };
export function TrustedIDE(props: TrustedIDEProps) {
  const source = selected.safeParse(props.source);
  if (!source.success)
    return (
      <section aria-label="Trusted workspace" className="space-y-3 border-t pt-4 text-sm">
        <h4 className="font-semibold text-base">Trusted workspace</h4>
        <p>Open the original training.txt member in a single-file Review snapshot to preview IDE permissions.</p>
        <p>
          If the IDE fails or you lose the lease ID, open <strong>Session recovery</strong> in this case to stop the
          guest.
        </p>
        {props.onClose && (
          <Button type="button" variant="outline" onClick={props.onClose}>
            Back to Source
          </Button>
        )}
      </section>
    );
  const item = source.data;
  return (
    <Workspace
      key={[props.caseId, props.revision, item.snapshot_id, item.member_id].join("/")}
      {...props}
      source={item}
    />
  );
}

const busyNames: Record<Action, string> = {
  status: "Checking the current case and lease…",
  preview: "Checking the training member…",
  start: "Starting the local editor…",
  close: "Closing the local editor…",
  changes: "Verifying the saved line…",
  publish: "Rechecking the change and closing the guest…",
  reconcile: "Checking cleanup and stopping the guest…",
};

const advice: Record<Lease["status"], string> = {
  planned: "Review the permissions before starting. Approval expires three minutes after the preview.",
  starting: "Startup is unconfirmed. Refresh status. If startup remains unconfirmed, stop the guest after its deadline.",
  running:
    "Save the second line in the editor and return here to preview your change. If the tab did not open, allow pop-ups for Workbench, close the guest and start a fresh preview.",
  cleanup_pending:
    "Cleanup is incomplete. Reconcile this lease before opening another workspace. If startup was unconfirmed, wait until the guest deadline and check again.",
  closed: "The lease is closed. The original is unchanged.",
  failed: "The editor could not start. Check the optional installation and use the existing Source reader meanwhile.",
  interrupted: "The guest stopped before publishing. Check the current case and member before trying again.",
  expired: "This lease expired. Reopen the member to start a fresh preview.",
  published: "The guest closed and a detached Review revision was published. The original bytes are unchanged.",
};
const box = "min-w-0 space-y-3 rounded-lg border p-3 sm:p-4";
type Act = (action: Action) => void;

function Stop({ act, reconcile = false }: { act: Act; reconcile?: boolean }) {
  const [confirm, setConfirm] = useState(false);
  if (!confirm)
    return (
      <Button type="button" variant="outline" onClick={() => setConfirm(true)}>
        {reconcile ? "Reconcile lease" : "Close guest"}
      </Button>
    );
  return (
    <div className={box}>
      <p>
        Stop the local editor and discard any unpublished changes? Closing the browser tab alone leaves the guest
        running until it stops or expires.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" onClick={() => setConfirm(false)}>
          Cancel
        </Button>
        <Button type="button" variant="destructive" onClick={() => act(reconcile ? "reconcile" : "close")}>
          {reconcile ? "Confirm reconciliation" : "Confirm close"}
        </Button>
      </div>
    </div>
  );
}

function Plan({ lease, act, allowed }: { lease: Lease; act: Act; allowed: boolean }) {
  const [consent, setConsent] = useState(false);
  const { preview, approval_digest } = lease;
  return (
    <section aria-label="IDE permissions" className={box}>
      <h5 className="font-semibold text-base">Permission preview</h5>
      <p>
        Edit line 2 of one detached copy of <strong>training.txt</strong> in {preview.engine}. Only the bundled text
        enters the isolated guest. Supplied case files stay in Workbench.
      </p>
      <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 font-mono">{preview.text}</pre>
      <ul className="list-disc space-y-1 ps-5">
        <li>Edit line 2 and preview a local copy. Publication requires a separate decision.</li>
        <li>{preview.restrictions} Approved extensions · none.</li>
        <li>One guest at a time, up to {preview.seconds / 60} minutes from this preview.</li>
        <li>{preview.retention}</li>
      </ul>
      <p className="font-mono text-muted-foreground text-xs">Image {preview.image}</p>
      <p className="font-mono text-muted-foreground text-xs">Snapshot SHA-256 {preview.source.snapshot_sha256}</p>
      {!approval_digest && <Notice>This session cannot approve the preview. Cancel it and request a new one.</Notice>}
      <label className="flex items-start gap-2">
        <input
          className="mt-0.5 size-4 shrink-0"
          type="checkbox"
          disabled={!allowed || !approval_digest}
          checked={consent}
          onChange={(event) => setConsent(event.target.checked)}
        />
        <span>I approve this training project, engine and permissions for one local session.</span>
      </label>
      <div className="flex flex-wrap gap-2">
        <Button type="button" disabled={!allowed || !consent || !approval_digest} onClick={() => act("start")}>
          Start trusted IDE
        </Button>
        <Button type="button" variant="outline" onClick={() => act("close")}>
          Cancel preview
        </Button>
      </div>
    </section>
  );
}

function Changes({ change, act }: { change: NonNullable<Lease["changes"]>; act: Act }) {
  const [reviewed, setReviewed] = useState(false);
  return (
    <section className={box} aria-label="IDE change preview">
      <h5 className="font-semibold text-base">One changed line · training.txt</h5>
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        <div className="min-w-0">
          <p className="mb-1 font-medium">Before · line 2</p>
          <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 font-mono">{change.before.split("\n")[1]}</pre>
        </div>
        <div className="min-w-0">
          <p className="mb-1 font-medium">After · line 2</p>
          <pre className="whitespace-pre-wrap rounded-md border border-emerald-600/50 bg-emerald-500/5 p-3 font-mono">
            {change.after.split("\n")[1]}
          </pre>
        </div>
      </div>
      <p>
        Line 1, UTF-8 encoding and LF endings stay unchanged. Publishing stops the guest and rechecks the current file.
        A changed or stale proposal cannot be published.
      </p>
      <p className="text-muted-foreground text-xs">Result SHA-256 {change.sha256}</p>
      <p className="text-muted-foreground text-xs">Preview SHA-256 {change.preview_sha256}</p>
      <label className="flex items-start gap-2">
        <input
          type="checkbox"
          className="mt-0.5 size-4 shrink-0"
          checked={reviewed}
          onChange={(e) => setReviewed(e.target.checked)}
        />
        <span>I reviewed this exact change and approve a new detached Review revision.</span>
      </label>
      <Button type="button" disabled={!reviewed} onClick={() => act("publish")}>
        Publish reviewed copy
      </Button>
    </section>
  );
}

function LeaseDetails({
  lease,
  canWrite,
  expired,
  act,
  open,
}: {
  lease: Lease;
  canWrite: boolean;
  expired: boolean;
  act: Act;
  open?: () => void;
}) {
  const { preview, status, changes, expires_at, copy_id } = lease;
  const { source } = preview;
  const live = active(status) || status === "planned";
  return (
    <div className="min-w-0 space-y-3">
      <div className="space-y-2 rounded-lg bg-muted/50 p-3">
        <p className="font-semibold">Lease · {status.replaceAll("_", " ")}</p>
        <p className="font-mono text-xs">Lease ID {lease.id}</p>
        {open && !expired ? (
          <div className="space-y-2">
            <p>Open the local tab within 15 seconds. Switching windows or refreshing clears this one-time launch.</p>
            <Button type="button" disabled={!canWrite} onClick={open}>
              <ExternalLink aria-hidden /> Open editor tab
            </Button>
          </div>
        ) : (
          <p>{advice[status]}</p>
        )}
        {live && (
          <p>
            {status === "planned" ? "Approve by" : "Guest deadline"} · {date(expires_at)}
          </p>
        )}
        {live && expired && <Notice>Deadline reached. Refresh status before continuing or stop the guest.</Notice>}
        <details className="space-y-1 text-xs">
          <summary className="cursor-pointer">Verified source and lease</summary>
          <p>
            Case {preview.case_id} · Workspace {preview.workspace_id}
          </p>
          <p>Snapshot {source.snapshot_id}</p>
          <p>
            Member {source.member_id} · Review version {source.version}
          </p>
          <p>Parent {source.parent_id ?? "original member"}</p>
          <p>Parent snapshot SHA-256 {source.parent_snapshot_sha256}</p>
          <p>Base SHA-256 {source.base_sha256}</p>
        </details>
      </div>
      <fieldset disabled={!canWrite} className="min-w-0 space-y-3">
        <legend className="sr-only">Lease controls</legend>
        {status === "planned" && <Plan lease={lease} act={act} allowed={!expired && localOwner()} />}
        {status === "running" && !expired && (
          <>
            <p>In the new tab, press Ctrl+Shift+E for Explorer and double-click training.txt if the editor is blank.</p>
            <p>
              Change only “Review ready” on line 2. Use 1–120 characters, starting with a letter or digit. Use ASCII
              letters, digits, spaces, periods, commas, parentheses or hyphens. Keep the final line break. Press Ctrl+S
              to save. Wait for the unsaved indicator on the training.txt tab to clear. The preview reads the saved
              file only.
            </p>
            <Button type="button" variant="outline" disabled={!!open} onClick={() => act("changes")}>
              Preview IDE changes
            </Button>
            {changes && <Changes key={changes.preview_sha256} change={changes} act={act} />}
          </>
        )}
        {active(status) && <Stop key={status} act={act} reconcile={status === "cleanup_pending"} />}
      </fieldset>
      {copy_id && (
        <div className={box}>
          <h5 className="font-semibold text-base">Review copy saved</h5>
          <p className="font-mono text-xs">Copy {copy_id}</p>
          <p>
            To roll back, return to Source and reopen training.txt. Choose Prepare copy and leave the text unchanged.
            Enter a change reason, select Original member as the rollback target, then choose Preview rollback and
            Confirm rollback. This appends a revision and preserves the history.
          </p>
        </div>
      )}
    </div>
  );
}

function Lookup({ lookup }: { lookup: (id: string) => void }) {
  const [id, setId] = useState("");
  const field = useId();
  const valid = leaseId.safeParse(id).success;
  return (
    <details className="min-w-0 space-y-2">
      <summary className="cursor-pointer">Check an existing lease</summary>
      <p>
        After a reload, use the lease ID from this case and training member. Checking a lease cannot reopen the editor
        tab.
      </p>
      <label htmlFor={field} className="block space-y-1">
        <span>Lease ID</span>
        <Input
          id={field}
          autoComplete="off"
          spellCheck={false}
          value={id}
          maxLength={36}
          onChange={(e) => setId(e.target.value.trim())}
        />
      </label>
      {id && !valid && <p>Enter the 36-character lowercase lease ID.</p>}
      <Button type="button" disabled={!valid} variant="outline" onClick={() => lookup(id)}>
        Check lease
      </Button>
    </details>
  );
}

function Workspace(props: Props) {
  const { model, busy, known, error, expired, refresh, act, ready, open, lookup } = useLease(props);
  const lease = model?.lease;
  const canWrite = props.canWrite === true && !props.signal.aborted;
  const blocked = canWrite && !!lease && (active(lease.status) || lease.status === "planned");
  return (
    <section
      aria-label="Trusted workspace"
      className="min-w-0 space-y-4 border-t pt-4 text-sm [overflow-wrap:anywhere]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-2 font-semibold text-lg">
          <ShieldCheck aria-hidden className="size-5" />
          Trusted workspace
        </h4>
        <Button type="button" variant="outline" disabled={!!busy || props.signal.aborted} onClick={refresh}>
          <RefreshCw aria-hidden />
          Refresh IDE status
        </Button>
      </div>
      <p className="text-muted-foreground">
        Optional local editor · {engine}. Switching windows clears the preview. On return, refresh status to check the
        lease before continuing.
      </p>
      <p>
        If the IDE fails or you lose the lease ID, open <strong>Session recovery</strong> in this case to stop the guest
        and discard unpublished changes.
      </p>
      {!canWrite && <Notice>Write access is required to start, change or close an IDE lease.</Notice>}
      {error && <Notice>{error}</Notice>}
      <p role="status" className="empty:hidden">
        {busy && busyNames[busy]}
      </p>
      <fieldset disabled={!!busy} className="min-w-0 space-y-3">
        <legend className="sr-only">Training workspace controls</legend>
        {model && !lease && (
          <>
            <p>
              The original snapshot must contain only training.txt with these two lines and a final LF. Other members
              remain available in the Source reader.
            </p>
            <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 font-mono">{exercise}</pre>
            <p>Preview reserves a short approval window. Opening the IDE requires a separate confirmation.</p>
            <Button type="button" disabled={!canWrite} onClick={() => act("preview")}>
              Preview IDE permissions
            </Button>
          </>
        )}
        {model && !lease && <Lookup lookup={lookup} />}
        {lease && (
          <LeaseDetails
            key={lease.id}
            lease={lease}
            canWrite={canWrite}
            expired={expired}
            act={act}
            open={ready ? open : undefined}
          />
        )}
        {known && canWrite && (
          <div className="space-y-2">
            <p>
              Check this lease ID before discarding any unpublished changes. Reconciliation only stops the specified
              guest.
            </p>
            <p className="font-mono text-xs">Lease ID {known}</p>
            <Stop act={act} reconcile />
          </div>
        )}
        {props.onClose && (
          <Button type="button" variant="outline" disabled={blocked} onClick={props.onClose}>
            Back to Source
          </Button>
        )}
      </fieldset>
    </section>
  );
}
