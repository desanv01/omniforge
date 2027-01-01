import { useState } from "react";

import { z } from "zod";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { CaseError, digest, verify } from "@/features/cases/client";
import { date, Notice, ScrollTarget } from "@/features/cases/common";
import { counted } from "@/features/cases/count";

import type { Stage } from "../stage-client";
import {
  changeSpan,
  copy,
  displayed,
  lineChanges,
  type Opened,
  opened,
  originalBytes,
  type Preview,
  type Proposal,
  preview,
  proposal,
  resumeEdits,
  type Scratch,
  textLimit,
} from "./changes";
import { type Member, type RecordOf, records, snapshot } from "./contracts";

const visible = z.object({
  items: z
    .array(
      z.object({
        id: z.string().uuid(),
        kind: z.string(),
        archived: z.boolean(),
        data: z.unknown(),
      }),
    )
    .max(512),
});

export type DraftMemory = { scratch?: Scratch; changeScratch: (value?: Scratch) => void };
type Props = DraftMemory & { stage: Stage; snapshotId: string; member: Member };
type Current = { value: Opened; content: string; reason: string; draftId: string | null };
type Proof = { candidate: Preview; payload: object };

async function verifyBytes(value: Pick<Opened, "text" | "bytes" | "sha256">) {
  const bytes = new TextEncoder().encode(value.text);
  verify(bytes.length === value.bytes && !textLimit(value.text) && (await digest(bytes.buffer)) === value.sha256);
}

function Assessment({ quality }: { quality: Opened["quality"] }) {
  const assessed = ["findings", "no_match"].includes(quality.outcome);
  return (
    <span>
      {quality.outcome.replaceAll("_", " ")} ·{" "}
      {assessed ? counted(quality.findings, "finding") : quality.reason?.replaceAll("_", " ")} · {quality.method}{" "}
      {quality.version}
    </span>
  );
}

function ProofView({ before, candidate }: { before: Opened; candidate: Preview }) {
  const lines = lineChanges(before.text, candidate.text);
  return (
    <section className="min-w-0 space-y-3" aria-label="Copy comparison">
      <h5 className="font-semibold">
        Revision {candidate.revision} · {counted(candidate.changed_lines, "changed line")}
      </h5>
      <p>{candidate.reason}</p>
      <div className="grid min-w-0 gap-3 lg:grid-cols-2">
        <div className="min-w-0 space-y-1 border-t pt-2">
          <p className="font-medium">Before · {before.bytes} B</p>
          <p className="font-mono text-xs">SHA-256 {before.sha256}</p>
          <Assessment quality={candidate.before} />
        </div>
        <div className="min-w-0 space-y-1 border-t pt-2">
          <p className="font-medium">After · {candidate.bytes} B</p>
          <p className="font-mono text-xs">SHA-256 {candidate.sha256}</p>
          <Assessment quality={candidate.after} />
        </div>
      </div>
      <p>One member checked. The passive check does not test behavior or execute this revision.</p>
      <p className="font-mono text-xs">Detached snapshot SHA-256 {candidate.snapshot_sha256}</p>
      <ol className="space-y-1">
        {candidate.spans.map((span) => (
          <li key={span.start_byte}>
            Replace bytes [{span.start_byte}, {span.end_byte}) with {counted(span.replacement_bytes, "byte")}
          </li>
        ))}
      </ol>
      <p className="text-muted-foreground text-xs">
        Line comparison by position. Original byte ranges above determine the change.
      </p>
      <ol className="max-h-96 divide-y overflow-auto rounded-lg border">
        {lines.map((row) => (
          <li key={row.line} className="space-y-1 p-2 font-mono text-xs">
            <p className="whitespace-pre-wrap">
              Before line {row.line} · {row.before ?? "Absent"}
            </p>
            <p className="whitespace-pre-wrap bg-muted">
              After line {row.line} · {row.after ?? "Absent"}
            </p>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function Editor({ stage, snapshotId, member, scratch, changeScratch }: Props) {
  const [current, setCurrent] = useState<Current>();
  const [proof, setProof] = useState<Proof>();
  const [historic, setHistoric] = useState<Opened>();
  const [target, setTarget] = useState("");
  const [error, setError] = useState("");
  const ids = { snapshot_id: snapshotId, member_id: member.id };
  const match = (data: typeof ids) => data.snapshot_id === snapshotId && data.member_id === member.id;
  const copies = records(stage.data.items, "copy", copy).filter((row) => match(row.data));
  const drafts = records(stage.data.items, "draft", proposal).filter((row) => match(row.data));
  const head = copies[0]?.id ?? null;
  const local = scratch && match(scratch) ? scratch : undefined;
  const changedHead = !!local && local.parent_id !== head;
  const busy = !!stage.busy;
  const canEdit = member.editable && member.bytes <= 65536;
  const mayStart = stage.canWrite && canEdit && !busy && !scratch;
  const hasRoom = stage.data.remaining_records > 0;
  const raw = current ? originalBytes(current.content, member.encoding === "utf-8-bom", member.newline === "crlf") : "";
  const limit = textLimit(raw);
  const changed = current && current.value.text !== raw;
  const canSave = current && changed && !!current.reason.trim() && !limit && !busy;

  function reset() {
    setCurrent(undefined);
    setError("");
    setHistoric(undefined);
    setTarget("");
    setProof(undefined);
  }
  function edit(next: Current) {
    setCurrent(next);
    setProof(undefined);
    setError("");
    changeScratch({ ...ids, parent_id: head, draft_id: next.draftId, content: next.content, reason: next.reason });
  }
  function close() {
    if (local && !window.confirm("Discard unsaved copy edits? Saved drafts will remain.")) return;
    changeScratch(undefined);
    reset();
  }
  function open(copyId: string | null, draft?: RecordOf<Proposal>, history = false) {
    reset();
    const expected = copyId === null ? member.sha256 : copies.find((row) => row.id === copyId)?.data.sha256;
    stage.inspect("Verifying the selected revision…", async (request, signal) => {
      try {
        const value = await request("edit_open", { ...ids, copy_id: copyId }, opened);
        await verifyBytes(value);
        signal.throwIfAborted();
        verify(value.sha256 === expected && value.head_id === head);
        if (history) {
          setHistoric(value);
          return;
        }
        const draftId = draft?.id ?? local?.draft_id ?? null;
        let authorized: Proposal | undefined;
        if (draft || local) {
          // A source read does not grant access to detached draft bytes.
          const { items } = await request("state", {}, visible);
          signal.throwIfAborted();
          const source = snapshot.parse(
            items.find((row) => row.kind === "snapshot" && !row.archived && row.id === snapshotId)?.data,
          );
          verify(source.members.some((row) => row.id === member.id && row.sha256 === member.sha256));
          if (local) verify(match(local) && local.parent_id === head);
          if (draftId) {
            authorized = proposal.parse(
              items.find((row) => row.kind === "draft" && !row.archived && row.id === draftId)?.data,
            );
            verify(match(authorized) && authorized.parent_id === head && authorized.base_sha256 === value.sha256);
          }
        }
        const content =
          draft && authorized
            ? displayed(resumeEdits(value.text, authorized.edits))
            : (local?.content ?? displayed(value.text));
        setCurrent({ value, content, reason: local?.reason ?? authorized?.reason ?? "", draftId });
      } catch (failure) {
        if (signal.aborted) return;
        if (local && (!(failure instanceof CaseError) || [401, 403, 404, 409].includes(failure.status)))
          changeScratch(undefined);
        if (!(failure instanceof CaseError && [413, 422].includes(failure.status))) throw failure;
        setError("This member is read only. Check the text size, encoding, portable content and line limit.");
      }
    });
  }
  function prepare(base: Current): Proposal {
    return {
      ...ids,
      parent_id: head,
      base_sha256: base.value.sha256,
      reason: base.reason.trim(),
      edits: [changeSpan(base.value.text, raw)],
    };
  }
  function check(base: Current, rollback: boolean) {
    setError("");
    const payload = rollback
      ? { ...ids, parent_id: head, target_id: target || null, reason: base.reason.trim() }
      : { ...prepare(base), draft_id: base.draftId };
    stage.inspect("Verifying exact replacement bytes and quality…", async (request, signal) => {
      try {
        const value = await request(rollback ? "edit_rollback_preview" : "edit_preview", payload, preview);
        await verifyBytes(value);
        signal.throwIfAborted();
        verify(
          match(value) &&
            value.parent_id === head &&
            value.base_sha256 === base.value.sha256 &&
            value.parent_snapshot_sha256 === base.value.snapshot_sha256 &&
            value.reason === base.reason.trim() &&
            value.operation === (rollback ? "rollback" : "publish") &&
            value.revision === copies.length + 1,
        );
        if (rollback) {
          verify(
            value.target_id === (target || null) &&
              value.sha256 === (target ? copies.find((row) => row.id === target)?.data.sha256 : member.sha256),
          );
        } else {
          const span = changeSpan(base.value.text, raw);
          verify(
            value.text === raw &&
              value.spans.length === 1 &&
              value.spans[0].start_byte === span.start_byte &&
              value.spans[0].end_byte === span.end_byte &&
              value.spans[0].replacement_bytes === new TextEncoder().encode(span.replacement).length,
          );
        }
        setProof({ payload, candidate: value });
      } catch (failure) {
        if (signal.aborted) return;
        if (!(failure instanceof CaseError && [413, 422].includes(failure.status))) throw failure;
        setError(
          "Cannot prepare this revision. Verify sanitized text, byte and line limits, and that the candidate differs from the current version.",
        );
      }
    });
  }
  function publish(value: Proof) {
    const rollback = value.candidate.operation === "rollback";
    stage.commit(
      rollback ? "edit_rollback" : "edit_publish",
      { ...value.payload, preview_sha256: value.candidate.preview_sha256 },
      "Rechecking and appending the revision…",
      () => {
        changeScratch(undefined);
        reset();
      },
    );
  }
  function save(base: Current) {
    stage.commit("edit_draft", prepare(base), "Saving a private draft…", () => {
      changeScratch(undefined);
      reset();
    });
  }
  if (current && proof)
    return (
      <ScrollTarget>
        <ProofView before={current.value} candidate={proof.candidate} />
        <div className="mt-4 flex flex-wrap gap-2">
          <Button variant="outline" disabled={busy} onClick={() => setProof(undefined)}>
            Return to editor
          </Button>
          <Button disabled={busy} onClick={() => publish(proof)}>
            {proof.candidate.operation === "rollback" ? "Confirm rollback" : "Publish copy"}
          </Button>
        </div>
      </ScrollTarget>
    );
  if (current)
    return (
      <ScrollTarget>
        <section aria-label="Detached copy editor" className="min-w-0 space-y-3 border-t pt-4">
          <h5 className="font-semibold text-base">Detached copy · {member.path}</h5>
          <p className="font-mono text-xs">Base {current.value.revision}</p>
          <p>
            Only this member changes in a new local revision. The original stays intact. Unsaved edits remain in memory.
          </p>
          <label className="grid min-w-0 gap-2" htmlFor="copy-source">
            Edited source
            <Textarea
              id="copy-source"
              spellCheck={false}
              disabled={busy}
              className="h-60 font-mono text-sm"
              value={current.content}
              onChange={(event) => edit({ ...current, content: event.target.value })}
            />
          </label>
          <p className="font-mono text-xs">
            {new TextEncoder().encode(raw).length} of 65,536 B · {member.encoding} · {member.newline}
          </p>
          {limit && <Notice>{limit}</Notice>}
          <label className="grid min-w-0 gap-1" htmlFor="copy-reason">
            Change reason
            <Input
              id="copy-reason"
              value={current.reason}
              maxLength={500}
              disabled={busy}
              onChange={(event) => edit({ ...current, reason: event.target.value })}
            />
          </label>
          {error && <Notice>{error}</Notice>}
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" disabled={busy} onClick={close}>
              Close editor
            </Button>
            <Button variant="outline" disabled={!canSave || !hasRoom} onClick={() => save(current)}>
              {current.draftId ? "Save as new draft" : "Save draft"}
            </Button>
            <Button disabled={!canSave || (!hasRoom && !current.draftId)} onClick={() => check(current, false)}>
              Preview copy
            </Button>
          </div>
          {!!head && (
            <div className="min-w-0 space-y-2 border-t pt-3">
              <p>
                Rollback appends a revision with the selected bytes. Enter a change reason and leave the current text
                unchanged.
              </p>
              <label className="grid min-w-0 gap-1">
                Rollback target
                <select
                  className="h-9 min-w-0 truncate rounded-lg border bg-background px-2"
                  disabled={busy || !!changed}
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                >
                  <option value="">Original member</option>
                  {copies.slice(1).map((row) => (
                    <option key={row.id} value={row.id}>
                      Revision {row.data.revision} · {row.data.sha256.slice(0, 12)}
                    </option>
                  ))}
                </select>
              </label>
              <Button
                variant="outline"
                disabled={busy || !hasRoom || !!changed || !current.reason.trim()}
                onClick={() => check(current, true)}
              >
                Preview rollback
              </Button>
            </div>
          )}
        </section>
      </ScrollTarget>
    );
  return (
    <section className="min-w-0 space-y-3 border-t pt-4" aria-label="Reversible copies">
      <h5 className="font-semibold text-base">Reversible copies</h5>
      {!canEdit && <p>Editing requires nonempty, consistent UTF-8 text up to 64 KiB and 2,000 lines.</p>}
      {canEdit && stage.canWrite && (
        <>
          {scratch && !local && <p>Finish the unsaved edit in its source member first.</p>}
          {changedHead && <Notice>The working revision changed. Unsaved edits cannot be applied to this head.</Notice>}
          {local ? (
            <div className="flex flex-wrap gap-2">
              <Button disabled={changedHead || busy} onClick={() => open(head)}>
                Resume unsaved edits
              </Button>
              <Button variant="outline" disabled={busy} onClick={close}>
                Discard unsaved edits
              </Button>
            </div>
          ) : (
            <Button disabled={!mayStart || !hasRoom} onClick={() => open(head)}>
              Prepare copy
            </Button>
          )}
        </>
      )}
      {error && <Notice>{error}</Notice>}
      {drafts.length > 0 && (
        <>
          <p>Private drafts are excluded from recovery packages. Publishing a resumed draft retires only that draft.</p>
          <ul className="divide-y">
            {drafts.map((row) => (
              <li key={row.id} className="flex flex-wrap items-center gap-2 py-2">
                <p className="min-w-0 flex-1 basis-48">
                  {date(row.at)} · {row.data.reason} {row.data.parent_id !== head && " · Base changed"}
                </p>
                <Button
                  variant="outline"
                  disabled={!mayStart || row.data.parent_id !== head}
                  onClick={() => open(head, row)}
                >
                  Resume draft
                </Button>
                <Button
                  variant="ghost"
                  disabled={busy || !stage.canWrite || !!scratch}
                  onClick={() => {
                    if (window.confirm("Discard this saved private draft?"))
                      stage.commit("edit_discard", { id: row.id }, "Discarding private draft…");
                  }}
                >
                  Discard draft
                </Button>
              </li>
            ))}
          </ul>
        </>
      )}
      {!!copies.length && (
        <ol className="divide-y">
          {copies.map((row) => (
            <li key={row.id} className="space-y-1 py-2">
              <p className="font-medium">
                Revision {row.data.revision} · {row.data.operation} · {date(row.at)}
              </p>
              <p>{row.data.reason}</p>
              <p className="font-mono text-xs">SHA-256 {row.data.sha256}</p>
              <Button variant="outline" disabled={busy} onClick={() => open(row.id, undefined, true)}>
                Open revision {row.data.revision}
              </Button>
            </li>
          ))}
        </ol>
      )}
      {historic && (
        <ScrollTarget>
          <p className="font-mono text-xs">{historic.revision}</p>
          <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md bg-muted p-3">{historic.text}</pre>
          <Button variant="outline" onClick={() => setHistoric(undefined)}>
            Close revision
          </Button>
        </ScrollTarget>
      )}
    </section>
  );
}
