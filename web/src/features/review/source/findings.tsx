import { useLayoutEffect, useRef, useState } from "react";

import { ArrowLeft } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CaseError, verify } from "@/features/cases/client";
import { date, Notice, ScrollTarget } from "@/features/cases/common";

import type { Stage } from "../stage-client";
import { CoverageSummary } from "./catalog";
import {
  type Citation,
  type Decision,
  decision,
  type Finding,
  historical,
  type Passage,
  pinOf,
  type RecordOf,
  records,
  resolveScan,
  type Scan,
  type ScanTarget,
  type Snapshot,
  scan,
  severities,
  snapshot,
  verdicts,
} from "./contracts";
import { Excerpt, readSource, TextLookup } from "./reader";

const picker = "h-9 w-full min-w-0 truncate rounded-lg border bg-background px-2";
export type ReviewDraft = Omit<Decision, "contradiction">;
type Props = { stage: Stage; draft?: ReviewDraft; change: (next?: ReviewDraft) => void };
type Evidence = { pin: Citation; value: Passage };

function Contrary({
  stage,
  snapshots,
  select,
}: {
  stage: Stage;
  snapshots: RecordOf<Snapshot>[];
  select: (next?: Evidence) => void;
}) {
  const [key, setKey] = useState("");
  const [error, setError] = useState("");
  const choices = snapshots.flatMap((row) =>
    row.data.members
      .filter((member) => member.bytes && member.encoding !== "binary")
      .map((member) => ({
        key: `${row.id}/${member.id}`,
        row,
        member,
      })),
  );
  const active = choices.find((item) => item.key === key);
  return (
    <div className="space-y-2">
      <label className="grid min-w-0 gap-1">
        Contrary source
        <select
          className={picker}
          disabled={!!stage.busy}
          value={key}
          onChange={(event) => {
            setKey(event.target.value);
            select();
            setError("");
          }}
        >
          <option value="">No contrary citation</option>
          {choices.map((item) => (
            <option key={item.key} value={item.key}>
              #{item.row.seq} · {item.row.data.repository} · {item.member.path}
            </option>
          ))}
        </select>
      </label>
      {active && (
        <TextLookup
          key={key}
          disabled={!!stage.busy}
          lookup={(query) => {
            setError("");
            select();
            stage.inspect("Rechecking contrary evidence…", async (request, signal) => {
              try {
                const value = await readSource(request, signal, active.row.id, active.member, query);
                signal.throwIfAborted();
                select({ pin: pinOf(active.row.id, active.member.id, value), value });
              } catch (failure) {
                if (signal.aborted) return;
                if (!(failure instanceof CaseError && failure.status === 422)) throw failure;
                setError("This occurrence is unavailable. Try a different passage.");
              }
            });
          }}
        />
      )}
      {error && <p role="alert">{error}</p>}
    </div>
  );
}

function History({
  stage,
  entry,
  snapshots,
}: {
  stage: Stage;
  entry: RecordOf<Decision>;
  snapshots: RecordOf<Snapshot>[];
}) {
  const [opened, setOpened] = useState<Passage>();
  const value = entry.data;
  const pin = value.contradiction;
  const row = snapshots.find((item) => item.id === pin?.snapshot_id);
  const member = row?.data.members.find((item) => item.id === pin?.member_id);
  return (
    <li className="min-w-0 space-y-2 py-3">
      <p className="font-medium">
        Review {value.revision} · {value.status} · {value.severity} severity
      </p>
      <p className="text-muted-foreground text-xs">{date(entry.at)} · case owner</p>
      <p>{value.reason}</p>
      {pin && row && member && (
        <>
          <p>
            Contrary citation · #{row.seq} · {member.path} · [{pin.start_byte}, {pin.end_byte})
          </p>
          <Button
            variant="outline"
            disabled={!!stage.busy}
            onClick={() => {
              setOpened(undefined);
              stage.inspect("Reopening the cited passage…", async (request, signal) => {
                const excerpt = await readSource(request, signal, row.id, member, {
                  start_byte: pin.start_byte,
                  end_byte: pin.end_byte,
                });
                signal.throwIfAborted();
                verify(excerpt.passage_sha256 === pin.passage_sha256);
                setOpened(excerpt);
              });
            }}
          >
            Open contrary passage
          </Button>
          {opened && <Excerpt value={opened} />}
        </>
      )}
    </li>
  );
}

function ReviewForm({
  stage,
  draft,
  change,
  finding,
  review,
  snapshots,
  support,
  revision,
}: Props & {
  finding: Finding;
  review: RecordOf<Scan>;
  snapshots: RecordOf<Snapshot>[];
  support: Citation;
  revision: number;
}) {
  const [contrary, setContrary] = useState<Evidence>();
  const initial: ReviewDraft = {
    scan_id: review.id,
    finding_id: finding.id,
    revision,
    status: "unresolved",
    severity: finding.severity,
    reason: "",
  };
  const current = draft ?? initial;
  const duplicate = contrary && JSON.stringify(contrary.pin) === JSON.stringify(support);
  if (current.revision !== revision || current.scan_id !== review.id || current.finding_id !== finding.id)
    return (
      <Notice>
        A newer review exists.{" "}
        <Button variant="outline" onClick={() => change()}>
          Discard old draft
        </Button>
      </Notice>
    );
  return (
    <section aria-label="Record a decision" className="min-w-0 space-y-3 border-t pt-4">
      <h5 className="font-semibold text-base">Add review {revision}</h5>
      <div className="grid min-w-0 gap-3 sm:grid-cols-2">
        <label className="grid min-w-0 gap-1">
          Review status
          <select
            className={picker}
            disabled={!!stage.busy}
            value={current.status}
            onChange={(event) => change({ ...current, status: event.target.value as Decision["status"] })}
          >
            {verdicts.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </label>
        <label className="grid min-w-0 gap-1">
          Review severity
          <select
            className={picker}
            disabled={!!stage.busy}
            value={current.severity}
            onChange={(event) => change({ ...current, severity: event.target.value as Decision["severity"] })}
          >
            {severities.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </label>
      </div>
      {current.status === "retest" && <p>Retest reruns the passive check on this same snapshot.</p>}
      <Contrary stage={stage} snapshots={snapshots} select={setContrary} />
      {contrary && <Excerpt value={contrary.value} />}
      {duplicate && <Notice>Choose a different passage for the contrary evidence.</Notice>}
      <label className="grid min-w-0 gap-1" htmlFor="review-reason">
        Review reason
        <Input
          id="review-reason"
          disabled={!!stage.busy}
          value={current.reason}
          maxLength={500}
          onChange={(event) => change({ ...current, reason: event.target.value })}
        />
      </label>
      <p className="text-muted-foreground text-xs">
        Up to 500 characters. Omit private paths, addresses and secrets. Each decision preserves earlier reviews.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          disabled={!!stage.busy || !stage.data.remaining_records || !!duplicate || !current.reason.trim()}
          onClick={() => {
            stage.commit(
              "source_review",
              { ...current, reason: current.reason.trim(), contradiction: contrary?.pin ?? null },
              "Rechecking evidence and saving review…",
              () => change(),
            );
          }}
        >
          Save review
        </Button>
        {draft && (
          <Button
            variant="ghost"
            disabled={!!stage.busy}
            onClick={() => {
              change();
              setContrary(undefined);
            }}
          >
            Discard review draft
          </Button>
        )}
      </div>
    </section>
  );
}

export function Findings(props: Props & { target?: ScanTarget; clearTarget: () => void }) {
  const { stage, draft, change, target, clearTarget } = props;
  const snapshots = records(stage.data.items, "snapshot", snapshot);
  const reviews = records(stage.data.items, "scan", scan);
  const history = records(stage.data.items, "decision", decision);
  const outcome = target ? resolveScan(target, snapshots, reviews) : undefined;
  const [chosen, setChosen] = useState<string>();
  const [opened, setOpened] = useState<{ scanId: string; finding: Finding; value: Passage }>();
  const returnTo = useRef<string | undefined>(undefined);
  const pinned = opened?.scanId ?? draft?.scan_id ?? chosen;
  const requested = outcome ? outcome.result : reviews[0];
  const current = pinned ? reviews.find((row) => row.id === pinned) : requested;
  const source = snapshots.find((row) => row.id === current?.data.snapshot_id);
  useLayoutEffect(() => {
    if (opened || !returnTo.current || stage.busy) return;
    document.getElementById(`finding-${returnTo.current}`)?.focus();
    returnTo.current = undefined;
  }, [opened, stage.busy]);
  if (draft && outcome && outcome.result?.id !== draft.scan_id)
    return (
      <Notice>
        {outcome.message} Your draft is for a different check.
        <Button variant="outline" onClick={clearTarget}>
          Return to draft
        </Button>
        <Button variant="outline" onClick={() => change()}>
          Discard review draft
        </Button>
      </Notice>
    );
  if (!current && (outcome || pinned))
    return (
      <Notice>
        {pinned ? "The selected check is unavailable. Refresh Review before continuing." : outcome?.message}
        {!pinned && !!reviews.length && (
          <Button variant="outline" onClick={clearTarget}>
            Browse other checks
          </Button>
        )}
      </Notice>
    );
  if (!current) return <p>No passive checks recorded. Select a revision in Source and choose Scan Python.</p>;
  if (!source) return <Notice>The source revision is unavailable. Refresh Review before continuing.</Notice>;
  const entries = history.filter(
    (row) => row.data.scan_id === current.id && row.data.finding_id === opened?.finding.id,
  );
  function open(finding: Finding) {
    if (!source || !current) return;
    const member = source.data.members.find((item) => item.id === finding.member_id);
    if (!member) return;
    stage.inspect("Checking supporting passage…", async (request, signal) => {
      const value = await readSource(request, signal, source.id, member, {
        start_byte: finding.start_byte,
        end_byte: finding.end_byte,
      });
      signal.throwIfAborted();
      verify(value.passage_sha256 === finding.passage_sha256);
      setOpened({ scanId: current.id, finding, value });
    });
  }
  function close() {
    if (draft && !window.confirm("Discard this unsaved review?")) return;
    returnTo.current = opened?.finding.id;
    change();
    setOpened(undefined);
  }
  const stale = historical(source, snapshots);
  const summary = (
    <div className="space-y-2">
      <p className="font-medium">
        #{source.seq} · {source.data.repository} · {current.data.method} {current.data.version}
      </p>
      <p className="font-mono text-muted-foreground text-xs">{source.data.local_revision}</p>
      {stale && <p className="font-medium">Historical check · A newer snapshot exists for this repository.</p>}
      <CoverageSummary value={current.data.coverage} />
    </div>
  );
  if (opened)
    return (
      <ScrollTarget>
        <section
          className="min-w-0 space-y-4"
          aria-label="Finding evidence"
          onKeyDown={(event) => {
            if (event.key === "Escape") {
              event.preventDefault();
              close();
            }
          }}
        >
          <Button variant="outline" disabled={!!stage.busy} onClick={close}>
            <ArrowLeft /> Back to findings
          </Button>
          {summary}
          <h4 className="font-semibold text-base">{opened.finding.message}</h4>
          <p>
            Automated observation · {opened.finding.severity} severity ·{" "}
            {opened.finding.confidence.replaceAll("_", " ")}
          </p>
          <p className="font-mono text-xs">Finding {opened.finding.id}</p>
          <p className="font-medium">
            Supporting passage · {source.data.members.find((row) => row.id === opened.finding.member_id)?.path}
          </p>
          <Excerpt value={opened.value} />
          <section aria-label="Review history">
            <h5 className="font-semibold text-base">Review history</h5>
            {!entries.length && <p>No owner decision yet.</p>}
            <ol className="divide-y">
              {entries.map((entry) => (
                <History stage={stage} key={entry.id} snapshots={snapshots} entry={entry} />
              ))}
            </ol>
          </section>
          {stage.canWrite && (
            <ReviewForm
              key={entries.length}
              {...props}
              snapshots={snapshots}
              review={current}
              finding={opened.finding}
              support={pinOf(source.id, opened.finding.member_id, opened.value)}
              revision={(entries[0]?.data.revision ?? 0) + 1}
            />
          )}
        </section>
      </ScrollTarget>
    );
  return (
    <div className="min-w-0 space-y-4">
      {outcome && <p role="status">{outcome.message}</p>}
      <label className="grid min-w-0 gap-1">
        Passive check
        <select
          className={picker}
          disabled={!!stage.busy || !!draft}
          value={current.id}
          onChange={(event) => {
            const id = event.target.value;
            stage.recheck(() => {
              setChosen(id);
              clearTarget();
            });
          }}
        >
          {reviews.map((row) => (
            <option key={row.id} value={row.id}>
              #{row.seq} · {date(row.at)} · {row.data.findings.length} observations
            </option>
          ))}
        </select>
      </label>
      {summary}
      {draft && (
        <Notice>
          Reopen the finding to resume the reason. Recheck any contrary passage before saving.{" "}
          <Button variant="outline" onClick={() => change()}>
            Discard review draft
          </Button>
        </Notice>
      )}
      {!current.data.findings.length && !!current.data.coverage.reviewed && (
        <p>No wildcard imports found in reviewed members. Other quality issues remain outside this check.</p>
      )}
      <ol className="divide-y">
        {current.data.findings.map((finding) => {
          const latest = history.find(
            (item) => item.data.scan_id === current.id && item.data.finding_id === finding.id,
          );
          return (
            <li key={finding.id} className="flex flex-wrap items-center gap-3 py-3">
              <div className="min-w-0 flex-1 basis-56">
                <p className="font-medium">{finding.message}</p>
                <p className="text-muted-foreground text-xs">
                  {source.data.members.find((member) => member.id === finding.member_id)?.path} · bytes [
                  {finding.start_byte}, {finding.end_byte}) · {latest?.data.status ?? "Unreviewed"}
                </p>
              </div>
              <Button
                variant="outline"
                id={`finding-${finding.id}`}
                disabled={!!stage.busy || (!!draft && draft.finding_id !== finding.id)}
                onClick={() => open(finding)}
              >
                Open finding
              </Button>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
