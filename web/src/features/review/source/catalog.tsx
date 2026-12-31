import { useLayoutEffect, useRef, useState } from "react";

import { FileCode2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { type Artifact, CaseError, verify } from "@/features/cases/client";
import { date, Notice, size } from "@/features/cases/common";
import { containsOriginal, type OriginalPin, originLabel } from "@/features/cases/evidence";

import type { Stage } from "../stage-client";
import {
  type Coverage,
  historical,
  type Member,
  type Passage,
  records,
  resolveScan,
  type ScanTarget,
  type Selection,
  type Snapshot,
  scan,
  snapshot,
} from "./contracts";
import { type DraftMemory, Editor } from "./editor";
import { MemberInfo, Reader, readSource } from "./reader";

export function CoverageSummary({ value }: { value: Coverage }) {
  return (
    <div className="space-y-1">
      <p className="font-medium">
        {value.reviewed} of {value.planned} members reviewed · {value.eligible} eligible
      </p>
      <p className="text-muted-foreground text-xs">
        {value.skipped} skipped · {value.malformed} malformed · {value.truncated} truncated
      </p>
      {!value.reviewed && <Notice>No members could be reviewed. No quality assessment is available.</Notice>}
    </div>
  );
}

function Summary({ data }: { data: Snapshot }) {
  return (
    <div className="min-w-0 space-y-1">
      <h4 className="font-semibold text-base">
        {data.repository} · {data.members.length} file{data.members.length === 1 ? "" : "s"} · {size(data.total_bytes)}
      </h4>
      <p>
        Issuer {data.issuer} · {data.enumeration.replaceAll("_", " ")}
      </p>
      <p>{data.revision ? `Asserted upstream revision ${data.revision}` : "No upstream revision asserted"}</p>
      <p className="font-mono text-muted-foreground text-xs">{data.local_revision}</p>
      <details className="text-muted-foreground text-xs">
        <summary className="cursor-pointer">Tree and manifest digests</summary>
        <p className="font-mono">Tree SHA-256 {data.tree_sha256}</p>
        <p className="font-mono">Manifest SHA-256 {data.manifest_sha256}</p>
      </details>
    </div>
  );
}

function exclusion(origin: Artifact, mode: Selection["mode"]) {
  if (origin.publication_status !== "committed") return "Not committed";
  if (mode === "bundle" && !/\.json$/i.test(origin.original_name)) return "JSON bundle required";
  if (mode === "files" && origin.bytes > 1048576) return "Member exceeds 1 MiB";
  if (mode === "files" && /[^ -~]/.test(origin.original_name)) return "ASCII path required";
  return "";
}

export type IntakeDraft = { mode: Selection["mode"]; repository: string; revision: string; picked: string[] };
export type IntakeMemory = { intake?: IntakeDraft; setIntake: (value?: IntakeDraft) => void };

function Intake({
  stage,
  origins,
  commit,
  intake,
  setIntake,
}: IntakeMemory & { stage: Stage; origins: Artifact[]; commit: (id: string) => void }) {
  const { mode = "files", repository = "", revision = "", picked = [] } = intake ?? {};
  function edit(change: Partial<IntakeDraft>) {
    const next = { mode, repository, revision, picked, ...change };
    setIntake(next.repository || next.revision || next.picked.length || next.mode !== "files" ? next : undefined);
  }
  const [preview, setPreview] = useState<Snapshot>();
  const [error, setError] = useState("");
  const selected = origins.filter((origin) => picked.includes(origin.id));
  const total = selected.reduce((sum, origin) => sum + origin.bytes, 0);
  const collision = new Set(selected.map((origin) => origin.original_name.toLowerCase())).size !== picked.length;
  const invalidRevision = !!revision && !/^[a-fA-F0-9]{40}([a-fA-F0-9]{24})?$/.test(revision);
  const blocked =
    stage.busy ||
    !picked.length ||
    !repository.trim() ||
    invalidRevision ||
    collision ||
    picked.length > 32 ||
    (mode === "files" && total > 8388608);
  function prepare() {
    const selection: Selection = {
      mode,
      repository: repository.trim(),
      revision: revision.toLowerCase() || null,
      origins: selected.map(({ id, sha256, revision }) => ({
        association_id: id,
        association_revision: revision,
        sha256,
      })),
    };
    setError("");
    stage.inspect("Verifying selected source…", async (request, signal) => {
      try {
        const result = await request("source_preview", selection, snapshot);
        signal.throwIfAborted();
        const actual = result.selection;
        verify(
          actual.repository === selection.repository &&
            actual.mode === mode &&
            actual.revision === selection.revision &&
            actual.origins.length === selected.length &&
            selected.every((origin) =>
              actual.origins.some(
                (pin) =>
                  pin.association_id === origin.id &&
                  pin.association_revision === origin.revision &&
                  pin.sha256 === origin.sha256,
              ),
            ),
        );
        setPreview(result);
      } catch (failure) {
        if (signal.aborted) return;
        if (!(failure instanceof CaseError && [413, 422].includes(failure.status))) throw failure;
        setError("No snapshot was added. Check portable ASCII paths, file sizes, bundle structure and revision.");
      }
    });
  }
  function publish(value: Snapshot) {
    stage.commit(
      "source_commit",
      { ...value.selection, manifest_sha256: value.manifest_sha256 },
      "Committing immutable snapshot…",
      (id) => {
        setIntake(undefined);
        setPreview(undefined);
        commit(id);
      },
    );
  }
  return (
    <section aria-label="Add snapshot" className="min-w-0 space-y-3 border-t pt-4">
      <h4 className="font-semibold text-base">Add a source snapshot</h4>
      <p>
        Choose only committed evidence. No other folders, repositories or programs are opened. Source stays in this
        local profile.
      </p>
      {preview ? (
        <>
          <Summary data={preview} />
          <p>Only the listed members will be included. No path was renamed.</p>
          <ul className="max-h-60 divide-y overflow-y-auto rounded-lg border">
            {preview.members.map((member) => (
              <li key={member.id} className="p-3">
                <MemberInfo member={member} />
              </li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" disabled={!!stage.busy} onClick={() => setPreview(undefined)}>
              Change selection
            </Button>
            <Button disabled={!!stage.busy || !stage.data.remaining_records} onClick={() => publish(preview)}>
              Commit snapshot
            </Button>
          </div>
        </>
      ) : (
        <>
          <div className="grid min-w-0 gap-3 lg:grid-cols-2">
            <label htmlFor="repository-label" className="grid min-w-0 gap-1">
              Repository label
              <Input
                id="repository-label"
                value={repository}
                maxLength={100}
                disabled={!!stage.busy}
                onChange={(event) => edit({ repository: event.target.value })}
                placeholder="Training handbook"
              />
            </label>
            <label htmlFor="asserted-revision" className="grid min-w-0 gap-1">
              Asserted revision
              <Input
                id="asserted-revision"
                value={revision}
                maxLength={64}
                disabled={!!stage.busy}
                onChange={(event) => edit({ revision: event.target.value })}
                placeholder="Optional full commit ID"
              />
            </label>
          </div>
          {invalidRevision && <p role="alert">Enter 40 or 64 hexadecimal characters or leave the revision blank.</p>}
          <fieldset className="flex min-w-0 flex-wrap gap-3" disabled={!!stage.busy}>
            <legend className="mb-2 font-medium">Selection</legend>
            {(["files", "bundle"] as const).map((kind) => (
              <label key={kind} className="flex items-center gap-2">
                <input
                  name="source-mode"
                  type="radio"
                  checked={mode === kind}
                  onChange={() => {
                    edit({ picked: [], mode: kind });
                    setError("");
                  }}
                />
                {kind === "files" ? "Explicit files" : "Verified JSON bundle"}
              </label>
            ))}
          </fieldset>
          <p className="text-muted-foreground text-xs">
            Use portable ASCII paths and no archives. Up to 32 linked members across snapshots, 1 MiB per member and 8
            MiB per snapshot.
          </p>
          {!origins.length && <p>Attach files in case notes or add the training files in Linked evidence.</p>}
          <div className="max-h-56 divide-y overflow-auto">
            {origins.map((origin) => {
              const issue = exclusion(origin, mode);
              const checked = picked.includes(origin.id);
              return (
                <label className="flex min-w-0 items-center gap-3 py-2" key={origin.id}>
                  <input
                    type={mode === "bundle" ? "radio" : "checkbox"}
                    checked={checked}
                    aria-label={origin.original_name}
                    name="snapshot-files"
                    disabled={!!stage.busy || !!issue || (!checked && picked.length >= 32)}
                    onChange={() => {
                      if (mode === "bundle") edit({ picked: [origin.id] });
                      else edit({ picked: checked ? picked.filter((id) => id !== origin.id) : [...picked, origin.id] });
                    }}
                  />
                  <span>
                    {origin.original_name} · {size(origin.bytes)} · {origin.id.slice(0, 8)} {issue && ` · ${issue}`}
                  </span>
                </label>
              );
            })}
          </div>
          <p>
            {picked.length} selected · {size(total)}
          </p>
          {collision && <Notice>Two selected files have the same name. Choose one version.</Notice>}
          {total > 8388608 && mode === "files" && <Notice>Selected members exceed 8 MiB.</Notice>}
          {error && <Notice>{error}</Notice>}
          <Button disabled={!!blocked} onClick={prepare}>
            Preview snapshot
          </Button>
        </>
      )}
    </section>
  );
}

export function Source({
  original,
  clearOriginal,
  openExercise,
  intake,
  setIntake,
  target,
  openScan,
  stage,
  origins,
  scratch,
  changeScratch,
}: DraftMemory &
  IntakeMemory & {
    stage: Stage;
    target?: ScanTarget;
    original?: OriginalPin;
    clearOriginal: () => void;
    openScan: (target: ScanTarget) => void;
    origins: Artifact[];
    openExercise?: (source: { snapshot_id: string; member_id: string }) => void;
  }) {
  const allSnapshots = records(stage.data.items, "snapshot", snapshot);
  const snapshots = original ? allSnapshots.filter((row) => containsOriginal(row.data, original)) : allSnapshots;
  const [selected, setSelected] = useState<string | undefined>(scratch?.snapshot_id ?? target?.snapshotId);
  const [filter, setFilter] = useState("");
  const [opened, setOpened] = useState<{ member: Member; initial?: Passage }>();
  const returnTo = useRef<string | undefined>(undefined);
  const current = snapshots.find((entry) => entry.id === selected) ?? snapshots[0];
  const checks = records(stage.data.items, "scan", scan);
  const outcome = target ? resolveScan(target, allSnapshots, checks) : undefined;
  const selectedTarget = target && current && target.snapshotId === current.id ? target : undefined;
  const review = selectedTarget ? outcome?.result : checks.find((item) => item.data.snapshot_id === current?.id);
  useLayoutEffect(() => {
    if (opened || !returnTo.current || stage.busy) return;
    document.getElementById(`member-${returnTo.current}`)?.focus();
    returnTo.current = undefined;
  }, [opened, stage.busy]);
  function select(id: string) {
    setSelected(id);
    setFilter("");
    setOpened(undefined);
  }
  function open(member: Member) {
    if (member.encoding === "binary" || !member.bytes) {
      stage.recheck(() => setOpened({ member }));
      return;
    }
    stage.inspect("Checking the selected member…", async (request, signal) => {
      const initial = await readSource(request, signal, current.id, member, {});
      signal.throwIfAborted();
      setOpened({ member, initial });
    });
  }
  if (opened && current)
    return (
      <>
        <Reader
          stage={stage}
          snapshotId={current.id}
          member={opened.member}
          initial={opened.initial}
          scan={review?.data}
          close={() => {
            if (stage.busy) return;
            returnTo.current = opened.member.id;
            setOpened(undefined);
          }}
        />
        {openExercise && opened.member.path === "training.txt" && current.data.members.length === 1 && (
          <Button
            type="button"
            variant="outline"
            disabled={!!stage.busy || !!scratch}
            onClick={() => openExercise({ snapshot_id: current.id, member_id: opened.member.id })}
          >
            Open trusted workspace
          </Button>
        )}
        <Editor
          stage={stage}
          snapshotId={current.id}
          member={opened.member}
          scratch={scratch}
          changeScratch={changeScratch}
        />
      </>
    );
  const members = current?.data.members.filter(
    (member) => member.path.toLowerCase().includes(filter.toLowerCase()) || member.id === filter,
  );
  return (
    <div className="min-w-0 space-y-4">
      {original && (
        <div className="space-y-2">
          <p role="status">
            {snapshots.length} matching snapshots for origin {originLabel(original.id, origins)} · v{original.revision}{" "}
            · original bytes [{original.start}, {original.end})
          </p>
          <p className="text-muted-foreground text-xs">
            The range belongs to the original. Detached edits and rollback copies keep separate revisions.
          </p>
          <Button variant="outline" disabled={!!stage.busy} onClick={clearOriginal}>
            Show all source revisions
          </Button>
        </div>
      )}
      {!original && !current && <p>No source snapshots in this case.</p>}
      {outcome && !stage.busy && <p role="status">{outcome.message}</p>}
      {scratch && (
        <Notice>Unsaved changes remain in memory. Reopen the edited member to resume, save or discard them.</Notice>
      )}
      {current && (
        <>
          <label className="grid min-w-0 gap-1">
            Source revision
            <select
              className="h-9 w-full min-w-0 truncate rounded-md border bg-background px-2"
              disabled={!!stage.busy}
              value={current.id}
              onChange={(event) => {
                const id = event.target.value;
                stage.recheck(() => select(id));
              }}
            >
              {snapshots.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  #{entry.seq} · {entry.data.repository} · {entry.data.snapshot_sha256.slice(0, 12)} · {date(entry.at)}
                </option>
              ))}
            </select>
          </label>
          <Summary data={current.data} />
          {historical(current, allSnapshots) && (
            <p>A newer snapshot exists for this repository. These members and any observations are historical.</p>
          )}
          <Input
            disabled={!!stage.busy}
            aria-label="Filter members"
            placeholder="Filter by path or exact member ID"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
          />
          {!members.length && <p>No member matches this path or ID.</p>}
          <ul className="max-h-80 divide-y overflow-auto">
            {members.map((member) => {
              const result = review?.data.members.find((row) => row.member_id === member.id);
              return (
                <li key={member.id} className="flex min-w-0 flex-wrap items-center gap-3 py-3">
                  <div className="min-w-0 flex-1 basis-52">
                    <MemberInfo member={member} />
                    {scratch?.snapshot_id === current.id && scratch.member_id === member.id && <p>Unsaved changes</p>}
                    {result && (
                      <p className="mt-1 text-xs">
                        Python · {result.outcome.replaceAll("_", " ")} {result.reason?.replaceAll("_", " ")}
                      </p>
                    )}
                  </div>
                  <Button
                    id={`member-${member.id}`}
                    disabled={!!stage.busy}
                    variant="outline"
                    onClick={() => open(member)}
                  >
                    <FileCode2 /> Open member
                  </Button>
                </li>
              );
            })}
          </ul>
          {review ? (
            <div className="space-y-2">
              <CoverageSummary value={review.data.coverage} />
              <p>{review.data.findings.length} observations · Open Source findings for evidence and decisions.</p>
              <Button
                variant="outline"
                disabled={!!stage.busy}
                onClick={() =>
                  openScan(
                    selectedTarget ?? {
                      state: "saved",
                      id: review.id,
                      snapshotId: current.id,
                      digest: current.data.snapshot_sha256,
                    },
                  )
                }
              >
                Open scan findings
              </Button>
            </div>
          ) : (
            stage.canWrite &&
            (!selectedTarget || ["stale", "failed", "capacity"].includes(selectedTarget.state)) && (
              <div className="space-y-2">
                <p>
                  Check Python syntax and wildcard imports without running the files. Files over 64 KiB are outside scan
                  coverage.
                </p>
                <Button
                  disabled={!!stage.busy || !stage.data.remaining_records}
                  onClick={() => stage.scanPython(current)}
                >
                  Scan Python
                </Button>
              </div>
            )
          )}
        </>
      )}
      {stage.canWrite && !original && (
        <Intake stage={stage} origins={origins} commit={select} intake={intake} setIntake={setIntake} />
      )}
    </div>
  );
}
