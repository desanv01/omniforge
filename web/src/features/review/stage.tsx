import { useEffect, useState } from "react";

import {
  Activity as ActivityIcon,
  AppWindow,
  FileArchive,
  FileCode2,
  Link2,
  ListChecks,
  Network,
  RefreshCw,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import type { Artifact, CaseRecord } from "@/features/cases/client";
import { date, Notice, size, type WorkspaceProps } from "@/features/cases/common";
import type { OriginalPin } from "@/features/cases/evidence";

import type { EvidenceLink } from "./api";
import { Browser } from "./browser";
import { dismissReview, type Write } from "./navigation";
import { Relationships, type RelationTarget } from "./relations/workspace";
import { Reports } from "./reports";
import { type IntakeMemory, Source } from "./source/catalog";
import type { ScanTarget } from "./source/contracts";
import type { DraftMemory } from "./source/editor";
import { Findings, type ReviewDraft } from "./source/findings";
import { activityPage, type Stage, type StageState, useStage } from "./stage-client";

export const stages = [
  "Linked evidence",
  "Browser",
  "Source",
  "Source findings",
  "Relationships",
  "Activity",
  "Review report and package",
] as const;
const icons = [Link2, AppWindow, FileCode2, ListChecks, Network, ActivityIcon, FileArchive];
export type StageName = (typeof stages)[number];
export function focusTab(name: StageName) {
  document.getElementById(`review-tab-${stages.indexOf(name)}`)?.focus();
}
export function StageTabs({
  active,
  change,
  locked,
}: {
  active: StageName;
  change: (name: StageName) => void;
  locked: boolean;
}) {
  return (
    <div role="tablist" aria-label="Review tools" className="flex flex-wrap gap-1 border-b pb-2">
      {stages.map((name, index) => {
        const Icon = icons[index];
        return (
          <Button
            role="tab"
            id={`review-tab-${index}`}
            aria-controls="review-panel"
            aria-selected={active === name}
            disabled={locked && active !== name}
            aria-describedby={locked ? "review-navigation" : undefined}
            tabIndex={active === name ? 0 : -1}
            key={name}
            variant={active === name ? "secondary" : "ghost"}
            onClick={() => change(name)}
            onKeyDown={(event) => {
              const options: Record<string, number> = {
                ArrowRight: (index + 1) % stages.length,
                ArrowLeft: (index + stages.length - 1) % stages.length,
                Home: 0,
                End: stages.length - 1,
              };
              const target = options[event.key];
              if (target === undefined) return;
              event.preventDefault();
              if (locked) return;
              change(stages[target]);
              document.getElementById(`review-tab-${target}`)?.focus();
            }}
          >
            <Icon aria-hidden /> {name}
          </Button>
        );
      })}
    </div>
  );
}

function Activity({ stage }: { stage: Stage }) {
  const [rows, setRows] = useState(stage.data.activity);
  const [cursor, setCursor] = useState(stage.data.next_cursor);
  function more() {
    stage.inspect("Checking more activity…", async (request, signal) => {
      const page = await request("activity", { cursor }, activityPage);
      signal.throwIfAborted();
      setRows([...rows, ...page.activity]);
      setCursor(page.next_cursor);
    });
  }
  return (
    <section aria-label="Review activity" className="space-y-3">
      <p className="text-muted-foreground">
        Closing a view stops the display. Check the latest receipt to confirm whether a task finished or stopped.
      </p>
      {rows.length === 0 && <p>No Review activity recorded.</p>}
      <ol className="divide-y">
        {rows.map((row) => (
          <li key={`${row.id}/${row.status}/${row.at}`} className="flex flex-wrap items-center gap-3 py-3">
            <div className="min-w-0 flex-1 basis-52">
              <p className="font-medium capitalize">
                {row.action.replaceAll("_", " ")} · {row.status.replaceAll("_", " ")}
              </p>
              <p className="text-muted-foreground text-xs">
                {date(row.at)} · {row.id.slice(0, 8)}
              </p>
            </div>
            {stage.canWrite && row.status === "planned" && ["admit", "observe"].includes(row.action) && (
              <Button
                variant="outline"
                disabled={!!stage.busy}
                onClick={() => stage.commit("decline", { approval_id: row.id }, "Declining preview…")}
              >
                Decline
              </Button>
            )}
            {stage.canWrite && row.status === "running" && row.action === "observe" && !stage.observing && (
              <Button
                variant="outline"
                disabled={!!stage.busy}
                onClick={() => stage.commit("cancel", { approval_id: row.id }, "Requesting cancellation…")}
              >
                Cancel observation
              </Button>
            )}
          </li>
        ))}
      </ol>
      {cursor && (
        <Button variant="outline" disabled={!!stage.busy} onClick={more}>
          Show more activity
        </Button>
      )}
    </section>
  );
}

type StageProps = WorkspaceProps &
  IntakeMemory &
  DraftMemory & {
    item: CaseRecord;
    original?: OriginalPin;
    clearOriginal: () => void;
    origins: Artifact[];
    links: EvidenceLink[];
    initialState?: StageState;
    relationTarget?: RelationTarget;
    draft?: ReviewDraft;
    changeDraft: (value?: ReviewDraft) => void;
    accessRevision: string;
    setWrite: (write: Write) => void;
    scanTarget?: ScanTarget;
    setScanTarget: (target?: ScanTarget) => void;
    openScan: (target: ScanTarget) => void;
    stage: Exclude<StageName, "Linked evidence">;
    openExercise?: (source: { snapshot_id: string; member_id: string }) => void;
    recording?: File;
    setRecording: (file?: File) => void;
    close: () => void;
    refreshAccess: () => void;
  };
export function ReviewStage(props: StageProps) {
  const work = useStage(props);
  const { data, busy, error, status, observing, canceling, refresh } = work;
  const { stage, recording, setRecording, close } = props;
  useEffect(() => {
    function dismiss(event: KeyboardEvent) {
      if (dismissReview(event)) close();
    }
    window.addEventListener("keydown", dismiss);
    return () => window.removeEventListener("keydown", dismiss);
  }, [close]);
  return (
    <div className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        {data && (
          <span className="text-muted-foreground text-xs">
            Remaining capacity · {size(data.remaining_bytes)} · {data.remaining_records} records
          </span>
        )}
        <Button
          disabled={!!busy}
          variant="outline"
          onClick={error || stage === "Relationships" ? props.refreshAccess : refresh}
        >
          <RefreshCw /> Refresh review
        </Button>
      </div>
      <p role="status" className="text-muted-foreground empty:hidden">
        {busy || status}
      </p>
      {observing && (
        <Button variant="outline" disabled={canceling} onClick={work.cancel}>
          Cancel observation
        </Button>
      )}
      {error && <Notice>{error}</Notice>}
      {data && stage === "Browser" && (
        <Browser stage={{ ...work, data }} recording={recording} setRecording={setRecording} />
      )}
      {data && stage === "Source" && (
        <Source
          original={props.original}
          clearOriginal={props.clearOriginal}
          intake={props.intake}
          setIntake={props.setIntake}
          target={props.scanTarget}
          openScan={props.openScan}
          openExercise={props.openExercise}
          stage={{ ...work, data }}
          origins={props.origins}
          scratch={props.scratch}
          changeScratch={props.changeScratch}
        />
      )}
      {data && stage === "Source findings" && (
        <Findings
          stage={{ ...work, data }}
          draft={props.draft}
          change={props.changeDraft}
          target={props.scanTarget}
          clearTarget={() => props.setScanTarget()}
        />
      )}
      {data && stage === "Relationships" && (
        <Relationships
          key={props.relationTarget && `${props.relationTarget.selection}/${props.relationTarget.root}`}
          stage={{ ...work, data }}
          links={props.links}
          relationTarget={props.relationTarget}
        />
      )}
      {data && stage === "Activity" && <Activity key={data.version} stage={{ ...work, data }} />}
      {data && stage === "Review report and package" && (
        <Reports stage={{ ...work, data }} api={props.api} item={props.item} accessRevision={props.accessRevision} />
      )}
    </div>
  );
}
