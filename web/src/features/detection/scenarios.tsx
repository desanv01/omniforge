import { useCallback, useEffect, useState } from "react";

import { ArrowLeft, Plus } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Notice, ScrollTarget } from "@/features/cases/common";

import { selectClass } from "./editor";
import { Choice, CitationLink, label, type ResearchProps, Time } from "./research";
import type { AdvisorySeed } from "./research-contracts";
import { type Review, type Scenario, type ScenarioList, scenarios } from "./scenario-api";
import { DefinitionEditor } from "./scenario-editor";
import { ReviewEditor } from "./scenario-review";

type RecordProps = { props: ResearchProps; record: Scenario };
function AdvisoryReference({ definition }: { definition: Pick<Scenario, "basis" | "advisory"> }) {
  if (definition.basis !== "advisory") return null;
  const a = definition.advisory;
  if (!a) return <p>Manual advisory citation · no verified review linked.</p>;
  return (
    <div className="space-y-1 break-words [overflow-wrap:anywhere]">
      <p>
        {a.id} · item v{a.item_revision} · catalog v{a.snapshot_revision} · review v{a.decision_revision}
      </p>
      <p>
        {a.passage_kind === "record"
          ? "Original advisory record"
          : "Original CVE identifier only (record exceeds 64 KiB)"}
      </p>
      <details>
        <summary className="cursor-pointer font-medium">Advisory reference</summary>
        <p>
          Decision {a.decision_id} · Snapshot {a.snapshot_id}
        </p>
        <p>Item SHA-256 {a.item_digest}</p>
        <p>Decision SHA-256 {a.decision_sha256}</p>
        <p>Snapshot SHA-256 {a.snapshot_digest}</p>
        <p>Passage SHA-256 {a.passage_sha256}</p>
      </details>
    </div>
  );
}

function Timeline({ props, record: s }: RecordProps) {
  const [role, setRole] = useState<"all" | "supporting" | "contradictory">("all");
  const [scope, setScope] = useState<"current" | "historical" | "all">("all");
  const [source, setSource] = useState("");
  const events = s.timeline.filter(
    (t) =>
      (!source || t.association_id === source) &&
      (role === "all" || role === t.role) &&
      (scope === "all" || (scope === "historical") === t.historical),
  );
  const name = (id: string) => props.origins.find((o) => o.id === id)?.original_name ?? id;
  return (
    <section className="min-w-0 space-y-3 border-t pt-4">
      <h4 className="font-semibold text-lg">
        Evidence timeline · {events.length} of {s.timeline.length}
      </h4>
      {!s.timeline.length ? (
        <p>No citations recorded yet.</p>
      ) : (
        <>
          <p className="text-muted-foreground text-sm">
            Citations are ordered by annotated event time. Missing times appear last. Source counts include earlier
            reviews.
          </p>
          <details>
            <summary className="cursor-pointer font-medium">Distribution by source</summary>
            {s.source_counts.map((c) => (
              <p key={c.association_id} className="mt-2">
                {name(c.association_id)} · {c.supporting} supporting · {c.contradictory} contradictory · {c.historical}{" "}
                historical · {c.missing_time} missing time
              </p>
            ))}
          </details>
          <div className="grid min-w-0 gap-3 @2xl:grid-cols-3">
            <Choice
              name="Role"
              values={["all", "supporting", "contradictory"] as const}
              value={role}
              change={setRole}
            />
            <Choice name="Reviews" values={["all", "current", "historical"] as const} value={scope} change={setScope} />
            <label className="grid min-w-0 gap-1.5">
              Source
              <select className={selectClass} value={source} onChange={(e) => setSource(e.target.value)}>
                <option value="">All sources</option>
                {s.source_counts.map((c) => (
                  <option key={c.association_id} value={c.association_id}>
                    {name(c.association_id)} · {c.association_id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {!events.length && <p>No citations match these filters.</p>}
          <ol className="max-h-[60vh] divide-y overflow-auto">
            {events.map((t) => {
              const r = s.reviews.find((r) => r.revision === t.review_revision);
              const e = r?.evidence[t.evidence_index];
              if (!r || !e) return null;
              return (
                <li key={r.revision + "/" + t.evidence_index} className="space-y-2 py-3">
                  <p className="font-medium">
                    {t.occurred_at_utc ? <Time value={t.occurred_at_utc} /> : "Time unknown"}{" "}
                    {t.time_conflict && " · Conflicting timestamps"}
                  </p>
                  <p>
                    {t.stage_id} · review {t.review_revision} · {t.role} · {t.historical ? "Historical" : "Current"}
                  </p>
                  {e.note && <p>{e.note}</p>}
                  <CitationLink reader={props} citation={e} digest={r.evidence_sha256[t.evidence_index]} />
                </li>
              );
            })}
          </ol>
        </>
      )}
    </section>
  );
}

function History({ props, record: s }: RecordProps) {
  return (
    <div className="space-y-3 border-t pt-4">
      <h4 className="font-semibold text-lg">Revision history</h4>
      {s.history.toReversed().map((h) => (
        <details className="space-y-2" key={h.revision}>
          <summary className="cursor-pointer font-medium">
            Definition v{h.revision} · {h.historical ? "Historical" : "Current"} · {h.author} ·{" "}
            <Time value={h.created_at} />
          </summary>
          {h.reason && <p>Revision reason · {h.reason}</p>}
          <p>
            {h.definition.title} · {h.definition.question}
          </p>
          <p>
            Basis · {h.definition.basis} · Equipment {h.definition.equipment ?? "unknown"} · Sensors{" "}
            {h.definition.sensors ?? "unknown"}
          </p>
          <AdvisoryReference definition={h.definition} />
          {h.definition.basis_citation && (
            <CitationLink reader={props} citation={h.definition.basis_citation} digest={h.basis_sha256 ?? undefined} />
          )}
          {h.comparison_digest && (
            <p>
              Comparison {h.definition.comparison_id} · v{h.definition.comparison_revision} · {h.comparison_digest}
            </p>
          )}
          {h.definition.stages.map((stage) => (
            <p key={stage.id}>
              {stage.id} · {stage.question} · Alternative {stage.alternative} · Depends on{" "}
              {stage.depends_on.join(", ") || "none"} · {stage.source ?? "No source"} ·{" "}
              {stage.data_type ?? "Unknown type"} · {stage.required_fields.join(", ") || "No required fields"}
            </p>
          ))}
        </details>
      ))}
      {s.reviews.toReversed().map((r) => (
        <details key={r.revision} className="space-y-2">
          <summary className="cursor-pointer font-medium">
            Review v{r.revision} · {r.stage_id} · {r.conclusion} · {r.historical ? "Historical" : "Current"} ·{" "}
            {r.author} · <Time value={r.created_at} />
          </summary>
          <p>
            Definition v{r.definition_revision} · Detection {label(r.detection)} · Prevention {label(r.prevention)}
          </p>
          <p className="whitespace-pre-wrap">{r.reason}</p>
          {!!r.gaps.length && <p>Gaps · {r.gaps.join(" · ")}</p>}
          {r.follow_up && <p>Follow-up · {r.follow_up}</p>}
          {r.evidence.map((item, i) => (
            <div key={item.association_id + "/" + item.start + "/" + item.end}>
              <p>
                {item.role} · {item.occurred_at ?? "Time unknown"} · {item.note}
              </p>
              <CitationLink reader={props} citation={item} digest={r.evidence_sha256[i]} />
            </div>
          ))}
          {r.correlations.map((c) => (
            <p key={c.evidence_index}>
              Synthetic check · Evidence {c.evidence_index + 1} · {label(c.outcome)} · {c.failures} failures ·{" "}
              {c.witnesses} groups. Coverage unverified. Actual alerts and negative verdicts remain unestablished.
            </p>
          ))}
        </details>
      ))}
    </div>
  );
}

function Investigation({
  props,
  record: s,
  back,
  revise,
  review,
}: RecordProps & { back: () => void; revise: () => void; review: (v: Review) => void }) {
  const [editing, setEditing] = useState("");
  const head = s.history.at(-1);
  return (
    <article className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button type="button" variant="outline" onClick={back}>
          <ArrowLeft />
          Investigations
        </Button>
        {props.canEdit && (
          <Button type="button" variant="outline" onClick={revise}>
            Revise definition
          </Button>
        )}
      </div>
      <div className="space-y-1.5">
        <p className="text-muted-foreground text-xs">
          Revision {s.revision} · definition {s.definition_revision} · <Time value={s.created_at} />
        </p>
        <h3 className="font-semibold text-xl tracking-tight">{s.title}</h3>
        <p className="text-base">{s.question}</p>
        <p>
          Basis · {s.basis} · Equipment {s.equipment ?? "unknown"} · Sensors {s.sensors ?? "unknown"}
        </p>
        <AdvisoryReference definition={s} />
        {s.basis_citation && (
          <CitationLink reader={props} citation={s.basis_citation} digest={head?.basis_sha256 ?? undefined} />
        )}
        {s.comparison_id && (
          <p>
            Comparison {s.comparison_id} · v{s.comparison_revision}
          </p>
        )}
      </div>
      {s.stale && (
        <Notice>
          {s.advisory
            ? "This advisory basis is historical. Check the current catalog, review and any linked inventory."
            : "The comparison revision has changed."}{" "}
          Review the current inputs and save a new definition before recording stage judgments.
        </Notice>
      )}
      {!!s.failure_count && (
        <Notice>
          {s.failure_count} failed stage reviews recorded, including historical reviews. See revision history for the
          reasons.
        </Notice>
      )}
      <p className="text-muted-foreground text-sm">
        These are owner judgments on supplied evidence. They do not establish live sensor coverage.
      </p>
      {s.stages.map((stage) => {
        const active = s.reviews.find((r) => !r.historical && r.revision === stage.review_revision);
        return (
          <section key={stage.id} className="min-w-0 space-y-2 rounded-xl border p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="font-semibold">
                {stage.id} · {stage.state}
              </p>
              {props.canEdit && !s.stale && !editing && (
                <Button type="button" variant="outline" onClick={() => setEditing(stage.id)}>
                  Review stage
                </Button>
              )}
            </div>
            <h4 className="font-medium text-base">{stage.question}</h4>
            <p>Alternative · {stage.alternative}</p>
            <p className="text-muted-foreground text-sm">
              {stage.source ?? "Source unspecified"} · {stage.data_type ?? "Data type unspecified"} ·{" "}
              {stage.required_fields.join(", ") || "No required fields"}
            </p>
            {!!stage.depends_on.length && <p>Depends on {stage.depends_on.join(", ")}</p>}
            {!!stage.blocked_by.length && (
              <p className="font-medium text-amber-800 dark:text-amber-300">
                Waiting for {stage.blocked_by.join(", ")}
              </p>
            )}
            {active && (
              <div className="space-y-2 border-t pt-3">
                <p>
                  Owner · <Time value={active.created_at} /> · Detection {label(active.detection)} · Prevention{" "}
                  {label(active.prevention)}
                </p>
                <p className="whitespace-pre-wrap">{active.reason}</p>
                {!!active.gaps.length && <p>Unresolved gaps · {active.gaps.join(" · ")}</p>}
                {active.follow_up && <p>Follow-up · {active.follow_up}</p>}
                {active.evidence.map((e, i) => (
                  <div key={e.association_id + "/" + e.start + "/" + e.end}>
                    <strong>{e.role}</strong>
                    <CitationLink reader={props} citation={e} digest={active.evidence_sha256[i]} />
                  </div>
                ))}
              </div>
            )}
            {editing === stage.id && props.canEdit && (
              <ReviewEditor props={props} scenario={s} stage={stage} cancel={() => setEditing("")} save={review} />
            )}
          </section>
        );
      })}
      <Timeline props={props} record={s} />
      <History props={props} record={s} />
    </article>
  );
}

export function Scenarios({ seed, ...props }: ResearchProps & { seed?: AdvisorySeed }) {
  const { item, work, canEdit } = props;
  const [list, setList] = useState<ScenarioList>();
  const [record, setRecord] = useState<Scenario>();
  const [edit, setEdit] = useState(!!seed);
  const [basis, setBasis] = useState(seed);
  const load = useCallback(() => {
    setBasis(undefined);
    setEdit(false);
    setRecord(undefined);
    setList(undefined);
    work.run("Checking investigation history…", async (api) => {
      const items = await scenarios(api, item.id).list();
      api.signal.throwIfAborted();
      setList(items);
    });
  }, [item.id, work.run]);
  useEffect(() => {
    if (!seed) load();
  }, [load, seed]);
  function show(record: Scenario) {
    setRecord(record);
    setList(undefined);
    setEdit(false);
  }
  function open(key: string) {
    setList(undefined);
    setRecord(undefined);
    work.run("Opening investigation…", async (api) => {
      const response = await scenarios(api, item.id).open(key);
      api.signal.throwIfAborted();
      show(response);
    });
  }
  if (edit && canEdit)
    return (
      <ScrollTarget>
        <DefinitionEditor
          props={props}
          seed={record ? undefined : basis}
          prior={record}
          cancel={() => (record ? setEdit(false) : load())}
          save={(value, reason) => {
            work.run("Saving investigation…", async (api) => {
              const service = scenarios(api, item.id);
              const response = record
                ? await service.revise(record, value, reason)
                : await service.create(value, item.revision);
              api.signal.throwIfAborted();
              show(response);
              work.setMessage("Investigation saved.");
            });
          }}
        />
      </ScrollTarget>
    );
  if (record)
    return (
      <ScrollTarget key={record.id + "/" + record.revision}>
        <Investigation
          props={props}
          record={record}
          back={load}
          revise={() => setEdit(true)}
          review={(value) => {
            if (!canEdit || record.stale) return;
            work.run("Saving stage review…", async (api) => {
              const response = await scenarios(api, item.id).review(record, value);
              api.signal.throwIfAborted();
              show(response);
              work.setMessage("Stage review saved.");
            });
          }}
        />
      </ScrollTarget>
    );
  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold text-xl tracking-tight">Investigations</h3>
        {canEdit && (
          <Button type="button" onClick={() => setEdit(true)}>
            <Plus />
            New investigation
          </Button>
        )}
      </div>
      <p className="text-muted-foreground text-sm">
        Record questions, dependencies and evidence manually. No network request is sent to a log source.
      </p>
      {!list && !work.busy && (
        <Button type="button" variant="outline" onClick={load}>
          Reload investigations
        </Button>
      )}
      {list && !list.scenarios.length && <p>No investigation saved in this case.</p>}
      <ul className="divide-y">
        {list?.scenarios.map((s) => (
          <li key={s.id} className="py-2">
            <button
              type="button"
              className="block w-full rounded-lg p-2 text-left hover:bg-muted"
              onClick={() => open(s.id)}
            >
              <span className="block font-medium">{s.title}</span>
              <span className="text-muted-foreground text-xs">
                Revision {s.revision} · <Time value={s.created_at} /> · {s.id.slice(0, 8)}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
