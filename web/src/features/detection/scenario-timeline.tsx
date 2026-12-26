import { useMemo, useState } from "react";

import { Button } from "@/components/ui/button";

import { selectClass } from "./editor";
import { Choice, CitationLink, type ResearchProps, Time } from "./research";
import type { Scenario } from "./scenario-api";
import {
  type Annotation,
  allCitations,
  type RangeHistory,
  type TimelineFilters,
  timeFilters,
  timelineView,
} from "./scenario-timeline-model";

type Props = { props: ResearchProps; record: Scenario };

function Conflict({ selected, history }: { selected: Annotation; history: RangeHistory }) {
  const [open, setOpen] = useState(false);
  return (
    <details className="rounded-md border p-3 text-sm" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">
        Compare timestamps · {history.annotations.length} annotations · {history.hidden} outside filters
      </summary>
      {open && (
        <>
          <p className="mt-2 text-muted-foreground">
            These reviews cite the same file revision and byte range. Times are owner annotations. No time was chosen as
            correct.
          </p>
          <ol className="divide-y" aria-label="Annotations on this range">
            {history.annotations.map((a) => {
              const t = a.event;
              const supplied = a.review.evidence[t.evidence_index].occurred_at;
              const visibility = a.visible ? "Also shown" : "Outside filters";
              return (
                <li key={`${t.review_revision}/${t.evidence_index}`} className="space-y-1 py-2">
                  <p className="font-medium">
                    {a === selected ? "Selected" : visibility} · {t.stage_id} · review {t.review_revision}
                  </p>
                  <p>
                    {t.historical ? "Historical" : "Current"} · {t.role} · {a.review.conclusion}
                  </p>
                  {t.occurred_at_utc ? (
                    <>
                      <p>
                        <Time value={t.occurred_at_utc} />
                      </p>
                      {supplied && supplied !== t.occurred_at_utc && <p>As entered · {supplied}</p>}
                    </>
                  ) : (
                    <p>No time entered for this annotation.</p>
                  )}
                </li>
              );
            })}
          </ol>
        </>
      )}
    </details>
  );
}

function FilteredTimeline({ props, record: s }: Props) {
  const [filters, set] = useState<TimelineFilters>(allCitations);
  const { rows, missing, conflicting, gaps } = useMemo(() => timelineView(s, filters), [s, filters]);
  const name = (id: string) => props.origins.find((o) => o.id === id)?.original_name ?? id;
  return (
    <section aria-label="Evidence timeline" className="min-w-0 space-y-3 border-t pt-4 [overflow-wrap:anywhere]">
      <h4 aria-live="polite" aria-atomic="true" className="font-semibold text-lg">
        Evidence timeline · {rows.length} of {s.timeline.length}
      </h4>
      {s.timeline.length > 0 && (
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
        </>
      )}
      <div className="grid min-w-0 gap-3 @lg:grid-cols-2 @4xl:grid-cols-4">
        <Choice
          name="Reviews"
          values={["all", "current", "historical"] as const}
          value={filters.scope}
          change={(scope) => set({ ...filters, scope })}
        />
        {s.timeline.length > 0 && (
          <>
            <Choice
              name="Role"
              values={["all", "supporting", "contradictory"] as const}
              value={filters.role}
              change={(role) => set({ ...filters, role })}
            />
            <label className="grid min-w-0 gap-1.5">
              Source
              <select
                className={selectClass}
                value={filters.source}
                onChange={(e) => set({ ...filters, source: e.target.value })}
              >
                <option value="">All sources</option>
                {s.source_counts.map((c) => (
                  <option key={c.association_id} value={c.association_id}>
                    {name(c.association_id)} · {c.association_id.slice(0, 8)}
                  </option>
                ))}
              </select>
            </label>
            <Choice
              name="Event time"
              values={timeFilters}
              value={filters.time}
              change={(time) => set({ ...filters, time })}
            />
          </>
        )}
      </div>
      {s.timeline.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-muted-foreground text-sm">
            Before the time filter · {missing} missing time · {conflicting} on ranges with conflicting times. A citation
            can count in both.
          </p>
          <Button type="button" variant="outline" onClick={() => set(allCitations)}>
            Reset timeline filters
          </Button>
        </div>
      )}
      <details className="rounded-lg bg-muted/40 p-3">
        <summary className="cursor-pointer font-medium">Reviews with gaps · {gaps.length}</summary>
        <p className="mt-2 text-muted-foreground text-sm">
          Only the Reviews filter applies here. Gaps can be recorded without a citation.
        </p>
        <ul className="max-h-72 divide-y overflow-auto">
          {gaps.map((r) => (
            <li key={r.revision} className="space-y-1 py-2">
              <p className="font-medium">
                {r.stage_id} · review {r.revision} · {r.historical ? "Historical" : "Current"} · {r.conclusion}
              </p>
              <p className="whitespace-pre-wrap">{r.gaps.join("\n")}</p>
              {!r.evidence.length && <p>No citations in this review.</p>}
              {r.follow_up && <p>Follow-up · {r.follow_up}</p>}
            </li>
          ))}
        </ul>
      </details>
      {!s.timeline.length ? (
        <p>No citations recorded yet.</p>
      ) : (
        !rows.length && <p>No citations match these filters.</p>
      )}
      <ol key={JSON.stringify(filters)} className="max-h-[60vh] divide-y overflow-auto">
        {rows.map(({ annotation, history }) => {
          const { event: t, review: r } = annotation;
          const e = r.evidence[t.evidence_index];
          return (
            <li key={`${r.revision}/${t.evidence_index}`} className="space-y-2 py-3">
              <p className="font-medium">
                {t.occurred_at_utc ? <Time value={t.occurred_at_utc} /> : "Time unknown"}{" "}
                {t.time_conflict && " · Conflicting timestamps"}
              </p>
              <p>
                {t.stage_id} · review {t.review_revision} · {t.role} · {t.historical ? "Historical" : "Current"}
              </p>
              {e.note && <p>{e.note}</p>}
              {t.time_conflict && <Conflict selected={annotation} history={history} />}
              <CitationLink reader={props} citation={e} digest={r.evidence_sha256[t.evidence_index]} />
            </li>
          );
        })}
      </ol>
    </section>
  );
}

export function Timeline({ props, record }: Props) {
  if (record.case_id !== props.item.id) return null;
  return (
    <FilteredTimeline
      key={`${record.case_id}/${record.id}/${record.revision}/${record.digest}/${record.stale}`}
      props={props}
      record={record}
    />
  );
}
