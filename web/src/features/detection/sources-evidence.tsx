import { Input } from "@/components/ui/input";

import { Choice, CitationLink, Field, label, type ResearchProps } from "./research";
import { matches, type Origin, pin } from "./research-contracts";
import { channels, type Evidence, type Summary, type WindowRecord } from "./sources-api";
import { type Interval, intervalOK } from "./sources-policy";

export const descriptions = {
  observed_supplied_window: "Observed in supplied file",
  verified_empty_supplied_window: "Empty supplied window",
  unresolved: "Unresolved",
};
export function WindowFields({ value, change }: { value: Interval; change: (v: Interval) => void }) {
  return (
    <>
      <div className="grid min-w-0 gap-3 @2xl:grid-cols-2">
        <Choice
          name="Channel"
          values={channels}
          value={value.channel}
          change={(channel) => change({ ...value, channel })}
        />
        {(["start", "end"] as const).map((key) => {
          const title = key === "start" ? "Window start" : "Window end";
          return (
            <Field key={key} name={title}>
              <Input
                aria-label={title}
                maxLength={32}
                value={value[key]}
                placeholder={key === "start" ? "2026-01-02T08:00:00Z" : "2026-01-02T09:00:00Z"}
                onChange={(e) => change({ ...value, [key]: e.target.value.trim() })}
              />
            </Field>
          );
        })}
      </div>
      <p className="text-muted-foreground text-xs">
        Include an explicit UTC offset or Z. Start is inclusive, end exclusive. Maximum window 24 hours.
      </p>
      {value.start && value.end && !intervalOK(value) && (
        <p role="status">Check both time formats and choose an end within 24 hours after the start.</p>
      )}
    </>
  );
}
export function RowLabel({ row }: { row: Summary }) {
  return (
    <>
      <span className="block font-medium">
        {row.source_id} · {row.channel} · {row.rows} rows
      </span>
      <span className="block text-xs">
        {row.start} → {row.end}
      </span>
      <span className="block text-xs text-muted-foreground">
        {descriptions[row.status]}
        {row.projected ? " · audit JSONL" : ""} · {row.id.slice(0, 8)}
      </span>
    </>
  );
}
function Passage({
  reader,
  origin,
  span,
}: {
  reader: ResearchProps;
  origin: Origin;
  span: { start: number; end: number; sha256: string };
}) {
  const file = reader.origins.find((o) => o.publication_status === "committed" && matches(pin(o), origin));
  if (!file || span.end > file.bytes) return <p>Refresh case to check this attachment.</p>;
  return (
    <CitationLink reader={reader} digest={span.sha256} citation={{ ...origin, start: span.start, end: span.end }} />
  );
}
export function WindowEvidence({
  reader,
  evidence: e,
  record,
}: {
  reader: ResearchProps;
  evidence: Evidence;
  record?: WindowRecord;
}) {
  const s = e.selection;
  const projected = record?.projection;
  const name = projected && reader.origins.find((o) => matches(pin(o), projected))?.original_name;
  const links = new Map(record?.links.map((l) => [l.event_id, l]));
  return (
    <section
      aria-label="Window evidence"
      className="min-w-0 space-y-3 rounded-xl border p-4 text-sm [overflow-wrap:anywhere]"
    >
      <h4 className="font-semibold text-lg">{descriptions[e.status]}</h4>
      <p className="font-medium">
        {s.source_id} · {s.channel} · {e.events.length} rows
      </p>
      <p>
        {s.start} → {s.end}
      </p>
      <p>
        Observed {s.observed_at} · {e.observation_delay_seconds} seconds from window end
      </p>
      <p>
        {s.transport_complete ? "Owner reports complete transport" : "Transport incomplete or uncertain"} ·{" "}
        {e.terminal ? "Terminal frame present" : "No terminal frame confirmed"}
      </p>
      {e.reasons.length > 0 && (
        <p className="rounded-md bg-muted p-3">
          Unresolved reasons · {e.reasons.map(label).join(", ")}. An unresolved window cannot establish absence.
        </p>
      )}
      {e.status === "verified_empty_supplied_window" && (
        <p>Only the supplied file was empty. Activity outside this file remains unknown.</p>
      )}
      <p>Source coverage and actual ingestion are unknown. No rule attribution or policy effect is established.</p>
      <details className="space-y-1">
        <summary>Source and fingerprints</summary>
        {record && (
          <p>
            Window ID · {record.id} · {record.created_at}
          </p>
        )}
        <p>
          {e.profile} · {e.source_version} · {e.mapping_version}
        </p>
        <p>
          Attachment · {s.origin.association_id} · revision {s.origin.association_revision} · {e.size} bytes
        </p>
        <p className="font-mono text-xs">Original SHA-256 · {s.origin.sha256}</p>
        <p className="font-mono text-xs">Window SHA-256 · {e.digest}</p>
        {e.receipt_sha256 && <p className="font-mono text-xs">Parser receipt SHA-256 · {e.receipt_sha256}</p>}
      </details>
      {projected && (
        <div className="space-y-1 rounded-md bg-muted p-3">
          <p className="font-semibold">Audit JSONL · {name || "Refresh case to load the new file"}</p>
          <p>
            Choose this attachment as JSON lines in Evidence lab. Labels are unknown. The original export remains
            unchanged.
          </p>
          <p className="font-mono text-xs">
            {projected.association_id} · revision {projected.association_revision} · SHA-256 {projected.sha256}
          </p>
        </div>
      )}
      {e.events.length > 0 && (
        <p className="text-xs text-muted-foreground">
          Opening a passage records review of the corresponding file. Byte ranges exclude the end.
        </p>
      )}
      {e.events.map((event, i) => {
        const link = links.get(event.stable_id);
        return (
          <details key={event.stable_id} className="space-y-2 border-t pt-2">
            <summary className="cursor-pointer">
              Event {i + 1} · {event.event_time_utc ?? "Time unknown"} · {label(event.disposition)}
            </summary>
            <p className="font-mono text-xs">Stable ID · {event.stable_id}</p>
            <p className="font-mono text-xs">Content SHA-256 · {event.content_sha256}</p>
            <p className="font-medium">Supplied {s.channel} record</p>
            <Passage reader={reader} origin={s.origin} span={event} />
            {projected && link && (
              <>
                <p className="font-medium">Linked JSONL record</p>
                <Passage reader={reader} origin={projected} span={link.projected} />
              </>
            )}
          </details>
        );
      })}
    </section>
  );
}
