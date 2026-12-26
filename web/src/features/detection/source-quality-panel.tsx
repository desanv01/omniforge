import type { Source } from "./revisions-api";
import { type SourceReport, sourceQuality } from "./source-quality";

export function SourceQuality({ result, source }: { result: SourceReport; source: Source }) {
  const quality = sourceQuality(result);
  if (!quality || result.receipt.source_sha256 !== source.origin.sha256) {
    return <p role="alert">Source counts could not be verified. Refresh this preview.</p>;
  }
  const { primary, flags, total, accepted, observed } = quality;
  const { start, end } = source.options;
  return (
    <div className="my-3 space-y-3 text-sm">
      <div>
        <h5 className="font-medium">Primary dispositions · {total} supplied</h5>
        <p className="text-muted-foreground text-xs">
          Each record counts once. Conflicts exclude every copy of an identity.
        </p>
        <dl className="grid gap-x-4 @lg:grid-cols-2">
          {primary.map(({ key, label, count }) => (
            <div key={key} className="flex justify-between gap-2 border-b py-1">
              <dt>{label}</dt>
              <dd className="font-mono">{count}</dd>
            </div>
          ))}
        </dl>
      </div>
      <div>
        <h5 className="font-medium">Overlapping flags · {accepted} accepted</h5>
        <p className="text-muted-foreground text-xs">
          Partial counts a record once if the filter outcome is unknown, ingest precedes the event, or either time falls
          after observation. A late arrival alone does not make a record partial.
        </p>
        <dl className="grid gap-x-4 @lg:grid-cols-2">
          {flags.map(({ key, label, count }) => (
            <div key={key} className="flex justify-between gap-2 border-b py-1">
              <dt>{label}</dt>
              <dd className="font-mono">
                {(key === "late" && !end) || (key.startsWith("future_") && !observed) ? "Unchecked" : count}
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="text-muted-foreground text-xs [overflow-wrap:anywhere]">
        <p>{start && end ? `Inclusive window · ${start} to ${end}` : "No event window set."}</p>
        <p>{observed ? `Observed · ${observed}` : "No observation time supplied."}</p>
        <p>Time checks use available timestamps only. Source coverage remains unknown.</p>
      </div>
    </div>
  );
}
