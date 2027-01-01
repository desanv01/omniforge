import { useState } from "react";

import { BookOpen, Network, Table2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { counted } from "@/features/cases/count";

import { type Coverage, type Hit, modes, pageSize, type Results } from "./data";

export function CoverageList({ rows }: { rows: Coverage }) {
  const omitted = rows.filter((row) => row.status !== "ready").length;
  return (
    <details className="rounded-lg border p-3" open={omitted > 0}>
      <summary className="cursor-pointer font-medium">
        Document coverage · {rows.length} selected {omitted > 0 && <>· {omitted} partial or skipped</>}
      </summary>
      <ul className="mt-2 divide-y">
        {rows.map((row) => (
          <li key={row.association_id} className="space-y-1 py-2">
            <p>
              <bdi className="font-medium">{row.name}</bdi> · {row.status.replaceAll("_", " ")} ·{" "}
              {counted(row.passages, "passage")}
            </p>
            <p>
              {row.extractor} · Revision {row.association_revision}
              {row.pages > 0 && <> · {counted(row.pages, "page")}</>}
            </p>
            {!!row.no_text_pages.length && <p>No text or scan · pages {row.no_text_pages.join(", ")}</p>}
            {!!row.unreadable_pages.length && <p>Unreadable pages · {row.unreadable_pages.join(", ")}</p>}
            <div className="font-mono text-muted-foreground text-xs">
              <p>Association {row.association_id}</p>
              <p>Source {row.source_id}</p>
              <p>Original SHA-256 {row.sha256}</p>
            </div>
          </li>
        ))}
      </ul>
    </details>
  );
}

type Open = (hit: Hit) => void;
function Location({ row, number, open }: { row: Hit; number: number; open: Open }) {
  if (row.start_text === null) return <p>Matched original ID. Search its text to select a citation.</p>;
  return (
    <div className="space-y-2">
      <p className="max-h-36 overflow-y-auto whitespace-pre-wrap">
        <bdi>{row.text}</bdi>
      </p>
      <p className="text-muted-foreground text-xs">
        {row.page && <>Page {row.page} · </>}
        {row.row && <>CSV row {row.row} · </>}
        Text [{row.start_text}, {row.end_text})
        {row.citable && (
          <>
            {" "}
            · Bytes [{row.start_byte}, {row.end_byte})
          </>
        )}
        {row.score !== null && <> · Rank score {row.score}</>}
      </p>
      {row.citable ? (
        <Button
          type="button"
          variant="outline"
          className="h-auto min-h-8 max-w-full whitespace-normal"
          onClick={() => open(row)}
        >
          <BookOpen aria-hidden /> Verify result {number}
        </Button>
      ) : (
        <p>Extracted page text only. No original byte range for citation.</p>
      )}
    </div>
  );
}

function Source({ row }: { row: Hit }) {
  return (
    <div className="space-y-1 font-normal">
      <p className="font-medium">
        <bdi>{row.name}</bdi>
      </p>
      <p className="text-xs">
        {row.extractor} · Revision {row.association_revision}
      </p>
      <p className="font-mono text-muted-foreground text-xs">{row.association_id}</p>
    </div>
  );
}

export function ResultViews({ data, open, turn }: { data: Results; open: Open; turn: (offset: number) => void }) {
  const [map, setMap] = useState(false);
  const groups = new Map<string, { row: Hit; number: number }[]>();
  data.hits.forEach((row, index) => {
    const rows = groups.get(row.association_id) ?? [];
    rows.push({ row, number: data.offset + index + 1 });
    groups.set(row.association_id, rows);
  });
  return (
    <section aria-label="Research results" className="min-w-0 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold">
          {modes[data.mode]} · {counted(data.total, "result")}
        </h4>
        {data.hits.length > 0 && (
          <div className="flex flex-wrap gap-1 rounded-lg bg-muted p-1">
            <Button type="button" aria-pressed={!map} variant={map ? "ghost" : "outline"} onClick={() => setMap(false)}>
              <Table2 aria-hidden /> Table
            </Button>
            <Button type="button" aria-pressed={map} variant={map ? "outline" : "ghost"} onClick={() => setMap(true)}>
              <Network aria-hidden /> Origin map
            </Button>
          </div>
        )}
      </div>
      {data.fallback && <p>Using a fresh lookup. Build an index for ranked full-text results.</p>}
      <p className="text-muted-foreground text-xs">Generation {data.generation} · End offsets excluded</p>
      {data.total === 0 && <p>No matches. Check document coverage and the selected search mode.</p>}
      {data.total > 0 && !map && (
        <table className="w-full table-fixed text-start">
          <caption className="sr-only">Result origins, text and locations</caption>
          <thead>
            <tr className="border-b text-muted-foreground">
              <th scope="col" className="w-1/3 py-2 text-start font-medium">
                Origin
              </th>
              <th scope="col" className="py-2 text-start font-medium">
                Match and location
              </th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {data.hits.map((row, index) => (
              <tr key={[row.association_id, row.page, row.row, row.start_text].join("/")} className="align-top">
                <th scope="row" className="py-3 pe-3 text-start">
                  <Source row={row} />
                </th>
                <td className="py-3">
                  <Location row={row} number={data.offset + index + 1} open={open} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {data.total > 0 && map && (
        <ul aria-label="Origins and matching passages" className="space-y-4">
          {[...groups].map(([key, group]) => (
            <li key={key}>
              <div className="rounded-lg bg-muted p-3">
                <Source row={group[0].row} />
              </div>
              <ul className="ms-3 border-s">
                {group.map(({ row, number }) => (
                  <li key={number} className="flex items-start pt-3">
                    <span aria-hidden className="mt-3 w-4 shrink-0 border-t" />
                    <div className="min-w-0 flex-1 rounded-lg border p-3">
                      <Location row={row} number={number} open={open} />
                    </div>
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      )}
      {(data.next_offset !== null || data.offset > 0) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button type="button" variant="outline" disabled={!data.offset} onClick={() => turn(data.offset - pageSize)}>
            Previous results
          </Button>
          <span>
            {data.offset + 1}–{data.offset + data.hits.length} of {data.total}
          </span>
          <Button
            type="button"
            variant="outline"
            disabled={data.next_offset === null}
            onClick={() => {
              if (data.next_offset !== null) turn(data.next_offset);
            }}
          >
            Next results
          </Button>
        </div>
      )}
    </section>
  );
}
