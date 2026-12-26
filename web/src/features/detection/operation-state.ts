import type { Overview } from "./api";
import type { Operation, Status } from "./operation-api";

export type Step = "reserve" | "execute" | "pause" | "stop" | "resume" | "recover";

// Store capacity includes non-queue operations. A full page alone cannot
// tell us whether another record exists. The following page can be empty.
export const pageSize = 50;
export const maxPage = Math.ceil(4096 / pageSize);
export function pagePath(page: number) {
  if (!Number.isSafeInteger(page) || page < 1 || page > maxPage) return null;
  return page === 1 ? "operations" : "operation-pages/" + page;
}
export function pageLinks(page: number, length: number) {
  if (!pagePath(page) || !Number.isSafeInteger(length) || length < 0 || length > pageSize)
    return { previous: null, older: null };
  return { previous: page > 1 ? page - 1 : null, older: length === pageSize && page < maxPage ? page + 1 : null };
}
function rank(row: Status) {
  if (row.abandoned) return 2;
  if (
    row.state === "unknown" ||
    ["reserved", "previewed", "awaiting_confirmation", "paused", "running", "staged", "stopping"].includes(row.state)
  )
    return row.external ? 0 : 1;
  return 2;
}
export function activeFirst(rows: Status[]) {
  return [...rows].sort((a, b) => rank(a) - rank(b));
}

export function inputsChanged(status: Status, caseRevision: number, comparisons: Overview["comparisons"]) {
  const draft = status.draft;
  if (status.external || draft.action !== "comparison") return false;
  return (
    draft.case_revision !== caseRevision ||
    !comparisons.some(
      (c) =>
        c.id === draft.comparison_id && c.revision === draft.comparison_revision && c.digest === draft.request_sha256,
    )
  );
}

export function steps(s: Status, canEdit: boolean, changed: boolean): Step[] {
  if (!canEdit || s.external || s.abandoned || s.draft.action !== "comparison") return [];
  const start = s.current_session && !changed;
  switch (s.state) {
    case "previewed":
      if (start) return ["reserve", "stop"];
      return changed ? ["stop"] : ["recover", "stop"];
    case "reserved":
      return start ? ["execute", "pause", "stop"] : ["pause", "stop"];
    case "running":
    case "staged":
      return ["pause", "stop", "recover"];
    case "stopping":
      return ["recover"];
    case "paused":
      return changed ? ["stop"] : ["resume", "stop"];
    default:
      return [];
  }
}

// Only one attempt ID is exposed. The server issues the next ID exactly
// when a paused local replay becomes reserved again.
export function attempts(events: Operation["events"]) {
  const grouped: Operation["events"][] = [];
  for (const event of events) {
    const previous = grouped.at(-1);
    if (!previous || (event.phase === "reserved" && previous.at(-1)?.phase === "paused")) grouped.push([event]);
    else previous.push(event);
  }
  return grouped;
}

export function resultAvailable(status: Status, changed: boolean) {
  return (
    status.draft.action === "comparison" &&
    !status.external &&
    !status.abandoned &&
    !changed &&
    status.state === "committed" &&
    !!status.entry_id &&
    !!status.result_sha256
  );
}
