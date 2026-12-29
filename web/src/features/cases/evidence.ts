import type { Snapshot } from "../review/source/contracts";
import type { Artifact, Results } from "./client";

export type OriginalPin = Pick<Artifact, "id" | "revision" | "sha256"> & { start: number; end: number };

export function containsOriginal(data: Snapshot, pin: OriginalPin) {
  return data.selection.origins.some(
    (entry) =>
      entry.association_id === pin.id && entry.association_revision === pin.revision && entry.sha256 === pin.sha256,
  );
}

export function exactTime(value: string) {
  const instant = new Date(value);
  return Number.isFinite(instant.valueOf()) ? instant.toISOString() : "Unknown";
}

// Older restored associations can share the entire leading group of a UUID.
export function originLabel(id: string, origins: Pick<Artifact, "id">[]) {
  const prefix = id.slice(0, 8);
  const similar = origins.filter((other) => other.id !== id && other.id.startsWith(prefix));
  if (!similar.length) return prefix;
  for (const length of [4, 8, 12]) {
    const suffix = id.slice(-length);
    if (similar.every((other) => !other.id.endsWith(suffix))) return `${prefix}…${suffix}`;
  }
  return id;
}

export function matchedOrigin(match: Results["matches"][number], origins: Artifact[]) {
  return origins.find(
    (origin) =>
      origin.id === match.association_id &&
      origin.revision === match.revision &&
      origin.sha256 === match.sha256 &&
      origin.publication_status === "committed",
  );
}

export function filterOrigins(origins: Artifact[], filter: string) {
  const terms = filter.trim().toLocaleLowerCase().split(/\s+/);
  return origins.filter(({ original_name, id, revision }) => {
    const text = `${original_name} ${id} v${revision}`.toLocaleLowerCase();
    return terms.every((term) => text.includes(term));
  });
}

export type EvidencePane = "sources" | "reader" | "timeline";
