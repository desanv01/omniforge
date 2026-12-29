import type { Note, Passage } from "./client";

type Intent = { caseId: string; expected: number; passage: Passage; text: string };
type Receipt = { items: Note[]; operation_note_id: string | null; case_revision: number };

// The note records the case revision immediately before the write. A matching
// passage and text alone cannot distinguish two writers at that revision.
export function noteDifference(note: Note, { caseId, expected, passage, text }: Intent) {
  if (note.case_id !== caseId || passage.origin.case_id !== caseId) return "case";
  if (note.case_revision !== expected) return "case revision";
  if (note.association_id !== passage.origin.id) return "original";
  if (note.association_revision !== passage.origin.revision) return "original revision";
  if (note.sha256 !== passage.origin.sha256) return "original digest";
  if (note.start_byte !== passage.start || note.end_byte !== passage.end) return "byte range";
  if (note.passage_sha256 !== passage.digest) return "passage digest";
  if (note.text !== text) return "note text";
  if (!note.resolved || passage.origin.publication_status !== "committed") return "citation availability";
  return undefined;
}

export function reconcileNote(
  { items, operation_note_id: operation, case_revision: revision }: Receipt,
  intent: Intent,
): { saved: Note } | { conflict: string; advanced?: boolean } | { absent: true } {
  const { caseId, expected } = intent;
  if (
    items.some((note) => note.case_id !== caseId || note.case_revision >= revision) ||
    new Set(items.map((note) => note.id)).size !== items.length ||
    new Set(items.map((note) => note.case_revision)).size !== items.length
  )
    return { conflict: "Saved note identities or revisions are inconsistent." };
  if (operation === null) {
    // Absence and an otherwise exact saved row disagree. Even an unresolved
    // copy must prevent a fresh key until the receipt is consistent.
    if (
      items.some((note) => {
        const difference = noteDifference(note, intent);
        return !difference || difference === "citation availability";
      })
    )
      return { conflict: "A matching note exists without a confirmed operation." };
    if (revision !== expected)
      return {
        advanced: revision > expected,
        conflict: `This draft expected case revision ${expected}. The current revision is ${revision}.`,
      };
    return { absent: true };
  }
  const saved = items.find((note) => note.id === operation);
  if (!saved) return { conflict: "The operation's saved note is unavailable." };
  const difference = noteDifference(saved, intent);
  return difference ? { conflict: `The saved note differs in ${difference}.` } : { saved };
}
