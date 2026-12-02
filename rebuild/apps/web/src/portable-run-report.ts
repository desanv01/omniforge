import type { RunPortableReportPage, RunTimelinePage } from '../../../packages/contracts/generated/types.gen';

const declarations = {
  schema_version: 1, authority: 'supplied_metadata_only',
  journal_completeness: 'not_attested_caller_boundaries_only',
  terminal_state: 'not_inferred_from_labels', cleanup: 'not_inferred_from_labels_or_absence',
  claim_verification: 'not_performed', association_relationships: 'not_attested',
  inaccessible_data: 'not_acquired', unresolved_evidence: false,
} as const;
function closed(value: object, keys: string[]) {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== keys.length || Object.keys(value).some(key => !keys.includes(key))) throw new Error('invalid_report');
}

export function portableRunReport(value: RunPortableReportPage, visible: RunTimelinePage,
  checkPage: (value: RunTimelinePage, id: string, after: number) => RunTimelinePage): string {
  closed(value, [...Object.keys(declarations), 'partial_windows', 'evidence', 'windows']);
  for (const [key, expected] of Object.entries(declarations)) if (value[key as keyof RunPortableReportPage] !== expected) throw new Error('invalid_report');
  if (!Array.isArray(value.evidence) || value.evidence.length || !Array.isArray(value.windows) || value.windows.length !== 1 || value.partial_windows !== visible.partial) throw new Error('invalid_report');
  const window = value.windows[0];
  closed(window, ['timeline', 'location_ids', 'reference_relationship']);
  if (window.reference_relationship !== 'caller_supplied_not_attested' || !Array.isArray(window.location_ids) || window.location_ids.length) throw new Error('invalid_report');
  closed(window.timeline, ['schema_version', 'authority', 'run_id', 'after_sequence', 'next_after', 'has_more', 'partial', 'entries']);
  const projected = checkPage(window.timeline, visible.run_id, visible.after_sequence);
  if (JSON.stringify(projected) !== JSON.stringify(visible)) throw new Error('changed_window');
  const entries = projected.entries.map((entry, index) => {
    const original = window.timeline.entries[index];
    closed(original, ['sequence', 'event_type', 'occurred_at_original', 'occurred_at_utc', 'attempt_id', 'terminal_looking_label', 'cleanup_label']);
    if (typeof original.occurred_at_original !== 'string' || original.occurred_at_original.length > 64 || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?)$/.test(original.occurred_at_original)) throw new Error('invalid_report');
    return { ...entry, occurred_at_original: original.occurred_at_original };
  });
  const json = JSON.stringify({ ...declarations, partial_windows: visible.partial, evidence: [], windows: [{ timeline: { ...projected, entries }, location_ids: [], reference_relationship: 'caller_supplied_not_attested' }] }, null, 2) + '\n';
  if (new TextEncoder().encode(json).length > 256 * 1024) throw new Error('invalid_report');
  return json;
}

export function downloadPortableReport(json: string, page: RunTimelinePage) {
  const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
  const anchor = document.createElement('a');
  try {
    anchor.href = url; anchor.download = `run-${page.run_id}-after-${page.after_sequence}.json`;
    anchor.click();
  } finally { URL.revokeObjectURL(url); }
}
