export type EvidenceLayout = 'split' | 'stacked';
const key = 'omniforge.evidence-layout.v1';

export function isEvidenceLayout(value: unknown): value is EvidenceLayout {
  return value === 'split' || value === 'stacked';
}

export function readEvidenceLayout(): EvidenceLayout {
  try {
    const value = window.localStorage.getItem(key);
    return isEvidenceLayout(value) ? value : 'split';
  } catch { return 'split'; }
}

export function saveEvidenceLayout(value: EvidenceLayout): boolean {
  if (!isEvidenceLayout(value)) return false;
  try {
    // A closed enum is the entire stored value. Never serialize UI state here.
    window.localStorage.setItem(key, value);
    return true;
  } catch { return false; }
}
