/** Local exported-proposal comparison, deliberately distinct from server PreviewResponse. */
export type ComparisonBasis = Readonly<{ scope: string; caseId: string; caseRevision: number; associationId: string; associationRevision: number; artifactId: string; sourceId: string; sha256: string; bytes: number; originalText: string }>;
export type LocalComparison = Readonly<{ kind: 'local_source_comparison'; path: string; beforeText: string; afterText: string; beforeSha256: string; afterSha256: string; beforeBytes: number; afterBytes: number; sourceSnapshotValidation: 'not_performed'; application: 'not_performed' }>;
export type ComparisonResult = Readonly<{ status: 'invalid' | 'stale' | 'canceled' }> | Readonly<{ status: 'ready'; comparison: LocalComparison }>;
type LocalFile = Pick<Blob, 'size' | 'arrayBuffer'>;
const encoder = new TextEncoder(), MAX = 65536, BODY = 96 * 1024;
const uuid = (value: unknown) => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const digest = async (bytes: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>)), byte => byte.toString(16).padStart(2, '0')).join('');
const integer = (value: unknown, low: number, high: number) => typeof value === 'number' && Number.isSafeInteger(value) && value >= low && value <= high;
const sha = (value: unknown) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
function object(value: unknown, fields: string[]): Record<string, any> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) throw Error();
  const keys = Object.keys(value);
  if (keys.length !== fields.length || keys.some(key => !fields.includes(key))) throw Error();
  for (const key of fields) if (!Object.hasOwn(Object.getOwnPropertyDescriptor(value, key)!, 'value')) throw Error();
  return value as Record<string, any>;
}
function basis(value: ComparisonBasis | null): ComparisonBasis {
  if (!value || typeof value.scope !== 'string' || !value.scope.length || value.scope.length > 2048 || ![value.caseId, value.associationId, value.artifactId, value.sourceId].every(uuid) || !integer(value.caseRevision, 1, Number.MAX_SAFE_INTEGER) || !integer(value.associationRevision, 1, Number.MAX_SAFE_INTEGER) || !sha(value.sha256) || !integer(value.bytes, 0, MAX) || typeof value.originalText !== 'string' || value.originalText.length > MAX) throw Error();
  return Object.freeze({ scope: value.scope, caseId: value.caseId, caseRevision: value.caseRevision, associationId: value.associationId, associationRevision: value.associationRevision, artifactId: value.artifactId, sourceId: value.sourceId, sha256: value.sha256, bytes: value.bytes, originalText: value.originalText });
}
function text(bytes: Uint8Array) {
  const value = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), bom = value.startsWith('\ufeff'), body = bom ? value.slice(1) : value;
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(body) || /\r(?!\n)/.test(body) || (body.includes('\r\n') && /(^|[^\r])\n/.test(body))) throw Error();
  const normalized = body.replace(/\r\n/g, '\n'); if (normalized.split('\n').length > 2000) throw Error();
  return { value, bom, body, normalized, eol: body.includes('\r\n') ? 'CRLF' : 'LF' };
}
function path(value: unknown) {
  return typeof value === 'string' && value.length > 0 && value.length <= 240 && value.split('/').every(part => /^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$/.test(part) && !/[ .]$/.test(part) && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part));
}
export function createLocalSourceComparison(current: () => ComparisonBasis | null) {
  let generation = 0;
  return Object.freeze({ invalidate() { generation++; }, async compare(file: LocalFile): Promise<ComparisonResult> {
    const serial = ++generation; let pinned: ComparisonBasis, declaredSize: number;
    try { pinned = basis(current()); declaredSize = file.size; if (!integer(declaredSize, 1, BODY)) throw Error(); } catch { return Object.freeze({ status: 'invalid' }); }
    function live() { try { return JSON.stringify(basis(current())) === JSON.stringify(pinned); } catch { return false; } }
    try {
      const bytes = await file.arrayBuffer();
      if (serial !== generation) return Object.freeze({ status: 'canceled' });
      if (!live()) return Object.freeze({ status: 'stale' });
      if (!(bytes instanceof ArrayBuffer) || bytes.byteLength !== declaredSize || bytes.byteLength > BODY) throw Error();
      // Blob.text() silently removes a wire BOM and replaces malformed UTF-8.
      // Preserve it during fatal decoding, then explicitly refuse a JSON BOM.
      const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      if (raw.startsWith('\ufeff')) throw Error();
      const value = JSON.parse(raw);
      // Accept the product's own readable export form only, refusing duplicate
      // JSON keys and alternate ambiguous lexical encodings by round-trip.
      if (JSON.stringify(value, null, 2) + '\n' !== raw) throw Error();
      const row = object(value, ['schema_version', 'kind', 'source_snapshot_sha256', 'required_validation', 'base', 'edits', 'candidate', 'application', 'execution', 'snapshot_validation']);
      if (row.schema_version !== 1 || row.kind !== 'unapplied_source_edit_proposal' || row.source_snapshot_sha256 !== null || row.required_validation !== 'build_source_snapshot_then_preview_remediation' || row.application !== 'not_performed' || row.execution !== 'not_performed' || row.snapshot_validation !== 'not_performed') throw Error();
      const base = object(row.base, ['case_id', 'case_revision', 'association_id', 'association_revision', 'artifact_id', 'source_id', 'original_sha256', 'original_bytes']);
      const expected = { case_id: pinned.caseId, case_revision: pinned.caseRevision, association_id: pinned.associationId, association_revision: pinned.associationRevision, artifact_id: pinned.artifactId, source_id: pinned.sourceId, original_sha256: pinned.sha256, original_bytes: pinned.bytes };
      if (Object.keys(expected).some(key => base[key] !== expected[key as keyof typeof expected])) return Object.freeze({ status: 'stale' });
      if (!Array.isArray(row.edits) || row.edits.length !== 1) throw Error();
      const edit = object(row.edits[0], ['path', 'original_sha256', 'start', 'end', 'replacement_base64']);
      const candidate = object(row.candidate, ['sha256', 'bytes', 'encoding', 'newline', 'bom']);
      if (!path(edit.path) || edit.original_sha256 !== pinned.sha256 || edit.start !== 0 || edit.end !== pinned.bytes || typeof edit.replacement_base64 !== 'string' || edit.replacement_base64.length > 87384 || !sha(candidate.sha256) || !integer(candidate.bytes, 0, MAX) || candidate.encoding !== 'utf-8' || !['LF', 'CRLF'].includes(candidate.newline) || typeof candidate.bom !== 'boolean') throw Error();
      const decoded = atob(edit.replacement_base64); if (decoded.length > MAX || btoa(decoded) !== edit.replacement_base64) throw Error();
      const replacement = Uint8Array.from(decoded, char => char.charCodeAt(0)), original = encoder.encode(pinned.originalText);
      const before = text(original), after = text(replacement);
      if (original.length !== pinned.bytes || before.value !== pinned.originalText || replacement.length !== candidate.bytes || after.bom !== before.bom || candidate.bom !== before.bom || candidate.newline !== before.eol || (before.eol === 'CRLF' ? /(^|[^\r])\n/.test(after.body) : after.body.includes('\r'))) throw Error();
      const [beforeHash, afterHash] = await Promise.all([digest(original), digest(replacement)]);
      if (serial !== generation) return Object.freeze({ status: 'canceled' });
      if (!live()) return Object.freeze({ status: 'stale' });
      if (beforeHash !== pinned.sha256 || afterHash !== candidate.sha256) throw Error();
      return Object.freeze({ status: 'ready', comparison: Object.freeze({ kind: 'local_source_comparison', path: edit.path, beforeText: before.normalized, afterText: after.normalized, beforeSha256: beforeHash, afterSha256: afterHash, beforeBytes: original.length, afterBytes: replacement.length, sourceSnapshotValidation: 'not_performed', application: 'not_performed' }) });
    } catch { return Object.freeze({ status: serial !== generation ? 'canceled' : !live() ? 'stale' : 'invalid' }); }
  } });
}
