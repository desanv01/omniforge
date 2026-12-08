/** Optional unmounted source-preview seam. No endpoint, credential or fetch default. */
export type SnapshotIdentity = Readonly<{ snapshot_id: string; snapshot_sha256: string; tree_sha256: string; file_count: number; total_member_bytes: number }>;
export type MemberChange = Readonly<{ before_sha256: string; after_sha256: string; before_bytes: number; after_bytes: number }>;
export type SourcePreviewMetadata = Readonly<{
  schema_version: 1; kind: 'source_remediation_preview'; before: SnapshotIdentity; after: SnapshotIdentity;
  member: MemberChange; application: 'not_performed'; execution: 'not_performed'; remediation_effectiveness: 'unverified';
}>;
export type PreviewScope = Readonly<{ session: string; authorityVersion: number; caseId: string; caseRevision: number; associationId: string; associationRevision: number }>;
export type PreviewExpectation = Readonly<{ scope: PreviewScope; metadata: SourcePreviewMetadata }>;
export type PreviewRequest = Readonly<{ caseId: string; associationId: string; method: 'POST'; cache: 'no-store'; redirect: 'error'; headers: Readonly<{ 'Content-Type': 'application/json; charset=utf-8'; 'Cache-Control': 'no-store' }>; body: string; signal: AbortSignal }>;
export type PreviewPort = Readonly<{ currentScope: () => PreviewScope | null; send: (request: PreviewRequest) => Promise<Response> }>;
export type PreviewResult = Readonly<{ status: 'disabled' | 'canceled' | 'stale' | 'invalid' | 'unavailable' | 'reconnect' }> | Readonly<{ status: 'ready'; metadata: SourcePreviewMetadata }>;
const digest = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const integer = (value: unknown, min: number, max: number): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max;
function object(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) throw new Error();
  const actual = Reflect.ownKeys(value);
  if (actual.length !== keys.length || actual.some(key => typeof key !== 'string' || !keys.includes(key))) throw new Error();
  for (const key of keys) if (!Object.hasOwn(Object.getOwnPropertyDescriptor(value, key)!, 'value')) throw new Error();
  return value as Record<string, unknown>;
}
function snapshot(value: unknown): SnapshotIdentity {
  const row = object(value, ['snapshot_id', 'snapshot_sha256', 'tree_sha256', 'file_count', 'total_member_bytes']);
  if (!uuid(row.snapshot_id) || !digest(row.snapshot_sha256) || !digest(row.tree_sha256) || !integer(row.file_count, 1, 64) || !integer(row.total_member_bytes, 0, 8 * 1024 * 1024)) throw new Error();
  return Object.freeze({ snapshot_id: row.snapshot_id, snapshot_sha256: row.snapshot_sha256, tree_sha256: row.tree_sha256, file_count: row.file_count, total_member_bytes: row.total_member_bytes });
}
export function checkedSourcePreview(value: unknown): SourcePreviewMetadata {
  const row = object(value, ['schema_version', 'kind', 'before', 'after', 'member', 'application', 'execution', 'remediation_effectiveness']);
  if (row.schema_version !== 1 || row.kind !== 'source_remediation_preview' || row.application !== 'not_performed' || row.execution !== 'not_performed' || row.remediation_effectiveness !== 'unverified') throw new Error();
  const before = snapshot(row.before), after = snapshot(row.after);
  const change = object(row.member, ['before_sha256', 'after_sha256', 'before_bytes', 'after_bytes']);
  if (!digest(change.before_sha256) || !digest(change.after_sha256) || !integer(change.before_bytes, 0, 65536) || !integer(change.after_bytes, 0, 65536) || before.file_count !== after.file_count || before.total_member_bytes < change.before_bytes || after.total_member_bytes !== before.total_member_bytes - change.before_bytes + change.after_bytes) throw new Error();
  return Object.freeze({ schema_version: 1, kind: 'source_remediation_preview', before, after,
    member: Object.freeze({ before_sha256: change.before_sha256, after_sha256: change.after_sha256, before_bytes: change.before_bytes, after_bytes: change.after_bytes }),
    application: 'not_performed', execution: 'not_performed', remediation_effectiveness: 'unverified' });
}
function scope(value: unknown): PreviewScope {
  const row = object(value, ['session', 'authorityVersion', 'caseId', 'caseRevision', 'associationId', 'associationRevision']);
  if (typeof row.session !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(row.session) || !uuid(row.caseId) || !uuid(row.associationId) || !integer(row.authorityVersion, 1, Number.MAX_SAFE_INTEGER) || !integer(row.caseRevision, 1, Number.MAX_SAFE_INTEGER) || !integer(row.associationRevision, 1, Number.MAX_SAFE_INTEGER)) throw new Error();
  return Object.freeze({ session: row.session, authorityVersion: row.authorityVersion, caseId: row.caseId, caseRevision: row.caseRevision, associationId: row.associationId, associationRevision: row.associationRevision });
}
async function readMetadata(response: Response, signal: AbortSignal): Promise<SourcePreviewMetadata> {
  if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers.get('content-type') ?? '') || !response.body) throw new Error();
  const reader = response.body.getReader(), chunks: Uint8Array[] = []; let size = 0;
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    while (true) {
      if (signal.aborted) throw new Error();
      const chunk = await reader.read(); if (chunk.done) break;
      // Count empty chunks too: a byte ceiling alone cannot bound no-progress
      // streams or the retained array of tiny chunks.
      if (chunks.length >= 128) throw new Error();
      size += chunk.value.byteLength; if (size > 8192) throw new Error(); chunks.push(chunk.value);
    }
    const bytes = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return checkedSourcePreview(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
  } finally { signal.removeEventListener('abort', cancel); await reader.cancel().catch(() => {}); reader.releaseLock(); }
}
/** Caller must obtain independent expected identities; copying the response is not validation. */
export function createSourcePreviewClient(port?: PreviewPort) {
  let generation = 0, controller: AbortController | null = null;
  function invalidate() { generation++; controller?.abort(); controller = null; }
  return Object.freeze({ invalidate,
    async preview(proposal: string, expected: PreviewExpectation): Promise<PreviewResult> {
      invalidate(); const serial = generation;
      if (!port) return Object.freeze({ status: 'disabled' });
      let pinned: PreviewScope, metadata: SourcePreviewMetadata;
      try {
        pinned = scope(expected.scope); metadata = checkedSourcePreview(expected.metadata);
        if (typeof proposal !== 'string' || !proposal.length || proposal.length > 96 * 1024 || new TextEncoder().encode(proposal).length > 96 * 1024) throw new Error();
        if (JSON.stringify(scope(port.currentScope())) !== JSON.stringify(pinned)) return Object.freeze({ status: 'stale' });
      } catch { return Object.freeze({ status: 'invalid' }); }
      const abort = new AbortController(); controller = abort;
      let reply: Response | undefined, readerOwnsBody = false;
      const live = () => serial === generation && !abort.signal.aborted && JSON.stringify(scope(port.currentScope())) === JSON.stringify(pinned);
      try {
        reply = await port.send(Object.freeze({ caseId: pinned.caseId, associationId: pinned.associationId, method: 'POST', cache: 'no-store', redirect: 'error',
          headers: Object.freeze({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }), body: proposal, signal: abort.signal }));
        if (!live()) return Object.freeze({ status: serial !== generation || abort.signal.aborted ? 'canceled' : 'stale' });
        if (reply.status === 401 || reply.status === 403) return Object.freeze({ status: 'reconnect' });
        if (reply.status === 409) return Object.freeze({ status: 'stale' });
        if (reply.status !== 200) return Object.freeze({ status: 'unavailable' });
        // Header rejection leaves ownership here. Once the reader takes over,
        // readMetadata settles it before returning; never await cleanup again
        // after selecting ready using the final generation/scope check.
        if (/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(reply.headers.get('content-type') ?? '') && reply.body) readerOwnsBody = true;
        const result = await readMetadata(reply, abort.signal);
        if (!live()) return Object.freeze({ status: serial !== generation || abort.signal.aborted ? 'canceled' : 'stale' });
        if (JSON.stringify(result) !== JSON.stringify(metadata)) return Object.freeze({ status: 'stale' });
        return Object.freeze({ status: 'ready', metadata: result });
      } catch {
        if (serial !== generation || abort.signal.aborted) return Object.freeze({ status: 'canceled' });
        try { if (!live()) return Object.freeze({ status: 'stale' }); } catch { return Object.freeze({ status: 'stale' }); }
        return Object.freeze({ status: 'invalid' });
      } finally {
        // Includes stale/revoked, non-200 and wrong-header early exits. Observe
        // cancellation completion rather than leaving the unused stream live.
        if (!readerOwnsBody && reply?.body && !reply.body.locked) await reply.body.cancel().catch(() => {});
        if (serial === generation) controller = null;
      }
    },
  });
}
