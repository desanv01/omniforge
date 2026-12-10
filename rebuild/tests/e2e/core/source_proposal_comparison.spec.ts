import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import { createHash } from 'node:crypto';
import { createElement } from '../../../apps/web/node_modules/react';
import { renderToStaticMarkup } from '../../../apps/web/node_modules/react-dom/server';
import { createLocalSourceComparison } from '../../../apps/web/src/source-proposal-comparison-model';
import type { ComparisonBasis } from '../../../apps/web/src/source-proposal-comparison-model';
import { LocalComparisonView, SourceProposalComparison } from '../../../apps/web/src/source-proposal-comparison';
import { checkedSourcePreview } from '../../../apps/web/src/source-preview-client';

const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, '0')}`;
const hash = (value: Buffer) => createHash('sha256').update(value).digest('hex');
function fixture(original = '\ufeffalpha\r\nbeta\r\n', candidate = '\ufeffalpha\r\nbeta-reviewed\r\n') {
  const before = Buffer.from(original), after = Buffer.from(candidate);
  const basis: ComparisonBasis = { scope: 'synthetic-session-revision', caseId: id(1), caseRevision: 3, associationId: id(2), associationRevision: 7, artifactId: id(3), sourceId: id(4), sha256: hash(before), bytes: before.length, originalText: original };
  const proposal = { schema_version: 1, kind: 'unapplied_source_edit_proposal', source_snapshot_sha256: null, required_validation: 'build_source_snapshot_then_preview_remediation', base: { case_id: basis.caseId, case_revision: 3, association_id: basis.associationId, association_revision: 7, artifact_id: basis.artifactId, source_id: basis.sourceId, original_sha256: basis.sha256, original_bytes: before.length }, edits: [{ path: 'src/sample.md', original_sha256: basis.sha256, start: 0, end: before.length, replacement_base64: after.toString('base64') }], candidate: { sha256: hash(after), bytes: after.length, encoding: 'utf-8', newline: original.includes('\r\n') ? 'CRLF' : 'LF', bom: original.startsWith('\ufeff') }, application: 'not_performed', execution: 'not_performed', snapshot_validation: 'not_performed' };
  return { basis, proposal, before, after };
}
const raw = (value: unknown) => JSON.stringify(value, null, 2) + '\n';
const wire = (value: string) => new TextEncoder().encode(value).buffer as ArrayBuffer;
const file = (value: string) => new File([value], 'synthetic-proposal.json', { type: 'application/json' });

test('manual local comparison preserves basis and returns a detached read-only result', async () => {
  for (const [before, after] of [['\ufeffalpha\r\nbeta\r\n', '\ufeffalpha\r\nbeta-reviewed\r\n'], ['', 'first line\n'], ['last line\n', '']]) {
    const f = fixture(before, after), original = structuredClone(f.basis);
    const result = await createLocalSourceComparison(() => f.basis).compare(file(raw(f.proposal)));
    expect(result.status).toBe('ready');
    if (result.status !== 'ready') throw Error();
    expect(result.comparison).toMatchObject({ kind: 'local_source_comparison', beforeSha256: hash(f.before), afterSha256: hash(f.after), beforeBytes: f.before.length, afterBytes: f.after.length, sourceSnapshotValidation: 'not_performed', application: 'not_performed' });
    expect(Object.isFrozen(result.comparison)).toBe(true); expect(f.basis).toEqual(original);
    expect(() => checkedSourcePreview(result.comparison)).toThrow(); // Never a server preview DTO.
  }
});

test('proposal identity must match independently held case, revision, association and original pins', async () => {
  const f = fixture(), client = createLocalSourceComparison(() => f.basis);
  for (const key of Object.keys(f.proposal.base)) {
    const proposal = structuredClone(f.proposal); const value = proposal.base[key as keyof typeof proposal.base];
    Object.assign(proposal.base, { [key]: typeof value === 'number' ? value + 1 : key.endsWith('sha256') ? '0'.repeat(64) : id(9) });
    expect(await client.compare(file(raw(proposal)))).toEqual({ status: 'stale' });
  }
});

test('closed exported format, safe paths and independently verified candidate bytes refuse malformed input', async () => {
  const f = fixture(), client = createLocalSourceComparison(() => f.basis);
  const alterations = [
    (p: typeof f.proposal) => Object.assign(p, { body: 'PRIVATE_BODY' }),
    (p: typeof f.proposal) => { p.edits[0].path = '../outside'; },
    (p: typeof f.proposal) => { p.edits[0].end++; },
    (p: typeof f.proposal) => { p.candidate.sha256 = '0'.repeat(64); },
    (p: typeof f.proposal) => { p.candidate.bytes++; },
    (p: typeof f.proposal) => { p.candidate.bom = false; },
    (p: typeof f.proposal) => { p.edits[0].replacement_base64 = Buffer.from([255]).toString('base64'); },
    (p: typeof f.proposal) => { p.edits[0].replacement_base64 = 'not base64!'; },
    (p: typeof f.proposal) => { p.application = 'performed'; },
  ];
  for (const alter of alterations) { const proposal = structuredClone(f.proposal); alter(proposal); expect(await client.compare(file(raw(proposal)))).toEqual({ status: 'invalid' }); }
  for (const value of ['{invalid PRIVATE_DIAGNOSTIC', raw(f.proposal).replace('"schema_version": 1,', '"schema_version": 1,\n  "schema_version": 1,'), JSON.stringify(f.proposal)]) expect(await client.compare(file(value))).toEqual({ status: 'invalid' });
  for (const candidate of ['\ufeffalpha\nbeta\n', '\ufeffbad\u0000text', '\ufeff' + '\r\n'.repeat(2001), '\ufeff' + 'x'.repeat(65537)]) {
    const changed = fixture(f.basis.originalText, candidate); expect(await client.compare(file(raw(changed.proposal)))).toEqual({ status: 'invalid' });
  }
});

test('file bounds precede reading and serialized bytes remain bounded', async () => {
  const f = fixture(), client = createLocalSourceComparison(() => f.basis); let reads = 0;
  for (const size of [0, 98305, Number.MAX_SAFE_INTEGER]) expect(await client.compare({ size, arrayBuffer: async () => { reads++; return wire(raw(f.proposal)); } })).toEqual({ status: 'invalid' });
  expect(reads).toBe(0);
  expect(await client.compare({ size: 1, arrayBuffer: async () => wire('é'.repeat(60000)) })).toEqual({ status: 'invalid' });
  expect(await client.compare({ size: 1, arrayBuffer: async () => wire(raw(f.proposal)) })).toEqual({ status: 'invalid' });
});

test('replacement, invalidation, removal and changed authority discard valid held proposal content', async () => {
  const f = fixture(); let current: ComparisonBasis | null = f.basis, release!: (value: ArrayBuffer) => void;
  const client = createLocalSourceComparison(() => current);
  const held = () => ({ size: Buffer.byteLength(raw(f.proposal)), arrayBuffer: () => new Promise<ArrayBuffer>(resolve => { release = resolve; }) });
  const canceled = client.compare(held()); client.invalidate(); release(wire(raw(f.proposal))); expect(await canceled).toEqual({ status: 'canceled' });
  const removed = client.compare(held()); current = null; release(wire(raw(f.proposal))); expect(await removed).toEqual({ status: 'stale' });
  current = f.basis; const changed = client.compare(held()); current = { ...f.basis, scope: 'new-authority-session' }; release(wire(raw(f.proposal))); expect(await changed).toEqual({ status: 'stale' });
  current = f.basis; const first = client.compare(held()), old = release; const second = client.compare(file(raw(f.proposal))); old(wire(raw(f.proposal))); expect(await first).toEqual({ status: 'canceled' }); expect((await second).status).toBe('ready');
});

test('native Blob and File preserve exact wire bytes and refuse JSON BOM or malformed UTF-8', async () => {
  const f = fixture(), payload = wire(raw(f.proposal)), client = createLocalSourceComparison(() => f.basis);
  for (const make of [(parts: BlobPart[]) => new Blob(parts, { type: 'application/json' }), (parts: BlobPart[]) => new File(parts, 'synthetic.json', { type: 'application/json' })]) {
    expect((await client.compare(make([payload]))).status).toBe('ready');
    for (const parts of [[new Uint8Array([239, 187, 191]), payload], [new Uint8Array([255]), payload], [payload, new Uint8Array([195])]]) {
      const result = await client.compare(make(parts));
      expect(result).toEqual({ status: 'invalid' }); expect('comparison' in result).toBe(false);
    }
  }
});

test('freshness is checked after actual digest settlement, not only local file reading', async () => {
  const f = fixture(); let current = f.basis, release!: () => void, entered!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; }), started = new Promise<void>(resolve => { entered = resolve; });
  const original = crypto.subtle.digest.bind(crypto.subtle), descriptor = Object.getOwnPropertyDescriptor(crypto.subtle, 'digest');
  Object.defineProperty(crypto.subtle, 'digest', { configurable: true, value: async (...args: Parameters<typeof original>) => { const result = await original(...args); entered(); await gate; return result; } });
  try {
    const pending = createLocalSourceComparison(() => current).compare(file(raw(f.proposal))); await started;
    current = { ...f.basis, caseRevision: 4 }; release(); const result = await pending;
    expect(result).toEqual({ status: 'stale' }); expect('comparison' in result).toBe(false);
  } finally { if (descriptor) Object.defineProperty(crypto.subtle, 'digest', descriptor); else delete (crypto.subtle as any).digest; }
});

test('read-only React rendering escapes proposal markup and exposes native labeled controls', async () => {
  const f = fixture('original\n', '<script>PRIVATE_INERT</script>\n<img src=x>\n');
  const result = await createLocalSourceComparison(() => f.basis).compare(file(raw(f.proposal))); if (result.status !== 'ready') throw Error();
  const html = renderToStaticMarkup(createElement(LocalComparisonView, { value: result.comparison }));
  expect(html).toContain('&lt;script&gt;PRIVATE_INERT&lt;/script&gt;'); expect(html).not.toContain('<script>'); expect(html).not.toContain('<img');
  expect(html).toContain('Comparison original'); expect(html).toContain('Comparison proposal'); expect(html).toContain('tabindex="0"'); expect(html).not.toContain('<textarea');
  const controls = renderToStaticMarkup(createElement(SourceProposalComparison, { basis: f.basis, disabled: false }));
  expect(controls).toContain('for="local-source-proposal"'); expect(controls).toContain('type="file"'); expect(controls).toContain('Compare local proposal'); expect(controls).toContain('aria-live="polite"'); expect(controls).toContain('Server preview is not connected.');
});
