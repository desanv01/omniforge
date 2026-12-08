import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import { checkedSourcePreview, createSourcePreviewClient } from '../../../apps/web/src/source-preview-client';
import type { PreviewScope, PreviewRequest, SourcePreviewMetadata } from '../../../apps/web/src/source-preview-client';

const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, '0')}`;
const originalScope: PreviewScope = { session: 'synthetic-session', authorityVersion: 1, caseId: id(1), caseRevision: 3, associationId: id(2), associationRevision: 7 };
const metadata: SourcePreviewMetadata = { schema_version: 1, kind: 'source_remediation_preview', before: { snapshot_id: id(3), snapshot_sha256: 'a'.repeat(64), tree_sha256: 'b'.repeat(64), file_count: 2, total_member_bytes: 9 }, after: { snapshot_id: id(4), snapshot_sha256: 'c'.repeat(64), tree_sha256: 'd'.repeat(64), file_count: 2, total_member_bytes: 10 }, member: { before_sha256: 'e'.repeat(64), after_sha256: 'f'.repeat(64), before_bytes: 4, after_bytes: 5 }, application: 'not_performed', execution: 'not_performed', remediation_effectiveness: 'unverified' };
const expected = () => ({ scope: { ...originalScope }, metadata: structuredClone(metadata) });
const response = (value: unknown = metadata) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });

test('default disabled and explicit port uses immutable selectors and no-store options', async () => {
  expect(await createSourcePreviewClient().preview('{}', expected())).toEqual({ status: 'disabled' });
  let request: PreviewRequest | undefined;
  const client = createSourcePreviewClient({ currentScope: () => originalScope, send: async value => { request = value; return response(); } });
  const result = await client.preview('{"synthetic":"opaque server-validated proposal"}', expected());
  expect(result).toEqual({ status: 'ready', metadata });
  expect(request).toMatchObject({ caseId: id(1), associationId: id(2), method: 'POST', cache: 'no-store', redirect: 'error', headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
  expect(Object.keys(request!).sort()).toEqual(['associationId', 'body', 'cache', 'caseId', 'headers', 'method', 'redirect', 'signal']);
  expect(Object.isFrozen(request)).toBe(true);
  if (result.status === 'ready') { expect(Object.isFrozen(result.metadata.member)).toBe(true); expect(Object.isFrozen(result.metadata.before)).toBe(true); }
});

test('strict closed response shape and fixed server limits reject expanded or inconsistent metadata', () => {
  for (const value of [null, { ...metadata, body: 'PRIVATE_BODY' }, { ...metadata, schema_version: true }, { ...metadata, execution: 'performed' }, { ...metadata, before: { ...metadata.before, file_count: 65 } }, { ...metadata, member: { ...metadata.member, after_bytes: 65537 } }, { ...metadata, after: { ...metadata.after, total_member_bytes: 11 } }, { ...metadata, member: { ...metadata.member, path: 'PRIVATE_PATH' } }, { ...metadata, before: { ...metadata.before, snapshot_id: id(3).toUpperCase().replace('11111111', 'AAAAAAAA') } }]) {
    expect(() => checkedSourcePreview(value)).toThrow();
  }
  let invoked = false;
  const value = { ...metadata }; Object.defineProperty(value, 'member', { get() { invoked = true; throw Error('PRIVATE_getter'); } });
  expect(() => checkedSourcePreview(value)).toThrow(); expect(invoked).toBe(false);
});

test('independent expected scope and result pins reject stale or changed responses', async () => {
  let calls = 0, current = { ...originalScope };
  const client = createSourcePreviewClient({ currentScope: () => current, send: async () => { calls++; return response(); } });
  for (const change of [{ session: 'other' }, { caseId: id(9) }, { caseRevision: 4 }, { associationId: id(8) }, { associationRevision: 8 }, { authorityVersion: 2 }]) {
    current = { ...originalScope, ...change }; expect(await client.preview('{}', expected())).toEqual({ status: 'stale' });
  }
  expect(calls).toBe(0); current = { ...originalScope };
  for (const change of [ { before: { ...metadata.before, snapshot_sha256: '0'.repeat(64) } }, { after: { ...metadata.after, snapshot_id: id(9) } }, { member: { ...metadata.member, after_sha256: '0'.repeat(64) } } ]) {
    const wanted = expected(); wanted.metadata = { ...wanted.metadata, ...change };
    expect(await client.preview('{}', wanted)).toEqual({ status: 'stale' });
  }
});

test('generation invalidation and authority changes discard valid held response', async () => {
  let current: PreviewScope | null = originalScope, release!: (value: Response) => void, request!: PreviewRequest;
  const client = createSourcePreviewClient({ currentScope: () => current, send: value => { request = value; return new Promise(resolve => { release = resolve; }); } });
  const first = client.preview('{}', expected()); client.invalidate(); expect(request.signal.aborted).toBe(true); release(response()); expect(await first).toEqual({ status: 'canceled' });
  const second = client.preview('{}', expected()); current = { ...originalScope, authorityVersion: 2 }; release(response()); expect(await second).toEqual({ status: 'stale' });
  current = originalScope;
  const third = client.preview('{}', expected()), oldRelease = release; const fourth = client.preview('{}', expected());
  oldRelease(response()); release(response()); expect(await third).toEqual({ status: 'canceled' }); expect(await fourth).toEqual({ status: 'ready', metadata });
});

test('bounded body parsing cancels pending stream and never reveals raw failures', async () => {
  let canceled = false, sent!: () => void;
  const started = new Promise<void>(resolve => { sent = resolve; });
  const client = createSourcePreviewClient({ currentScope: () => originalScope, send: async () => new Response(new ReadableStream({ pull() { sent(); }, cancel() { canceled = true; } }), { headers: { 'Content-Type': 'application/json' } }) });
  const pending = client.preview('{}', expected()); await started; client.invalidate(); expect(await pending).toEqual({ status: 'canceled' }); expect(canceled).toBe(true);
  for (const reply of [new Response('PRIVATE_RAW_BODY'), new Response('x'.repeat(8193), { headers: { 'Content-Type': 'application/json' } }), new Response('{invalid PRIVATE_DIAGNOSTIC', { headers: { 'Content-Type': 'application/json' } })]) {
    const bounded = createSourcePreviewClient({ currentScope: () => originalScope, send: async () => reply }); expect(await bounded.preview('{}', expected())).toEqual({ status: 'invalid' });
  }
  for (const [code, status] of [[401, 'reconnect'], [403, 'reconnect'], [404, 'unavailable'], [409, 'stale'], [503, 'unavailable']] as const) {
    const refusal = createSourcePreviewClient({ currentScope: () => originalScope, send: async () => new Response('PRIVATE_ERROR', { status: code }) }); expect(await refusal.preview('{}', expected())).toEqual({ status });
  }
});

test('proposal byte cap and detached expectation refuse ambient defaults', async () => {
  let calls = 0;
  const client = createSourcePreviewClient({ currentScope: () => originalScope, send: async () => { calls++; return response(); } });
  for (const proposal of ['', 'é'.repeat(50000), 'a'.repeat(98305)]) expect(await client.preview(proposal, expected())).toEqual({ status: 'invalid' });
  expect(calls).toBe(0);
  const wrong = expected(); wrong.scope.caseRevision = 0; expect(await client.preview('{}', wrong)).toEqual({ status: 'invalid' });
});

test('non-EOF chunk count bounds zero-length and tiny chunk streams', async () => {
  for (const bytes of [new Uint8Array(), new Uint8Array([32])]) {
    let pulls = 0, canceled = false;
    const reply = new Response(new ReadableStream({ pull(controller) { pulls++; controller.enqueue(bytes); }, async cancel() { await Promise.resolve(); canceled = true; } }), { headers: { 'Content-Type': 'application/json' } });
    const client = createSourcePreviewClient({ currentScope: () => originalScope, send: async () => reply });
    const result = await client.preview('{}', expected());
    expect(result).toEqual({ status: 'invalid' }); expect('metadata' in result).toBe(false);
    expect(canceled).toBe(true); expect(pulls).toBeLessThanOrEqual(130); expect(pulls).toBeGreaterThan(128);
    expect(reply.body!.locked).toBe(false);
  }
});

test('unused streaming bodies cancel before fixed early outcomes are returned', async () => {
  for (const mode of ['headers', '401', '403', '404', '409', '503', 'revoked', 'invalidated']) {
    let canceled = false, release!: (response: Response) => void;
    let current: PreviewScope | null = originalScope;
    const reply = new Response(new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode('PRIVATE_UNUSED_BODY')); }, async cancel() { await Promise.resolve(); canceled = true; } }), { status: /^\d/.test(mode) ? Number(mode) : 200, headers: { 'Content-Type': mode === 'headers' ? 'text/plain' : 'application/json' } });
    const client = createSourcePreviewClient({ currentScope: () => current, send: () => new Promise(resolve => { release = resolve; }) });
    const pending = client.preview('{}', expected());
    if (mode === 'revoked') current = null;
    if (mode === 'invalidated') client.invalidate();
    release(reply); const result = await pending;
    const status = mode === 'headers' ? 'invalid' : mode === 'revoked' ? 'stale' : mode === 'invalidated' ? 'canceled' : mode === '401' || mode === '403' ? 'reconnect' : mode === '409' ? 'stale' : 'unavailable';
    expect(result).toEqual({ status }); expect('metadata' in result).toBe(false);
    expect(canceled).toBe(true); expect(reply.body!.locked).toBe(false);
  }
});

test('final reader settlement precedes the last generation and authority check', async () => {
  for (const change of ['invalidate', 'authority']) {
    let current = { ...originalScope }, release!: () => void, entered!: () => void;
    const cleanup = new Promise<void>(resolve => { release = resolve; });
    const started = new Promise<void>(resolve => { entered = resolve; });
    const reply = response(); const stream = reply.body!;
    const getReader = stream.getReader.bind(stream); let cancels = 0;
    Object.defineProperty(stream, 'getReader', { value: () => {
      const reader = getReader();
      return { read: () => reader.read(), releaseLock: () => reader.releaseLock(), cancel: async () => {
        cancels++; entered(); await cleanup; await reader.cancel();
      } };
    } });
    const client = createSourcePreviewClient({ currentScope: () => current, send: async () => reply });
    const pending = client.preview('{}', expected()); await started;
    if (change === 'invalidate') client.invalidate(); else current = { ...originalScope, authorityVersion: 2 };
    release(); const result = await pending;
    expect(result).toEqual({ status: change === 'invalidate' ? 'canceled' : 'stale' });
    expect('metadata' in result).toBe(false); expect(cancels).toBeGreaterThanOrEqual(1);
    expect(stream.locked).toBe(false);
  }
});
