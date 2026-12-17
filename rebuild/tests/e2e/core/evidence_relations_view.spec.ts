import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import { createHash } from 'node:crypto';
import { createElement } from '../../../apps/web/node_modules/react';
import { renderToStaticMarkup } from '../../../apps/web/node_modules/react-dom/server';
import { createRelationsViewClient, createRelationsViewLifecycle, checkedRelationReport } from '../../../apps/web/src/evidence-relations-model';
import type { RelationViewContext, RelationsSelector } from '../../../apps/web/src/evidence-relations-model';
import { EvidenceRelationsView, RelationReportRows } from '../../../apps/web/src/evidence-relations-view';
const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, '0')}`;
const hash = (raw: string) => createHash('sha256').update(raw).digest('hex');
function fixture() {
  const subject = { kind: 'artifact', identity: id(2) }, object = { kind: 'association', identity: id(3) };
  const report = { schema_version: 1, selection_sha256: 'a'.repeat(64), visibility_sha256: 'b'.repeat(64), access_revision: 1, direction: 'outgoing', modes: ['declared', 'inferred'], radius: 2, node_limit: 64, edge_limit: 64, status: 'complete', limit_reasons: [] as string[], visits: [{ node: subject, depth: 0 }, { node: object, depth: 1 }], steps: [{ hop: 1, from_node: subject, to_node: object, declaration_id: id(5), revision: 1, source_receipt_sha256: 'c'.repeat(64), mode: 'inferred', predicate: 'references', method_sha256: 'd'.repeat(64), subject, object, support_state: 'unknown', truth: 'unknown', state: 'metadata_linked_unverified', citations: [{ location_id: id(4), association_id: id(3), artifact_id: id(2), sha256: 'e'.repeat(64), kind: 'bytes', start: 0, end: 5, encoding: null, metadata_sha256: 'f'.repeat(64) }] }], coverage: 'eligible_visible_supplied_relations_only', authority: 'fresh_trusted_observations_not_a_grant', truth: 'unknown', content_verification: 'not_performed', relation_inference: 'not_performed', causal_inference: 'not_performed', graph_storage: 'not_performed', application_mount: 'not_performed' };
  const raw = JSON.stringify(report);
  const context: RelationViewContext = { session: 'synthetic-session', caseId: id(1), selectionSha256: report.selection_sha256, visibilitySha256: report.visibility_sha256, accessRevision: 1, reportSha256: hash(raw) };
  return { report, raw, context };
}
const subscribe = () => () => {};

test('view is hidden and client disabled without an explicit trusted selector', async () => {
  expect(renderToStaticMarkup(createElement(EvidenceRelationsView, {}))).toBe('');
  expect(await createRelationsViewClient().load()).toEqual({ status: 'disabled' });
  let calls = 0; const f = fixture();
  const selector: RelationsSelector = { current: () => f.context, subscribe, select: async () => { calls++; return f.raw; } };
  const html = renderToStaticMarkup(createElement(EvidenceRelationsView, { selector }));
  expect(calls).toBe(0); expect(html).toContain('Load selected relations'); expect(html).toContain('aria-live="polite"');
  expect(html).not.toContain(id(2)); // No speculative report rows on mount.
});

test('exact pinned traversal becomes immutable navigable metadata with unverified inference preserved', async () => {
  const f = fixture(); let supplied: unknown;
  const result = await createRelationsViewClient({ current: () => f.context, subscribe, select: async context => { supplied = context; return f.raw; } }).load();
  expect(result.status).toBe('ready'); expect(Object.isFrozen(supplied)).toBe(true);
  if (result.status !== 'ready') throw Error();
  expect(Object.isFrozen(result.report.steps[0].citations[0])).toBe(true);
  const html = renderToStaticMarkup(createElement(RelationReportRows, { report: result.report }));
  expect(html).toContain('inferred · references · unverified'); expect(html).toContain('Truth unknown');
  expect(html).toContain(`Select artifact ${id(2)}`); expect(html).toContain('aria-controls="relation-node-detail"');
  expect(html).toContain('grants no target access'); expect(html).not.toContain('href=');
  expect(html).toContain('expected SHA-256'); expect(html).not.toContain('verified relation truth is supplied');
});

test('empty and partial views retain supplied coverage and bounds', () => {
  const f = fixture(); f.report.steps = []; f.report.visits = [f.report.visits[0]]; f.report.status = 'complete_empty';
  const empty = checkedRelationReport(f.report);
  expect(renderToStaticMarkup(createElement(RelationReportRows, { report: empty }))).toContain('Absence does not establish no relationships');
  f.report.status = 'incomplete'; f.report.limit_reasons = ['radius_limit'];
  expect(renderToStaticMarkup(createElement(RelationReportRows, { report: checkedRelationReport(f.report) }))).toContain('Partial traversal');
});

test('strict source shape rejects promoted truth, expanded data and unsafe or inconsistent rows', () => {
  const mutations = [
    (r: any) => { r.content_verification = 'verified'; }, (r: any) => { r.truth = 'verified'; },
    (r: any) => { r.steps[0].state = 'verified'; }, (r: any) => { r.steps[0].mode = '<script>PRIVATE</script>'; },
    (r: any) => { r.steps[0].method_sha256 = null; }, (r: any) => { r.steps[0].citations[0].end = Number.MAX_SAFE_INTEGER + 1; },
    (r: any) => { r.steps[0].citations[0].body = 'PRIVATE_BODY'; }, (r: any) => { r.visits.push(r.visits[0]); },
    (r: any) => { r.steps[0].to_node = { kind: 'case', identity: id(99) }; },
    (r: any) => { r.steps = Array(65).fill(r.steps[0]); }, (r: any) => { r.limit_reasons = ['invented']; },
  ];
  for (const mutate of mutations) { const f = fixture(); mutate(f.report); expect(() => checkedRelationReport(f.report)).toThrow(); }
});

test('independent report/selection/visibility/access pins cannot be substituted', async () => {
  for (const change of [{ reportSha256: '0'.repeat(64) }, { selectionSha256: '0'.repeat(64) }, { visibilitySha256: '0'.repeat(64) }, { accessRevision: 2 }]) {
    const f = fixture(), current = { ...f.context, ...change };
    const result = await createRelationsViewClient({ current: () => current, subscribe, select: async () => f.raw }).load();
    expect(['stale', 'invalid']).toContain(result.status); expect('report' in result).toBe(false);
  }
});

test('late valid responses and digest work cannot cross removal, authority or generation changes', async () => {
  const f = fixture(); let current: RelationViewContext | null = f.context, release!: (raw: string) => void, signal!: AbortSignal;
  const client = createRelationsViewClient({ current: () => current, subscribe, select: async (_, abort) => { signal = abort; return new Promise(resolve => { release = resolve; }); } });
  const first = client.load(); client.invalidate(); expect(signal.aborted).toBe(true); release(f.raw); expect(await first).toEqual({ status: 'canceled' });
  const second = client.load(); current = null; release(f.raw); expect(await second).toEqual({ status: 'stale' });
  current = f.context; const third = client.load(); current = { ...f.context, accessRevision: 2 }; release(f.raw); expect(await third).toEqual({ status: 'stale' });
  current = f.context;
  const original = crypto.subtle.digest.bind(crypto.subtle); let entered!: () => void, resume!: () => void;
  const started = new Promise<void>(resolve => { entered = resolve; }), gate = new Promise<void>(resolve => { resume = resolve; });
  Object.defineProperty(crypto.subtle, 'digest', { configurable: true, value: async (...args: Parameters<typeof original>) => { const value = await original(...args); entered(); await gate; return value; } });
  try {
    const pending = createRelationsViewClient({ current: () => current, subscribe, select: async () => f.raw }).load(); await started;
    current = { ...f.context, session: 'new-session' }; resume(); expect(await pending).toEqual({ status: 'stale' });
  } finally { delete (crypto.subtle as any).digest; }
});

test('oversized or failed selector input gives fixed no-output outcomes', async () => {
  const f = fixture();
  for (const raw of ['x'.repeat(65537), '{PRIVATE_BAD_JSON', JSON.stringify({ ...f.report, body: 'PRIVATE_BODY' })]) {
    const current = { ...f.context, reportSha256: hash(raw) };
    const result = await createRelationsViewClient({ current: () => current, subscribe, select: async () => raw }).load();
    expect(result).toEqual({ status: 'invalid' });
  }
  expect(await createRelationsViewClient({ current: () => f.context, subscribe, select: async () => { throw Error('PRIVATE_GRANT_PATH'); } }).load()).toEqual({ status: 'invalid' });
});

test('actual view lifecycle pins the rendered dispatch context instead of relabeling a newer selection', async () => {
  const f = fixture(), b = { ...f.context, session: 'session-B', caseId: id(9) };
  let current = f.context, reads = 0;
  const bridge = createRelationsViewLifecycle({ current: () => current, subscribe, select: async () => { reads++; return f.raw; } });
  const detach = bridge.subscribe(() => {});
  try {
    const renderedA = bridge.getSnapshot();
    current = b; // Changes between the last render and event dispatch.
    expect(await bridge.load(renderedA)).toEqual({ status: 'stale' }); expect(reads).toBe(0);
    expect(bridge.getSnapshot()).toMatchObject({ context: b, busy: false, result: { status: 'stale' } });
    const renderedB = bridge.getSnapshot(); const result = await bridge.load(renderedB);
    expect(result.status).toBe('ready');
    if (result.status !== 'ready') throw Error();
    expect(result.context).toEqual(b); expect(bridge.getSnapshot().context).toEqual(result.context);
    expect(bridge.getSnapshot().context).not.toEqual(renderedA.context);
  } finally { detach(); }
});

test('actual view subscription retires pending and visible A across batched A-B-A notifications', async () => {
  const f = fixture(); let current = f.context, notify!: () => void, release!: (raw: string) => void, held!: AbortSignal;
  let holding = true, detached = false, changes = 0;
  const bridge = createRelationsViewLifecycle({ current: () => current,
    subscribe: changed => { notify = changed; return () => { detached = true; }; },
    select: async (_, signal) => { held = signal; return holding ? new Promise(resolve => { release = resolve; }) : f.raw; },
  });
  const detach = bridge.subscribe(() => { changes++; });
  const renderedA = bridge.getSnapshot(), pending = bridge.load(renderedA);
  current = { ...f.context, session: 'session-B' }; notify();
  const bVersion = bridge.getSnapshot().version;
  current = f.context; notify(); // No simulated React render/effect between these events.
  expect(bridge.getSnapshot().version).toBeGreaterThan(bVersion); expect(held.aborted).toBe(true);
  release(f.raw); expect(await pending).toEqual({ status: 'canceled' });
  expect(bridge.getSnapshot().result).toEqual({ status: 'stale' }); expect(changes).toBeGreaterThanOrEqual(3);
  holding = false; expect((await bridge.load(bridge.getSnapshot())).status).toBe('ready');
  current = { ...f.context, accessRevision: 2 }; notify(); current = f.context; notify();
  expect(bridge.getSnapshot().result).toEqual({ status: 'stale' }); // Visible rows cannot revive either.
  holding = true; const removed = bridge.load(bridge.getSnapshot()); detach();
  expect(detached).toBe(true); expect(held.aborted).toBe(true); release(f.raw);
  expect(await removed).toEqual({ status: 'canceled' }); expect(bridge.getSnapshot().result).toEqual({ status: 'stale' });
});

test('synchronous busy notification retirement or cleanup refuses before any selector call', async () => {
  for (const action of ['retire', 'cleanup']) {
    const f = fixture(); let current = f.context, notify!: () => void, calls = 0, cleaned = false;
    const bridge = createRelationsViewLifecycle({ current: () => current,
      subscribe: changed => { notify = changed; return () => { cleaned = true; }; },
      select: async () => { calls++; return f.raw; },
    });
    let detach!: () => void;
    detach = bridge.subscribe(() => {
      if (!bridge.getSnapshot().busy) return;
      if (action === 'cleanup') detach();
      else { current = { ...f.context, session: 'session-B' }; notify(); current = f.context; notify(); }
    });
    const renderedA = bridge.getSnapshot();
    expect(await bridge.load(renderedA)).toEqual({ status: 'canceled' });
    expect(calls).toBe(0); expect(bridge.getSnapshot().busy).toBe(false);
    expect(bridge.getSnapshot().result).toEqual({ status: 'stale' });
    if (action === 'cleanup') expect(cleaned).toBe(true); else detach();
  }
});
