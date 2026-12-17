// Test-only trusted selector. No API, credential, persistence or production mount.
import { createRoot } from 'react-dom/client';
import { EvidenceRelationsView } from '../src/evidence-relations-view';
import type { RelationsSelector, RelationViewContext } from '../src/evidence-relations-model';
import '../src/style.css';

const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, '0')}`;
const subject = { kind: 'artifact', identity: id(2) }, object = { kind: 'association', identity: id(3) };
const report = { schema_version: 1, selection_sha256: 'a'.repeat(64), visibility_sha256: 'b'.repeat(64), access_revision: 1, direction: 'outgoing', modes: ['declared', 'inferred'], radius: 2, node_limit: 64, edge_limit: 64, status: 'complete', limit_reasons: [], visits: [{ node: subject, depth: 0 }, { node: object, depth: 1 }], steps: [{ hop: 1, from_node: subject, to_node: object, declaration_id: id(5), revision: 1, source_receipt_sha256: 'c'.repeat(64), mode: 'inferred', predicate: 'references', method_sha256: 'd'.repeat(64), subject, object, support_state: 'unknown', truth: 'unknown', state: 'metadata_linked_unverified', citations: [{ location_id: id(4), association_id: id(3), artifact_id: id(2), sha256: 'e'.repeat(64), kind: 'bytes', start: 0, end: 5, encoding: null, metadata_sha256: 'f'.repeat(64) }] }], coverage: 'eligible_visible_supplied_relations_only', authority: 'fresh_trusted_observations_not_a_grant', truth: 'unknown', content_verification: 'not_performed', relation_inference: 'not_performed', causal_inference: 'not_performed', graph_storage: 'not_performed', application_mount: 'not_performed' };
const raw = JSON.stringify(report);
const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw))), b => b.toString(16).padStart(2, '0')).join('');
const a: RelationViewContext = { session: 'synthetic-A', caseId: id(1), selectionSha256: report.selection_sha256, visibilitySha256: report.visibility_sha256, accessRevision: 1, reportSha256: digest };
const b = { ...a, session: 'synthetic-B', caseId: id(99) };
let current: RelationViewContext | null = a;
const listeners = new Set<() => void>();
let calls = 0, aborted = 0, hold = false;
let release: (() => void) | undefined;
const selector: RelationsSelector = {
  current: () => current,
  subscribe: changed => { listeners.add(changed); return () => { listeners.delete(changed); }; },
  select: async (_scope, signal) => {
    calls++; signal.addEventListener('abort', () => { aborted++; }, { once: true });
    if (hold) await new Promise<void>(resolve => { release = resolve; });
    // Deliberately return valid metadata even after abort: consumer must reject it.
    return raw;
  },
};
const root = createRoot(document.getElementById('root')!);
function render(active = true) { root.render(<main><h1>Synthetic relation fixture</h1><EvidenceRelationsView selector={active ? selector : undefined} /><button>After relation view</button></main>); }
function notify(value: RelationViewContext | null) { current = value; for (const listener of listeners) listener(); }
declare global { interface Window { relationFixture: { hold(value: boolean): void; release(): void; cycle(): void; retire(): void; restore(): void; hide(): void; stats(): { calls: number; aborted: number; subscribers: number } } } }
window.relationFixture = {
  hold: value => { hold = value; }, release: () => { release?.(); release = undefined; },
  cycle: () => { notify(b); notify(a); }, retire: () => notify(null), restore: () => notify(a),
  hide: () => render(false), stats: () => ({ calls, aborted, subscribers: listeners.size }),
};
render();
