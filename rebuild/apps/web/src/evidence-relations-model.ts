/** Display admission for the shipped unmounted traversal metadata, never a grant. */
export type RelationNode = Readonly<{ kind: 'case' | 'artifact' | 'association' | 'location'; identity: string }>;
export type RelationCitation = Readonly<{ location_id: string; association_id: string; artifact_id: string; sha256: string; kind: 'bytes' | 'lines'; start: number; end: number; encoding: null | 'utf-8'; metadata_sha256: string }>;
export type RelationStep = Readonly<{ hop: number; from_node: RelationNode; to_node: RelationNode; declaration_id: string; revision: number; source_receipt_sha256: string; mode: 'declared' | 'extracted' | 'inferred'; predicate: string; method_sha256: string | null; subject: RelationNode; object: RelationNode; support_state: 'unknown'; truth: 'unknown'; state: 'metadata_linked_unverified'; citations: readonly RelationCitation[] }>;
export type RelationReport = Readonly<{ schema_version: 1; selection_sha256: string; visibility_sha256: string; access_revision: number; direction: 'incoming' | 'outgoing'; modes: readonly string[]; radius: number; node_limit: number; edge_limit: number; status: 'complete' | 'complete_empty' | 'incomplete'; limit_reasons: readonly string[]; visits: readonly Readonly<{ node: RelationNode; depth: number }>[]; steps: readonly RelationStep[]; coverage: 'eligible_visible_supplied_relations_only'; authority: 'fresh_trusted_observations_not_a_grant'; truth: 'unknown'; content_verification: 'not_performed'; relation_inference: 'not_performed'; causal_inference: 'not_performed'; graph_storage: 'not_performed'; application_mount: 'not_performed' }>;
export type RelationViewContext = Readonly<{ session: string; caseId: string; selectionSha256: string; visibilitySha256: string; accessRevision: number; reportSha256: string }>;
export type RelationsSelector = Readonly<{ current: () => RelationViewContext | null; subscribe: (changed: () => void) => () => void; select: (context: RelationViewContext, signal: AbortSignal) => Promise<string> }>;
export type RelationsResult = Readonly<{ status: 'disabled' | 'stale' | 'canceled' | 'invalid' | 'unavailable' }> | Readonly<{ status: 'ready'; context: RelationViewContext; report: RelationReport }>;
const sha = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const uuid = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v) && v !== '00000000-0000-0000-0000-000000000000';
const integer = (v: unknown, low: number, high = Number.MAX_SAFE_INTEGER) => typeof v === 'number' && Number.isSafeInteger(v) && v >= low && v <= high;
function require(value: boolean) { if (!value) throw Error(); }
function object(value: unknown, keys: string[]): Record<string, any> {
  require(!!value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype);
  const actual = Reflect.ownKeys(value as object); require(actual.length === keys.length);
  require(actual.every(key => typeof key === 'string' && keys.includes(key)));
  for (const key of keys) require(Object.hasOwn(Object.getOwnPropertyDescriptor(value, key)!, 'value'));
  return value as Record<string, any>;
}
function array(value: unknown, max: number, min = 0): any[] { require(Array.isArray(value) && value.length >= min && value.length <= max); return value as any[]; }
function node(value: unknown): RelationNode { const row = object(value, ['kind', 'identity']); require(['case', 'artifact', 'association', 'location'].includes(row.kind) && uuid(row.identity)); return row as RelationNode; }
const key = (value: RelationNode) => `${value.kind}:${value.identity}`;
function freeze<T>(value: T): T { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; }
function context(value: unknown): RelationViewContext {
  const row = object(value, ['session', 'caseId', 'selectionSha256', 'visibilitySha256', 'accessRevision', 'reportSha256']);
  require(typeof row.session === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(row.session) && uuid(row.caseId) && sha(row.selectionSha256) && sha(row.visibilitySha256) && integer(row.accessRevision, 1) && sha(row.reportSha256));
  return Object.freeze({ session: row.session, caseId: row.caseId, selectionSha256: row.selectionSha256, visibilitySha256: row.visibilitySha256, accessRevision: row.accessRevision, reportSha256: row.reportSha256 });
}
export function checkedRelationReport(value: unknown): RelationReport {
  const row = object(value, ['schema_version', 'selection_sha256', 'visibility_sha256', 'access_revision', 'direction', 'modes', 'radius', 'node_limit', 'edge_limit', 'status', 'limit_reasons', 'visits', 'steps', 'coverage', 'authority', 'truth', 'content_verification', 'relation_inference', 'causal_inference', 'graph_storage', 'application_mount']);
  require(row.schema_version === 1 && sha(row.selection_sha256) && sha(row.visibility_sha256) && integer(row.access_revision, 1) && ['incoming', 'outgoing'].includes(row.direction) && integer(row.radius, 0, 4) && integer(row.node_limit, 1, 64) && integer(row.edge_limit, 1, 64));
  require(row.coverage === 'eligible_visible_supplied_relations_only' && row.authority === 'fresh_trusted_observations_not_a_grant' && row.truth === 'unknown');
  for (const name of ['content_verification', 'relation_inference', 'causal_inference', 'graph_storage', 'application_mount']) require(row[name] === 'not_performed');
  const modes = array(row.modes, 3, 1), reasons = array(row.limit_reasons, 3);
  require(modes.every(mode => ['declared', 'extracted', 'inferred'].includes(mode)) && new Set(modes).size === modes.length && reasons.every(reason => ['radius_limit', 'node_limit', 'edge_limit'].includes(reason)) && new Set(reasons).size === reasons.length);
  const visits = array(row.visits, row.node_limit, 1), seen = new Set<string>();
  for (const value of visits) { const visit = object(value, ['node', 'depth']); const parsed = node(visit.node); require(integer(visit.depth, 0, row.radius) && !seen.has(key(parsed))); seen.add(key(parsed)); }
  const steps = array(row.steps, row.edge_limit), declarations = new Set<string>();
  for (const value of steps) {
    const step = object(value, ['hop', 'from_node', 'to_node', 'declaration_id', 'revision', 'source_receipt_sha256', 'mode', 'predicate', 'method_sha256', 'subject', 'object', 'support_state', 'truth', 'state', 'citations']);
    const from = node(step.from_node), to = node(step.to_node), subject = node(step.subject), target = node(step.object);
    require(seen.has(key(from)) && seen.has(key(to)) && integer(step.hop, 1, row.radius) && uuid(step.declaration_id) && !declarations.has(step.declaration_id) && integer(step.revision, 1) && sha(step.source_receipt_sha256)); declarations.add(step.declaration_id);
    require(modes.includes(step.mode) && ['related_to', 'references', 'contains', 'precedes', 'same_identity', 'causes'].includes(step.predicate) && (step.method_sha256 === null || sha(step.method_sha256)) && (step.mode === 'declared' || sha(step.method_sha256)));
    require(step.support_state === 'unknown' && step.truth === 'unknown' && step.state === 'metadata_linked_unverified');
    require(key(from) === key(row.direction === 'outgoing' ? subject : target) && key(to) === key(row.direction === 'outgoing' ? target : subject));
    for (const value of array(step.citations, 8, 1)) {
      const ref = object(value, ['location_id', 'association_id', 'artifact_id', 'sha256', 'kind', 'start', 'end', 'encoding', 'metadata_sha256']);
      require(uuid(ref.location_id) && uuid(ref.association_id) && uuid(ref.artifact_id) && sha(ref.sha256) && sha(ref.metadata_sha256) && integer(ref.start, 0) && integer(ref.end, 1));
      require((ref.kind === 'bytes' && ref.start < ref.end && ref.encoding === null) || (ref.kind === 'lines' && ref.start >= 1 && ref.start <= ref.end && ref.encoding === 'utf-8'));
    }
  }
  require(row.status === (reasons.length ? 'incomplete' : steps.length ? 'complete' : 'complete_empty'));
  return freeze(JSON.parse(JSON.stringify(row))) as RelationReport;
}
export function createRelationsViewClient(selector?: RelationsSelector) {
  let generation = 0, controller: AbortController | null = null;
  function invalidate() { generation++; controller?.abort(); controller = null; }
  return Object.freeze({ invalidate, async load(expected?: RelationViewContext): Promise<RelationsResult> {
    invalidate(); const serial = generation; if (!selector) return Object.freeze({ status: 'disabled' });
    let pinned: RelationViewContext;
    try {
      pinned = context(selector.current());
      if (expected && JSON.stringify(context(expected)) !== JSON.stringify(pinned)) return Object.freeze({ status: 'stale' });
    } catch { return Object.freeze({ status: 'stale' }); }
    const abort = new AbortController(); controller = abort;
    const current = () => { try { return JSON.stringify(context(selector.current())) === JSON.stringify(pinned); } catch { return false; } };
    try {
      const raw = await selector.select(pinned, abort.signal);
      if (serial !== generation || abort.signal.aborted) return Object.freeze({ status: 'canceled' });
      if (!current()) return Object.freeze({ status: 'stale' });
      require(typeof raw === 'string' && raw.length > 0 && raw.length <= 65536);
      const bytes = new TextEncoder().encode(raw); require(bytes.length <= 65536);
      const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), byte => byte.toString(16).padStart(2, '0')).join('');
      if (serial !== generation || abort.signal.aborted) return Object.freeze({ status: 'canceled' });
      if (!current()) return Object.freeze({ status: 'stale' });
      if (digest !== pinned.reportSha256) return Object.freeze({ status: 'stale' });
      const report = checkedRelationReport(JSON.parse(raw));
      require(report.selection_sha256 === pinned.selectionSha256 && report.visibility_sha256 === pinned.visibilitySha256 && report.access_revision === pinned.accessRevision);
      require(report.visits.every(visit => visit.node.kind !== 'case' || visit.node.identity === pinned.caseId));
      return Object.freeze({ status: 'ready', context: pinned, report });
    } catch { return Object.freeze({ status: serial !== generation || abort.signal.aborted ? 'canceled' : !current() ? 'stale' : 'invalid' }); }
    finally { if (serial === generation) controller = null; }
  } });
}

export type RelationsViewSnapshot = Readonly<{ context: RelationViewContext | null; version: number; busy: boolean; result: RelationsResult | null }>;
/** Actual view store: retirement is synchronous and independent of React batching. */
export function createRelationsViewLifecycle(selector: RelationsSelector) {
  const client = createRelationsViewClient(selector), listeners = new Set<() => void>();
  const read = () => { try { return context(selector.current()); } catch { return null; } };
  let version = 0, connected = false, unsubscribe: (() => void) | undefined;
  let snapshot: RelationsViewSnapshot = Object.freeze({ context: read(), version, busy: false, result: null });
  const equal = (left: RelationViewContext | null, right: RelationViewContext | null) => JSON.stringify(left) === JSON.stringify(right);
  function publish(value: RelationsViewSnapshot) { snapshot = Object.freeze(value); for (const notify of listeners) notify(); }
  function retire() {
    client.invalidate(); version++;
    publish({ context: read(), version, busy: false, result: Object.freeze({ status: 'stale' }) });
  }
  return Object.freeze({
    getSnapshot: () => snapshot,
    invalidate: retire,
    subscribe(notify: () => void) {
      listeners.add(notify);
      if (!connected) {
        connected = true;
        try { unsubscribe = selector.subscribe(retire); } catch { connected = false; retire(); }
        if (!equal(read(), snapshot.context)) retire();
      }
      return () => {
        listeners.delete(notify);
        if (!listeners.size) {
          connected = false; client.invalidate(); version++;
          snapshot = Object.freeze({ context: null, version, busy: false, result: Object.freeze({ status: 'stale' }) });
          const detach = unsubscribe; unsubscribe = undefined; detach?.();
        }
      };
    },
    async load(rendered: RelationsViewSnapshot): Promise<RelationsResult> {
      if (!connected) return Object.freeze({ status: 'disabled' });
      if (snapshot.busy) return Object.freeze({ status: 'canceled' });
      if (rendered !== snapshot || !rendered.context || !equal(read(), rendered.context)) {
        retire(); return Object.freeze({ status: 'stale' });
      }
      const pinned = rendered.context, serial = version;
      publish({ context: pinned, version, busy: true, result: null });
      // Busy subscribers may synchronously retire A→B→A or remove the view.
      // Do not begin selection after that notification invalidated dispatch.
      if (!connected || serial !== version || snapshot.version !== serial || !snapshot.busy || snapshot.context !== pinned) return Object.freeze({ status: 'canceled' });
      if (!equal(read(), pinned)) { retire(); return Object.freeze({ status: 'stale' }); }
      const result = await client.load(pinned);
      if (!connected || serial !== version) return Object.freeze({ status: 'canceled' });
      if (!equal(read(), pinned) || (result.status === 'ready' && !equal(result.context, pinned))) {
        retire(); return Object.freeze({ status: 'stale' });
      }
      publish({ context: result.status === 'ready' ? result.context : pinned, version, busy: false, result });
      return result;
    },
  });
}
