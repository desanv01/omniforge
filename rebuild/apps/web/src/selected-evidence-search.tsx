import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { ArtifactAssociation, SearchMatch, SearchResponse } from '../../../packages/contracts/generated/types.gen';
import { RequestFailure, workspaceApi } from './api';

type Api = ReturnType<typeof workspaceApi>;
export type SearchBlock = 'auth' | 'refresh' | null;
const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const digest = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

export function searchEligibility(item: ArtifactAssociation, caseId: string): string | null {
  if (item.case_id !== caseId || !uuid(item.id) || !whole(item.revision) || item.revision < 1 || !digest(item.sha256)) return 'Search metadata unavailable.';
  if (item.publication_status !== 'committed') return 'Search requires committed publication.';
  if (!whole(item.bytes) || item.bytes < 1 || item.bytes > 128 * 1024) return 'Search supports 1–131,072 bytes per artifact.';
  return null; // Media type cannot establish whether original bytes are UTF-8.
}
export function sameSearchMetadata(a: ArtifactAssociation, b: ArtifactAssociation) {
  return a.id === b.id && a.case_id === b.case_id && a.revision === b.revision && a.sha256 === b.sha256 && a.bytes === b.bytes && a.publication_status === b.publication_status;
}
export function validSearchInterval(match: SearchMatch, item: ArtifactAssociation, caseId: string) {
  return !searchEligibility(item, caseId) && match.association_id === item.id && match.revision === item.revision && match.sha256 === item.sha256 &&
    whole(match.start) && whole(match.end) && match.end > match.start && match.end <= item.bytes && match.end - match.start <= 65536;
}

type State = { context: string; status: string; page: SearchResponse | null; offset: number; recovery: 'retry' | 'none'; request: { cursor: string | null; offset: number } | null };
type Props = { api: Api; caseId: string; selected: ArtifactAssociation[]; reset: number; disabled: boolean; blocked: SearchBlock;
  onBlock: (reason: Exclude<SearchBlock, null>) => void; onUnavailable: () => void; onRefresh: () => void; onEdit: () => void; onDispatch: () => void; reconnect: () => void; onInspect: (match: SearchMatch) => boolean };

export function SelectedEvidenceSearch({ api, caseId, selected, reset, disabled, blocked, onBlock, onUnavailable, onRefresh, onEdit, onDispatch, reconnect, onInspect }: Props) {
  const [query, setQuery] = useState(''), [invalid, setInvalid] = useState(false);
  const [state, setState] = useState<State | null>(null);
  const input = useRef<HTMLInputElement>(null), heading = useRef<HTMLHeadingElement>(null);
  const epoch = useRef(0), controller = useRef<AbortController | null>(null);
  const snapshot = useRef<{ identity: string; fingerprint: string; total: number; seen: Set<string> } | null>(null);
  const context = JSON.stringify([caseId, reset, ...selected.map(item => [item.id, item.revision, item.sha256, item.bytes, item.publication_status]).sort((a, b) => String(a[0]).localeCompare(String(b[0])))]);
  const current = useRef(context); current.current = context;
  const bytes = new TextEncoder().encode(query).length;
  const totalBytes = selected.reduce((sum, item) => sum + item.bytes, 0);
  function stop() { epoch.current++; controller.current?.abort(); }
  useEffect(() => {
    stop(); snapshot.current = null; setState(null); setInvalid(false);
    return () => { epoch.current++; controller.current?.abort(); };
  }, [api, context]);
  function edit(value: string) { stop(); snapshot.current = null; setQuery(value); setState(null); setInvalid(false); onEdit(); }
  const visible = state?.context === context ? state : null;
  const busy = visible?.status === 'Searching selected artifacts…';

  function checkPage(value: SearchResponse, cursor: string | null, offset: number, admitted: ArtifactAssociation[]): SearchResponse {
    const prior = cursor ? snapshot.current : null;
    if (!value || value.schema_version !== 1 || value.case_id !== caseId || value.coverage !== 'supplied_snapshot_only' || !digest(value.snapshot_identity) || !digest(value.query_fingerprint) ||
      !whole(value.total_matches) || value.total_matches > 1000 || !Array.isArray(value.matches) || value.matches.length > 25 || typeof value.has_more !== 'boolean' ||
      value.has_more !== (value.next_cursor !== null) || (value.has_more && (!value.matches.length || typeof value.next_cursor !== 'string' || value.next_cursor.length > 100 || !/^[A-Za-z0-9_-]+={0,2}$/.test(value.next_cursor) || value.next_cursor === cursor)) ||
      (cursor && !prior) || (prior && (prior.identity !== value.snapshot_identity || prior.fingerprint !== value.query_fingerprint || prior.total !== value.total_matches)) ||
      value.total_matches < offset + value.matches.length || (!value.has_more && value.total_matches !== offset + value.matches.length) || (value.has_more && value.total_matches <= offset + value.matches.length)) throw new Error('invalid_search_page');
    const seen = new Set(prior?.seen);
    const matches = value.matches.map(match => {
      const item = admitted.find(row => row.id === match?.association_id);
      if (!item || !validSearchInterval(match, item, caseId) || match.end - match.start !== bytes || !uuid(match.location_id) || seen.has(match.location_id)) throw new Error('invalid_search_page');
      seen.add(match.location_id);
      return { association_id: match.association_id, revision: match.revision, sha256: match.sha256, start: match.start, end: match.end, location_id: match.location_id };
    });
    snapshot.current = { identity: value.snapshot_identity, fingerprint: value.query_fingerprint, total: value.total_matches, seen };
    return { case_id: caseId, schema_version: 1, coverage: 'supplied_snapshot_only', snapshot_identity: value.snapshot_identity, query_fingerprint: value.query_fingerprint,
      total_matches: value.total_matches, has_more: value.has_more, next_cursor: value.next_cursor, matches };
  }
  async function load(cursor: string | null, offset: number, trigger?: HTMLElement) {
    if (trigger && document.activeElement === trigger) heading.current?.focus();
    onDispatch(); // Retire previous inspection before any replacement admission.
    stop(); const serial = epoch.current; const ownedContext = context; const abort = new AbortController(); controller.current = abort;
    const admitted = selected.map(item => ({ ...item }));
    if (!cursor) snapshot.current = null;
    setState({ context, status: 'Searching selected artifacts…', page: null, offset, recovery: 'none', request: null });
    try {
      if (disabled || blocked || !admitted.length || admitted.length > 32 || totalBytes > 1024 * 1024 || admitted.some(item => searchEligibility(item, caseId)) ||
          !query.trim() || bytes > 256 || /[\u0000-\u001f\u007f\ud800-\udfff]/u.test(query)) throw new Error('invalid_search_input');
      const value = await api.search(caseId, query, admitted.map(item => item.id).sort(), cursor, abort.signal);
      if (serial !== epoch.current || current.current !== ownedContext || abort.signal.aborted) return;
      const page = checkPage(value, cursor, offset, admitted);
      setState({ context, page, offset, status: page.matches.length ? `Showing matches ${offset + 1}–${offset + page.matches.length} of ${page.total_matches} across ${admitted.length} selected artifacts. Selected snapshot only.` : `No matches across ${admitted.length} selected artifacts. Selected snapshot only.`, recovery: 'none', request: null });
    } catch (error) {
      if (serial !== epoch.current || current.current !== ownedContext || abort.signal.aborted) return;
      if (error instanceof RequestFailure && (error.status === 401 || error.status === 403)) { onBlock('auth'); return; }
      if (error instanceof RequestFailure && error.status === 404) { onUnavailable(); return; }
      if (error instanceof RequestFailure && error.status === 409) { onBlock('refresh'); return; }
      const status = error instanceof RequestFailure && error.envelope?.code === 'match_limit' ? 'Too many matches. Use a more specific literal.' : 'Selected evidence could not be searched. Retry or refresh artifacts.';
      setState({ context, page: null, offset, status, recovery: error instanceof RequestFailure && [413, 415, 422].includes(error.status) ? 'none' : 'retry', request: { cursor, offset } });
    }
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!query.trim() || bytes > 256 || /[\u0000-\u001f\u007f\ud800-\udfff]/u.test(query)) {
      stop(); snapshot.current = null; setInvalid(true); setState({ context, page: null, offset: 0, status: 'Enter a nonblank literal of at most 256 UTF-8 bytes, without control characters.', recovery: 'none', request: null }); input.current?.focus(); return;
    }
    setInvalid(false); void load(null, 0);
  }
  const status = blocked === 'auth' ? 'Access needs renewal. Reconnect before selecting evidence again.' : blocked === 'refresh' ? 'Search selection cleared. Refresh artifacts before searching again.' : disabled ? 'Search is paused while case updates are pending.' : visible?.status ?? 'Select eligible artifacts and enter an exact literal.';
  return <section className="selected-search" aria-labelledby="selected-search-heading">
    <h2 id="selected-search-heading" ref={heading} tabIndex={-1}>Search selected artifacts</h2>
    <p className="search-scope">{selected.length} selected · {Number.isSafeInteger(totalBytes) ? totalBytes.toLocaleString() : 'Unknown'} bytes</p>
    <form onSubmit={submit} noValidate>
      <label htmlFor="evidence-query">Exact literal</label>
      <div className="search-input-row"><input id="evidence-query" ref={input} value={query} onChange={event => edit(event.target.value)} disabled={disabled || !!blocked} aria-invalid={invalid} aria-describedby="search-limits" autoComplete="off" spellCheck={false} /><button type="submit" className="primary" disabled={disabled || !!blocked || !selected.length} aria-busy={busy}>Search selection</button></div>
      <p id="search-limits" className="helper">{bytes}/256 UTF-8 bytes. Literal and whitespace are preserved. Choose 1–32 committed artifacts, each 1 byte through 128 KiB, at most 1 MiB total. UTF-8 support is checked by the server, not inferred from media type.</p>
    </form>
    <p className="search-status" role="status" aria-live="polite" aria-atomic="true">{status}</p>
    {blocked === 'auth' ? <button onClick={reconnect}>Reconnect to workspace</button> : blocked === 'refresh' ? <button disabled={disabled} onClick={onRefresh}>Refresh artifacts</button> : visible?.recovery === 'retry' && visible.request ? <button disabled={disabled} onClick={event => void load(visible.request!.cursor, visible.request!.offset, event.currentTarget)}>Retry search page</button> : null}
    {!disabled && !blocked && visible?.page ? <div className="search-results">
      <p className="helper">Byte ranges only for the selected snapshot; this is not whole-case coverage. Prefill a range, then choose Read range to fetch bytes.</p>
      {visible.page.matches.length ? <ol aria-label="Selected evidence matches">{visible.page.matches.map(match => <li key={match.location_id}><span>Association <code>{match.association_id}</code><br />Revision {match.revision} · bytes [{match.start}, {match.end})</span><button onClick={() => {
        if (onInspect(match)) setState(old => old && ({ ...old, status: 'Range prefilled. Choose Read range to fetch original bytes.' }));
        else onBlock('refresh');
      }}>Prefill byte range</button></li>)}</ol> : null}
      {visible.page.has_more ? <button onClick={event => void load(visible.page!.next_cursor, visible.offset + visible.page!.matches.length, event.currentTarget)}>Next search page</button> : null}
    </div> : null}
  </section>;
}
