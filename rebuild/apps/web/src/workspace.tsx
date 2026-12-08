import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { ArtifactAssociation, ArtifactPage, Case, CasePage } from '../../../packages/contracts/generated/types.gen';
import { workspaceApi, RequestFailure } from './api';
import { decodeRange, hexRange, validateRange } from './range';
import { RunTimeline } from './timeline';
import { CommandPalette } from './command-palette';
import { InvestigatorAnswer } from './investigator-answer';
import { SourceRevisionEditor } from './source-revision-editor';
import { isEvidenceLayout, readEvidenceLayout, saveEvidenceLayout } from './layout-preference';
import type { EvidenceLayout } from './layout-preference';
import { SelectedEvidenceSearch, searchEligibility, sameSearchMetadata, validSearchInterval } from './selected-evidence-search';
import type { SearchBlock } from './selected-evidence-search';
import type { SearchMatch } from '../../../packages/contracts/generated/types.gen';

type Api = ReturnType<typeof workspaceApi>;
function message(error: unknown) { return error instanceof Error ? error.message : 'The request could not be completed.'; }
function Failure({ error }: { error: unknown }) {
  return <div role="alert" className="notice error"><strong>{message(error)}</strong>{error instanceof RequestFailure && error.envelope ? <small>{error.envelope.code} · Request {error.envelope.request_id}{error.status === 409 ? ' · Refresh the case before trying a new operation.' : ''}</small> : null}</div>;
}
const date = (value: string | null | undefined) => value ? new Date(value).toLocaleString() : 'Not recorded';

export function App() {
  const [api, setApi] = useState<Api | null>(null);
  return api ? <Workspace api={api} disconnect={() => setApi(null)} /> : <Connect connect={setApi} />;
}

function Connect({ connect }: { connect: (api: Api) => void }) {
  const token = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState<unknown>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  async function submit(event: FormEvent) {
    event.preventDefault(); const value = token.current?.value.trim(); if (!value) return;
    const client = workspaceApi(value); controller.current = new AbortController(); setBusy(true); setError(null);
    try { await client.cases(undefined, controller.current.signal); if (token.current) token.current.value = ''; connect(client); }
    catch (failure) { setError(failure); setBusy(false); }
  }
  return <main className="connection"><div className="connect-story"><div className="brand"><span className="mark">O/F</span> OmniForge</div><div><span className="eyebrow">LOCAL EVIDENCE WORKSPACE</span><h1>A clear trail.<br />From source<br />to understanding.</h1><p>Keep your cases, original artifacts, and exact evidence together.</p></div><span className="footnote">Your sources. Your local workspace.</span></div><div className="connect-panel"><form onSubmit={submit}><span className="eyebrow">01 / CONNECT</span><h2>Open your workspace</h2><p>Connect to the local API with your prototype access token.</p><div className="endpoint"><span>Local API</span><code>127.0.0.1:64111</code></div><label htmlFor="token">Access token</label><input id="token" ref={token} type="password" required autoComplete="off" spellCheck={false} disabled={busy} /><p className="helper">Held in memory for this session. Reloading or disconnecting clears access.</p>{error ? <Failure error={error} /> : null}<button className="primary wide" disabled={busy}>{busy ? 'Connecting…' : 'Connect to workspace →'}</button><div className="prototype"><strong>Local prototype</strong><p>Cases and artifact inspection only. Provider setup, including DeepSeek, and automated runs are planned for a later phase.</p></div></form></div></main>;
}

function Workspace({ api, disconnect }: { api: Api; disconnect: () => void }) {
  const [view, setView] = useState<'cases' | 'timeline'>('cases');
  const [layout, setLayout] = useState<EvidenceLayout>(readEvidenceLayout);
  const [layoutStored, setLayoutStored] = useState(true);
  function changeLayout(value: EvidenceLayout) { setLayout(value); setLayoutStored(saveEvidenceLayout(value)); }
  const content = useRef<HTMLElement>(null);
  const workspace = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const title = content.current?.querySelector('h1');
    if (title) { title.tabIndex = -1; title.focus(); }
  }, [view]);
  const [page, setPage] = useState<CasePage>({ items: [], next_cursor: null });
  const [selected, select] = useState<string | null>(null), [creating, setCreating] = useState(false);
  const [busy, setBusy] = useState(true);
  const [access, setAccess] = useState<'ready' | 'auth' | 'unavailable'>('ready');
  const accessNow = useRef<'ready' | 'auth' | 'unavailable'>('ready');
  const lifetime = useRef(new AbortController()), epoch = useRef(0);
  useEffect(() => {
    const unsubscribe = api.subscribeAuthLoss(() => retireCache('auth'));
    accessNow.current = 'ready'; setAccess('ready'); void load(false);
    return () => { unsubscribe(); lifetime.current.abort(); epoch.current++; };
  }, [api]);
  function goCases() { setView('cases'); select(null); setCreating(false); }
  function retireCache(reason: 'auth' | 'unavailable') {
    // Retire list/page snapshots as well as the child view. Navigation must not
    // re-expose a denied case, and an older list completion cannot restore it.
    accessNow.current = reason; lifetime.current.abort(); epoch.current++;
    setAccess(reason); setPage({ items: [], next_cursor: null }); setBusy(false); setCreating(false);
  }
  function observeCase(item: Case) {
    if (accessNow.current === 'auth') return;
    const wasUnavailable = accessNow.current !== 'ready';
    accessNow.current = 'ready'; setAccess('ready');
    setPage(old => wasUnavailable ? { items: [item], next_cursor: null } :
      { ...old, items: old.items.some(row => row.id === item.id) ? old.items.map(row => row.id === item.id ? item : row) : [item, ...old.items] });
  }
  async function load(more: boolean) {
    if (accessNow.current === 'auth' || (more && accessNow.current !== 'ready')) return;
    lifetime.current.abort(); const owned = new AbortController(); lifetime.current = owned;
    const request = ++epoch.current; setBusy(true);
    try {
      const next = await api.cases(more ? page.next_cursor ?? undefined : undefined, owned.signal);
      if (request !== epoch.current || owned.signal.aborted) return;
      accessNow.current = 'ready'; setAccess('ready');
      setPage(old => ({ ...next, items: more ? [...old.items, ...next.items] : next.items }));
    } catch (failure) {
      if (!owned.signal.aborted && request === epoch.current) retireCache(failure instanceof RequestFailure && [401, 403].includes(failure.status) ? 'auth' : 'unavailable');
    } finally { if (request === epoch.current) setBusy(false); }
  }
  return <div ref={workspace} className="workspace"><aside className="sidebar">
    <a className="brand" href="#cases" onClick={goCases}><span className="mark">O/F</span> OmniForge</a><span className="eyebrow section-label">WORKSPACE</span>
    <button data-command="Open cases" className={`nav ${view === 'cases' ? 'active' : ''}`} aria-current={view === 'cases' ? 'page' : undefined} onClick={goCases}><span>Cases</span><span>{page.items.length}{page.next_cursor ? '+' : ''}</span></button>
    <button data-command="Open run timeline" className={`nav ${view === 'timeline' ? 'active' : ''}`} aria-current={view === 'timeline' ? 'page' : undefined} onClick={() => setView('timeline')}>Run timeline</button>
    <div className="side-note"><span className="eyebrow">COMING LATER</span><p>Provider connections<br />Automated runs</p></div><div className="session"><span className="session-dot" />Local session<button data-command="Disconnect workspace" className="text-button" onClick={disconnect}>Disconnect</button></div>
  </aside><div className="body"><header className="topbar"><span>Workspace <span className="slash">/</span> {view === 'timeline' ? 'Run timeline' : 'Cases'} {view === 'cases' && selected ? <><span className="slash">/</span> Detail</> : null}</span><CommandPalette scope={workspace} /><span className="prototype-tag">LOCAL PROTOTYPE</span></header>
    <main ref={content} id="cases" className="content">{view === 'timeline' ? <RunTimeline api={api} reconnect={disconnect} /> : access === 'auth' ? <>
      <button className="text-button back" onClick={goCases}>&larr; All cases</button><section className="empty" aria-label="Case list access"><h1>Access needs renewal</h1><p role="status" aria-live="polite" aria-atomic="true">Cached cases were cleared. Reconnect to reload authorized cases.</p><button data-command="Reconnect to workspace" onClick={disconnect}>Reconnect to workspace</button></section>
    </> : creating ? <CreateCase api={api} cancel={() => setCreating(false)} created={item => {
      if (accessNow.current !== 'ready') return;
      observeCase(item); select(item.id); setCreating(false);
    }} /> : selected ? <CaseDetail key={selected} layout={layout} layoutStored={layoutStored} changeLayout={changeLayout} api={api} id={selected} reconnect={disconnect} onRetired={retireCache} onAuthorized={observeCase} back={() => select(null)} /> : access === 'unavailable' ? <section className="empty" aria-label="Case list access"><h1>Cases unavailable</h1><p role="status" aria-live="polite" aria-atomic="true">Cached cases were cleared. Refresh case access before reopening a case.</p><button data-command="Refresh case access" disabled={busy} onClick={() => void load(false)}>{busy ? 'Checking case access...' : 'Refresh case access'}</button></section> : <>
      <div className="page-heading"><div><span className="eyebrow">YOUR INVESTIGATIONS</span><h1>Cases<span className="heading-dot">.</span></h1><p>A place for every question. A source for every finding.</p></div><button data-command="Create a new case" className="primary" onClick={() => setCreating(true)}>+ New case</button></div>
      <div className="section-heading"><h2>Case library</h2><button data-command="Refresh case library" onClick={() => void load(false)} disabled={busy}>Refresh</button></div>
      {busy && !page.items.length ? <div className="empty" role="status">Loading cases...</div> : !page.items.length ? <div className="empty"><span className="empty-number">01</span><h2>Start with a question</h2><p>Create a case, then import the sources you want to inspect.</p><button onClick={() => setCreating(true)}>Create your first case &rarr;</button></div> : <div className="case-grid">{page.items.map(item => <button className="case-card" key={item.id} onClick={() => { if (accessNow.current === 'ready') select(item.id); }}><span className="card-top"><span className="pill">{item.status ?? 'open'}</span><span aria-hidden="true">&#8599;</span></span><h2>{item.title}</h2><p>{item.objective || 'No objective recorded.'}</p><span className="card-meta">Updated {date(item.updated_at)}<span>Rev {item.revision}</span></span></button>)}</div>}
      {page.next_cursor ? <div className="pagination"><span>Partial list &middot; more cases available</span><button disabled={busy} onClick={() => void load(true)}>{busy ? 'Loading...' : 'Load more cases'}</button></div> : null}
    </>}</main><footer className="workspace-footer">OmniForge <span>Evidence, with context.</span></footer></div></div>;
}

function CreateCase({ api, cancel, created }: { api: Api; cancel: () => void; created: (item: Case) => void }) {
  const [title, setTitle] = useState(''), [objective, setObjective] = useState('');
  const [error, setError] = useState<unknown>(null), [busy, setBusy] = useState(false);
  const operation = useRef<{ payload: string; key: string } | null>(null), controller = useRef(new AbortController());
  useEffect(() => { controller.current = new AbortController(); return () => controller.current.abort(); }, []);
  async function submit(event: FormEvent) {
    event.preventDefault(); const body = { title: title.trim(), objective }; const payload = JSON.stringify(body);
    if (operation.current?.payload !== payload) operation.current = { payload, key: crypto.randomUUID() };
    setBusy(true); setError(null);
    try { created(await api.create(body, operation.current!.key, controller.current.signal)); }
    catch (failure) { if (!controller.current.signal.aborted) setError(failure); }
    finally { setBusy(false); }
  }
  return <><button className="text-button back" onClick={cancel}>← All cases</button><div className="page-heading"><div><span className="eyebrow">A NEW LINE OF INQUIRY</span><h1>Create a case</h1><p>Give your work a clear name and a useful objective.</p></div></div><form className="editor-form" onSubmit={submit}><label htmlFor="title">Case title</label><input id="title" value={title} onChange={e => setTitle(e.target.value)} required maxLength={200} disabled={busy} /><label htmlFor="objective">Objective <span className="optional">optional</span></label><textarea id="objective" value={objective} onChange={e => setObjective(e.target.value)} maxLength={4000} rows={5} disabled={busy} /><p className="helper">Policy profile: local-read-only-v1. Creating a case does not start a provider or run.</p>{error ? <Failure error={error} /> : null}<div className="form-actions"><button type="button" onClick={cancel} disabled={busy}>Cancel</button><button className="primary" disabled={busy || !title.trim()}>{busy ? 'Saving…' : error instanceof RequestFailure && error.status === 0 ? 'Retry same operation' : 'Create case'}</button></div></form></>;
}

function CaseDetail({ layout, layoutStored, changeLayout, api, id, back, reconnect, onRetired, onAuthorized }: { layout: EvidenceLayout; layoutStored: boolean; changeLayout: (value: EvidenceLayout) => void; api: Api; id: string; back: () => void; reconnect: () => void; onRetired: (reason: 'auth' | 'unavailable') => void; onAuthorized: (item: Case) => void }) {
  const [item, setItem] = useState<Case | null>(null), [page, setPage] = useState<ArtifactPage>({ items: [], next_cursor: null });
  const [error, setError] = useState<unknown>(null), [busy, setBusy] = useState(true), [artifact, select] = useState<ArtifactAssociation | null>(null), [importing, setImporting] = useState(false);
  const [uploadBusy, setUploadBusy] = useState(false);
  const [unavailable, setUnavailable] = useState<'auth' | 'unavailable' | null>(null);
  const [chosen, setChosen] = useState<ArtifactAssociation[]>([]), [searchReset, resetSearch] = useState(0), [searchBlocked, blockSearch] = useState<SearchBlock>(null);
  const [prefill, setPrefill] = useState<{ start: number; end: number } | undefined>(), [inspection, setInspection] = useState(0);
  const controller = useRef(new AbortController()), epoch = useRef(0);
  function clearInspector() { select(null); setPrefill(undefined); setInspection(value => value + 1); }
  function retireCase(reason: 'auth' | 'unavailable') {
    controller.current.abort(); epoch.current++; setBusy(false); setError(null);
    setItem(null); setPage({ items: [], next_cursor: null }); setImporting(false); setUploadBusy(false);
    setChosen([]); resetSearch(value => value + 1); blockSearch(reason === 'auth' ? 'auth' : 'refresh');
    setUnavailable(reason); clearInspector(); onRetired(reason);
  }
  function refuseSearch(reason: Exclude<SearchBlock, null>) {
    if (reason === 'auth') { retireCase('auth'); return; }
    setChosen([]); resetSearch(value => value + 1); blockSearch(reason); clearInspector();
  }
  useEffect(() => { void refresh(); return () => { controller.current.abort(); epoch.current++; }; }, [api, id]);
  async function refresh(more = false) {
    controller.current.abort(); const owned = new AbortController(); controller.current = owned;
    const request = ++epoch.current; const retained = more ? [...chosen] : [];
    setBusy(true); setError(null); clearInspector(); resetSearch(value => value + 1);
    if (!more) { setItem(null); setUnavailable(null); setImporting(false); setChosen([]); blockSearch(null); }
    try {
      const [currentCase, artifacts, fresh] = await Promise.all([
        api.case(id, owned.signal), api.artifacts(id, more ? page.next_cursor ?? undefined : undefined, owned.signal),
        Promise.all(retained.map(row => api.artifact(row.id, owned.signal))),
      ]);
      if (request !== epoch.current || owned.signal.aborted) return;
      if (currentCase.id !== id || fresh.some((row, index) => row.id !== retained[index].id || row.case_id !== id)) throw new Error('invalid_refresh');
      const merged = new Map((more ? page.items : []).map(row => [row.id, row]));
      for (const row of [...artifacts.items, ...fresh]) merged.set(row.id, row);
      const unchanged = retained.every((old, index) => sameSearchMetadata(old, fresh[index]) && !searchEligibility(fresh[index], id) &&
        artifacts.items.every(row => row.id !== old.id || sameSearchMetadata(row, fresh[index])));
      setUnavailable(null); setItem(currentCase); onAuthorized(currentCase); setPage({ ...artifacts, items: [...merged.values()] });
      setChosen(unchanged ? fresh : []); blockSearch(unchanged ? null : 'refresh');
    } catch (failure) {
      if (!owned.signal.aborted && request === epoch.current) {
        retireCase(failure instanceof RequestFailure && [401, 403].includes(failure.status) ? 'auth' : 'unavailable');
      }
    } finally { if (request === epoch.current) setBusy(false); }
  }
  function toggle(row: ArtifactAssociation) {
    clearInspector();
    setChosen(old => old.some(value => value.id === row.id) ? old.filter(value => value.id !== row.id) :
      !searchEligibility(row, id) && old.length < 32 && old.reduce((sum, value) => sum + value.bytes, row.bytes) <= 1024 * 1024 ? [...old, { ...row }] : old);
  }
  function inspectMatch(match: SearchMatch) {
    const currentRow = page.items.find(row => row.id === match.association_id);
    const admitted = chosen.find(row => row.id === match.association_id);
    if (busy || searchBlocked || !currentRow || !admitted || !sameSearchMetadata(admitted, currentRow) || !validSearchInterval(match, currentRow, id)) return false;
    select(currentRow); setPrefill({ start: match.start, end: match.end }); setInspection(value => value + 1); return true;
  }
  const selectedBytes = chosen.reduce((sum, row) => sum + row.bytes, 0);
  return <><button className="text-button back" onClick={back}>&larr; All cases</button>{error ? <Failure error={error} /> : null}
    {!item ? <section className="empty" aria-label="Case availability"><h1>{busy ? 'Loading case' : unavailable === 'auth' ? 'Access needs renewal' : 'Case unavailable'}</h1><p role="status" aria-live="polite" aria-atomic="true">{busy ? 'Verifying current case access...' : unavailable === 'auth' ? 'Reconnect before reopening this case.' : 'Case metadata and actions are hidden until current access is verified.'}</p>{!busy ? unavailable === 'auth' ? <button onClick={reconnect}>Reconnect to workspace</button> : <button onClick={() => void refresh()}>Load case</button> : null}</section> : <>
      <div className="page-heading"><div><span className="eyebrow">CASE / {item.id.slice(0, 8)}</span><h1>{item.title}</h1><p>{item.objective || 'No objective recorded.'}</p></div><button className="primary" disabled={busy || uploadBusy} onClick={() => setImporting(v => !v)}>{importing ? 'Close import' : '+ Import artifact'}</button></div>
      <div className="case-facts"><span><span className="pill">{item.status ?? 'open'}</span></span><span>Revision <strong>{item.revision}</strong></span><span>Updated {date(item.updated_at)}</span><span>Policy <code>{item.policy_profile_ref}</code></span></div>
      {importing ? <ImportArtifact api={api} item={item} onBusy={setUploadBusy} onAuthLoss={() => refuseSearch('auth')} done={() => { setImporting(false); void refresh(); }} /> : null}
      {(item.status ?? 'open') === 'open' ? <InvestigatorAnswer api={api} caseId={id} revision={item.revision} selection={chosen} reset={searchReset} disabled={busy || uploadBusy || !!searchBlocked} onUnavailable={() => retireCase('unavailable')} onStale={() => refuseSearch('refresh')} /> : null}
      <SelectedEvidenceSearch api={api} caseId={id} selected={chosen} reset={searchReset} disabled={busy || uploadBusy} blocked={searchBlocked} onBlock={refuseSearch} onUnavailable={() => retireCase('unavailable')} onDispatch={clearInspector} onEdit={clearInspector} onRefresh={() => void refresh()} reconnect={reconnect} onInspect={inspectMatch} />
      <div className="evidence-layout-control"><label htmlFor="evidence-layout-choice">Evidence layout</label><select id="evidence-layout-choice" value={layout} aria-describedby="evidence-layout-help" onChange={event => { if (isEvidenceLayout(event.target.value)) changeLayout(event.target.value); }}><option value="split">Split panes</option><option value="stacked">Stacked panes</option></select><p id="evidence-layout-help" className="helper">Narrow screens stack automatically. Your choice applies when space allows.</p>{!layoutStored ? <p className="helper" role="status">Browser storage is unavailable. This layout applies for this session.</p> : null}</div>
      <div className="evidence-layout" data-layout={layout}><section className="artifact-section"><div className="section-heading"><h2>Source artifacts <span className="count">{page.items.length}{page.next_cursor ? '+' : ''}</span></h2><button disabled={busy || uploadBusy} onClick={() => void refresh()}>Refresh</button></div><p className="section-caption">Original bytes and their recorded origins.</p>
        {busy && !page.items.length ? <div className="empty" role="status">Loading artifacts...</div> : !page.items.length ? <div className="empty"><span className="empty-number">&empty;</span><h2>No artifacts yet</h2><p>Import a source to inspect its bytes and provenance.</p></div> : <div className="artifact-list">{page.items.map(entry => {
          const checked = chosen.some(row => row.id === entry.id); const reason = searchEligibility(entry, id);
          const capped = !checked && (chosen.length >= 32 || selectedBytes + entry.bytes > 1024 * 1024);
          return <div className="artifact-item" key={entry.id}>
            <label className="artifact-choice"><input type="checkbox" aria-label={`Search ${entry.original_name}`} aria-describedby={`search-eligibility-${entry.id}`} checked={checked} disabled={busy || !!searchBlocked || !!reason || capped} onChange={() => toggle(entry)} /><span>Search</span></label>
            <div className="artifact-inspect"><button className={`artifact-row ${artifact?.id === entry.id ? 'selected' : ''}`} onClick={() => { select(entry); setPrefill(undefined); setInspection(value => value + 1); }}><span className="file-symbol" aria-hidden="true">TXT</span><span className="artifact-name"><strong>{entry.original_name}</strong><small>{entry.media_type} &middot; {entry.bytes.toLocaleString()} bytes</small><small>Source {entry.source_id}</small></span><span className={`pill ${entry.publication_status !== 'committed' ? 'warning' : ''}`}>{entry.publication_status}</span></button><small className="search-eligibility" id={`search-eligibility-${entry.id}`}>{reason || (capped ? 'Selection limit reached.' : 'Eligible by size and publication; UTF-8 is checked during search.')}</small></div>
          </div>;
        })}</div>}
        {page.next_cursor ? <div className="pagination"><span>Partial list</span><button disabled={busy || uploadBusy} onClick={() => void refresh(true)}>Load more artifacts</button></div> : null}
      </section><section className="inspector" aria-label="Artifact inspector">{artifact ? <Inspector key={`${artifact.id}:${inspection}`} api={api} artifact={artifact} initialRange={prefill} onDenied={refuseSearch} /> : <div className="inspector-placeholder"><span className="eyebrow">EVIDENCE INSPECTOR</span><h2>Every byte has context.</h2><p>Select an artifact to inspect an exact range, its original source, and recorded metadata.</p><span className="range-illustration" aria-hidden="true">[ start ----- end )</span></div>}</section></div>
      <SourceRevisionEditor key={`${artifact?.id ?? 'none'}:${inspection}`} api={api} artifact={artifact} caseId={id} caseRevision={item.revision} disabled={busy || uploadBusy || !!searchBlocked} onUnavailable={() => retireCase('unavailable')} onRefresh={() => void refresh()} />
    </>}
  </>;
}

function ImportArtifact({ api, item, done, onBusy, onAuthLoss }: { api: Api; item: Case; done: () => void; onBusy: (busy: boolean) => void; onAuthLoss: () => void }) {
  const [file, setFile] = useState<File | null>(null), [captured, setCaptured] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState<unknown>(null);
  const operation = useRef<{ file: File; captured: string; revision: number; key: string } | null>(null), controller = useRef(new AbortController());
  useEffect(() => () => controller.current.abort(), []);
  async function submit(event: FormEvent) {
    event.preventDefault(); if (!file) return;
    if (file.size > 25 * 1024 * 1024) { setError(new Error('Choose a file at most 25 MiB.')); return; }
    if (captured && (!/(Z|[+-]\d{2}:\d{2})$/i.test(captured) || !Number.isFinite(Date.parse(captured)))) { setError(new Error('Use an ISO timestamp with a timezone, such as 2026-10-23T10:00:00+08:00.')); return; }
    if (operation.current?.file !== file || operation.current?.captured !== captured || operation.current?.revision !== item.revision) operation.current = { file, captured, revision: item.revision, key: crypto.randomUUID() };
    controller.current = new AbortController(); setBusy(true); onBusy(true); setError(null);
    try { await api.upload(item.id, operation.current.revision, file, captured || null, operation.current.key, controller.current.signal); done(); }
    catch (failure) { if (failure instanceof RequestFailure && [401, 403].includes(failure.status)) { onAuthLoss(); setError(new Error('Access needs renewal. Reconnect before importing again.')); } else setError(controller.current.signal.aborted ? new Error('Upload interrupted. Publication may have completed. Refresh artifacts, or retry the unchanged operation using its same key.') : failure); }
    finally { setBusy(false); onBusy(false); }
  }
  return <form className="import-form" onSubmit={submit}><div><h2>Import an original source</h2><p className="helper">Up to 25 MiB. Saved against case revision {item.revision}.</p></div><label htmlFor="file">Source file</label><input id="file" type="file" required disabled={busy} onChange={e => setFile(e.target.files?.[0] ?? null)} /><label htmlFor="captured">Captured at <span className="optional">optional · timezone required</span></label><input id="captured" value={captured} onChange={e => setCaptured(e.target.value)} placeholder="2026-10-23T10:00:00+08:00" disabled={busy} /><p className="helper">Leave blank if unknown. Import time and capture time are separate.</p>{error ? <Failure error={error} /> : null}<div className="form-actions">{busy ? <button type="button" onClick={() => controller.current.abort()}>Interrupt upload</button> : null}<button className="primary" disabled={busy || !file}>{busy ? 'Importing…' : error ? 'Retry import' : 'Import artifact'}</button></div></form>;
}

function Inspector({ api, artifact, initialRange, onDenied }: { api: Api; artifact: ArtifactAssociation; initialRange?: { start: number; end: number }; onDenied: (reason: Exclude<SearchBlock, null>) => void }) {
  const [start, setStart] = useState(String(initialRange?.start ?? 0)), [end, setEnd] = useState(String(initialRange?.end ?? Math.min(artifact.bytes, 4096))), [mode, setMode] = useState<'text' | 'hex'>('text');
  const [preview, setPreview] = useState<{ bytes: Uint8Array; start: number; end: number } | null>(null), [busy, setBusy] = useState(false), [error, setError] = useState<unknown>(null);
  const rangeStart = useRef<HTMLInputElement>(null);
  useEffect(() => { if (initialRange) rangeStart.current?.focus(); }, []);
  const controller = useRef<AbortController | null>(null), epoch = useRef(0);
  useEffect(() => () => { epoch.current++; controller.current?.abort(); }, []);
  async function read(event: FormEvent) {
    event.preventDefault(); controller.current?.abort(); const request = ++epoch.current; setError(null); setPreview(null);
    try { const bounds = validateRange(start, end, artifact.bytes); controller.current = new AbortController(); setBusy(true); const bytes = await api.range(artifact.id, bounds.start, bounds.end, controller.current.signal); if (request === epoch.current) setPreview({ bytes, ...bounds }); }
    catch (failure) { if (request === epoch.current && !controller.current?.signal.aborted && failure instanceof RequestFailure && [401, 403, 404, 409].includes(failure.status)) onDenied([401, 403].includes(failure.status) ? 'auth' : 'refresh'); else if (request === epoch.current) setError(controller.current?.signal.aborted ? new Error('Range read interrupted. No preview is shown.') : failure); }
    finally { if (request === epoch.current) setBusy(false); }
  }
  const decoded = preview ? decodeRange(preview.bytes, artifact.media_type, preview.start, preview.end, artifact.bytes) : null;
  return <><div className="inspector-head"><span className="eyebrow">EVIDENCE INSPECTOR</span><h2>{artifact.original_name}</h2><span className="pill">{artifact.publication_status}</span></div><dl className="metadata"><dt>SHA-256 · full artifact</dt><dd className="hash">{artifact.sha256}</dd><dt>Source ID</dt><dd>{artifact.source_id}</dd><dt>Captured at</dt><dd>{date(artifact.captured_at)}</dd><dt>Imported at</dt><dd>{date(artifact.imported_at)}</dd><dt>Saved size / type</dt><dd>{artifact.bytes.toLocaleString()} bytes / {artifact.media_type}</dd><dt>Association / revision</dt><dd>{artifact.id} / {artifact.revision}</dd></dl>{artifact.warnings?.map((warning, i) => <div className="notice" key={i}>{warning}</div>)}{artifact.publication_status !== 'committed' ? <div className="notice">Publication {artifact.publication_status}. Byte preview is unavailable until committed. Refresh the artifact list for current status.</div> : artifact.bytes === 0 ? <div className="notice">Complete empty artifact · 0 bytes. There is no nonempty byte range to read.</div> : <form className="range-form" onSubmit={read}><h3>Exact byte range</h3><p className="helper">Start inclusive, end exclusive. Preview up to 65,536 bytes.</p><div className="range-inputs"><label>Start<input ref={rangeStart} inputMode="numeric" value={start} onChange={e => setStart(e.target.value)} disabled={busy} /></label><label>End<input inputMode="numeric" value={end} onChange={e => setEnd(e.target.value)} disabled={busy} /></label><button className="primary" disabled={busy}>{busy ? 'Reading…' : 'Read range'}</button></div>{busy ? <button type="button" onClick={() => controller.current?.abort()}>Interrupt read</button> : null}</form>}{error ? <Failure error={error} /> : null}{preview && decoded ? <div className="preview"><div className="preview-toolbar"><span>Bytes [{preview.start}, {preview.end}) · {preview.bytes.length} bytes</span><div><button aria-pressed={mode === 'text'} onClick={() => setMode('text')}>Text</button><button aria-pressed={mode === 'hex'} onClick={() => setMode('hex')}>Hex</button></div></div>{decoded.warnings.map((warning, i) => <div className="notice" key={i}>{warning}</div>)}<pre tabIndex={0} aria-label="Exact range preview">{mode === 'hex' ? hexRange(preview.bytes, preview.start) : decoded.supported ? decoded.text : 'Unsupported text preview. Select Hex to inspect the exact bytes.'}</pre></div> : null}</>;
}
