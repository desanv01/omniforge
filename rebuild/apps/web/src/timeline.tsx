import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import type { RunTimelineEntry, RunTimelinePage } from '../../../packages/contracts/generated/types.gen';
import { RequestFailure, workspaceApi } from './api';
import { portableRunReport, downloadPortableReport } from './portable-run-report';

type Api = ReturnType<typeof workspaceApi>;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isUuid = (value: unknown): value is string => typeof value === 'string' && UUID.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const labels: Record<RunTimelineEntry['event_type'], string> = {
  queued: 'Queued', cancel_requested: 'Cancel requested', canceled: 'Canceled', running: 'Running',
  lease_renewed: 'Lease renewed', interrupted: 'Interrupted', succeeded: 'Succeeded', failed: 'Failed',
  uncertain: 'Uncertain', delivery_rearmed: 'Delivery rearmed', cleanup_received: 'Cleanup received',
  cleanup_reopened: 'Cleanup reopened', cleanup_unresolved: 'Cleanup unresolved',
};
const terminal = new Set(['canceled', 'interrupted', 'succeeded', 'failed', 'uncertain']);
const utc = (value: unknown): value is string => typeof value === 'string' &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value) && Number.isFinite(Date.parse(value));

// Treat the generated DTO as untrusted HTTP input. Never round a server cursor,
// infer state, or retain/render extra response properties such as event payloads.
function checkedPage(value: RunTimelinePage, id: string, after: number): RunTimelinePage {
  if (!value || value.run_id !== id || value.schema_version !== 1 || value.authority !== 'supplied_metadata_only' ||
      !whole(value.after_sequence) || value.after_sequence !== after || !whole(value.next_after) ||
      typeof value.has_more !== 'boolean' || typeof value.partial !== 'boolean' ||
      value.partial !== (after !== 0 || value.has_more) || !Array.isArray(value.entries) || value.entries.length > 25 ||
      (value.has_more && value.entries.length === 0)) throw new Error('invalid_page');
  let previous = after;
  const entries = value.entries.map(entry => {
    if (!entry || !whole(entry.sequence) || entry.sequence !== previous + 1 ||
        typeof entry.event_type !== 'string' || !Object.hasOwn(labels, entry.event_type) || !utc(entry.occurred_at_utc) ||
        (entry.attempt_id != null && !isUuid(entry.attempt_id)) ||
        entry.terminal_looking_label !== terminal.has(entry.event_type) ||
        entry.cleanup_label !== entry.event_type.startsWith('cleanup_')) throw new Error('invalid_page');
    previous = entry.sequence;
    return { sequence: entry.sequence, event_type: entry.event_type, occurred_at_utc: entry.occurred_at_utc,
      occurred_at_original: '', attempt_id: entry.attempt_id ?? null,
      terminal_looking_label: entry.terminal_looking_label, cleanup_label: entry.cleanup_label };
  });
  if (value.next_after !== previous) throw new Error('invalid_page');
  return { run_id: id, after_sequence: after, next_after: previous, entries,
    has_more: value.has_more, partial: value.partial, schema_version: 1, authority: 'supplied_metadata_only' };
}

function failureMessage(error: unknown) {
  if (error instanceof RequestFailure) {
    if (error.status === 401 || error.status === 403) return 'Access needs to be renewed. Disconnect and reconnect before trying again.';
    if (error.status === 409 && error.envelope?.code === 'event_cursor_ahead') return 'This cursor is ahead of available history. Restart from the first page.';
    if (error.status === 409) return 'This timeline page cannot be resumed. Restart from the first page.';
    if (error.status === 404) return 'Timeline unavailable for this run.';
    return 'The timeline could not be loaded. Try again.';
  }
  return 'The timeline response could not be verified. Try again.';
}

export function RunTimeline({ api, reconnect }: { api: Api; reconnect: () => void }) {
  const [input, setInput] = useState(''), [invalid, setInvalid] = useState(false);
  const [page, setPage] = useState<RunTimelinePage | null>(null), [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('No timeline page loaded.');
  const [retry, setRetry] = useState<{ id: string; after: number; action: 'retry' | 'restart' | 'reconnect' } | null>(null);
  const heading = useRef<HTMLHeadingElement>(null), field = useRef<HTMLInputElement>(null);
  const request = useRef(0), controller = useRef<AbortController | null>(null);
  const [exporting, setExporting] = useState(false);
  const exportButton = useRef<HTMLButtonElement>(null);
  function retirePage() { if (document.activeElement === exportButton.current) heading.current?.focus(); setPage(null); }
  const exportRequest = useRef(0), exportController = useRef<AbortController | null>(null);
  function cancelExport() { exportRequest.current++; exportController.current?.abort(); setExporting(false); }
  function invalidate() { request.current++; controller.current?.abort(); cancelExport(); }
  useEffect(() => {
    setPage(null); setRetry(null); setBusy(false); setInput(''); setInvalid(false);
    setStatus('No timeline page loaded.');
    heading.current?.focus();
    const unsubscribe = api.subscribeAuthLoss(() => {
      invalidate(); retirePage(); setBusy(false); setRetry({ id: '', after: 0, action: 'reconnect' });
      setStatus('Access needs to be renewed. Disconnect and reconnect before trying again.');
    });
    return () => { unsubscribe(); request.current++; controller.current?.abort(); exportRequest.current++; exportController.current?.abort(); };
  }, [api]);

  function edit(value: string) {
    invalidate(); setInput(value); setPage(null); setRetry(null); setBusy(false); setInvalid(false);
    setStatus('No timeline page loaded.');
  }
  async function load(id: string, after: number, trigger?: HTMLElement) {
    // Move focus before removing the activated control. Never move it again at
    // asynchronous completion, when the user may already have chosen a field.
    if (trigger && document.activeElement === trigger) heading.current?.focus();
    invalidate(); const serial = request.current; const abort = new AbortController(); controller.current = abort;
    setPage(null); setRetry(null); setInvalid(false); setBusy(true); setStatus('Loading timeline metadata…');
    try {
      if (!whole(after)) throw new Error('invalid_page');
      const result = checkedPage(await api.timeline(id, after, abort.signal), id, after);
      if (serial !== request.current || abort.signal.aborted) return;
      setPage(result);
      setStatus(result.entries.length ? `Showing ${result.entries.length} journal events after sequence ${after}. ${result.partial ? 'Partial view.' : 'Page starts at the beginning.'} ${result.has_more ? 'Next page available.' : 'No further entries in this response.'}` : 'No journal events in this response. This is not a run status.');
    } catch (error) {
      if (serial !== request.current || abort.signal.aborted) return;
      const status = error instanceof RequestFailure ? error.status : 0;
      const action = status === 401 || status === 403 ? 'reconnect' : status === 409 ? 'restart' : 'retry';
      setRetry(status === 404 ? null : { id, after, action }); setStatus(failureMessage(error));
    } finally {
      if (serial === request.current && !abort.signal.aborted) {
        setBusy(false);
      }
    }
  }
  async function exportWindow() {
    if (!page || exporting) return;
    cancelExport(); const serial = exportRequest.current;
    const abort = new AbortController(); exportController.current = abort;
    const visible = page; setExporting(true); setStatus('Preparing JSON for the visible journal window…');
    try {
      const reply = await api.portableReport(visible.run_id, visible.after_sequence, abort.signal);
      if (serial !== exportRequest.current || abort.signal.aborted) return;
      const json = portableRunReport(reply, visible, checkedPage);
      downloadPortableReport(json, visible);
      setStatus(`JSON exported for ${visible.entries.length} visible events after sequence ${visible.after_sequence}. ${visible.partial ? 'Partial window.' : 'Window starts at the beginning.'} ${visible.has_more ? `Next page available; resume after sequence ${visible.next_after}.` : `No further entries in this response. Next boundary is sequence ${visible.next_after}.`} Journal completeness is not attested; no evidence bodies are included.`);
    } catch (error) {
      if (serial !== exportRequest.current || abort.signal.aborted) return;
      const code = error instanceof RequestFailure ? error.status : 0;
      if ([401, 403, 404, 409].includes(code) || !(error instanceof RequestFailure)) {
        retirePage();
        setRetry(code === 404 ? null : { id: visible.run_id, after: visible.after_sequence, action: code === 401 || code === 403 ? 'reconnect' : code === 409 ? 'restart' : 'retry' });
      }
      setStatus(code === 401 || code === 403 ? 'Access needs to be renewed. Disconnect and reconnect before trying again.' : code === 404 ? 'Portable report unavailable for this run.' : code === 409 ? 'This report window cannot be resumed. Restart from the first page.' : error instanceof RequestFailure ? 'The portable report could not be exported. Try exporting again.' : 'The portable report response could not be verified. Reload this timeline page.');
    } finally { if (serial === exportRequest.current && !abort.signal.aborted) setExporting(false); }
  }
  function submit(event: FormEvent) {
    event.preventDefault(); const id = input.trim().toLowerCase();
    if (!isUuid(id)) { invalidate(); setPage(null); setRetry(null); setBusy(false); setInvalid(true); setStatus('Enter a valid nonempty run UUID.'); field.current?.focus(); return; }
    void load(id, 0);
  }
  return <section className="run-timeline" aria-labelledby="timeline-heading">
    <div className="page-heading"><h1 id="timeline-heading" ref={heading} tabIndex={-1}>Run timeline</h1></div>
    <form className="timeline-form" onSubmit={submit} noValidate>
      <label htmlFor="timeline-id">Known run ID (UUID)</label>
      <div className="timeline-input-row"><input id="timeline-id" ref={field} value={input} onChange={event => edit(event.target.value)} maxLength={36} autoComplete="off" spellCheck={false} aria-invalid={invalid} aria-describedby={invalid ? 'timeline-id-error timeline-help' : 'timeline-help'} /><button className="primary" type="submit" aria-busy={busy}>Load timeline</button></div>
      {invalid ? <p id="timeline-id-error" className="timeline-invalid">Enter a valid nonempty run UUID.</p> : null}
      <p className="helper" id="timeline-help">Use an existing run ID. This view does not discover or start runs. Each page contains at most 25 events.</p>
    </form>
    <p className="timeline-status" role="status" aria-live="polite" aria-atomic="true">{status}</p>
    <p className="notice">Journal labels describe recorded events only. They do not establish current run status, successful termination, or verified cleanup.</p>
    {retry ? <div className="timeline-actions">{retry.action === 'reconnect' ? <button onClick={reconnect}>Reconnect to workspace</button> : retry.action === 'restart' ? <button onClick={event => void load(retry.id, 0, event.currentTarget)}>Restart from first page</button> : <button onClick={event => void load(retry.id, retry.after, event.currentTarget)}>Retry page</button>}</div> : null}
    {page ? <div className="timeline-page" aria-label="Timeline page">
      <p className="timeline-run">Run <code>{page.run_id}</code></p>
      {page.entries.length ? <ol className="timeline-entries" aria-label="Journal events">{page.entries.map(entry => <li key={entry.sequence}>
        <span className="timeline-sequence">Sequence {entry.sequence}</span><div><h2>{labels[entry.event_type]} <span className="timeline-label">event label</span></h2>
        <time dateTime={entry.occurred_at_utc}>{entry.occurred_at_utc}</time>
        {entry.attempt_id ? <p className="timeline-attempt">Attempt <code>{entry.attempt_id}</code></p> : null}
        {entry.terminal_looking_label || entry.cleanup_label ? <p className="helper">{entry.cleanup_label ? 'Cleanup label; cleanup verification is not established.' : 'Terminal-looking label; current run status is not established.'}</p> : null}</div>
      </li>)}</ol> : <div className="empty"><h2>No journal events</h2><p>No events were returned for this run and cursor.</p></div>}
      <p className="helper">Export only this visible window as portable JSON. It contains journal metadata and cursor boundaries, with no evidence bodies or completeness attestation.</p>
      <div className="timeline-actions"><button ref={exportButton} disabled={exporting} aria-busy={exporting} onClick={() => void exportWindow()}>{exporting ? 'Preparing JSON…' : 'Export visible window (JSON)'}</button>{page.after_sequence > 0 ? <button disabled={busy} onClick={event => void load(page.run_id, 0, event.currentTarget)}>Restart from first page</button> : null}{page.has_more ? <button className="primary" disabled={busy} onClick={event => void load(page.run_id, page.next_after, event.currentTarget)}>Next page</button> : null}</div>
    </div> : null}
  </section>;
}
