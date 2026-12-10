import { useLayoutEffect, useRef, useState } from 'react';
import type { ArtifactAssociation } from '../../../packages/contracts/generated/types.gen';
import { RequestFailure, workspaceApi } from './api';
import { SourceProposalComparison } from './source-proposal-comparison';

type Api = ReturnType<typeof workspaceApi>;
const LIMIT = 65536, LINES = 2000;
const encoder = new TextEncoder();
const decoder = () => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const digest = async (bytes: Uint8Array) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>)), value => value.toString(16).padStart(2, '0')).join('');
function portablePath(value: string) {
  return value.length > 0 && value.length <= 240 && value.split('/').every(part =>
    /^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$/.test(part) && !/[ .]$/.test(part) &&
    !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part));
}
function same(a: ArtifactAssociation, b: ArtifactAssociation, caseId: string) {
  return b.id === a.id && b.case_id === caseId && b.artifact_id === a.artifact_id && b.source_id === a.source_id &&
    b.revision === a.revision && b.sha256 === a.sha256 && b.bytes === a.bytes && b.publication_status === 'committed';
}
type Original = { api: Api; scope: string; text: string; normalized: string; bom: boolean; eol: '\n' | '\r\n' };

export function SourceRevisionEditor({ api, artifact, caseId, caseRevision, disabled, onUnavailable, onRefresh }: {
  api: Api; artifact: ArtifactAssociation | null; caseId: string; caseRevision: number; disabled: boolean;
  onUnavailable: () => void; onRefresh: () => void;
}) {
  const scope = JSON.stringify([caseId, caseRevision, artifact?.id, artifact?.artifact_id, artifact?.source_id, artifact?.revision, artifact?.sha256, artifact?.bytes, artifact?.publication_status]);
  const current = useRef({ api, scope, disabled }); current.current = { api, scope, disabled };
  const sequence = useRef(0), controller = useRef<AbortController | null>(null), inflight = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null), draftField = useRef<HTMLTextAreaElement>(null);
  const [original, setOriginal] = useState<Original | null>(null), [draft, setDraft] = useState(''), [path, setPath] = useState('');
  const [comparison, setComparison] = useState(false);
  const [state, setState] = useState<{ api: Api; scope: string; phase: 'idle' | 'loading' | 'exporting' | 'ready' | 'failed' | 'stale'; message: string } | null>(null);
  useLayoutEffect(() => {
    sequence.current++; controller.current?.abort(); inflight.current = false;
    setOriginal(null); setDraft(''); setPath(artifact && portablePath(artifact.original_name) ? artifact.original_name : ''); setState(null); setComparison(false);
    return () => { sequence.current++; controller.current?.abort(); inflight.current = false; };
  }, [api, scope, disabled]);
  const visible = original?.api === api && original.scope === scope && !disabled ? original : null;
  const status = state?.api === api && state.scope === scope && !disabled ? state : null;
  const busy = status?.phase === 'loading' || status?.phase === 'exporting';
  const eligible = artifact?.publication_status === 'committed' && artifact.case_id === caseId && Number.isSafeInteger(artifact.revision) && artifact.revision > 0 && Number.isSafeInteger(caseRevision) && caseRevision > 0 && Number.isSafeInteger(artifact.bytes) && artifact.bytes >= 0 && artifact.bytes <= LIMIT && /^[0-9a-f]{64}$/.test(artifact.sha256);
  const candidateText = visible ? (visible.bom ? '\ufeff' : '') + draft.replace(/\n/g, visible.eol) : '';
  const candidateBytes = encoder.encode(candidateText);
  const draftError = visible && (candidateBytes.length > LIMIT ? 'Draft exceeds 65,536 UTF-8 bytes.' : draft.split('\n').length > LINES ? 'Draft exceeds 2,000 lines.' : decoder().decode(candidateBytes) !== candidateText ? 'Draft contains an unsupported Unicode value.' : null);
  const changed = !!visible && draft !== visible.normalized;
  function feedback(phase: NonNullable<typeof state>['phase'], message: string) { setState({ api, scope, phase, message }); }
  function moveBeforeRemoval(trigger?: HTMLElement) { if (trigger && document.activeElement === trigger) heading.current?.focus(); }
  function start(trigger?: HTMLElement) {
    moveBeforeRemoval(trigger); controller.current?.abort(); const abort = new AbortController(); controller.current = abort;
    const serial = ++sequence.current; inflight.current = true;
    return { abort, serial };
  }
  function live(serial: number, abort: AbortController) { return serial === sequence.current && !abort.signal.aborted && current.current.api === api && current.current.scope === scope && !current.current.disabled; }
  async function fresh(signal: AbortSignal) {
    const [item, row] = await Promise.all([api.case(caseId, signal), api.artifact(artifact!.id, signal)]);
    if (item.id !== caseId || item.revision !== caseRevision || !same(artifact!, row, caseId)) throw new Error('stale_source');
  }
  function fail(error: unknown) {
    setOriginal(null); setDraft(''); setComparison(false);
    if (error instanceof RequestFailure && error.status === 404) { onUnavailable(); return; }
    if (error instanceof RequestFailure && [401, 403].includes(error.status)) { feedback('failed', 'Access needs renewal. Reconnect before opening source.'); return; }
    if ((error instanceof Error && error.message === 'stale_source') || (error instanceof RequestFailure && error.status === 409)) {
      feedback('stale', 'Source or case revision changed. Refresh artifacts before opening a new draft.'); return;
    }
    feedback('failed', error instanceof RequestFailure ? 'Source could not be verified. No draft was retained. Try opening it again.' : 'Source is not a supported complete UTF-8 text file with matching bytes and digest. No draft is shown.');
  }
  async function open(trigger: HTMLElement) {
    if (inflight.current || !eligible || disabled || !artifact) return;
    const { abort, serial } = start(trigger); setOriginal(null); setDraft(''); setComparison(false); feedback('loading', 'Verifying source bytes and current case revision…');
    try {
      await fresh(abort.signal);
      const bytes = artifact.bytes ? await api.range(artifact.id, 0, artifact.bytes, abort.signal) : new Uint8Array();
      if (bytes.length !== artifact.bytes || await digest(bytes) !== artifact.sha256) throw new Error('invalid_source');
      const text = decoder().decode(bytes), bom = text.startsWith('\ufeff'), body = bom ? text.slice(1) : text;
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(body) || /\r(?!\n)/.test(body) || (body.includes('\r\n') && /(^|[^\r])\n/.test(body))) throw new Error('invalid_source');
      const normalized = body.replace(/\r\n/g, '\n');
      if (normalized.split('\n').length > LINES) throw new Error('invalid_source');
      await fresh(abort.signal);
      if (!live(serial, abort)) return;
      setOriginal({ api, scope, text, normalized, bom, eol: body.includes('\r\n') ? '\r\n' : '\n' }); setDraft(normalized);
      feedback('ready', artifact.bytes ? 'Original verified for this association revision. Edit the separate draft.' : 'Verified empty original. Enter text in the separate draft.');
    } catch (error) { if (live(serial, abort)) fail(error); }
    finally { if (serial === sequence.current) inflight.current = false; }
  }
  async function exportProposal(trigger: HTMLElement) {
    if (inflight.current || !visible || !artifact || !eligible || disabled || !changed || draftError || !portablePath(path)) return;
    const { abort, serial } = start(trigger); feedback('exporting', 'Rechecking revision before exporting the draft proposal…');
    const replacement = candidateBytes.slice(), sourcePath = path;
    try {
      await fresh(abort.signal); const candidateHash = await digest(replacement);
      if (!live(serial, abort)) return;
      const proposal = { schema_version: 1, kind: 'unapplied_source_edit_proposal',
        source_snapshot_sha256: null, required_validation: 'build_source_snapshot_then_preview_remediation',
        base: { case_id: caseId, case_revision: caseRevision, association_id: artifact.id, association_revision: artifact.revision, artifact_id: artifact.artifact_id, source_id: artifact.source_id, original_sha256: artifact.sha256, original_bytes: artifact.bytes },
        edits: [{ path: sourcePath, original_sha256: artifact.sha256, start: 0, end: artifact.bytes, replacement_base64: btoa(Array.from(replacement, byte => String.fromCharCode(byte)).join('')) }],
        candidate: { sha256: candidateHash, bytes: replacement.length, encoding: 'utf-8', newline: visible.eol === '\r\n' ? 'CRLF' : 'LF', bom: visible.bom },
        application: 'not_performed', execution: 'not_performed', snapshot_validation: 'not_performed' };
      const url = URL.createObjectURL(new Blob([JSON.stringify(proposal, null, 2) + '\n'], { type: 'application/json' }));
      try { const link = document.createElement('a'); link.href = url; link.download = `source-edit-${artifact.id}-rev-${artifact.revision}.json`; link.click(); }
      finally { URL.revokeObjectURL(url); }
      feedback('ready', 'Draft proposal exported. Source snapshot membership and remediation preview validation are still required. Originals were not changed.');
    } catch (error) { if (live(serial, abort)) fail(error); }
    finally { if (serial === sequence.current) inflight.current = false; }
  }
  function clear(trigger: HTMLElement) {
    moveBeforeRemoval(trigger); sequence.current++; controller.current?.abort(); inflight.current = false;
    setOriginal(null); setDraft(''); setComparison(false); feedback('idle', 'Editor cleared. Original evidence remains unchanged.');
  }
  if (!artifact || disabled) return null;
  const before = visible?.normalized.split('\n') ?? [], after = draft.split('\n');
  const differences = visible && !draftError ? Array.from({ length: Math.max(before.length, after.length) }, (_, index) => index).filter(index => before[index] !== after[index]) : [];
  return <section className="source-editor" aria-labelledby="source-editor-heading">
    <h2 id="source-editor-heading" ref={heading} tabIndex={-1}>Source revision editor</h2>
    <p>Association <code>{artifact.id}</code> · revision {artifact.revision} · case revision {caseRevision}. Drafts stay in this view until navigation or refresh. Export before leaving.</p>
    <p className="helper">Complete UTF-8 text only, up to 65,536 bytes and 2,000 lines. Original evidence is immutable. A draft does not execute code or apply a patch.</p>
    <div className="source-actions"><button disabled={!eligible || busy || !!visible || status?.phase === 'stale'} aria-busy={status?.phase === 'loading'} onClick={event => void open(event.currentTarget)}>Open selected source</button><button disabled={!status && !visible} onClick={event => clear(event.currentTarget)}>{busy ? 'Cancel source request' : 'Clear editor'}</button>{status?.phase === 'stale' ? <button onClick={onRefresh}>Refresh source metadata</button> : null}</div>
    <p role="status" aria-live="polite" aria-atomic="true">{!eligible ? 'This artifact is not an eligible committed source within the editor bounds.' : draftError ?? status?.message ?? 'Open explicitly to verify the complete source before editing.'}</p>
    {visible ? <>
      <p className="helper">Original SHA-256 <code>{artifact.sha256}</code> · {artifact.bytes} bytes. UTF-8 {visible.bom ? 'BOM preserved' : 'without BOM'} · {visible.eol === '\r\n' ? 'CRLF preserved' : 'LF'}.</p>
      <div className="source-panes"><div><h3>Original · read only</h3><pre tabIndex={0} aria-label="Immutable original source">{visible.text || '(empty original)'}</pre></div><div><label htmlFor="source-draft">Mutable draft</label><textarea id="source-draft" ref={draftField} value={draft} disabled={busy} maxLength={LIMIT} rows={14} spellCheck={false} aria-invalid={!!draftError} aria-describedby="source-draft-limits" onChange={event => { setDraft(event.target.value); setComparison(false); }} /><p id="source-draft-limits" className="helper">{candidateBytes.length}/65,536 UTF-8 bytes · {changed ? 'Draft differs from original.' : 'No changes.'} Tab moves to the next control.</p></div></div>
      <label htmlFor="source-relative-path">Relative source path for later snapshot validation</label><input id="source-relative-path" value={path} disabled={busy} maxLength={240} aria-invalid={!portablePath(path)} onChange={event => setPath(event.target.value)} />
      <div className="source-actions"><button disabled={busy || !changed || !!draftError} aria-expanded={comparison} onClick={() => setComparison(value => !value)}>Review line comparison</button><button disabled={busy || !changed} onClick={() => { setDraft(visible.normalized); setComparison(false); }}>Reset draft</button><button disabled={busy || !changed || !!draftError || !portablePath(path)} aria-busy={status?.phase === 'exporting'} onClick={event => void exportProposal(event.currentTarget)}>Export draft proposal (JSON)</button></div>
      {comparison && !draftError ? <div className="source-comparison"><h3>Line comparison</h3><p className="helper">Position-based comparison. Insertions shift later rows. Removed and added lines below are draft differences, not an applied patch.</p><ol>{differences.map(index => <li key={index}><strong>Line {index + 1}</strong><pre><span>Removed: </span><del>{index < before.length ? before[index] || '(empty line)' : '(no line)'}</del>{'\n'}<span>Added: </span><ins>{index < after.length ? after[index] || '(empty line)' : '(no line)'}</ins></pre></li>)}</ol></div> : null}
      <SourceProposalComparison basis={{ scope, caseId, caseRevision, associationId: artifact.id, associationRevision: artifact.revision, artifactId: artifact.artifact_id, sourceId: artifact.source_id, sha256: artifact.sha256, bytes: artifact.bytes, originalText: visible.text }} disabled={busy} />
      <p className="notice">Export produces a draft proposal containing replacement bytes. A trusted caller must bind its path to a verified source snapshot and run the shipped remediation preview gate. This browser does not validate a source snapshot or overwrite original artifacts.</p>
    </> : null}
  </section>;
}
