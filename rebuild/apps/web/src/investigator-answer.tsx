import { useEffect, useRef, useState } from 'react';
import type { ArtifactAssociation } from '../../../packages/contracts/generated/types.gen';
import type { Answer, AnswerResponse, Citation } from '../../../packages/contracts/generated-investigator/types.gen';
import { RequestFailure, workspaceApi } from './api';

type Api = ReturnType<typeof workspaceApi>;
const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) && value !== '00000000-0000-0000-0000-000000000000';
function text(value: unknown, max: number): string {
  if (typeof value !== 'string' || !value.length || value.length > max) throw new Error('invalid_answer');
  return value;
}
function citations(value: Citation[], required = true): Citation[] {
  if (!Array.isArray(value) || value.length > 32 || (required && !value.length)) throw new Error('invalid_answer');
  return value.map(item => {
    if (!item || !uuid(item.location_id) || typeof item.expected_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(item.expected_sha256)) throw new Error('invalid_answer');
    return { location_id: item.location_id, expected_sha256: item.expected_sha256 };
  });
}
function checked(value: AnswerResponse, caseId: string, revision: number): Answer {
  if (!value || value.schema_version !== 1 || value.case_id !== caseId || value.case_revision !== revision) throw new Error('invalid_answer');
  const answer = value.answer;
  if (!answer || !['answered', 'insufficient_data'].includes(answer.outcome) || !Array.isArray(answer.observations) || !Array.isArray(answer.claims) || answer.observations.length > 32 || answer.claims.length > 32 || (answer.outcome === 'answered' && !answer.observations.length && !answer.claims.length)) throw new Error('invalid_answer');
  return { outcome: answer.outcome, reason: text(answer.reason, 1024),
    observations: answer.observations.map(row => {
      if (!row || !['partial', 'unknown'].includes(row.coverage ?? 'partial')) throw new Error('invalid_answer');
      return { text: text(row.text, 8192), coverage: row.coverage ?? 'partial', citations: citations(row.citations) };
    }),
    claims: answer.claims.map(row => {
      if (!row || (row.verification !== undefined && row.verification !== 'unverified')) throw new Error('invalid_answer');
      return { text: text(row.text, 8192), uncertainty: text(row.uncertainty, 1024), verification: 'unverified', supporting: citations(row.supporting), contradicting: citations(row.contradicting, false) };
    }),
  };
}
function References({ items, label }: { items: Citation[]; label: string }) {
  return <div><h4>{label}</h4>{items.length ? <ul>{items.map((item, index) => <li key={index}>Location <code>{item.location_id}</code><br />Expected SHA-256 <code>{item.expected_sha256}</code></li>)}</ul> : <p>None supplied.</p>}</div>;
}

export function InvestigatorAnswer({ api, caseId, revision, selection, reset, disabled, onUnavailable, onStale }: {
  api: Api; caseId: string; revision: number; selection: ArtifactAssociation[]; reset: number; disabled: boolean;
  onUnavailable: () => void; onStale: () => void;
}) {
  const [capability, setCapability] = useState<{ api: Api; caseId: string; revision: number; available: boolean } | null>(null);
  const scope = JSON.stringify([caseId, revision, reset, selection.map(row => [row.id, row.case_id, row.revision, row.sha256, row.bytes, row.publication_status]).sort()]);
  const current = useRef({ api, scope, disabled }); current.current = { api, scope, disabled };
  const request = useRef(0), controller = useRef<AbortController | null>(null), inflight = useRef(false);
  const requestButton = useRef<HTMLButtonElement>(null);
  const [view, setView] = useState<{ api: Api; scope: string; phase: 'pending' | 'done' | 'failed' | 'idle'; answer: Answer | null; status: string } | null>(null);
  useEffect(() => {
    const abort = new AbortController(); setCapability(null);
    void api.capabilities(abort.signal).then(value => {
      if (!abort.signal.aborted) setCapability({ api, caseId, revision, available: value?.schema_version === 1 && value.features?.investigator_answer?.status === 'available' });
    }).catch(() => {});
    return () => abort.abort();
  }, [api, caseId, revision]);
  useEffect(() => {
    request.current++; controller.current?.abort(); inflight.current = false; setView(null);
    return () => { request.current++; controller.current?.abort(); inflight.current = false; };
  }, [api, scope, disabled]);
  const admitted = Number.isSafeInteger(revision) && revision > 0 && selection.length > 0 && selection.length <= 32 && new Set(selection.map(row => row.id)).size === selection.length && selection.every(row => uuid(row.id) && row.case_id === caseId && row.publication_status === 'committed' && Number.isSafeInteger(row.revision) && row.revision > 0 && /^[0-9a-f]{64}$/.test(row.sha256));
  const visible = view?.api === api && view.scope === scope && !disabled ? view : null;
  const pending = visible?.phase === 'pending';
  async function submit() {
    if (inflight.current || disabled || !admitted || !available) return;
    controller.current?.abort(); const abort = new AbortController(); controller.current = abort;
    const serial = ++request.current; inflight.current = true;
    setView({ api, scope, phase: 'pending', answer: null, status: 'Requesting a read-only investigator answer…' });
    try {
      const reply = await api.investigatorAnswer(caseId, revision, selection.map(row => row.id), abort.signal);
      if (serial !== request.current || abort.signal.aborted || current.current.api !== api || current.current.scope !== scope || current.current.disabled) return;
      const answer = checked(reply, caseId, revision);
      setView({ api, scope, phase: 'done', answer, status: answer.outcome === 'insufficient_data' ? 'Insufficient data. Review the supplied limitations.' : 'Answer received. Claims remain unverified; citations do not establish provenance or complete coverage.' });
    } catch (error) {
      if (serial !== request.current || abort.signal.aborted || current.current.api !== api || current.current.scope !== scope || current.current.disabled) return;
      if (error instanceof RequestFailure && error.status === 404) { onUnavailable(); return; }
      if (error instanceof RequestFailure && error.status === 409) { onStale(); return; }
      setView({ api, scope, phase: 'failed', answer: null, status: error instanceof RequestFailure && [401, 403].includes(error.status) ? 'Access needs renewal. Reconnect to the workspace.' : error instanceof RequestFailure ? 'The investigator answer is unavailable. No automatic retry was made.' : 'The investigator answer response could not be verified.' });
    } finally { if (serial === request.current) inflight.current = false; }
  }
  function cancel() {
    request.current++; controller.current?.abort(); inflight.current = false;
    setView({ api, scope, phase: 'idle', answer: null, status: 'Answer request canceled. No answer is shown; server work may already have occurred.' });
  }
  const available = capability?.api === api && capability.caseId === caseId && capability.revision === revision && capability.available;
  if (!available || !admitted || disabled) return null;
  return <section className="investigator-answer" aria-labelledby="investigator-answer-heading">
    <h2 id="investigator-answer-heading">Read-only investigator answer</h2>
    <p>Uses this case’s saved objective and the {selection.length} selected artifacts. Requesting may invoke the configured provider. Endpoint support does not establish current authority.</p>
    <div className="answer-actions"><button ref={requestButton} type="button" disabled={pending} aria-busy={pending} onClick={() => void submit()}>Request investigator answer</button><button type="button" disabled={!visible} onClick={() => {
      if (pending) cancel();
      else { requestButton.current?.focus(); setView(null); }
    }}>{pending ? 'Cancel answer request' : 'Clear answer'}</button></div>
    <p role="status" aria-live="polite" aria-atomic="true">{visible?.status ?? 'Request explicitly when ready. Evidence, case data and runs are not changed.'}</p>
    {visible?.answer ? <div className="investigator-result"><h3>{visible.answer.outcome === 'answered' ? 'Supplied answer' : 'Insufficient data'}</h3><p>{visible.answer.reason}</p>
      {visible.answer.observations.map((row, index) => <article key={index}><h3>Observation {index + 1} · {row.coverage} coverage</h3><p>{row.text}</p><References label="Supplied citations" items={row.citations} /></article>)}
      {visible.answer.claims.map((row, index) => <article key={index}><h3>Claim {index + 1} · unverified</h3><p>{row.text}</p><p>Uncertainty: {row.uncertainty}</p><References label="Supporting references" items={row.supporting} /><References label="Contradicting references" items={row.contradicting} /></article>)}
    </div> : null}
  </section>;
}
