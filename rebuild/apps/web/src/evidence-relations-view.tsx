import { useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { createRelationsViewLifecycle } from './evidence-relations-model';
import type { RelationNode, RelationReport, RelationsSelector } from './evidence-relations-model';

export function RelationReportRows({ report, select }: { report: RelationReport; select?: (node: RelationNode) => void }) {
  return <>
    <p>{report.status === 'incomplete' ? 'Partial traversal' : report.status === 'complete_empty' ? 'No eligible relations returned' : 'Supplied traversal complete'} · radius {report.radius} · {report.direction}. Coverage is limited to eligible visible supplied relations.</p>
    {!!report.limit_reasons.length && <p>Limits: {report.limit_reasons.join(', ')}</p>}
    <h3>Selected assets and endpoints</h3><ul>{report.visits.map(visit => <li key={`${visit.node.kind}:${visit.node.identity}`}><button onClick={() => select?.(visit.node)} aria-controls="relation-node-detail">Select {visit.node.kind} {visit.node.identity}</button> · depth {visit.depth}</li>)}</ul>
    <h3>Relation declarations</h3>{report.steps.length ? <ol>{report.steps.map(step => <li key={step.declaration_id}><article><h4>{step.mode} · {step.predicate} · unverified</h4><p><code>{step.subject.kind}:{step.subject.identity}</code> → <code>{step.object.kind}:{step.object.identity}</code></p><p>Declaration <code>{step.declaration_id}</code>, revision {step.revision}, hop {step.hop}. Truth unknown; metadata linked, content unverified.</p><p>Source receipt <code>{step.source_receipt_sha256}</code>{step.method_sha256 ? <> · Method <code>{step.method_sha256}</code></> : null}</p><ul>{step.citations.map((ref, index) => <li key={index}>Location <code>{ref.location_id}</code> · {ref.kind} [{ref.start}, {ref.end}{ref.kind === 'bytes' ? ')' : ']'} · expected SHA-256 <code>{ref.sha256}</code><br />Metadata identity <code>{ref.metadata_sha256}</code></li>)}</ul></article></li>)}</ol> : <p>No relation rows. Absence does not establish no relationships or complete asset coverage.</p>}
    <p className="notice">No verified relation truth or verified content status is supplied. Declared, extracted and inferred labels retain their original meaning. Selecting an identity opens local metadata only and grants no target access.</p>
  </>;
}
export function EvidenceRelationsView({ selector }: { selector?: RelationsSelector }) {
  return selector ? <SelectedRelationsView selector={selector} /> : null;
}
function SelectedRelationsView({ selector }: { selector: RelationsSelector }) {
  const lifecycle = useMemo(() => createRelationsViewLifecycle(selector), [selector]);
  const snapshot = useSyncExternalStore(lifecycle.subscribe, lifecycle.getSnapshot, lifecycle.getSnapshot);
  const [selected, setSelected] = useState<RelationNode | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => () => lifecycle.invalidate(), [lifecycle]);
  useLayoutEffect(() => { setSelected(null); }, [snapshot.version]);
  const visible = snapshot.result, busy = snapshot.busy;
  function load(trigger: HTMLElement) {
    if (busy) return;
    if (document.activeElement === trigger) heading.current?.focus();
    setSelected(null); void lifecycle.load(snapshot);
  }
  if (!snapshot.context) return null;
  return <section className="source-editor" aria-labelledby="evidence-relations-heading"><h2 id="evidence-relations-heading" ref={heading} tabIndex={-1}>Evidence relations and selected assets</h2><p>Read-only relation metadata for the exact caller-selected case and visibility. No owner, environment, asset identity or grant is inferred from an edge.</p>
    <button disabled={busy} aria-busy={busy} onClick={event => load(event.currentTarget)}>Load selected relations</button>
    <p role="status" aria-live="polite" aria-atomic="true">{busy ? 'Loading selected relation metadata…' : visible?.status === 'ready' ? 'Relation metadata ready. Verification and authority limits remain explicit.' : visible?.status === 'stale' ? 'Selection or authority changed. Obtain a fresh trusted selection before reloading.' : visible?.status === 'invalid' || visible?.status === 'unavailable' ? 'Relation metadata is unavailable. No prior rows are shown.' : visible?.status === 'canceled' ? 'Relation load canceled.' : 'Load explicitly when a trusted selection is available.'}</p>
    {visible?.status === 'ready' ? <RelationReportRows report={visible.report} select={setSelected} /> : null}
    <section id="relation-node-detail" aria-label="Selected endpoint metadata">{selected && visible?.status === 'ready' ? <><h3>Selected {selected.kind}</h3><code>{selected.identity}</code><p>This local row selection performs no read, navigation to another case, enrichment or access grant.</p></> : <p>Select an endpoint row for its local identity.</p>}</section>
  </section>;
}
