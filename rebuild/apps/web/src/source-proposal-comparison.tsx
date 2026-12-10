import { useLayoutEffect, useRef, useState } from 'react';
import { createLocalSourceComparison } from './source-proposal-comparison-model';
import type { ComparisonBasis, ComparisonResult, LocalComparison } from './source-proposal-comparison-model';

export function LocalComparisonView({ value }: { value: LocalComparison }) {
  const before = value.beforeText.split('\n'), after = value.afterText.split('\n');
  const changed = Array.from({ length: Math.max(before.length, after.length) }, (_, index) => index).filter(index => before[index] !== after[index]);
  return <div className="source-comparison"><h3>Read-only proposal comparison</h3><p>Declared path: <code>{value.path}</code>. {changed.length} differing line positions.</p>
    <div className="source-panes"><div><h4>Open original · {value.beforeBytes} bytes</h4><p className="helper"><code>{value.beforeSha256}</code></p><pre tabIndex={0} aria-label="Comparison original">{value.beforeText || '(empty original)'}</pre></div><div><h4>Local proposal · {value.afterBytes} bytes</h4><p className="helper"><code>{value.afterSha256}</code></p><pre tabIndex={0} aria-label="Comparison proposal">{value.afterText || '(empty proposal)'}</pre></div></div>
    <h4>Changed line positions</h4>{changed.length ? <ol>{changed.map(index => <li key={index}><strong>Line {index + 1}</strong><pre>Removed: <del>{before[index] ?? '(no line)'}</del>{'\n'}Added: <ins>{after[index] ?? '(no line)'}</ins></pre></li>)}</ol> : <p>No text-line changes.</p>}
    <p className="notice">Local comparison only. The declared path still needs source-snapshot membership and server preview validation. Nothing was applied; the current draft is unchanged.</p>
  </div>;
}

export function SourceProposalComparison({ basis, disabled }: { basis: ComparisonBasis; disabled: boolean }) {
  const current = useRef<ComparisonBasis | null>(basis); current.current = disabled ? null : basis;
  const client = useRef<ReturnType<typeof createLocalSourceComparison> | null>(null);
  if (!client.current) client.current = createLocalSourceComparison(() => current.current);
  const input = useRef<HTMLInputElement>(null), heading = useRef<HTMLHeadingElement>(null);
  const [file, setFile] = useState<File | null>(null), [pending, setPending] = useState(false);
  const [view, setView] = useState<{ scope: string; result: ComparisonResult } | null>(null);
  const serial = useRef(0);
  useLayoutEffect(() => {
    serial.current++; client.current!.invalidate(); setView(null); setPending(false); setFile(null); if (input.current) input.current.value = '';
    return () => { serial.current++; client.current!.invalidate(); };
  }, [basis.scope, disabled]);
  async function compare(trigger: HTMLElement) {
    if (!file || pending || disabled) return;
    if (document.activeElement === trigger) heading.current?.focus();
    const request = ++serial.current; setView(null); setPending(true);
    const result = await client.current!.compare(file);
    if (request !== serial.current) return;
    setPending(false); setView({ scope: basis.scope, result });
  }
  function clear() { serial.current++; client.current!.invalidate(); setPending(false); setView(null); setFile(null); if (input.current) { input.current.value = ''; input.current.focus(); } }
  const visible = !disabled && view?.scope === basis.scope ? view.result : null;
  return <section aria-labelledby="local-proposal-heading"><h3 id="local-proposal-heading" ref={heading} tabIndex={-1}>Compare an exported local proposal</h3>
    <p className="helper">Choose this workspace’s exported draft JSON to compare with the verified open original. The comparison is read only. Server preview is not connected.</p>
    <label htmlFor="local-source-proposal">Local draft proposal JSON · up to 96 KiB</label><input ref={input} id="local-source-proposal" type="file" accept=".json,application/json" disabled={disabled || pending} onChange={event => { serial.current++; client.current!.invalidate(); setFile(event.target.files?.[0] ?? null); setView(null); }} />
    <div className="source-actions"><button disabled={disabled || pending || !file} aria-busy={pending} onClick={event => void compare(event.currentTarget)}>Compare local proposal</button><button disabled={!file && !view} onClick={clear}>{pending ? 'Cancel comparison' : 'Clear comparison'}</button></div>
    <p aria-live="polite" aria-atomic="true">{pending ? 'Checking the local proposal…' : visible?.status === 'ready' ? 'Local comparison ready. Source snapshot validation is still required.' : visible?.status === 'stale' ? 'Selection or proposal revision changed. Reopen current source and choose a matching proposal.' : visible?.status === 'invalid' ? 'The file is not a supported matching draft proposal. No comparison is shown.' : visible?.status === 'canceled' ? 'Comparison canceled. No result is shown.' : 'Choose a proposal, then compare explicitly.'}</p>
    {visible?.status === 'ready' ? <LocalComparisonView value={visible.comparison} /> : null}
  </section>;
}
