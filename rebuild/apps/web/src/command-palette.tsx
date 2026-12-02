import { useEffect, useRef, useState } from 'react';
import type { RefObject } from 'react';

// Commands invoke currently rendered controls, including their authority and
// disabled-state checks. No API operations or case metadata live in this menu.
export function CommandPalette({ scope }: { scope: RefObject<HTMLDivElement | null> }) {
  const dialog = useRef<HTMLDialogElement>(null), input = useRef<HTMLInputElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const origin = useRef<HTMLElement | null>(null);
  const pendingFocus = useRef<number | undefined>(undefined);
  const [open, setOpen] = useState(false), [query, setQuery] = useState('');
  const [labels, setLabels] = useState<string[]>([]), [index, setIndex] = useState(0);
  function controls() {
    return Array.from(scope.current?.querySelectorAll<HTMLButtonElement>('button[data-command]') ?? [])
      .filter(button => !button.disabled && button.getClientRects().length > 0);
  }
  function launch() {
    origin.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setQuery(''); setIndex(0); setOpen(true);
  }
  function dismiss() {
    const ownsFocus = dialog.current?.contains(document.activeElement);
    dialog.current?.close(); setOpen(false);
    if (ownsFocus) (origin.current?.isConnected ? origin.current : trigger.current)?.focus();
  }
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.key.toLowerCase() !== 'k' || event.isComposing || event.keyCode === 229 || event.repeat) return;
      event.preventDefault(); if (dialog.current?.open) dismiss(); else launch();
    }
    document.addEventListener('keydown', shortcut);
    return () => { document.removeEventListener('keydown', shortcut); if (pendingFocus.current !== undefined) cancelAnimationFrame(pendingFocus.current); };
  }, []);
  useEffect(() => {
    if (!open || !dialog.current || !scope.current) return;
    function update() {
      const next = controls().map(button => button.dataset.command!);
      setLabels(old => old.join('\n') === next.join('\n') ? old : next);
    }
    update(); dialog.current.showModal(); input.current?.focus();
    const observer = new MutationObserver(update);
    observer.observe(scope.current, { subtree: true, childList: true, attributes: true, attributeFilter: ['disabled', 'data-command'] });
    return () => { observer.disconnect(); dialog.current?.close(); };
  }, [open, scope]);
  const matches = labels.filter(label => label.toLowerCase().includes(query.trim().toLowerCase()));
  const active = Math.min(index, Math.max(0, matches.length - 1));
  function execute(label: string) {
    // Re-resolve at dispatch: an access change can retire a control while open.
    const target = controls().find(button => button.dataset.command === label);
    if (!target) return;
    dialog.current?.close(); setOpen(false); target.focus(); target.click();
    pendingFocus.current = requestAnimationFrame(() => {
      // A navigation control may disappear. Never reclaim focus after the user
      // has already moved to another control in the new view.
      if (!target.isConnected && document.activeElement === document.body) {
        const heading = scope.current?.querySelector('main h1');
        if (heading instanceof HTMLElement) { heading.tabIndex = -1; heading.focus(); }
      }
    });
  }
  return <>
    <button ref={trigger} className="command-trigger" onClick={launch} aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">Commands <kbd>Ctrl / ⌘ K</kbd></button>
    <dialog ref={dialog} className="command-dialog" aria-modal="true" aria-labelledby="command-title" onCancel={event => { event.preventDefault(); dismiss(); }} onKeyDown={event => {
      if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
      if (event.key === 'Tab') {
        event.preventDefault();
        if (document.activeElement === input.current) dialog.current?.querySelector('button')?.focus();
        else input.current?.focus();
      }
    }}>
      <div className="command-heading"><h2 id="command-title">Workspace commands</h2><button onClick={dismiss} aria-label="Close commands">Close</button></div>
      <label htmlFor="command-query">Find an action</label>
      <input ref={input} id="command-query" role="combobox" autoComplete="off" aria-autocomplete="list" aria-expanded={open} aria-controls="command-results" aria-activedescendant={matches.length ? `command-option-${active}` : undefined} value={query} onChange={event => { setQuery(event.target.value); setIndex(0); }} onKeyDown={event => {
        // Let the input method own candidate selection and confirmation. 229
        // also covers browsers that clear isComposing on the final keydown.
        if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); setIndex(matches.length ? (active + (event.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length : 0); }
        if (event.key === 'Enter') { event.preventDefault(); if (matches[active]) execute(matches[active]); }
      }} />
      <p className="helper">↑ ↓ to choose · Enter to open · Esc to close</p>
      <ul id="command-results" role="listbox" aria-label="Available actions">{matches.map((label, position) => <li id={`command-option-${position}`} key={label} role="option" aria-selected={position === active} onMouseDown={event => event.preventDefault()} onClick={() => execute(label)}>{label}</li>)}</ul>
      {!matches.length ? <p role="status">No available actions match.</p> : null}
    </dialog>
  </>;
}
