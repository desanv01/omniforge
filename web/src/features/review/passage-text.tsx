import { type KeyboardEvent, useId, useLayoutEffect, useMemo, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import { moveRange, nextMatch, type Selection, selectBytes, type TextRange } from "./passages";

function readRange(area: HTMLTextAreaElement): TextRange {
  return { start: area.selectionStart, end: area.selectionEnd, direction: area.selectionDirection };
}

// A programmatic selection in a read-only textarea need not scroll its caret
// into view. Measure wrapped lines without modifying the control or its value.
function reveal(area: HTMLTextAreaElement, offset: number) {
  if (area.scrollHeight <= area.clientHeight) return;
  const text = area.value;
  if (offset === 0 || offset === text.length) {
    area.scrollTop = offset === 0 ? 0 : area.scrollHeight;
    return;
  }
  const style = getComputedStyle(area);
  // Long, unwrapped source files need no second layout. Only use this
  // shortcut when the measured content height agrees with the line count.
  const height = Number.parseFloat(style.lineHeight);
  const padding = Number.parseFloat(style.paddingTop);
  let line = 0;
  let count = 1;
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) {
    if (i < offset) line++;
    count++;
  }
  if (Math.round(count * height + padding + Number.parseFloat(style.paddingBottom)) === area.scrollHeight) {
    const top = padding + line * height;
    if (top < area.scrollTop || top + height > area.scrollTop + area.clientHeight)
      area.scrollTop = Math.max(0, top - area.clientHeight / 2);
    return;
  }
  const mirror = document.createElement("div");
  Object.assign(mirror.style, {
    position: "fixed",
    visibility: "hidden",
    top: "0",
    width: `${area.clientWidth}px`,
    boxSizing: "border-box",
    padding: style.padding,
    fontFamily: style.fontFamily,
    fontSize: style.fontSize,
    fontWeight: style.fontWeight,
    lineHeight: style.lineHeight,
    letterSpacing: style.letterSpacing,
    tabSize: style.tabSize,
    whiteSpace: "pre-wrap",
    overflowWrap: "break-word",
  });
  const newline = text.indexOf("\n", offset);
  const content = document.createTextNode(`${newline < 0 ? text : text.slice(0, newline)}\u200b`);
  mirror.append(content);
  document.body.append(mirror);
  try {
    const caret = document.createRange();
    caret.setStart(content, offset);
    caret.collapse(true);
    const { top, bottom } = caret.getBoundingClientRect();
    if (top < area.scrollTop || bottom > area.scrollTop + area.clientHeight)
      area.scrollTop = Math.max(0, top - area.clientHeight / 2);
  } finally {
    mirror.remove();
  }
}

type Props = {
  raw: string;
  label: string;
  picker?: boolean;
  disabled?: boolean;
  initialSelection?: Selection;
  change: (selection?: Selection) => void;
};

export function PassageText({ raw, label, picker, disabled, initialSelection, change }: Props) {
  const area = useRef<HTMLTextAreaElement>(null);
  const initial = useRef(initialSelection);
  const pending = useRef<(() => void) | null>(null);
  const hint = useId();
  const [query, setQuery] = useState("");
  const [position, setPosition] = useState(-1);
  const [warning, setWarning] = useState("");
  const text = useMemo(() => raw.replace(/\r\n?/g, "\n"), [raw]);
  const match = nextMatch(text, query, position);

  useLayoutEffect(() => {
    const node = area.current;
    const selection = initial.current;
    if (!node || !selection) return;
    // Restore the pinned occurrence by byte position, including any leading BOM.
    // Later mouse and keyboard selections keep their own direction and focus.
    const prefix = new TextEncoder().encode(raw).subarray(0, selection.start_byte);
    const decoded = new TextDecoder("utf-8", { ignoreBOM: true, fatal: true }).decode(prefix);
    const start = decoded.replace(/\r\n?/g, "\n").length;
    const end = start + selection.text.replace(/\r\n?/g, "\n").length;
    node.setSelectionRange(start, end, "forward");
    reveal(node, end);
  }, [raw]);

  function report(start: number, end: number) {
    const selection = selectBytes(raw, start, end);
    if (start === end || selection) setWarning("");
    else if (/[\uDC00-\uDFFF]/.test(text.charAt(start) + text.charAt(end)))
      setWarning("Select complete characters at both ends of the passage.");
    else setWarning("The selection exceeds 4,096 UTF-8 bytes. Select a shorter passage.");
    change(selection);
  }

  function apply(node: HTMLTextAreaElement, { start, end, direction }: TextRange) {
    node.setSelectionRange(start, end, direction);
    reveal(node, direction === "backward" ? start : end);
    report(start, end);
  }

  function finish() {
    const move = pending.current;
    pending.current = null;
    move?.();
  }

  function cancel() {
    pending.current = null;
  }

  function keyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    finish();
    const { key, shiftKey, nativeEvent, currentTarget: node } = event;
    if (
      event.defaultPrevented ||
      event.altKey ||
      event.ctrlKey ||
      event.metaKey ||
      nativeEvent.isComposing ||
      !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(key)
    )
      return;
    // Let the browser move first. Also check before a repeat or keyup so
    // quick keystrokes never collapse into one frame.
    const before = readRange(node);
    const fallback = () => {
      if (nativeEvent.defaultPrevented || document.activeElement !== node || node.matches(":disabled")) return;
      const after = readRange(node);
      if (before.start !== after.start || before.end !== after.end) return;
      if (before.start !== before.end && before.direction !== after.direction) return;
      const next = moveRange(text, before, key, shiftKey);
      if (next.start === before.start && next.end === before.end) return;
      setPosition(-1);
      apply(node, next);
      node.scrollIntoView({ block: "nearest" });
    };
    pending.current = fallback;
    requestAnimationFrame(() => {
      if (pending.current === fallback) finish();
    });
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          aria-label={picker ? `Find in ${label}` : "Find in passage"}
          className="min-w-0 flex-1 basis-44"
          disabled={disabled}
          maxLength={256}
          placeholder="Find exact text"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setPosition(-1);
            area.current?.setSelectionRange(0, 0);
            report(0, 0);
          }}
        />
        <Button
          type="button"
          variant="outline"
          aria-label={picker ? `Next match in ${label}` : undefined}
          disabled={disabled === true || match < 0}
          onClick={() => {
            if (!area.current || match < 0) return;
            setPosition(match);
            apply(area.current, { start: match, end: match + query.length, direction: "forward" });
          }}
        >
          Next match
        </Button>
      </div>
      {query && match < 0 && <p role="status">No exact match.</p>}
      <p id={hint} className="text-muted-foreground text-xs">
        Hold Shift with the arrow keys to select text. If native navigation is unavailable, Up and Down follow line
        breaks and skip soft wraps. Next match wraps to the first occurrence.
      </p>
      <Textarea
        ref={area}
        aria-label={label}
        aria-describedby={hint}
        readOnly
        spellCheck={false}
        disabled={disabled}
        value={text}
        className={`${picker ? "h-36" : "h-40"} resize-y bg-muted/40 font-mono text-sm leading-6`}
        onKeyDown={keyDown}
        onKeyUp={finish}
        onBlur={cancel}
        onPointerDown={cancel}
        onSelect={({ currentTarget }) => {
          const { start, end } = readRange(currentTarget);
          if (start !== position || end !== position + query.length) setPosition(-1);
          report(start, end);
        }}
      />
      {warning && <p role="alert">{warning}</p>}
    </>
  );
}
