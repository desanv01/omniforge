export const trainingFiles = [
  {
    name: "handbook.html",
    text: "<!doctype html>\n<p>Review ready</p>\n<p>Café · Review ready</p>\n",
    type: "text/html",
  },
  {
    name: "handbook.py",
    text: 'from math import *\nVERSION = "v2"\nINTRO = "Café · Review ready"\nSTATUS = "Café · Review ready"\n',
    type: "text/plain",
  },
] as const;

const utf8 = new TextEncoder();
export type Selection = { start_byte: number; end_byte: number; text: string };

export type TextRange = { start: number; end: number; direction: "forward" | "backward" | "none" };

// Coordinates here are the textarea's LF-normalized UTF-16 indices. Only
// selectBytes translates a completed range back to the original evidence.
const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });

export function moveRange(text: string, range: TextRange, key: string, extend: boolean): TextRange {
  const { start, end, direction } = range;
  const anchor = direction === "backward" ? end : start;
  const tip = direction === "backward" ? start : end;
  let next = tip;
  if (key === "ArrowLeft" || key === "ArrowRight") {
    const left = key === "ArrowLeft";
    if (!extend && start !== end) next = left ? start : end;
    else {
      const unit = graphemes.segment(text).containing(left ? tip - 1 : tip);
      if (unit) next = left ? unit.index : unit.index + unit.segment.length;
    }
  } else {
    const line = tip ? text.lastIndexOf("\n", tip - 1) + 1 : 0;
    const newline = text.indexOf("\n", tip);
    const limit = newline < 0 ? text.length : newline;
    if (key === "Home") next = line;
    else if (key === "End") next = limit;
    else if (key === "ArrowUp" || key === "ArrowDown") {
      const up = key === "ArrowUp";
      const from = up ? text.slice(0, Math.max(0, line - 1)).lastIndexOf("\n") + 1 : limit + 1;
      const following = up ? line - 1 : text.indexOf("\n", from);
      const to = following < 0 ? text.length : following;
      if (up && !line) next = 0;
      else if (!up && newline < 0) next = text.length;
      else {
        // Keep the grapheme column, clamping to the adjacent logical line.
        const columns = graphemes.segment(text.slice(line, tip))[Symbol.iterator]();
        next = from;
        for (const unit of graphemes.segment(text.slice(from, to))) {
          if (columns.next().done) break;
          next += unit.segment.length;
        }
      }
    } else return range;
  }
  if (!extend || next === anchor) return { start: next, end: next, direction: "none" };
  return next < anchor
    ? { start: next, end: anchor, direction: "backward" }
    : { start: anchor, end: next, direction: "forward" };
}

export function nextMatch(text: string, query: string, position: number) {
  if (!query) return -1;
  const next = text.indexOf(query, position + 1);
  return next < 0 ? text.indexOf(query) : next;
}

// Textarea positions count UTF-16 units and represent CRLF by a single LF.
// Walk the supplied original so neither duplicate text nor newline conversion
// can redirect the selection. Never encode half of a surrogate pair.
export function selectBytes(raw: string, start: number, end: number): Selection | undefined {
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end <= start || end - start > 4096)
    return;
  let offset = 0;
  let first = 0;
  for (let visible = 0; visible < end; visible++) {
    if (offset >= raw.length) return;
    if (visible === start) first = offset;
    offset += raw.startsWith("\r\n", offset) ? 2 : 1;
  }
  const text = raw.slice(first, offset);
  if (/^[\uDC00-\uDFFF]|[\uD800-\uDBFF]$/.test(text)) return;
  const length = utf8.encode(text).length;
  if (length > 4096) return;
  const start_byte = utf8.encode(raw.slice(0, first)).length;
  return { start_byte, end_byte: start_byte + length, text };
}

export function trainingSelection(text: string) {
  const phrase = "Review ready";
  const start = text.lastIndexOf(phrase);
  return selectBytes(text, start, start + phrase.length);
}
