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
