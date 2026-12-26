import { z } from "zod";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
const offset = z.int().nonnegative().max(65536);
const uuid = z.string().uuid();
const quality = z.object({
  outcome: z.string(),
  reason: z.string().nullable(),
  findings: z.int().nonnegative(),
  method: z.string(),
  version: z.string(),
});
const change = z.object({ start_byte: offset, end_byte: offset, replacement: z.string().max(65536) });
const base = z.object({
  snapshot_id: uuid,
  member_id: uuid,
  parent_id: uuid.nullable(),
  reason: z.string().min(1).max(500),
});
const content = z.object({ text: z.string().max(65536), sha256: hash, bytes: offset, snapshot_sha256: hash });
export const proposal = base.extend({ base_sha256: hash, edits: z.array(change).min(1).max(128) });
export const opened = content.extend({ head_id: uuid.nullable(), revision: z.string(), quality });
export const copy = base.extend({
  operation: z.enum(["publish", "rollback"]),
  target_id: uuid.nullable(),
  revision: z.int().positive(),
  sha256: hash,
  bytes: offset,
  snapshot_sha256: hash,
  before: quality,
  after: quality,
  changed_lines: z.int().nonnegative(),
});
export const preview = copy.extend({
  text: z.string().max(65536),
  base_sha256: hash,
  parent_snapshot_sha256: hash,
  preview_sha256: hash,
  spans: z
    .array(z.object({ start_byte: offset, end_byte: offset, replacement_bytes: offset }))
    .min(1)
    .max(128),
});
export type Proposal = z.infer<typeof proposal>;
export type Opened = z.infer<typeof opened>;
export type Preview = z.infer<typeof preview>;
export type Scratch = {
  snapshot_id: string;
  member_id: string;
  parent_id: string | null;
  draft_id: string | null;
  content: string;
  reason: string;
};
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
export function displayed(raw: string) {
  return raw.replace(/^\ufeff/, "").replaceAll("\r\n", "\n");
}
export function originalBytes(value: string, bom: boolean, crlf: boolean) {
  return (bom ? "\ufeff" : "") + (crlf ? value.replaceAll("\n", "\r\n") : value);
}
export function textLimit(value: string) {
  if (!value.length) return "Keep at least one character in the copy.";
  if (encoder.encode(value).length > 65536) return "The encoded copy exceeds 64 KiB.";
  if (value.split("\n").length > 2000) return "The copy exceeds 2,000 lines.";
  if (/\r(?!\n)/.test(value) || (value.includes("\r\n") && /(^|[^\r])\n/.test(value)))
    return "Use the original line endings.";
  if (decoder.decode(encoder.encode(value)) !== value) return "Complete every Unicode character.";
  return "";
}

// A single contiguous replacement keeps the wire offsets exact, including
// surrogate pairs, original line terminators and a leading UTF-8 BOM.
export function changeSpan(before: string, after: string) {
  const left = before.match(/\r\n|[\s\S]/gu) ?? [];
  const right = after.match(/\r\n|[\s\S]/gu) ?? [];
  let first = 0;
  while (first < left.length && left[first] === right[first]) first++;
  let suffix = 0;
  while (
    left.length - suffix > first &&
    right.length - suffix > first &&
    left.at(-1 - suffix) === right.at(-1 - suffix)
  )
    suffix++;
  return {
    start_byte: encoder.encode(left.slice(0, first).join("")).length,
    end_byte: encoder.encode(left.slice(0, left.length - suffix).join("")).length,
    replacement: right.slice(first, right.length - suffix).join(""),
  };
}
export function resumeEdits(before: string, edits: Proposal["edits"]) {
  const bytes = encoder.encode(before);
  const result: string[] = [];
  let offset = 0;
  let previous = -1;
  for (const { start_byte: start, end_byte: end, replacement } of edits) {
    if (
      start < offset ||
      start <= previous ||
      end < start ||
      end > bytes.length ||
      [start, end].some((i) => (bytes[i] & 192) === 128 || (bytes[i - 1] === 13 && bytes[i] === 10))
    )
      throw new Error("Invalid edit boundary.");
    result.push(decoder.decode(bytes.slice(offset, start)), replacement);
    offset = end;
    previous = start;
  }
  result.push(decoder.decode(bytes.slice(offset)));
  return result.join("");
}

export function lineChanges(before: string, after: string) {
  const left = displayed(before).split("\n");
  const right = displayed(after).split("\n");
  return Array.from({ length: Math.max(left.length, right.length) }, (_, index) => ({
    line: index + 1,
    before: left[index],
    after: right[index],
  })).filter((item) => item.before !== item.after);
}
