export type Interval = { channel: "audit" | "alert"; start: string; end: string };
export const initial: Interval = { channel: "audit", start: "", end: "" };
// Keep sub-millisecond boundaries when comparing adjacent windows.
export function instant(value: string): bigint | null {
  const parsed = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?(Z|[+-]\d\d:\d\d)$/.exec(value);
  if (!parsed || parsed[3] === "-00:00" || value.startsWith("0000-")) return null;
  const ms = Date.parse(parsed[1] + parsed[3]);
  if (!Number.isFinite(ms) || new Date(parsed[1] + "Z").toISOString().slice(0, 19) !== parsed[1]) return null;
  return BigInt(ms) * BigInt(1000) + BigInt((parsed[2] ?? "").padEnd(6, "0"));
}
export function intervalOK(v: Interval) {
  const left = instant(v.start),
    right = instant(v.end);
  return left !== null && right !== null && right > left && right - left <= BigInt(86400000000);
}
export function epoch(value: string) {
  const us = instant(value);
  if (us === null || us < BigInt(0)) return null;
  return String(us / BigInt(1000000)) + "." + String(us % BigInt(1000000)).padStart(6, "0");
}
export function follows(first: Interval & { source_id: string }, later: Interval & { source_id: string }) {
  const a = instant(first.end),
    b = instant(later.start);
  return first.source_id === later.source_id && first.channel === later.channel && a !== null && b !== null && a <= b;
}
export function eligible(
  preview: {
    available: boolean;
    status: {
      current_session: boolean;
      state: string;
      approval_digest: string | null;
      expires_at: string | null;
      outstanding: boolean;
    };
  },
  now: number,
) {
  const s = preview.status;
  return (
    preview.available &&
    s.current_session &&
    !s.outstanding &&
    s.state === "awaiting_confirmation" &&
    !!s.approval_digest &&
    !!s.expires_at &&
    Date.parse(s.expires_at) > now
  );
}
