import type { StageName } from "./stage";

export type Write = "scan" | "write" | undefined;

export function dismissReview(event: KeyboardEvent) {
  if (event.key !== "Escape" || event.defaultPrevented || event.isComposing) return false;
  if (event.target instanceof Element && event.target.closest('dialog,[role="dialog"]')) return false;
  return !document.querySelector("dialog[open]");
}

// Keep only a destination, never a callback that could repeat a submission.
export function navigation(active: StageName, requested: StageName, write: Write) {
  if (write === "write") return { active };
  if (write === "scan" && requested !== active) return { active, queued: requested };
  return { active: requested };
}

export function matchesScope(
  reply: { case_revision: number; access_revision: string },
  revision: number,
  grant: string,
) {
  return reply.case_revision === revision && reply.access_revision === grant;
}
