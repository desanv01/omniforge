import { z } from "zod";

import { type Artifact, type Client, caseIdentifier, digest, verify } from "@/features/cases/client";

import type { Selection } from "./passages";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
const revision = z.int().positive();
const passage = z.object({
  association_id: caseIdentifier,
  association_revision: revision,
  sha256: hash,
  start_byte: z.int().nonnegative(),
  end_byte: z.int().positive().max(1048576),
  original_name: z.string().min(1),
  passage_sha256: hash,
  text: z.string().min(1).max(4096),
});
const link = z.object({
  schema_version: z.literal(1),
  id: caseIdentifier,
  case_id: caseIdentifier,
  case_revision: revision,
  created_at: z.string().refine((value) => Number.isFinite(Date.parse(value))),
  reason: z.string().min(1).max(1000),
  page: passage,
  member: passage,
});
const page = z.object({
  schema_version: z.literal(1),
  case_revision: revision,
  access_revision: caseIdentifier,
  items: z.array(link).max(32),
});
export type EvidenceLink = z.infer<typeof link>;
export type Preview = { origin: Artifact; raw: string; selection?: Selection };
type Selected = Preview & { selection: Selection };

export function eligible(origin: Artifact, kind: "Page" | "Source") {
  const name = origin.original_name;
  const python =
    /^[A-Za-z0-9_.-][A-Za-z0-9_ .-]*\.py$/i.test(name) && !/^(?:com[1-9]|lpt[1-9]|con|prn|aux|nul) *\./i.test(name);
  return (
    origin.publication_status === "committed" &&
    origin.bytes > 0 &&
    origin.bytes <= 1048576 &&
    (kind === "Page" ? !/[/\\:]/.test(name) && /\.(?:html?|txt)$/i.test(name) : python)
  );
}

function pin({ origin, selection }: Selected) {
  return {
    association_id: origin.id,
    association_revision: origin.revision,
    sha256: origin.sha256,
    start_byte: selection.start_byte,
    end_byte: selection.end_byte,
  };
}

function matches(actual: EvidenceLink["page"], expected: Selected) {
  return (
    actual.association_id === expected.origin.id &&
    actual.association_revision === expected.origin.revision &&
    actual.sha256 === expected.origin.sha256 &&
    actual.start_byte === expected.selection.start_byte &&
    actual.end_byte === expected.selection.end_byte &&
    actual.text === expected.selection.text
  );
}

async function checkPassage(value: EvidenceLink["page"]) {
  const bytes = new TextEncoder().encode(value.text);
  verify(bytes.length <= 4096 && bytes.length === value.end_byte - value.start_byte);
  verify((await digest(bytes.buffer)) === value.passage_sha256);
}

export function links(api: Client, caseId: string, stop: AbortSignal) {
  const transport = api.review(caseId, stop);
  async function check(value: EvidenceLink) {
    verify(value.case_id === caseId && value.page.association_id !== value.member.association_id);
    await Promise.all([checkPassage(value.page), checkPassage(value.member)]);
    return value;
  }
  async function checked(result: z.infer<typeof page>) {
    await Promise.all(result.items.map(check));
    stop.throwIfAborted();
    verify(result.items.every((entry) => entry.case_revision <= result.case_revision));
    return result;
  }
  return {
    async relationships<T>(schema: z.ZodType<T>) {
      const result = await transport.relationships(z.object({ links: page, state: schema }));
      return { ...(await checked(result.links)), state: result.state };
    },
    async list() {
      return checked(await transport.links(page));
    },
    async open(id: string) {
      const value = await transport.open(id, link);
      verify(value.id === id);
      return check(value);
    },
    async save(version: number, accessRevision: string, reason: string, left: Selected, right: Selected) {
      const body = { access_revision: accessRevision, reason, page: pin(left), member: pin(right) };
      return transport.save(body, version, link, async (value) => {
        verify(value.reason === reason && matches(value.page, left) && matches(value.member, right));
        return check(value);
      });
    },
  };
}
