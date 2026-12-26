import { z } from "zod";

const count = z.int().nonnegative();
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const labels = {
  recordings: "Browser recordings",
  snapshots: "Source snapshots",
  scans: "Source scans",
  decisions: "Review decisions",
  copies: "Saved copies",
  links: "Evidence links",
} as const;

// No server-provided labels, free text or arbitrary property names enter either export.
export const report = z.strictObject({
  schema_version: z.literal(1),
  revision: z.int().positive(),
  counts: z.strictObject({
    recordings: count,
    snapshots: count,
    scans: count,
    decisions: count,
    copies: count,
    links: count,
  }),
  omissions: z.tuple([
    z.literal("Original bytes"),
    z.literal("Names and identifiers"),
    z.literal("Owner text"),
    z.literal("Private drafts"),
    z.literal("Relationships and locations"),
  ]),
});

export type Format = "markdown" | "json";

export function renderReport(value: unknown, format: Format) {
  const summary = report.parse(value);
  if (format === "json") return `${JSON.stringify(summary, null, 2)}\n`;
  const counts = Object.entries(summary.counts).map(
    ([key, amount]) => `- ${labels[key as keyof typeof labels]} · ${amount}`,
  );
  return [
    "# Review summary",
    "",
    `Case revision ${summary.revision} · Report v1`,
    "",
    "## Saved records",
    "",
    ...counts,
    "",
    "## Omitted",
    "",
    ...summary.omissions.map((label) => `- ${label}`),
    "",
    "This redacted report cannot restore a case.",
    "",
  ].join("\n");
}

export async function prepareReport(value: unknown, format: Format, digest: (bytes: ArrayBuffer) => Promise<string>) {
  const content = renderReport(value, format);
  const bytes = new TextEncoder().encode(content);
  const sha256 = hash.parse(await digest(bytes.buffer));
  const json = format === "json";
  return Object.freeze({
    format,
    content,
    bytes: bytes.byteLength,
    sha256,
    filename: json ? "review-summary.json" : "review-summary.md",
    mime: json ? "application/json" : "text/markdown",
  });
}
export type ReportFile = Awaited<ReturnType<typeof prepareReport>>;

// Cases validates the shared package contract. Review requires every v4 field
// even when all counts are zero. Legacy packages remain import-only here.
const sharedDetails = z
  .object({
    case_id: z.string().min(1),
    title: z.string(),
    revision: z.int().positive(),
    artifacts: count.max(64),
    associations: count.max(128),
    notes: count.max(128),
    total_bytes: count.max(64 << 20),
    defense_entries: count.max(512),
    defense_operations: count.max(4096),
    defense_exposures: count.max(128),
    contains_investigation_history: z.boolean(),
    package_bytes: z
      .int()
      .positive()
      .max(128 << 20),
    base_bytes: z
      .int()
      .positive()
      .max(96 << 20),
    appendix_bytes: z
      .int()
      .positive()
      .max(24 << 20),
    review_entries: count.max(480),
    review_links: count.max(32),
    review_activity: count.max(1502),
    excluded_drafts: count.max(480),
    review_bytes: z
      .int()
      .positive()
      .max(16 << 20),
    review_sha256: hash,
    appendix_sha256: hash,
    sha256: hash,
    confirmation: hash,
  })
  .refine(
    (p) =>
      p.review_entries + p.excluded_drafts <= 480 &&
      p.artifacts <= p.associations &&
      p.total_bytes <= p.base_bytes &&
      p.revision === p.associations + p.notes + 1 &&
      p.base_bytes + p.appendix_bytes + p.review_bytes < p.package_bytes,
  );

export const recoveryDetails = sharedDetails.safeExtend({ format: z.literal("omniforge-case-v4") });
export const workbenchDetails = sharedDetails
  .safeExtend({
    format: z.literal("omniforge-case-v5"),
    workbench_entries: count,
    workbench_generation: count,
    workbench_bytes: z
      .int()
      .positive()
      .max(8 << 20),
    workbench_sha256: hash,
    workbench_excluded_drafts: count,
  })
  .refine(
    (p) =>
      p.workbench_entries === p.workbench_generation &&
      p.workbench_entries < p.workbench_bytes &&
      p.base_bytes + p.appendix_bytes + p.review_bytes + p.workbench_bytes < p.package_bytes,
  );

export type Details = z.infer<typeof recoveryDetails> | z.infer<typeof workbenchDetails>;

export function matchesCase(p: Details, item: { id: string; title: string; revision: number }) {
  return p.case_id === item.id && p.title === item.title && p.revision === item.revision;
}
