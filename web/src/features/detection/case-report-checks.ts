import { z } from "zod";

const limit = 1 << 20;
const hash = z.string().regex(/^[a-f0-9]{64}$/);
const format = z.enum(["markdown", "json"]);

export const reportResponse = z.strictObject({
  format,
  sha256: hash,
  content: z.string().min(1).max(limit),
  include_owner_text: z.boolean(),
  case_revision: z.int().positive(),
});

export type Report = Readonly<z.infer<typeof reportResponse>>;
export type Request = Readonly<{
  format: Report["format"];
  include_owner_text: boolean;
  expected_case_revision: number;
}>;

function scoped(content: string, id: string, request: Request) {
  const revision = request.expected_case_revision;
  const sensitivity = request.include_owner_text ? "private_owner_text" : "redacted";
  if (request.format === "markdown") {
    return content.startsWith(
      "# Case defense review\n\n    Case " +
        id +
        " revision " +
        revision +
        "\n    Sensitivity " +
        sensitivity.replaceAll("_", " ") +
        "\n    Report SHA-256 ",
    );
  }
  try {
    const data = JSON.parse(content);
    return (
      data?.schema === "omniforge.defense-case-report.v1" &&
      data.case_id === id &&
      data.case_revision === revision &&
      data.sensitivity === sensitivity &&
      data.attestation === "owner_records_only" &&
      hash.safeParse(data.report_sha256).success
    );
  } catch {
    return false;
  }
}

// Check the bytes that will actually be downloaded. The report's internal
// fingerprint refers to a different, format-independent JSON document.
export async function verifyReport(
  id: string,
  request: Request,
  response: Report,
  digest: (bytes: ArrayBuffer) => Promise<string>,
): Promise<Report | undefined> {
  const report = Object.freeze({ ...response });
  if (
    report.format !== request.format ||
    report.case_revision !== request.expected_case_revision ||
    report.include_owner_text !== request.include_owner_text
  )
    return;
  const bytes = new TextEncoder().encode(report.content);
  if (
    bytes.length > limit ||
    new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes) !== report.content ||
    !scoped(report.content, id, request) ||
    (await digest(bytes.buffer)) !== report.sha256
  )
    return;
  return report;
}

export function filename(report: Report) {
  const sensitivity = report.include_owner_text ? "private" : "redacted";
  const extension = report.format === "markdown" ? "md" : "json";
  return `case-review-${sensitivity}-${report.sha256.slice(0, 12)}.${extension}`;
}
