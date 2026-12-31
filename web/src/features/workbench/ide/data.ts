import { z } from "zod";

export const exercise = "Workbench training\nReview ready\n";
export const engine = "OpenVSCode Server 1.105.1";
const image = "gitpod/openvscode-server@sha256:5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e";
const uuid = z.string().uuid();
export const leaseId = z
  .string()
  .regex(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/)
  .pipe(uuid);
const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const selected = z.object({ snapshot_id: uuid, member_id: uuid });
export type Source = z.infer<typeof selected>;
const state = z.object({ generation: z.int().nonnegative() });
const recovery = state
  .extend({
    tasks: z.array(z.unknown()),
    leases: z.array(
      z.strictObject({
        id: leaseId,
        deadline: z.iso.datetime({ offset: true }),
        status: z.enum(["starting", "running", "cleanup_pending"]),
      }),
    ),
  })
  .strict()
  .refine(({ leases }) => new Set(leases.map((row) => row.id)).size === leases.length);

const source = selected
  .extend({
    parent_id: uuid.nullable(),
    base_sha256: hash,
    snapshot_sha256: hash,
    parent_snapshot_sha256: hash,
    version: z.int().positive(),
    path: z.literal("training.txt"),
    line: z.literal(2),
  })
  .strict();

const preview = z.strictObject({
  source,
  engine: z.literal(engine),
  image: z.literal(image),
  workspace_id: uuid,
  owner_id: uuid,
  case_id: uuid,
  text: z.literal(exercise),
  extensions: z.tuple([]),
  seconds: z.literal(900),
  permissions: z.tuple([z.literal("open_training"), z.literal("edit_line_two"), z.literal("preview_copy")]),
  restrictions: z.literal("Offline guest. No terminal, tasks, extensions or debugging. No host files."),
  retention: z.literal("Discard the guest on close. Only a separately approved Review copy persists."),
});

const changes = z.strictObject({
  before: z.literal(exercise),
  after: z
    .string()
    .regex(/^Workbench training\n[A-Za-z0-9][A-Za-z0-9 .,()-]{0,119}\n$/)
    .refine((text) => text !== exercise),
  sha256: hash,
  preview_sha256: hash,
  changed_lines: z.literal(1),
});

const launch = z.strictObject({
  url: z
    .string()
    .regex(/^http:\/\/ide-[a-f0-9]{32}\.localhost:[1-9][0-9]{3,4}\/start$/)
    .refine((value) => {
      try {
        const destination = new URL(value);
        return destination.href === value && Number(destination.port) >= 1024 && Number(destination.port) <= 65535;
      } catch {
        return false;
      }
    }),
  ticket: hash,
});
const response = z.strictObject({
  id: leaseId,
  status: z.enum([
    "planned",
    "starting",
    "running",
    "cleanup_pending",
    "expired",
    "closed",
    "failed",
    "interrupted",
    "published",
  ]),
  preview,
  approval_digest: hash.nullable(),
  expires_at: z.iso.datetime({ offset: true }),
  copy_id: uuid.nullable(),
  changes: changes.nullable(),
  launch: launch.nullable(),
});
export type Lease = Omit<z.infer<typeof response>, "launch">;
export type Action = "preview" | "start" | "status" | "changes" | "publish" | "close" | "reconcile";
export function active(status: Lease["status"]) {
  return status === "running" || status === "starting" || status === "cleanup_pending";
}

export class LeaseChanged extends Error {}

// Only the owner with write access can read recovery. It can identify an
// unsettled lease even when storage blocks state. It cannot prove the member,
// the grant on that lease, or the presence of a guest or unsaved edits.
export async function leaseScope(
  request: (action: string, payload: Record<string, unknown>, write: boolean) => Promise<unknown>,
  id?: string,
) {
  if (!id) return { ...state.parse(await request("state", {}, false)), verify: undefined };
  const summary = recovery.parse(await request("recovery", {}, false));
  const row = summary.leases.find((entry) => entry.id === id);
  return {
    generation: summary.generation,
    verify(lease: Lease, expectedGeneration?: number) {
      if (
        lease.id !== id ||
        (expectedGeneration !== undefined && expectedGeneration !== summary.generation) ||
        active(lease.status) !== !!row ||
        (row && (row.status !== lease.status || Date.parse(row.deadline) !== Date.parse(lease.expires_at)))
      )
        throw new LeaseChanged();
    },
  };
}
export function localOwner() {
  return /^http:\/\/127\.0\.0\.1:[1-9][0-9]{3,4}$/.test(window.location.origin) && Number(window.location.port) >= 1024;
}

async function digest(text: string) {
  const sum = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(sum), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Only the fixed exercise is eligible, including when restoring an opaque lease ID after a tab change.
export async function checked(raw: unknown, action: Action, caseId: string, item: Source, expected?: string) {
  const parsed = response.safeParse(raw);
  if (!parsed.success) throw new Error();
  const { launch, ...lease } = parsed.data;
  const { source } = lease.preview;
  if (
    lease.preview.case_id !== caseId ||
    source.snapshot_id !== item.snapshot_id ||
    source.member_id !== item.member_id ||
    (expected && lease.id !== expected) ||
    (lease.copy_id !== null) !== (lease.status === "published") ||
    (launch && (action !== "start" || lease.status !== "running")) ||
    (lease.approval_digest && lease.status !== "planned") ||
    (lease.changes && (action !== "changes" || lease.status !== "running")) ||
    (action === "preview" && lease.status !== "planned") ||
    source.base_sha256 !== (await digest(exercise)) ||
    (lease.changes && lease.changes.sha256 !== (await digest(lease.changes.after)))
  )
    throw new Error();
  return { lease, launch };
}

// No ticket in React state, DOM attributes, query strings or browser storage.
// The browser constructs the form data synchronously and submits a single field.
export function launchOnce(value: z.infer<typeof launch>) {
  if (!localOwner() || document.hidden || !window.FormDataEvent) throw new Error();
  const form = document.createElement("form");
  form.method = "post";
  form.action = value.url;
  form.target = "_blank";
  form.rel = "noopener";
  form.setAttribute("referrerpolicy", "origin");
  form.enctype = "application/x-www-form-urlencoded";
  form.autocomplete = "off";
  form.hidden = true;
  let submitted = false;
  form.addEventListener(
    "formdata",
    (event) => {
      event.formData.set("ticket", value.ticket);
      submitted = true;
    },
    { once: true },
  );
  document.body.append(form);
  try {
    form.submit();
    if (!submitted) throw new Error();
  } finally {
    form.remove();
  }
}
