import { createHash, randomUUID } from "node:crypto";
import { lstat, readFile, realpath, writeFile } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

import { layout } from "./layout";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const reason = "The two labels deserve review.";
const reviewReason = "Keep attribution unresolved until independent confirmation.";
const packageName = "training-package.json";
const hash = (data: Buffer) => createHash("sha256").update(data).digest("hex");
const recordings = process.env.OF_ISOLATED_EXAMPLE === "yes" ? 2 : 1;

async function checkPassages(page: Page, occurrence: "first" | "second") {
  for (const kind of ["Page", "Source"]) {
    const panel = page.getByRole("region", { name: kind, exact: true });
    const area = panel.getByRole("textbox", { name: kind + " text", exact: true });
    const raw = await area.inputValue();
    const index = occurrence === "first" ? raw.indexOf("Review ready") : raw.lastIndexOf("Review ready");
    const offset = Buffer.byteLength(raw.slice(0, index));
    await expect(area).toHaveJSProperty("selectionStart", index);
    await expect(area).toHaveJSProperty("selectionEnd", index + 12);
    await expect(panel).toContainText(`Selected bytes [${offset}, ${offset + 12})`);
    await expect(panel.getByRole("textbox", { name: "Find in " + kind + " text" })).toHaveValue("");
  }
}

async function keyboardPassages(page: Page) {
  const notice = page.getByText(/Selected the second/);
  await checkPassages(page, "second");
  const pageFind = page.getByRole("textbox", { name: "Find in Page text" });
  await pageFind.fill("Review ready");
  await expect(notice).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Page", exact: true })).not.toContainText("Selected bytes");
  for (const kind of ["Page", "Source"]) {
    const panel = page.getByRole("region", { name: kind, exact: true });
    const area = panel.getByRole("textbox", { name: kind + " text", exact: true });
    const raw = await area.inputValue();
    await expect(area).toHaveJSProperty("readOnly", true);
    await area.click();
    await area.press("Control+Home");
    await area.press("ArrowRight");
    await area.press("Shift+ArrowRight");
    await expect(area).toBeFocused();
    await expect(panel).toContainText("Selected bytes [1, 2)");
    await area.press("Shift+ArrowLeft");
    await area.press("Shift+ArrowLeft");
    await expect(panel).toContainText("Selected bytes [0, 1)");
    await expect(area).toHaveJSProperty("selectionDirection", "backward");
    await area.press("x");
    await expect(area).toHaveValue(raw);
    const find = panel.getByRole("textbox", { name: "Find in " + kind + " text" });
    const next = panel.getByRole("button", { name: "Next match in " + kind + " text" });
    await find.fill("absent passage");
    await expect(next).toBeDisabled();
    await find.fill("Review ready");
    const first = raw.indexOf("Review ready");
    const last = raw.lastIndexOf("Review ready");
    expect(last).toBeGreaterThan(first);
    for (const index of [first, last, first]) {
      await next.press("Enter");
      const offset = Buffer.byteLength(raw.slice(0, index));
      await expect(panel).toContainText(`Selected bytes [${offset}, ${offset + 12})`);
      await expect(area).toHaveJSProperty("selectionStart", index);
      await expect(area).toHaveJSProperty("selectionEnd", index + 12);
    }
  }
  await expect(notice).toHaveCount(0);
  await button(page, "Attach training files").click();
  await expect(notice).toBeVisible();
  await checkPassages(page, "second");
  for (const kind of ["Page", "Source"]) {
    await page.getByRole("textbox", { name: "Find in " + kind + " text" }).fill("Review ready");
    await page.getByRole("button", { name: "Next match in " + kind + " text" }).press("Enter");
    await expect(notice).toHaveCount(0);
  }
  await page.getByRole("tab", { name: "Browser", exact: true }).click();
  await page.getByRole("tab", { name: "Linked evidence", exact: true }).click();
  await checkPassages(page, "first");
  await button(page, "Attach training files").click();
  await expect(notice).toBeVisible();
  await checkPassages(page, "second");
}

async function reports(page: Page) {
  const counts = { recordings, snapshots: 1, scans: 1, decisions: 1, copies: 2, links: 1 };
  const omissions = ["Original bytes", "Names and identifiers", "Owner text", "Private drafts", "Relationships and locations"];
  const summary = { schema_version: 1, revision: 3, counts, omissions };
  const markdown = [
    "# Review summary", "", "Case revision 3 · Report v1", "", "## Saved records", "",
    `- Browser recordings · ${recordings}`, "- Source snapshots · 1", "- Source scans · 1",
    "- Review decisions · 1", "- Saved copies · 2", "- Evidence links · 1",
    "", "## Omitted", "", ...omissions.map(label => "- " + label),
    "", "This redacted report cannot restore a case.", "",
  ].join("\n");
  for (const format of ["Markdown", "JSON"] as const) {
    const json = format === "JSON";
    await page.getByRole("radio", { name: format, exact: true }).check();
    await button(page, "Preview redacted report").click();
    const panel = page.getByRole("region", { name: "Report preview" });
    const expected = json ? JSON.stringify(summary, null, 2) + "\n" : markdown;
    await expect(panel.locator("pre")).toBeVisible();
    expect(await panel.locator("pre").textContent()).toBe(expected);
    await expect(panel).toContainText(hash(Buffer.from(expected)));
    const save = button(page, "Download " + format);
    await expect(save).toBeEnabled();
    const [file] = await Promise.all([
      page.waitForEvent("download"),
      save.press("Enter"),
    ]);
    expect(file.suggestedFilename()).toBe(json ? "review-summary.json" : "review-summary.md");
    // Match the full allowlist, including omissions, to catch any added free text or identifiers.
    expect(await readFile(await file.path(), "utf8")).toBe(expected);
    await expect(panel).toHaveCount(0);
  }
}

function checkPackage(bytes: Buffer, id: string) {
  expect(bytes.length).toBeLessThan(1 << 20);
  const bundle = JSON.parse(bytes.toString("utf8"));
  expect(bundle.format).toBe("omniforge-case-v4");
  expect(bundle.defense.format).toBe("omniforge-case-v3");
  const base = bundle.defense.base.metadata.snapshot;
  expect(base.case.id).toBe(id);
  expect(base.case.title).toMatch(/^Training handbook [a-f0-9-]{36}$/);
  expect(base.origins).toHaveLength(2);
  const start = bytes.indexOf(10) + 1;
  expect(start).toBeGreaterThan(0);
  expect(hash(bytes.subarray(start, start + bundle.header.base_bytes))).toBe(bundle.header.base_sha256);
  expect(hash(bytes.subarray(-bundle.header.review_bytes - 2, -2))).toBe(bundle.header.review_sha256);
  const review = bundle.review;
  expect(review.case_id).toBe(id);
  expect(review.case_revision).toBe(3);
  expect(review.links).toHaveLength(1);
  expect(review.links[0]).toMatchObject({ reason, page: { start_byte: 48 }, member: { start_byte: 85 } });
  const kinds = review.records.map((row: { kind: string }) => row.kind);
  expect(kinds.sort()).toEqual([
    ...Array(recordings).fill("browser"), "snapshot", "scan", "decision", "copy", "copy",
    "asset", "anchor", "selection", "declaration",
  ].sort());
  expect(review.records.find((row: { kind: string }) => row.kind === "decision").data.reason).toBe(reviewReason);
  expect(review.records.find((row: { kind: string }) => row.kind === "declaration").data.request.reason)
    .toBe("Attribution remains unresolved.");
  expect(review.activity.length).toBeGreaterThan(0);
  for (const row of review.activity) expect(["committed", "declined", "canceled", "failed", "interrupted"]).toContain(row.status);
  return bundle.header.review_sha256;
}

async function recovery(page: Page, root: string, reopen?: string) {
  const id = new URL(page.url()).searchParams.get("id");
  if (!id || (reopen && id !== reopen)) throw new Error("Unexpected training case");
  const [response] = await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname.endsWith("/recovery-review")),
    button(page, "Preview recovery package").click(),
  ]);
  expect(response.status()).toBe(200);
  const checked = await response.json();
  expect(checked).toMatchObject({
    case_id: id, revision: 3, format: "omniforge-case-v4", associations: 2, artifacts: 2,
    review_links: 1, review_entries: recordings + 9, excluded_drafts: 0, confirmation: expect.stringMatching(/^[a-f0-9]{64}$/),
  });
  const panel = page.getByRole("region", { name: "Recovery package contents" });
  await expect(panel).toContainText("Package v4");
  await expect(panel).toContainText(checked.sha256);
  await expect(panel).toContainText(checked.review_sha256);
  await expect(panel).toContainText("Private drafts excluded · 0");
  const accept = panel.getByRole("checkbox", { name: "I will keep this unencrypted package private" });
  const save = button(page, "Download recovery package");
  await expect(accept).not.toBeChecked();
  await expect(save).toBeDisabled();
  if (reopen) {
    await button(page, "Clear preview").click();
    await expect(panel).toHaveCount(0);
    return;
  }
  await accept.check();
  await expect(save).toBeEnabled();
  const [download, result] = await Promise.all([
    page.waitForEvent("download"),
    page.waitForResponse(r => new URL(r.url()).pathname.endsWith("/recovery-package")),
    save.press("Enter"),
  ]);
  expect(result.status()).toBe(200);
  expect(checked.confirmation).not.toBe(checked.sha256);
  expect(result.request().headers()["x-omniforge-package-sha256"]).toBe(checked.confirmation);
  expect(download.suggestedFilename()).toBe("omniforge-recovery-v4.json");
  const bytes = await readFile(await download.path());
  expect(bytes.length).toBe(checked.package_bytes);
  expect(hash(bytes)).toBe(checked.sha256);
  expect(checkPackage(bytes, id)).toBe(checked.review_sha256);
  await writeFile(join(root, packageName), bytes, { flag: "wx", mode: 0o600 });
}

async function restore(page: Page, path: string, digest: string, id: string) {
  if (!isAbsolute(path) || path.startsWith("\\\\") || basename(path) !== packageName ||
      !/^[a-f0-9]{64}$/i.test(digest) || relative(resolve(path), await realpath(path)) !== "")
    throw new Error("Expected the pinned local training package");
  const info = await lstat(path);
  if (!info.isFile() || info.size <= 0 || info.size >= (1 << 20)) throw new Error("Invalid training file");
  const buffer = await readFile(path);
  expect(hash(buffer)).toBe(digest.toLowerCase());
  const reviewHash = checkPackage(buffer, id);
  await expect(page.getByRole("heading", { name: "No cases in this workspace" })).toBeVisible();
  await button(page, "Restore package").click();
  // Feed the already verified bytes, never a second read from a mutable path.
  await page.locator("#case-package").setInputFiles({ name: packageName, mimeType: "application/json", buffer });
  await button(page, "Preview package").click();
  const panel = page.getByRole("region", { name: "Package review" });
  await expect(panel).toContainText("Review recovery · v4");
  await expect(panel).toContainText(digest.toLowerCase());
  await expect(panel).toContainText(reviewHash);
  await expect(panel).toContainText(id);
  const save = button(page, "Restore case");
  await expect(save).toBeDisabled();
  await page.getByRole("checkbox", { name: /^I reviewed this unencrypted file/ }).check();
  await expect(save).toBeEnabled();
  await save.press("Enter");
  await page.waitForURL(url => url.pathname.startsWith("/cases") && url.searchParams.get("id") === id);
  await expect(button(page, "Detection")).toBeVisible();
}

test("linked passages survive a lost list response and a cold restart", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP4_DIR;
  const password = process.env.OF_GROUP4_PASSWORD;
  const reopen = process.env.OF_GROUP4_REOPEN;
  const restorePath = process.env.OF_GROUP4_RESTORE_PATH;
  const restoreHash = process.env.OF_GROUP4_RESTORE_SHA256;
  const measure = !!reopen && process.env.OF_LAYOUT === "yes";
  if (measure) test.setTimeout(500_000);
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !isAbsolute(root) || root.startsWith("\\\\") || resolve(root) === dirname(resolve(root)) ||
      !(await lstat(root)).isDirectory() || relative(resolve(root), await realpath(root)) !== "")
    throw new Error("Disposable fixture required");
  if ((restorePath || restoreHash) && !(restorePath && restoreHash && reopen)) throw new Error("Incomplete restore fixture");
  const external = new Set<string>();
  const errors: string[] = [];
  page.on("pageerror", e => errors.push(e.name));
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      external.add(url.protocol);
      return route.abort();
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode.integrated).toBe(true);
  expect(mode.defense).toBe(true);
  expect(mode.review).toBe(true);
  await page.goto("/login/");
  if (!mode.initialized) {
    await page.waitForURL(/\/setup\/?$/);
    await page.locator("#setup-code").fill((await readFile(join(root, "setup-code.txt"), "utf8")).trim());
    await page.locator("#password").fill(password);
    await page.locator("#confirm").fill(password);
  } else {
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
  }
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  if (reopen) {
    if (!/^[a-f0-9-]{36}$/.test(reopen)) throw new Error("Fixture id required");
    if (restorePath && restoreHash) await test.step("restore the pinned training case into an empty profile", () =>
      restore(page, restorePath, restoreHash, reopen));
    await page.goto("/cases/?source=core&id=" + reopen);
  } else {
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Training handbook " + randomUUID());
    await button(page, "Create case").click();
  }
  await expect(button(page, "Detection")).toBeVisible();
  await button(page, "Review").click();
  if (!reopen) {
    await button(page, "Attach training files").click();
    await expect(page.getByText(/Selected the second/)).toBeVisible();
    await test.step("navigate immutable passages and restore both second matches", () => keyboardPassages(page));
    await page.getByRole("textbox", { name: "Reason for linking" }).fill(reason);
    let failed = false;
    await page.route("**/review/links", async route => {
      if (!failed && route.request().method() === "GET") {
        failed = true;
        await route.abort();
      } else await route.fallback();
    });
    const [receipt] = await Promise.all([
      page.waitForResponse(r => r.request().method() === "POST" && r.url().endsWith("/review/links")),
      button(page, "Save link").click(),
    ]);
    expect(receipt.status()).toBe(201);
    expect(receipt.request().postDataJSON()).toMatchObject({
      page: { start_byte: 48, end_byte: 60 },
      member: { start_byte: 85, end_byte: 97 },
    });
    const entry = await receipt.json();
    expect(entry.page.start_byte).toBe(48);
    expect(entry.member.start_byte).toBe(85);
    await expect.poll(() => failed).toBe(true);
    await expect(page.getByRole("alert").filter({ hasText: "Link saved." })).toContainText("Retry only reloads the list.");
    await button(page, "Retry").click();
    await expect(button(page, "Save link")).toBeDisabled();
  }
  await expect(button(page, "Open link")).toHaveCount(1);
  await button(page, "Open link").press("Enter");
  const detail = page.getByRole("region", { name: "Linked evidence", exact: true });
  await expect(detail.getByRole("heading", {name: "Verified passages"})).toBeVisible();
  await expect(detail).toContainText(reason);
  await expect(detail.locator("blockquote")).toHaveText(["Review ready", "Review ready"]);
  await expect(detail).toContainText("bytes [48, 60)");
  await expect(detail).toContainText("bytes [85, 97)");
  await page.keyboard.press("Escape");
  await expect(button(page, "Open link")).toBeFocused();
  const tab = (name: string) => page.getByRole("tab", { name, exact: true });
  await tab("Browser").click();
  if (!reopen) {
    await button(page, "Load training HAR").click();
    await page.getByRole("checkbox", { name: "Retain response bodies" }).check();
    await button(page, "Preview import").click();
    const traffic = page.getByRole("region", { name: "Ordered exchanges" });
    await traffic.locator("summary").filter({ hasText: "#2" }).press("Enter");
    const retained = traffic.getByRole("textbox", { name: "Retained response text" });
    await expect(retained).toHaveJSProperty("readOnly", true);
    await retained.press("Control+Home");
    await retained.press("Shift+ArrowRight");
    await expect(traffic).toContainText("Decoded response bytes [0, 1)");
    await button(page, "Decline").click();
    await expect(page.getByText("No active recordings in this case.")).toBeVisible();
    await button(page, "Load training HAR").click();
    await button(page, "Preview import").click();
    await button(page, "Admit recording").click();
    const download = page.waitForEvent("download");
    await button(page, "Download redacted HAR").click();
    const har = JSON.parse(await readFile(await (await download).path(), "utf8"));
    expect(har.log.entries.map((entry: any) => entry.response.status)).toEqual([302, 200]);
    for (const entry of har.log.entries) expect(entry.response.content.text).toBeUndefined();
    await button(page, "Back to recordings").click();
    if (process.env.OF_ISOLATED_EXAMPLE === "yes") {
      await button(page, "Preview example").click();
      await button(page, "Approve once").click();
      await expect(page.getByText(/Cleanup confirmed/)).toBeVisible({ timeout: 25000 });
      await button(page, "Back to recordings").click();
      await button(page, "Preview example").click();
      await button(page, "Approve once").click();
      await button(page, "Cancel observation").click();
      await expect(button(page, "Cancel observation")).toHaveCount(0, {timeout: 20000});
      await tab("Activity").click();
      await expect(page.getByText(/observe · canceled/).first()).toBeVisible();
      await tab("Browser").click();
    }
  }
  await expect(button(page, "Open recording")).toHaveCount(recordings);
  await tab("Source").click();
  if (!reopen) {
    await page.getByRole("checkbox", {name: /handbook.py/}).check();
    await page.getByLabel("Repository label").fill("Handbook");
    await button(page, "Preview snapshot").click();
    await button(page, "Commit snapshot").click();
  }
  await button(page, "Open member").click();
  await page.getByLabel("Exact text").fill("Review ready");
  await page.getByLabel("Occurrence").fill("2");
  await button(page, "Find passage").click();
  await expect(page.getByText(/Line 4 · bytes \[85, 97\)/)).toBeVisible();
  await button(page, "Back to members").click();
  if (!reopen) {
    await button(page, "Scan Python").click();
    await expect(page.getByText(/1 observations/).first()).toBeVisible();
  }
  await tab("Source findings").click();
  await button(page, "Open finding").click();
  if (!reopen) {
    await page.getByLabel("Review status").selectOption("unresolved");
    await page.getByLabel("Review reason").fill(reviewReason);
    await button(page, "Save review").click();
  }
  await expect(page.getByText(reviewReason, {exact:false}).first()).toBeVisible();
  await tab("Source").click();
  await button(page, "Open member").click();
  if (!reopen) {
    await button(page, "Prepare copy").click();
    const editor = page.getByLabel("Edited source");
    await editor.fill((await editor.inputValue()).replace("import *", "import sqrt"));
    await page.getByLabel("Change reason").fill("Name the dependency.");
    await button(page, "Save draft").click();
    await button(page, "Resume draft").click();
    await expect(editor).toHaveValue(/from math import sqrt/);
    await button(page, "Preview copy").click();
    await button(page, "Publish copy").click();
    await expect(button(page, "Open revision 1")).toBeVisible();
    await button(page, "Prepare copy").click();
    await page.getByLabel("Change reason").fill("Return the training copy to its original wording.");
    await button(page, "Preview rollback").click();
    await button(page, "Confirm rollback").click();
  }
  await expect(button(page, "Open revision 2")).toBeVisible();
  await expect(button(page, "Open revision 1")).toBeVisible();
  await tab("Relationships").click();
  if (!reopen) {
    await page.getByLabel("Asset label").fill("Handbook");
    await page.getByLabel("Asset reason").fill("Record a supplied training document.");
    await button(page, "Add asset").click();
    await button(page, "Pin evidence").click();
    await expect(page.getByRole("form", {name: "New selection"}).getByRole("checkbox")).toHaveCount(2);
    await page.getByLabel("Selection label").fill("Training evidence");
    await button(page, "Select visible items").click();
    await button(page, "Save selection").click();
    await page.getByRole("checkbox", {name: /^Use citation /}).first().check();
    await page.getByLabel("Relationship reason").fill("Attribution remains unresolved.");
    await button(page, "Save relationship").click();
  }
  await button(page, "Show relationships").click();
  await button(page, "Inspect relationship").first().press("Enter");
  await expect(page.getByText("Attribution remains unresolved.", {exact:false}).first()).toBeVisible();
  await button(page, "Back to relationships").click();
  await button(page, "Diagram").click();
  await expect(button(page, "Diagram")).toHaveAttribute("aria-pressed", "true");
  if (measure) await test.step("measure all Review tabs and warm opens", () => layout(page));
  await tab("Review report and package").click();
  await test.step("download and verify redacted Markdown and JSON", () => reports(page));
  await test.step("check private recovery and explicit consent", () => recovery(page, root, reopen));
  expect(errors).toEqual([]);
  expect(external.size).toBe(0);
});
