import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const query = "Review ready";
const text = "Review ready\r\nCafé · 東京 → handoff\r\nReview ready\r\n";
const start = Buffer.byteLength(text.slice(0, text.lastIndexOf(query)));
const range = "Bytes [" + start + ", " + (start + Buffer.byteLength(query)) + ")";
const original = { name: "field-notes.txt", mimeType: "text/plain", buffer: Buffer.from(text) };
const note = "This second occurrence follows the handoff.";
const correction = "The second occurrence follows the synthetic handoff.";
const uuid = /[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/;

test("case research verifies duplicate origins and retires corrected notes", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP5_DIR;
  const password = process.env.OF_GROUP5_PASSWORD;
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !isAbsolute(root) || root.startsWith("\\\\") || resolve(root) === dirname(resolve(root)) ||
      !(await lstat(root)).isDirectory() || relative(resolve(root), await realpath(root)) !== "")
    throw new Error("Use a disposable Workbench fixture.");
  let errors = 0;
  page.on("pageerror", () => errors++);
  let drop = true;
  let lost = 0;
  let committedId = "";
  const noteKeys: string[] = [];
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      errors++;
      return route.abort();
    }
    if (url.pathname.endsWith("/workbench/work") && route.request().postDataJSON().action === "research_note") {
      // The synthetic 422 handler intercepts the first attempt before this route.
      noteKeys.push(route.request().headers()["idempotency-key"]);
      if (!drop) return route.continue();
      drop = false;
      const response = await route.fetch({ maxRedirects: 0 });
      if (response.ok()) {
        committedId = (await response.json()).result.id;
        lost++;
      }
      await response.dispose();
      return route.abort("failed");
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode).toMatchObject({ integrated: true, workbench: true });
  await page.goto("/login/");
  if (!mode.initialized) {
    await page.waitForURL(/\/setup\/?$/);
    const setup = join(root, "setup-code.txt");
    if (!(await lstat(setup)).isFile()) throw new Error("Disposable setup code required.");
    await page.locator("#setup-code").fill((await readFile(setup, "utf8")).trim());
    await page.locator("#password").fill(password);
    await page.locator("#confirm").fill(password);
  } else {
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
  }
  await page.locator('form button[type="submit"]').click();
  await page.getByRole("link", { name: "Open Cases" }).click();
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Research training " + randomUUID());
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles([original, original]);
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Committed 2 origins.")).toBeVisible();
  await button(page, "Research").press("Enter");
  const panel = page.getByRole("region", { name: "Case research" });
  const labels = panel.locator('label[for^="research-origin-"]');
  await expect(labels).toHaveCount(2);
  const ids = (await labels.allTextContents()).map(label => label.match(uuid)?.[0] ?? "").sort();
  expect(ids[0]).toMatch(uuid);
  expect(ids[1]).toMatch(uuid);
  expect(ids[0]).not.toBe(ids[1]);
  async function select() {
    for (const id of ids) await page.locator("#research-origin-" + id).check();
  }
  async function find(mode: string, value: string) {
    await panel.getByRole("radio", { name: mode, exact: true }).check();
    await panel.getByLabel("Research query").fill(value);
    await button(page, "Search documents").press("Enter");
  }
  const result = panel.getByRole("region", { name: "Research results" });
  const passage = panel.getByRole("region", { name: "Verified research passage" });
  const editor = passage.getByRole("textbox", { name: "Research note", exact: true });
  const verify = async () => {
    await expect(passage).toContainText(ids[1]);
    await expect(passage).toContainText(range);
    await expect(passage.locator("blockquote")).toHaveText(query);
  };
  await select();
  await find("Full text", query);
  await expect(result).toContainText("Using a fresh lookup");
  await expect(result).toContainText("Exact text · 4 results");
  await button(page, "Build index").click();
  await expect(panel.getByText(/Index verified/)).toBeVisible();
  await find("Full text", query);
  await expect(result).toContainText("Full text · 2 results");
  await find("Exact ID", ids[1]);
  await expect(result).toContainText(ids[1]);
  await expect(result).not.toContainText(ids[0]);
  await expect(result.getByRole("button", { name: /^Verify result/ })).toHaveCount(0);
  await find("Exact text", query);
  await expect(result.getByRole("table")).toBeVisible();
  await page.setViewportSize({ width: 320, height: 850 });
  await expect.poll(() => panel.evaluate(el => el.scrollWidth <= el.clientWidth + 1 &&
    el.getBoundingClientRect().right <= innerWidth + 1)).toBe(true);
  await button(page, "Origin map").press("Enter");
  await expect(result.getByRole("list", { name: "Origins and matching passages" })).toBeVisible();
  await button(page, "Verify result 4").press("Enter");
  await verify();
  await editor.fill(note);
  let reject!: () => void;
  const delayed = new Promise<void>(resolve => { reject = resolve; });
  await page.route("**/workbench/work", async route => {
    expect(route.request().postDataJSON().action).toBe("research_note");
    await delayed;
    return route.fulfill({status: 422, json: {code: "rejected"}});
  }, { times: 1 });
  const sent = page.waitForRequest(request => request.url().endsWith("/workbench/work") &&
    request.postDataJSON().action === "research_note");
  const rejected = page.waitForResponse(response => response.url().endsWith("/workbench/work") && response.status() === 422);
  await button(page, "Save research note").press("Enter");
  await sent;
  await expect(page.getByRole("timer").filter({ hasText: /[1-9]\d* s elapsed/ })).toBeInViewport();
  await expect(page.getByText(/Save or cancel the current edit/)).toHaveCount(0);
  // Headless tabs do not reliably background each other. Force the same
  // visibility signal while the response is held, then restore the browser property.
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { value: true, configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  reject();
  await rejected;
  await expect(page.locator("#research-new")).toHaveCount(1);
  await expect(page.locator("#research-new")).toBeHidden();
  const rechecked = page.waitForResponse(response => response.url().endsWith("/workbench/work") &&
    response.request().postDataJSON().action === "state" && response.ok());
  await page.evaluate(() => {
    Reflect.deleteProperty(document, "hidden");
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await rechecked;
  await expect(panel.getByRole("alert")).toContainText("The selection or request was refused.");
  await expect(editor).toBeEnabled();
  await expect(editor).toHaveValue(note);
  await button(page, "Save research note").press("Enter");
  await expect(panel.getByText(/Research interrupted/)).toBeInViewport();
  await expect(button(page, "Refresh research")).toBeInViewport();
  await expect(editor).toHaveValue(note);
  await expect(button(page, "Save research note")).toBeDisabled();
  expect(lost).toBe(1);
  expect(committedId).toMatch(uuid);
  expect(noteKeys).toHaveLength(1);
  expect(noteKeys[0]).toMatch(uuid);
  // Refresh now resolves this exact operation. Opening a fresh editor and
  // submitting identical text afterward would intentionally create a new note.
  const lookup = page.waitForResponse(response => response.url().endsWith("/workbench/work") &&
    response.request().postDataJSON().action === "research_receipt");
  await button(page, "Refresh research").click();
  const receipt = await lookup;
  expect(receipt.ok()).toBe(true);
  expect(receipt.request().headers()["idempotency-key"]).toBe(noteKeys[0]);
  const proof = (await receipt.json()).result;
  expect(proof.saved_id).toBe(committedId);
  expect(proof.records.filter((row: { kind: string }) => row.kind === "research_note")).toEqual([
    expect.objectContaining({
      id: committedId,
      data: expect.objectContaining({
        association_id: ids[1], start_byte: start, end_byte: start + Buffer.byteLength(query), text: note,
      }),
    }),
  ]);
  await expect(panel.getByText("Research note saved.")).toBeVisible();
  await button(page, "Correct").click();
  await expect(panel.getByLabel("Corrected note")).toBeVisible();
  await expect(panel.getByText("Research note saved.", { exact: true })).toHaveCount(0);
  await panel.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(passage).toHaveCount(0);
  await expect(panel.getByRole("article").filter({ hasText: note })).toHaveCount(1);
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.reload();
  await expect(panel.getByText(note, { exact: true })).toBeVisible();
  await expect(panel.getByRole("article")).toHaveCount(1);
  expect(noteKeys).toHaveLength(1);
  await button(page, "Reopen original").press("Enter");
  await verify();
  await button(page, "Close passage").press("Enter");
  await expect(button(page, "Reopen original")).toBeFocused();
  await button(page, "Correct").click();
  await panel.getByLabel("Corrected note").fill(correction);
  await button(page, "Save correction").click();
  await expect(panel.getByText(correction, { exact: true })).toBeVisible();
  await panel.getByText("Provenance and corrections · 1").press("Enter");
  await expect(panel.getByText(note, { exact: true })).toBeVisible();
  await button(page, "Delete note").click();
  await panel.getByLabel("Reason", { exact: true }).fill("Retire the duplicate assessment.");
  await button(page, "Confirm deletion").click();
  await expect(panel.getByText("Note deleted from active research.")).toBeVisible();
  await page.reload();
  await expect(labels).toHaveCount(2);
  await expect(panel.getByText(correction, { exact: true })).toHaveCount(0);
  await expect(panel.getByText(note, { exact: true })).toHaveCount(0);
  await select();
  await find("Exact text", query);
  await button(page, "Verify result 4").click();
  await editor.fill(note);
  await button(page, "Save research note").click();
  await button(page, "Expire now").click();
  expect(noteKeys).toHaveLength(2);
  expect(noteKeys[1]).toMatch(uuid);
  expect(noteKeys[1]).not.toBe(noteKeys[0]);
  await panel.getByLabel("Reason", { exact: true }).fill("Close the demonstration.");
  await button(page, "Confirm expiry").click();
  await expect(panel.getByText("Note expired.")).toBeVisible();
  const drafts = ["First independent passage", "Second independent passage"];
  for (const [index, draft] of drafts.entries()) {
    await select();
    await find("Exact text", query);
    await button(page, "Verify result " + (index + 1)).click();
    await editor.fill(draft);
    await expect(button(page, "Refresh research")).toBeDisabled();
    await button(page, "Save research note").click();
    await expect(panel.getByRole("article").filter({ hasText: draft })).toBeVisible();
    await expect(passage).toHaveCount(0);
  }
  await select();
  await find("Exact text", query);
  await expect(result).toContainText("Exact text · 4 results");
  const first = panel.getByRole("article").filter({ hasText: drafts[0] });
  const second = panel.getByRole("article").filter({ hasText: drafts[1] });
  await first.getByRole("button", { name: "Correct" }).click();
  await first.getByLabel("Corrected note").fill("Still editing");
  await expect(second.getByRole("button", { name: "Correct" })).toBeDisabled();
  await expect(second.getByRole("button", { name: "Expire now" })).toBeDisabled();
  await expect(second.getByRole("button", { name: "Delete note" })).toBeDisabled();
  await expect(button(page, "Refresh research")).toBeDisabled();
  await expect(button(page, "Verify result 1")).toBeDisabled();
  await expect(first.getByLabel("Corrected note")).toHaveValue("Still editing");
  await button(page, "Cancel").click();
  await second.getByRole("button", { name: "Correct" }).click();
  await second.getByLabel("Corrected note").fill("Private unsaved edit");
  const checked = page.waitForResponse(response => response.url().endsWith("/workbench/work") &&
    response.request().postDataJSON().action === "state" && response.ok());
  await page.evaluate(() => { window.dispatchEvent(new Event("focus")); });
  await checked;
  await expect(second.getByLabel("Corrected note")).toBeVisible();
  await expect(second.getByLabel("Corrected note")).toHaveValue("Private unsaved edit");
  await page.route("**/workbench/work", route => route.fulfill({ status: 403, json: { code: "denied" } }), { times: 1 });
  await page.evaluate(() => { window.dispatchEvent(new Event("focus")); });
  await expect(panel.getByText(/Research cleared/)).toBeVisible();
  await expect(result).toHaveCount(0);
  await expect(labels).toHaveCount(0);
  await button(page, "Refresh research").click();
  await expect(labels).toHaveCount(2);
  await expect(panel.getByLabel("Corrected note")).toHaveCount(0);
  await expect(second).toBeVisible();
  await expect(panel.getByText(note, { exact: true })).toHaveCount(0);
  expect(errors).toBe(0);
});
