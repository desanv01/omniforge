import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const reason = "The two labels deserve review.";

test("linked passages survive a lost list response and a cold restart", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP4_DIR!;
  const password = process.env.OF_GROUP4_PASSWORD;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes") throw new Error("Disposable fixture required");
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
  const reopen = process.env.OF_GROUP4_REOPEN;
  if (reopen) {
    if (!/^[a-f0-9-]{36}$/.test(reopen)) throw new Error("Fixture id required");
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
    await button(page, "Preview import").click();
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
  await expect(button(page, "Open recording")).toHaveCount(process.env.OF_ISOLATED_EXAMPLE === "yes" ? 2 : 1);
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
  await tab("Findings").click();
  await button(page, "Open finding").click();
  const reviewReason = "Keep attribution unresolved until independent confirmation.";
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
  expect(errors).toEqual([]);
  expect(external.size).toBe(0);
});
