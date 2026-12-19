import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const phrase = "checkpoint reached";
const log = "09:14 " + phrase + "\r\n09:15 café · 東京 → retry\r\n09:16 " + phrase + "\r\n";
const start = Buffer.byteLength(log.slice(0, log.lastIndexOf(phrase)));
const interval = "[" + start + ", " + (start + Buffer.byteLength(phrase)) + ")";
const question = "Did the retry succeed?";
const summary = "The retry is recorded, but success is unproven.";
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

test("disclosure, exact second occurrence, saved review and independent role approvals", async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP2_PASSWORD;
  if (!password) throw new Error("A disposable fixture password is required.");
  const approvals: string[] = [];
  let fixture = false;
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== baseURL) return route.abort();
    if (url.pathname === "/api/v1/ai/status") {
      const response = await route.fetch({ maxRedirects: 0 });
      fixture = response.ok() && (await response.json()).transport === "fixture";
      return route.fulfill({ response });
    }
    if (url.pathname.endsWith("/approve")) {
      if (!fixture || !/^\/api\/v1\/ai\/previews\/[0-9a-f-]+\/approve$/.test(url.pathname)) return route.abort();
      approvals.push(request.headers()["idempotency-key"]);
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode.integrated).toBe(true);
  await page.goto("/login/");
  if (!mode.initialized) {
    await page.waitForURL(/\/setup\/?$/);
    await page
      .locator("#setup-code")
      .fill((await readFile(join(process.env.OF_GROUP2_DIR!, "setup-code.txt"), "utf8")).trim());
    await page.locator("#password").fill(password);
    await page.locator("#confirm").fill(password);
  } else {
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
  }
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Checkpoint review " + randomUUID());
  await button(page, "Create case").click();
  await page
    .locator("#evidence-files")
    .setInputFiles({ name: "review.txt", mimeType: "text/plain", buffer: Buffer.from(log) });
  await button(page, "Upload evidence").click();
  await page.getByRole("searchbox", { name: "Literal search" }).fill(phrase);
  await button(page, "Search").click();
  await page.getByRole("button", { name: /Open match 2/ }).click();
  await button(page, "Investigate this passage").click();
  await expect(page.getByText("Offline test fixture", { exact: true })).toBeVisible();
  expect(fixture).toBe(true);
  await page.getByText("Saved selections", { exact: true }).click();
  await expect(page.getByText("No saved selections yet.", { exact: true })).toBeVisible();
  await page.getByRole("textbox", { name: "Selection name" }).fill("Second occurrence");
  await button(page, "Save selection").click();
  await expect(button(page, "Load selection")).toBeEnabled();
  const removePassage = page.getByRole("button", { name: /^Remove passage / });
  await removePassage.click();
  await expect(removePassage).toHaveCount(0);
  await button(page, "Load selection").click();
  await expect(removePassage).toHaveAccessibleName(
    new RegExp("Remove passage .*" + start + ", " + (start + Buffer.byteLength(phrase))),
  );
  page.once("dialog", (prompt) => prompt.accept());
  await button(page, "Delete selection Second occurrence").click();
  await expect(button(page, "Load selection")).toHaveCount(0);
  await expect(removePassage).toBeVisible();
  await page.getByText(/^Case memory ·/).click();
  const memory = page.getByRole("textbox", { name: "Case memory", exact: true });
  await memory.fill("Local draft only");
  await button(page, "Save locally").click();
  const oldEntry = page.getByRole("checkbox", { name: "Local draft only" });
  await expect(oldEntry).toBeVisible();
  await expect(oldEntry).not.toBeChecked();
  await button(page, "Edit").click();
  await memory.fill("Selected memory only");
  await page.getByRole("checkbox", { name: "Set an expiry" }).check();
  const duration = page.getByRole("spinbutton", { name: /Days from now/ });
  await duration.fill("366");
  await expect(button(page, "Save new version")).toBeDisabled();
  await duration.fill("7");
  await button(page, "Save new version").click();
  const savedEntry = page.getByRole("checkbox", { name: "Selected memory only" });
  await expect(savedEntry).toBeVisible();
  await expect(oldEntry).toHaveCount(0);
  await expect(savedEntry).not.toBeChecked();
  await savedEntry.check();
  const editor = page.getByRole("textbox", { name: "Ask a question" });
  await editor.fill(question);
  const preview = button(page, "Preview disclosure");
  await preview.click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("deepseek-flash");
  await expect(dialog).toContainText(question);
  await expect(dialog).toContainText("Selected memory only");
  await expect(dialog).not.toContainText("Local draft only");
  await dialog.getByText("Exact request body", { exact: true }).click();
  const raw = await dialog.locator("pre.select-all").innerText();
  expect(JSON.parse(raw).model).toBe("deepseek-flash");
  expect(raw).not.toContain("review.txt");
  await expect(dialog).toContainText(createHash("sha256").update(raw).digest("hex"));
  await button(page, "Decline").click();
  await expect(dialog).toHaveCount(0);
  await expect(editor).toHaveValue(question);
  expect(approvals).toEqual([]);
  page.once("dialog", (prompt) => prompt.accept());
  await button(page, "Delete memory").click();
  await expect(savedEntry).toHaveCount(0);
  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  }
  await preview.focus();
  await page.keyboard.press("Enter");
  await expect(dialog).toBeVisible();
  await expect(dialog).not.toContainText("Selected memory only");
  await button(page, "Send this request").click();
  await expect(page.getByText(summary, { exact: true })).toBeVisible();
  expect(approvals).toHaveLength(1);
  await button(page, "E1 · " + interval).click();
  await expect(dialog.locator("mark")).toHaveText(phrase);
  await expect(dialog).toContainText(interval);
  await page.keyboard.press("Escape");
  await page.getByText("Owner review", { exact: true }).click();
  await page.getByRole("textbox", { name: "Owner review" }).fill("No completion record.");
  const saveReview = page.waitForResponse(
    (response) => response.request().method() === "POST" && response.url().endsWith("/review"),
  );
  await button(page, "Save review").click();
  expect((await saveReview).status()).toBe(200);
  // A textarea already contains the draft. Wait for persisted review markup
  // before reloading, then verify that the reopened thread includes it.
  const savedReview = page.locator("article section").getByText("No completion record.", { exact: true });
  await expect(savedReview).toBeVisible();
  await page.reload();
  await button(page, "Investigate").click();
  await page
    .getByRole("button", { name: /Did the retry succeed/ })
    .first()
    .click();
  await expect(page.getByText(summary, { exact: true })).toBeVisible();
  await expect(savedReview).toBeVisible();
  for (const [index, action] of ["Prepare verification", "Prepare AI report"].entries()) {
    await button(page, action).click();
    await preview.click();
    await expect(dialog).toContainText(index === 0 ? "Verifier" : "Reporter");
    expect(approvals).toHaveLength(index + 1);
    await button(page, "Send this request").click();
    await expect(
      page
        .locator("article")
        .getByRole("status")
        .filter({ hasText: /^Completed$/ }),
    ).toHaveCount(index + 2);
  }
  const turns = page.getByRole("article");
  await page.locator("summary").filter({ hasText: "Filter this thread" }).click();
  await page.getByRole("combobox", { name: "Role", exact: true }).selectOption("verifier");
  await expect(turns).toHaveCount(1);
  await expect(turns.first().getByRole("heading", { name: "Verifier", exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Run state" }).selectOption("failed");
  await expect(turns).toHaveCount(0);
  await button(page, "Clear filters").click();
  await page.getByRole("combobox", { name: "Review decision" }).selectOption("comment");
  await expect(turns).toHaveCount(1);
  await expect(turns.first()).toContainText("No completion record.");
  await page.getByLabel("Created through", { exact: true }).fill("2000-01-01");
  await expect(turns).toHaveCount(0);
  await button(page, "Clear filters").click();
  await expect(turns).toHaveCount(3);
  const firstTurn = turns.first();
  await firstTurn.getByText("Mark as superseded", { exact: true }).click();
  await firstTurn.getByRole("combobox", { name: "Later assessment" }).selectOption({ index: 1 });
  const saveAnnotation = page.waitForResponse(
    (response) => response.request().method() === "POST" && response.url().endsWith("/review"),
  );
  await firstTurn.getByRole("button", { name: "Save owner annotation" }).click();
  expect((await saveAnnotation).status()).toBe(200);
  await expect(
    firstTurn.locator("section").getByText(/No completion record\.\s+The owner considers this assessment superseded/),
  ).toBeVisible();
  await expect(turns).toHaveCount(3);
  expect(new Set(approvals).size).toBe(3);
  expect(approvals.every((key) => /^[a-f0-9-]{36}$/.test(key))).toBe(true);
  await page.goto("/chat/");
  await editor.fill("Standalone fixture question");
  await preview.click();
  await expect(dialog).not.toContainText(phrase);
  await expect(dialog).not.toContainText(question);
  await button(page, "Decline").click();
  await page.goto("/system/llm/");
  await button(page, "Test connection").click();
  await expect(dialog).not.toContainText(phrase);
  await button(page, "Decline").click();
  expect(approvals).toHaveLength(3);
  expect(
    await page.evaluate(
      (s) => [localStorage, sessionStorage].every((store) => !JSON.stringify(store).includes(s)),
      question,
    ),
  ).toBe(true);
});
