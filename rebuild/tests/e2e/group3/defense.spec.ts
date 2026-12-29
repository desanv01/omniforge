import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const reason = "Keep the baseline. P3 is a missed positive.";
const headline = "The candidate removes one false alarm and misses one additional positive.";

test("local detection, verified originals, review and cold reopen", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP3_DIR!;
  const password = process.env.OF_GROUP3_PASSWORD;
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
  const reopen = process.env.OF_GROUP3_REOPEN;
  if (reopen) {
    if (!/^[a-f0-9-]{36}$/.test(reopen)) throw new Error("Fixture id required");
    await page.goto("/cases/?source=core&id=" + reopen + "&view=detection");
    await page.getByRole("button", { name: /^History 1$/ }).click();
    await page.getByRole("button", { name: /^Reopen Service start review · revision / }).click();
    await expect(page.getByRole("listitem").getByText(reason, { exact: true })).toBeVisible();
  } else {
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Service coverage " + randomUUID());
    await button(page, "Create case").click();
    await button(page, "Detection").click();
    await button(page, "Attach 8-event sample").click();
    await expect(page.getByText(/Eight invented service events attached/)).toBeVisible();
    await button(page, "Preview data quality").click();
    await button(page, "Freeze and compare").click();
  }
  await expect(page.getByText(headline, { exact: true })).toBeVisible();
  await expect(page.getByText("8 in common", { exact: true })).toBeVisible();
  for (const event of ["P3", "N2"]) {
    const trigger = page.getByRole("button", { name: new RegExp("^" + event + " ") });
    await trigger.press("Enter");
    const inspector = page.getByRole("region", { name: "Verified original" });
    await expect(inspector).toBeVisible();
    const row = JSON.parse(await inspector.locator("mark").innerText());
    expect(row.event_id).toBe(event);
    expect(row.fields.service).toBe("svc-" + event);
    await button(page, "Back to results").click();
    await expect(trigger).toBeFocused();
  }
  if (!reopen) {
    await page.locator("#detection-reason").fill(reason);
    const [response] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname.endsWith("/decisions"), { timeout: 15000 }),
      button(page, "Record decision").click(),
    ]);
    expect(response.status()).toBe(200);
    expect((await response.json()).revision).toBe(2);
    await expect(page.getByRole("listitem").getByText(reason, { exact: true })).toBeVisible();
  } else {
    const [file] = await Promise.all([page.waitForEvent("download"), button(page, "Export report").click()]);
    const md = await readFile(await file.path(), "utf8");
    expect(md).toContain(reason);
    expect(md).toContain("P3");
    expect(md).toContain("N2");
    await button(page, "Rerun").click();
    await expect(page.getByText(/Reproduced the saved result/)).toBeVisible();
  }
  for (const width of [320, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 920 });
    await expect(page.getByText(headline)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width + 1);
  }
  expect(errors).toEqual([]);
  expect(external.size).toBe(0);
});
