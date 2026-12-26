import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
test("manual subscriptions, consent changes, scripted failures and lost commits", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP5_DIR;
  const password = process.env.OF_GROUP5_PASSWORD;
  if (
    !password ||
    !baseURL ||
    new URL(baseURL).hostname !== "127.0.0.1" ||
    process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
    !root ||
    !isAbsolute(root) ||
    root.startsWith("\\\\") ||
    resolve(root) === dirname(resolve(root)) ||
    !(await lstat(root)).isDirectory() ||
    relative(resolve(root), await realpath(root)) !== ""
  )
    throw new Error("Use a disposable Workbench fixture.");
  let errors = 0;
  let drop = false;
  let writes = 0;
  let lost = 0;
  page.on("pageerror", () => errors++);
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      errors++;
      return route.abort();
    }
    if (
      request.method() === "POST" &&
      url.pathname.endsWith("/workbench/work") &&
      request.postDataJSON().action === "connection_confirm"
    ) {
      writes++;
      if (drop) {
        drop = false;
        const response = await route.fetch({ maxRedirects: 0 });
        if (response.ok()) lost++;
        else errors++;
        await response.dispose();
        return route.abort("failed");
      }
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
  await page.locator("#case-title").fill(`Integration training ${randomUUID()}`);
  await button(page, "Create case").click();

  await button(page, "Integrations").press("Enter");
  const panel = page.getByRole("region", { name: "Case integrations" });
  const permission = panel.getByRole("region", { name: "Selected permission" });
  const preview = panel.getByRole("region", { name: "Delivery preview" });
  const inbox = panel.getByRole("region", { name: "Local notifications" });
  const send = button(page, "Confirm offline delivery");
  const enable = button(page, "Enable for case");
  const plan = button(page, "Preview delivery");
  await expect(panel).toContainText("0 enabled · 9 available");
  await expect(permission).toContainText("Local inbox · disabled");
  await expect(plan).toHaveCount(0);
  await enable.press("Enter");
  await plan.press("Enter");
  await expect(preview).toContainText("training-local-local");
  await expect(preview).toContainText("Cost ceiling 0");
  await send.press("Enter");
  await expect(inbox).toContainText("1 unread");
  await expect(panel).toContainText("Case receipts · 0");
  await page.reload();
  await expect(inbox).toContainText("1 unread");
  await button(page, "Mark read").click();
  await expect(inbox).toContainText("Ready · Read");
  await button(page, "Pause").click();
  await expect(permission).toContainText("Local inbox · paused");
  await expect(inbox).not.toContainText("Ready");
  await enable.click();
  await expect(permission).toContainText("Cursor 1");
  await plan.click();
  await expect(send).toBeEnabled();
  await button(page, "Revoke consent").click();
  await expect(permission).toContainText("Local inbox · revoked");
  await expect(send).toHaveCount(0);
  expect(writes).toBe(1);
  await panel.getByRole("button", { name: /^Inbound status/ }).click();
  await enable.click();
  await plan.click();
  await expect(preview).toContainText("training-inbound-inbound");
  await send.click();
  await expect(inbox).toContainText("Inbound status · Ready");
  await button(page, "Disable").click();
  await expect(inbox).not.toContainText("Ready");
  await expect(panel).toContainText("Case receipts · 0");
  await panel.getByRole("button", { name: /^Splunk read-only/ }).click();
  await enable.click();
  await expect(permission).toContainText("Cursor 0");
  for (const scenario of ["missing", "denied", "expired", "late", "partial", "unknown_cost", "duplicate"]) {
    await permission.getByLabel("Scripted response").selectOption(scenario);
    await plan.click();
    await expect(preview).toContainText("training-sync-splunk");
    await send.click();
    await expect(panel.getByRole("status")).toContainText("No delivery saved. Cursor unchanged.");
    await expect(permission).toContainText("Cursor 0");
  }
  await permission.getByLabel("Scripted response").selectOption("success");
  await plan.press("Enter");
  await expect(preview).toContainText("training-01");
  await page.setViewportSize({ width: 320, height: 850 });
  await expect
    .poll(() =>
      panel.evaluate(
        (el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1,
      ),
    )
    .toBe(true);
  drop = true;
  await send.press("Enter");
  await expect(panel.getByRole("alert")).toContainText("Response interrupted");
  expect(lost).toBe(1);
  await expect(preview).toHaveCount(0);
  await button(page, "Refresh integrations").click();
  await expect(permission).toContainText("Cursor 1");
  await expect(panel).toContainText("Case receipts · 1");
  await expect(send).toHaveCount(0);
  await page.setViewportSize({ width: 1280, height: 900 });
  await panel.getByRole("button", { name: /^Outbound notifications/ }).click();
  await enable.click();
  await plan.click();
  await expect(preview).toContainText("training-outbound-outbound");
  await send.click();
  await expect(panel).toContainText("Case receipts · 2");
  await expect(inbox).toContainText("0 unread");
  expect(writes).toBe(11);
  await plan.click();
  await expect(send).toBeEnabled();
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(panel.getByText(/View cleared/)).toBeVisible();
  await expect(preview).toHaveCount(0);
  await expect(send).toHaveCount(0);
  await button(page, "Refresh integrations").click();
  await button(page, "Revoke consent").click();
  await expect(permission).toContainText("Outbound notifications · revoked");
  await expect(panel).toContainText("Case receipts · 2");
  expect(errors).toBe(0);
});
