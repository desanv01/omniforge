import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
test("offline task approvals, cancellation and recovery of a lost result", async ({ page, baseURL }) => {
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
      request.postDataJSON().action === "task_start"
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
  await page.locator("#case-title").fill(`Task training ${randomUUID()}`);
  await button(page, "Create case").click();

  await page.getByRole("button", { name: /^Tasks\b/i }).press("Enter");
  const panel = page.getByRole("region", { name: "Case tasks" });
  const details = panel.getByRole("region", { name: "Exercise details" });
  const input = panel.getByLabel("Original task ID");
  await expect(panel).toContainText("Saved receipts · 0");
  await expect(button(page, "Approve and start")).toHaveCount(0);
  await button(page, "Preview exercise").press("Enter");
  await expect(details).toContainText("Local task · Awaiting approval");
  await expect(details).toContainText("Expected SHA-256");
  await expect(details).toContainText("No paid service");
  await expect(button(page, "Preview exercise")).toBeDisabled();
  await button(page, "Cancel preview").press("Enter");
  await expect(details).toContainText("Local task · Canceled");
  await expect(button(page, "Approve and start")).toHaveCount(0);
  await button(page, "Reconcile by ID").click();
  await expect(panel.getByRole("alert")).toContainText("Refresh to check its status.");
  await button(page, "Refresh tasks").click();
  await expect(panel).toContainText("Saved receipts · 0");
  expect(writes).toBe(0);
  await button(page, "Preview exercise").click();
  await expect(details).toContainText("Awaiting approval");
  const id = await input.inputValue();
  expect(id).toMatch(/^[a-f0-9-]{36}$/);
  await page.setViewportSize({ width: 320, height: 850 });
  await expect
    .poll(() =>
      panel.evaluate(
        (el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1,
      ),
    )
    .toBe(true);
  drop = true;
  await button(page, "Approve and start").press("Enter");
  await expect(panel.getByRole("alert")).toContainText("Response interrupted");
  expect(lost).toBe(1);
  await expect(details).toHaveCount(0);
  await button(page, "Refresh tasks").click();
  await expect(input).toHaveValue(id);
  await button(page, "Check status").press("Enter");
  await expect(details).toContainText("Local task · Completed");
  await expect(details).toContainText("Receipt verified");
  await expect(panel).toContainText("Saved receipts · 1");
  expect(writes).toBe(1);
  await page.setViewportSize({ width: 1280, height: 900 });
  const profiles = ["Simulated peer"];
  if (process.env.OF_GROUP5_LAB === "yes") profiles.push("Isolated lab");
  for (const profile of profiles) {
    await panel.getByRole("radio", { name: new RegExp(`^${profile}`) }).check();
    await button(page, "Preview exercise").click();
    await expect(details).toContainText(`${profile} · Awaiting approval`);
    if (profile === "Isolated lab") await expect(details).toContainText("create and remove isolated container");
    await button(page, "Approve and start").click();
    await expect(details).toContainText(`${profile} · Completed`, {
      timeout: 75000,
    });
  }
  expect(writes).toBe(profiles.length + 1);
  await page.reload();
  await expect(panel).toContainText(`Saved receipts · ${profiles.length + 1}`);
  await expect(button(page, "Approve and start")).toHaveCount(0);
  await panel.locator("summary").filter({ hasText: "Local task" }).click();
  await expect(panel).toContainText(id);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(panel.getByText(/View cleared/)).toBeVisible();
  await expect(input).toHaveCount(0);
  await expect(panel).not.toContainText(id);
  expect(errors).toBe(0);
});
