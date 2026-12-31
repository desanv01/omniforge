import { expect, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_NAVIGATION !== "yes", "Requires an isolated offline Workbench.");

test("independent readiness checks overlap without loading private cases early", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const recent = page.getByRole("region", { name: "Recent cases" });
  const check = page.getByRole("button", { name: "Check again", exact: true });
  let release!: () => void;
  const hold = new Promise<void>((resolve) => { release = resolve; });
  let checks = 0;
  let reads = 0;
  await page.route((url) => url.origin === baseURL && url.pathname === "/api/v1/workbench/status", async (route) => {
    checks++;
    await hold;
    await route.fallback();
  });
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/v1/cases") reads++;
  });
  try {
    const capabilities = page.waitForResponse((reply) => new URL(reply.url()).pathname === "/api/v1/capabilities");
    await check.press("Enter");
    await capabilities;
    await expect.poll(() => checks).toBe(1);
    await expect(recent.getByRole("link")).toHaveCount(0);
    expect(reads).toBe(0);
  } finally {
    release();
  }
  await expect(recent.getByRole("link", { name: "Open Cases" })).toBeVisible();
  expect(reads).toBe(1);
  expect(errors).toEqual([]);
});

test("a fresh health stamp cannot enable case work before the list is authorized", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const health = page.getByRole("region", { name: "System health" });
  const recent = page.getByRole("region", { name: "Recent cases" });
  const check = health.getByRole("button", { name: "Check again" });
  const stamp = health.locator("time");
  const open = recent.getByRole("link", { name: "Open Cases" });
  const previous = await stamp.getAttribute("datetime");
  const height = await recent.evaluate((node) => node.getBoundingClientRect().height);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let checks = 0;
  let reads = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/v1/workbench/status") checks++;
  });
  await page.route((url) => url.pathname === "/api/v1/cases" && url.origin === baseURL, async (route) => {
    reads++;
    await gate;
    await route.fallback();
  });
  try {
    await check.focus();
    await check.press("Enter");
    await expect.poll(() => reads).toBe(1);
    await expect(stamp).toHaveCount(1);
    await expect(stamp).not.toHaveAttribute("datetime", previous!);
    await expect(recent).toHaveAttribute("aria-busy", "true");
    await expect(recent.getByRole("link")).toHaveCount(0);
    await expect(check).toBeDisabled();
    await expect(check).toBeFocused();
    await page.keyboard.press("Enter");
    await expect.poll(() => recent.evaluate((node) => node.getBoundingClientRect().height)).toBeGreaterThanOrEqual(height - 1);
  } finally {
    release();
  }
  await expect(open).toBeVisible();
  await expect(recent).toHaveAttribute("aria-busy", "false");
  await expect(check).toBeEnabled();
  await expect(check).toBeFocused();
  expect([checks, reads]).toEqual([1, 1]);
  expect(errors).toEqual([]);
});

test("an unsuccessful recent case refresh cannot show old links and can recover by keyboard", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const recent = page.getByRole("region", { name: "Recent cases" });
  const rows = recent.locator('a[href*="id="]');
  if ((await rows.count()) === 0) {
    await page.getByRole("link", { name: "Open Cases", exact: true }).click();
    await page.getByRole("button", { name: "New case", exact: true }).click();
    await page.locator("#case-title").fill("Readiness check");
    await page.locator("#case-objective").fill("Recheck this exact recent case after an interruption.");
    await page.getByRole("button", { name: "Create case", exact: true }).click();
    await page.waitForURL((url) => url.origin === baseURL && url.searchParams.has("id"));
    await page.goto("/cases/");
  }
  await expect(rows.first()).toBeVisible();
  const href = await rows.first().getAttribute("href");
  const row = recent.locator(`a[href="${href}"]`);
  await expect(row).toBeVisible();
  const check = page.getByRole("button", { name: "Check again", exact: true });
  await page.route((url) => url.pathname === "/api/v1/cases" && url.origin === baseURL,
    (route) => route.fulfill({ status: 503, json: {} }), { times: 1 });
  await check.press("Enter");
  await expect(recent).toContainText("Recent cases unavailable");
  await expect(recent.locator('a[href*="id="]')).toHaveCount(0);
  await expect(recent.getByRole("link", { name: "Open Cases" })).toHaveCount(0);
  await check.press("Enter");
  await expect(recent.getByRole("link", { name: "Open Cases" })).toBeVisible();
  await expect(row).toBeVisible();
  expect(errors).toEqual([]);
});
