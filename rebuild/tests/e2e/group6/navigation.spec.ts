import { randomUUID } from "node:crypto";

import { expect, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_NAVIGATION !== "yes", "Requires a disposable, writable Workbench.");

test("Home Switch searches an authorized next page, restores mobile focus and manages an exact upload queue", async ({
  page,
  baseURL,
}) => {
  const errors = await signIn(page, baseURL);
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  const trigger = page.getByRole("button", { name: "Toggle Sidebar", exact: true });
  for (const width of [320, 360, 390]) {
    await page.setViewportSize({ width, height: 720 });
    await trigger.press("Enter");
    await expect(page.getByRole("dialog", { name: "Sidebar" })).toBeVisible();
    await page.keyboard.press("Tab");
    await page.keyboard.press("Escape");
    await expect(trigger).toBeFocused();
  }
  const largeText = await page.addStyleTag({ content: "html { font-size: 200% !important }" });
  const bar = page.locator("header").filter({ has: trigger });
  const account = bar.getByRole("button", { name: "Account menu", exact: true });
  for (const width of [1024, 768, 320]) {
    await page.setViewportSize({ width, height: 820 });
    await expect(account).toBeVisible();
    await expect.poll(() => bar.evaluate((header) => {
      const bounds = header.getBoundingClientRect();
      const controls = Array.from(header.querySelectorAll("button")).filter((button) => button.getClientRects().length);
      return controls.length >= 4 && controls.every((button) => {
        const { left, top, right, bottom } = button.getBoundingClientRect();
        return left >= Math.max(bounds.left, 0) && right <= Math.min(bounds.right, innerWidth) &&
          top >= bounds.top && bottom <= bounds.bottom &&
          button.contains(document.elementFromPoint((left + right) / 2, (top + bottom) / 2));
      });
    })).toBe(true);
    await bar.getByRole("button", { name: /^Current theme/ }).focus();
    await page.keyboard.press("Tab");
    await expect(account).toBeFocused();
    await page.keyboard.press("Enter");
    const menu = page.getByRole("menu");
    await expect(menu).toBeVisible();
    await expect(menu.getByText("Owner", { exact: true })).toBeVisible();
    await expect(menu.getByText("Offline", { exact: true })).toBeVisible();
    await expect(menu).not.toContainText("ARTEX");
    await expect.poll(() => menu.evaluate((element) => {
      const { left, right } = element.getBoundingClientRect();
      return left >= 0 && right <= innerWidth && element.scrollWidth <= element.clientWidth;
    })).toBe(true);
    await page.keyboard.press("Escape");
    await expect(account).toBeFocused();
  }
  await largeText.evaluate((style) => style.remove());
  await page.setViewportSize({ width: 1366, height: 850 });
  const title = "Navigation " + randomUUID();
  await page.getByRole("link", { name: "Open Cases" }).click();
  const create = page.getByRole("button", { name: "New case", exact: true });
  await expect(create).toBeVisible();
  if (!(await page.locator('a.group[href*="id="]').count())) {
    await create.click();
    await page.locator("#case-title").fill("Second row " + randomUUID());
    await page.getByRole("button", { name: "Create case", exact: true }).click();
    await expect(page.locator("#evidence-files")).toHaveCount(1);
    await page.goto("/cases/?source=core");
  }
  await create.click();
  await page.locator("#case-title").fill(title);
  await page.getByRole("button", { name: "Create case", exact: true }).click();
  const choose = page.locator("#evidence-files");
  const file = (name: string) => ({ name, mimeType: "text/plain", buffer: Buffer.from("abc") });
  await choose.setInputFiles([file("one.txt"), file("two.txt")]);
  await expect(page.getByText(/2 selected .*Not uploaded/)).toBeVisible();
  await page.getByRole("button", { name: "Remove one.txt from selection" }).press("Enter");
  await expect(page.getByText(/1 selected .*Not uploaded/)).toBeVisible();
  await choose.setInputFiles(file("three.txt"));
  await expect(page.getByText(/2 selected .*Not uploaded/)).toBeVisible();
  await page.getByRole("button", { name: "Clear", exact: true }).first().click();
  await expect(page.getByText("No files selected", { exact: true })).toBeVisible();
  const url = page.url();
  await page.goto("/cases/");
  await expect(page.getByRole("link", { name: "Open Cases" })).toBeVisible();

  // Split a real authorized reply across two pages without inventing another grant.
  const list = "**/api/v1/cases?*";
  let pages = 0;
  let target: unknown;
  await page.route(list, async (route) => {
    const req = route.request();
    if (req.method() !== "GET") return route.continue();
    const cursor = new URL(req.url()).searchParams.get("cursor");
    if (cursor === "navigation-test") {
      pages++;
      return route.fulfill({ json: { items: [target], next_cursor: null } });
    }
    const response = await route.fetch({ maxRedirects: 0 });
    const { items } = await response.json();
    target = items.find((item: { title: string }) => item.title === title);
    if (!target) {
      const admitted = await page.request.get("/api/v1/cases/" + new URL(url).searchParams.get("id"), { maxRedirects: 0, headers: { "X-OmniForge-Session": (await req.headerValue("X-OmniForge-Session")) ?? "" } });
      target = await admitted.json();
    }
    pages++;
    return route.fulfill({ json: { items: items.filter((item: unknown) => item !== target), next_cursor: "navigation-test" } });
  });
  await page.keyboard.press("Control+k");
  const dialog = page.getByRole("dialog", { name: "Workspace navigation" });
  await dialog.getByLabel("Search sections and cases").fill(title);
  await dialog.getByRole("link", { name: new RegExp(title) }).press("Enter");
  await expect(page).toHaveURL(url);
  expect(pages).toBe(2);
  await expect(page.getByRole("heading", { name: title })).toBeVisible();
  expect(errors).toEqual([]);
});
