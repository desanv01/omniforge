import { expect, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_NAVIGATION !== "yes", "Requires a disposable Workbench.");

test("Workbench reflows at the expanded sidebar budget and preserves keyboard focus and layout", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  await page.emulateMedia({ forcedColors: "active", reducedMotion: "reduce" });
  const resize = (width: number, height = 820) => page.setViewportSize({ width, height });
  const trigger = page.getByRole("button", { name: "Toggle Sidebar", exact: true });
  const drawer = page.getByRole("dialog", { name: "Sidebar" });
  const desktop = page.locator('[data-slot="sidebar-container"]');
  const heading = page.getByRole("heading", { name: "Home", exact: true, level: 1 });
  const source = page.getByRole("navigation", { name: "Case source" });
  const words = heading.or(source.getByRole("link"));
  async function checkWords() {
    await expect.poll(() => words.evaluateAll((nodes) => nodes.length === 4 && nodes.every((node) => {
      const text = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
      let target;
      while ((target = text.nextNode())) {
        if (!target.textContent?.trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(target);
        const lines = range.getClientRects();
        if (lines.length !== 1 || lines[0].left < 0 || lines[0].right > innerWidth) return false;
      }
      return node.scrollWidth <= node.clientWidth;
    }))).toBe(true);
  }

  await resize(1440);
  await expect(desktop).toBeVisible();
  if (await trigger.getAttribute("aria-expanded") !== "true") await trigger.press("Enter");
  await desktop.getByRole("link", { name: "Home", exact: true }).focus();
  await resize(815);
  await expect(trigger).toBeFocused();
  await expect(desktop).toHaveCount(0);
  const gutter = await page.evaluate(() => innerWidth - document.documentElement.clientWidth);
  await resize(817 + gutter);
  await expect(desktop).toBeVisible();
  await expect(trigger).toHaveAttribute("aria-expanded", "true");
  await trigger.press("Enter");
  await expect(trigger).toHaveAttribute("aria-expanded", "false");
  const large = await page.addStyleTag({ content: "html { font-size: 200% !important }" });
  for (const width of [320, 360, 390, 768, 1024, 1440, 1631]) {
    await resize(width);
    await expect(desktop).toHaveCount(0);
    await checkWords();
  }
  await resize(320, 460);
  await trigger.press("Enter");
  const close = drawer.getByRole("button", { name: "Close sidebar" });
  await expect(close).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(drawer.getByRole("button", { name: "Owner account menu, Offline" })).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  const historical = drawer.getByRole("link", { name: "Historical cases" });
  await expect(historical).toBeFocused();
  await expect(historical).toBeInViewport();
  expect(await drawer.evaluate((node) => node.scrollWidth <= node.clientWidth)).toBe(true);
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(close).toBeVisible();
  await page.mouse.click(318, 100);
  await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(drawer).toBeVisible();
  await resize(1633 + gutter);
  await expect(desktop).toBeVisible();
  await expect(trigger).toBeFocused();
  await expect(trigger).toHaveAttribute("aria-expanded", "false");
  await resize(768);
  await expect(drawer).toHaveCount(0);
  await expect(desktop).toHaveCount(0);
  await trigger.press("Enter");
  await drawer.getByRole("link", { name: "Cases", exact: true }).press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Cases", exact: true })).toBeVisible();
  await page.goBack();
  await expect(heading).toBeVisible();
  await resize(1440);
  await large.evaluate((element) => element.remove());
  await expect(desktop).toBeVisible();
  await expect(trigger).toHaveAttribute("aria-expanded", "false");
  expect(errors).toEqual([]);
});
