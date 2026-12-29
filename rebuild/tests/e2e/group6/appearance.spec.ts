import { fontOptions } from "../../../../web/src/lib/preferences/fonts";
import { expect, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_NAVIGATION !== "yes", "Requires a disposable Workbench.");

test("Appearance previews all choices, displays the actual local or bundled face, and retains the selection", async ({
  page,
  browserName,
  baseURL,
}) => {
  test.skip(browserName !== "chromium", "Rendered face inspection requires Chromium.");
  test.setTimeout(120_000);
  const errors = await signIn(page, baseURL);
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 320, height: 800 });
  await page.addStyleTag({ content: "html { font-size: 200% !important }" });
  const appearance = page.getByRole("button", { name: "Appearance settings" });
  await appearance.press("Enter");
  const settings = page.locator(".appearance-settings");
  const selector = settings.locator('[id$="-font"]');
  const status = settings.locator('[id$="-font-status"]');
  const options = page.getByRole("option");
  const installed: string[] = [];
  const session = await page.context().newCDPSession(page);
  await session.send("DOM.enable");
  await session.send("CSS.enable");
  const { root } = await session.send("DOM.getDocument", { depth: 0 });
  const normalize = (face: string) => face.toLowerCase().replace(/[^a-z]/g, "");
  for (const [index, { key, label }] of fontOptions.entries()) {
    await selector.press("Enter");
    await expect(options).toHaveCount(18);
    await options.nth(index).click();
    await expect(page.locator("html")).toHaveAttribute("data-font", key);
    await expect(selector).toHaveText(label);
    await expect(status).toContainText(label);
    await expect(status).toHaveText(/loaded from|Using bundled/);
    const fallback = (await status.innerText()).includes("Using bundled");
    if (!fallback) installed.push(label);
    const expected = fallback ? (key === "jetBrainsMono" ? "Geist Mono" : "Geist") : label;
    const { nodeId } = await session.send("DOM.querySelector", {
      nodeId: root.nodeId,
      selector: ".appearance-settings p.font-sans",
    });
    await expect.poll(async () => {
      const { fonts } = await session.send("CSS.getPlatformFontsForNode", { nodeId });
      const face = fonts.sort((a, b) => b.glyphCount - a.glyphCount)[0];
      return face && normalize(face.familyName);
    }, { message: label }).toBe(normalize(expected));
    expect(await settings.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  }
  await session.detach();
  await settings.getByRole("checkbox").check();
  await expect(settings.getByText("Show fonts available here only")).toBeVisible();
  await selector.press("Enter");
  await expect(options).toHaveCount(installed.length);
  for (const [index, label] of installed.entries()) await expect(options.nth(index)).toContainText(label);
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await expect(appearance).toBeFocused();
  await page.reload();
  await expect(appearance).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-font", "playfairDisplay");
  expect(errors).toEqual([]);
});
