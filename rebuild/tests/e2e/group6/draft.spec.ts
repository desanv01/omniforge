import { randomUUID } from "node:crypto";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

import { signIn } from "./fixture";

test.skip(process.env.OF_GROUP6_DRAFT !== "yes", "Requires an isolated, write-enabled synthetic case fixture.");

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const prompt = (page: Page) => page.getByRole("dialog", { name: "Leave this case?" });
const back = (page: Page) => page.evaluate(() => history.back());
const file = { name: "handoff.txt", mimeType: "text/plain", buffer: Buffer.from("Read here. Read here.") };

test("history navigation retains citation, focus and pending files, then saves or discards only on request", async ({
  page,
  baseURL,
}) => {
  const errors = await signIn(page, baseURL);
  const title = "Draft training " + randomUUID();
  const marker = "Unsaved " + randomUUID();
  const saved = "Confirmed once " + randomUUID();
  const editor = page.locator("#case-note");
  await page.getByRole("link", { name: "Open Cases", exact: true }).click();
  const create = button(page, "New case");
  await create.click();
  await page.locator("#case-title").fill(title);
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles(file);
  const url = page.url();
  const length = await page.evaluate(() => history.length);
  await back(page);
  await button(page, "Stay").click();
  await expect(page).toHaveURL(url);
  await expect(page.getByText(file.name, { exact: true })).toBeVisible();
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
  await page.getByLabel("Literal search").fill("Read here");
  await button(page, "Search").press("Enter");
  await page.getByRole("button", { name: /Open match 2$/ }).press("Enter");
  await editor.fill(marker);
  const citation = page.getByRole("region", { name: "Selected passage" });
  const bytes = "Bytes [11, 20)";
  await expect(citation).toContainText(bytes);
  const home = page.getByRole("navigation", { name: "Case source" }).getByRole("link", { name: "Home" });
  await home.click();
  await button(page, "Stay").click();
  await expect(editor).toBeFocused();
  await editor.evaluate((field: HTMLTextAreaElement) => field.setSelectionRange(1, 7));
  for (const step of ["native", "back", "repeat", "escape"]) {
    if (step === "native") {
      const move = page.goBack({waitUntil: "commit",timeout: 2500}).catch(()=>null);
      await expect(prompt(page)).toBeVisible();
      await move;
    } else await back(page);
    await expect(prompt(page)).toBeVisible();
    if (step === "repeat") await back(page);
    if (step === "escape") await page.keyboard.press("Escape");
    else await button(page, "Stay").press("Enter");
    await expect(page).toHaveURL(url);
    await expect(editor).toHaveValue(marker);
    await expect(editor).toBeFocused();
    await expect(citation).toContainText(bytes);
    expect(await editor.evaluate((field: HTMLTextAreaElement) => [field.selectionStart, field.selectionEnd])).toEqual([1, 7]);
    expect(await page.evaluate(() => history.length)).toBe(length);
    expect(await page.evaluate(() => JSON.stringify([history.state, location.href, sessionStorage, localStorage]))).not.toContain(marker);
  }

  await page.keyboard.press("Control+k");
  await page.getByRole("dialog", { name: "Workspace navigation" }).getByRole("button", { name: "Detection", exact: true }).click();
  await button(page, "Evidence and notes").click();
  await expect(editor).toHaveValue(marker);
  const caseId = new URL(url).searchParams.get("id");
  await page.route("**/api/v1/cases/" + caseId, route => route.abort("failed"), { times: 1 });
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.getByRole("alert").filter({ hasText: "access check was interrupted" })).toBeVisible();
  await expect(editor).toHaveCount(1);
  await expect(editor).toBeHidden();
  await button(page, "Retry").click();
  await expect(editor).toBeVisible();
  await expect(editor).toHaveValue(marker);

  let posts = 0;
  let attempts = 0;
  let resume!: () => void;
  const wait = new Promise<void>((resolve) => { resume = resolve; });
  await page.route("**/api/v1/cases/*/notes", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    attempts++;
    if (attempts === 1) {
      await wait;
      return route.fulfill({ status: 422, json: { code: "rejected" } });
    }
    posts++;
    return route.continue();
  });
  await editor.fill(saved);
  await back(page);
  await button(page, "Save and leave").click();
  try {
    await expect.poll(() => attempts).toBe(1);
    await back(page);
    await expect(prompt(page)).toBeVisible();
    await expect(button(page, "Save and leave")).toHaveCount(0);
    await expect(button(page, "Discard and leave")).toHaveCount(0);
    await button(page, "Stay").click();
    await expect(editor).toBeDisabled();
  } finally {
    resume();
  }
  await expect(editor).toBeEnabled();
  await expect(editor).toHaveValue(saved);
  await expect(page).toHaveURL(url);
  expect(posts).toBe(0);
  await back(page);
  await button(page, "Save and leave").click();
  await expect(create).toBeVisible();
  await page.evaluate(() => history.forward());
  await expect(page).toHaveURL(url);
  await expect(page.getByText(saved, { exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: /^Reopen citation/ }).click();
  await expect(citation).toContainText(bytes);
  await editor.fill(marker);
  await back(page);
  await button(page, "Discard and leave").click();
  await expect(create).toBeVisible();
  await create.click();
  await page.locator("#case-title").fill(marker);
  await page.evaluate(() => history.forward());
  await button(page, "Stay").click();
  await expect(page.locator("#case-title")).toHaveValue(marker);
  await button(page, "Cancel").click();
  await expect(create).toBeVisible();
  // Use the actual browser Forward control after a canceled script traversal.
  await page.goForward({ waitUntil: "commit", timeout: 10000 });
  await expect(page).toHaveURL(url);
  await expect(page.getByText(saved, { exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: /^Reopen citation/ }).click();
  await expect(editor).toHaveValue("");
  expect(posts).toBe(1);
  let dropped = 0;
  await page.route("**/api/v1/cases/*/notes", async route => {
    if(route.request().method() !== "POST") return route.fallback();
    const result = await route.fetch({maxRedirects:0});
    expect(result.ok()).toBe(true);
    dropped++;
    await route.abort("failed");
  });
  await editor.fill(marker);
  await button(page,"Save note").click();
  await expect(editor).toHaveJSProperty("readOnly",true);
  await button(page,"Check saved note").click();
  await expect(page.getByText(marker,{exact:true})).toHaveCount(1);
  expect(dropped).toBe(1);
  expect(errors).toEqual([]);
});
