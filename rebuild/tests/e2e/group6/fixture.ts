import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page } from "../../../apps/web/node_modules/@playwright/test";

export const endpoint = "/api/v1/workbench/release";
export async function signIn(page: Page, baseURL: string | undefined) {
  const root = process.env.OF_GROUP6_DIR;
  const password = process.env.OF_GROUP6_PASSWORD;
  const base = new URL(baseURL ?? "about:blank");
  if (
    !password ||
    !baseURL ||
    base.origin !== baseURL ||
    !["http:", "https:"].includes(base.protocol) ||
    base.hostname !== "127.0.0.1" ||
    base.origin !== new URL(process.env.OF_GROUP6_URL ?? "about:blank").origin ||
    process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
    !root ||
    !isAbsolute(root) ||
    /^[/\\]{2}/.test(root) ||
    resolve(root) === dirname(resolve(root)) ||
    !(await lstat(root)).isDirectory() ||
    relative(resolve(root), await realpath(root)) !== ""
  )
    throw new Error("Disposable release fixture required.");

  const errors: string[] = [];
  page.on("pageerror", () => errors.push("page error"));
  await page.context().route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (
      url.origin !== base.origin ||
      url.pathname.startsWith("/api/v1/ai/") ||
      (url.pathname === endpoint && (route.request().method() !== "GET" || url.search))
    ) {
      errors.push("unexpected destination or operation");
      return route.abort();
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode).toMatchObject({ integrated: true, defense: true, review: true, workbench: true });
  await page.goto("/login/");
  if (!mode.initialized) {
    await page.waitForURL(/\/setup\/?$/);
    const setup = join(root, "setup-code.txt");
    if (!(await lstat(setup)).isFile()) throw new Error("Synthetic setup required.");
    await page.locator("#setup-code").fill((await readFile(setup, "utf8")).trim());
    await page.locator("#password").fill(password);
    await page.locator("#confirm").fill(password);
  } else {
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
  }
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  await expect(page.getByRole("link", { name: "Open Cases", exact: true })).toBeVisible();
  return errors;
}
