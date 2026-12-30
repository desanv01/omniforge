import { createHash, randomUUID } from "node:crypto";
import { lstat, readFile, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const phrase = "Review ready";
const note = "The second review followed the handoff.";
const body = "First pass · Review ready\r\nCafé 東京 → handoff\r\nSecond pass · Review ready\r\n";
const start = Buffer.byteLength(body.slice(0, body.lastIndexOf(phrase)));
const end = start + Buffer.byteLength(phrase);
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

async function citation(page: Page) {
  const selected = page.getByRole("region", { name: "Selected passage" });
  await expect(selected.locator("mark")).toHaveText(phrase);
  await expect(selected).toContainText("Bytes [" + start + ", " + end + ")");
  await expect(selected).toContainText("Second pass");
  await selected.getByText("Citation details", { exact: true }).press("Enter");
  const association = (await selected.getByText(/^Association /).innerText()).split(" ")[1];
  expect(association).toMatch(uuid);
  return association;
}

test("Workbench checks local health, saves the second citation and reopens it after restart", async ({ page, baseURL }) => {
  const root = process.env.OF_GROUP5_DIR;
  const password = process.env.OF_GROUP5_PASSWORD;
  const reopen = process.env.OF_GROUP5_REOPEN;
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !isAbsolute(root) || root.startsWith("\\\\") || resolve(root) === dirname(resolve(root)) ||
      !(await lstat(root)).isDirectory() || relative(resolve(root), await realpath(root)) !== "")
    throw new Error("Disposable fixture required");
  const receipt = join(root, "workbench-case.json");
  const errors: string[] = [];
  page.on("pageerror", e => errors.push(e.name));
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      errors.push("unexpected destination");
      return route.abort();
    }
    return route.continue();
  });
  const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
  expect(mode).toMatchObject({ integrated: true, defense: true, review: true, workbench: true });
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
  const status = "/api/v1/workbench/status";
  const pending = page.waitForResponse(r => new URL(r.url()).pathname === status && r.ok());
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  const report = await (await pending).json();
  const health = page.getByRole("region", { name: "System health" });
  const open = page.getByRole("link", { name: "Open Cases" });
  await expect(health.locator("time")).toBeVisible();
  for (const id of ["history", "core", "storage", "recovery", "ai"]) {
    const row = report.services.find((item: { id: string }) => item.id === id);
    if (id === "ai") {
      expect(["parked", "disabled"]).toContain(row.state);
      await health.getByText("Tools and integrations").press("Enter");
    } else if (id !== "recovery") expect(row.state).toBe("ready");
    await expect(health.getByText(row.label, { exact: false }).first()).toBeVisible();
    await expect(health).toContainText(row.detail);
  }
  for (const width of [320, 768, 1024, 1440]) {
    await page.setViewportSize({ width, height: 850 });
    await expect(health).toBeVisible();
    await expect.poll(() => health.evaluate(el =>
      el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1
    )).toBe(true);
  }
  if (process.env.OF_GROUP5_OPERATIONS === "yes") {
    const operations = page.getByRole("region", { name: "Operations", exact: true });
    await button(page, "Check operations").click();
    await button(page, "Preview support file").click();
    const preview = operations.locator("pre");
    await expect(preview).toBeVisible();
    const content = (await preview.textContent())!;
    expect(content).not.toContain(password);
    expect(content).not.toContain(root);
    expect(content).not.toContain(phrase);
    const hash = createHash("sha256").update(content).digest("hex");
    await expect(operations).toContainText(hash);
    const waiting = page.waitForEvent("download");
    await button(page, "Approve download").click();
    const saved = await waiting;
    expect(saved.suggestedFilename()).toBe("workbench-support.json");
    expect(await readFile(await saved.path(), "utf8")).toBe(content);
    await expect(preview).toHaveCount(0);
  }
  // Inject failure states into the browser only. All case reads and writes still go through the paired services.
  let blocked = true;
  await page.route("**" + status, async route => {
    const response = await route.fetch({ maxRedirects: 0 });
    if (!response.ok()) return route.fulfill({ response });
    const json = await response.json();
    for (const row of json.services) {
      if (row.id === "storage" && blocked) Object.assign(row, { state: "blocked", detail: "Fixture capacity exhausted." });
      if (row.id === "ide") Object.assign(row, { state: "unavailable", detail: "Fixture IDE disconnected." });
    }
    return route.fulfill({ response, json });
  });
  await button(page, "Check again").click();
  await expect(health).toContainText("Fixture capacity exhausted.");
  await expect(open).toHaveCount(0);
  const tools = health.locator("summary").filter({ hasText: "Tools and integrations" });
  const disconnected = health.getByText("Fixture IDE disconnected.", { exact: false });
  // A health refresh preserves the user's expanded section, even on refusal.
  await expect(disconnected).toBeVisible();
  blocked = false;
  await button(page, "Check again").click();
  await expect(open).toBeVisible();
  await expect(disconnected).toBeVisible();
  await tools.press("Enter");
  await expect(disconnected).toBeHidden();
  await tools.press("Enter");
  await expect(disconnected).toBeVisible();
  await open.press("Enter");
  let association: string;
  if (reopen) {
    expect(reopen).toMatch(uuid);
    const prior = JSON.parse(await readFile(receipt, "utf8"));
    expect(prior).toMatchObject({ id: reopen, start_byte: start, end_byte: end });
    association = prior.association_id;
    // The saved case may no longer be on the first page of a shared test profile.
    const target = page.locator('a[href="/cases/?source=core&id=' + reopen + '"]');
    const next = button(page, "Next");
    await page.getByRole("heading", { name: "Case library", exact: true }).waitFor();
    await page.locator('a[href^="/cases/?source=core&id="]').first().waitFor();
    for (let number = 2; !(await target.count()) && (await next.isVisible()); number++) {
      if (!(await next.isEnabled())) break;
      await next.press("Enter");
      await expect(next.locator("..").locator("span")).toHaveText(
        new RegExp("^Page " + number + "(?: · More cases available)?$"),
      );
    }
    await expect(target).toHaveCount(1);
    await target.press("Enter");
  } else {
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Workbench training " + randomUUID());
    await page.locator("#case-objective").fill("Find the second review after the handoff.");
    await button(page, "Create case").click();
    await page.locator("#evidence-files").setInputFiles([
      { name: "handoff.txt", mimeType: "text/plain", buffer: Buffer.from(body) },
      { name: "timeline.txt", mimeType: "text/plain", buffer: Buffer.from("09:23 · Handoff complete.") },
    ]);
    await button(page, "Upload evidence").click();
    await expect(page.getByText("Committed 2 origins.")).toBeVisible();
    await page.getByLabel("Literal search").fill(phrase);
    await button(page, "Search").press("Enter");
    await expect(page.getByText(/2 of 2 matches/)).toBeVisible();
    const second = page.getByRole("button", { name: /Open match 2$/ });
    await second.press("Enter");
    association = await citation(page);
    await page.getByLabel("Note text").fill(note);
    await button(page, "Save note").press("Enter");
    await expect(page.getByText("Note saved.", { exact: true })).toBeVisible();
    await expect(second).toBeFocused();
    await page.reload();
  }
  await expect(button(page, "Review")).toBeEnabled();
  await expect(button(page, "Detection")).toBeEnabled();
  await expect(page.getByText(note, { exact: true })).toHaveCount(1);
  const id = new URL(page.url()).searchParams.get("id");
  expect(id).toMatch(uuid);
  const trigger = page.getByRole("button", { name: /^Reopen citation · handoff\.txt · .+ · revision \d+ · bytes \[/ });
  await trigger.press("Enter");
  expect(await citation(page)).toBe(association);
  await button(page, "Close passage").press("Enter");
  await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(page.locator("mark")).toHaveText(phrase);
  await page.route("**/api/v1/cases/" + id, route => route.fulfill({ status: 403, json: { code: "denied" } }));
  await page.evaluate(() => { window.dispatchEvent(new Event("focus")); });
  await expect(page.getByRole("alert").filter({ hasText: "no longer have permission" })).toBeVisible();
  await expect(page.getByText(note, { exact: true })).toHaveCount(0);
  await expect(page.locator("mark")).toHaveCount(0);
  expect(errors).toEqual([]);
  if (!reopen) await writeFile(receipt, JSON.stringify(
    { id, association_id: association, start_byte: start, end_byte: end }
  ), { flag: "wx", mode: 0o600 });
});
