import { createHash, randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

const exercise = "Workbench training\nReview ready\n";
const edited = "Review ready checked";
const result = "Workbench training\n" + edited + "\n";
const sha = (content: string) => createHash("sha256").update(content).digest("hex");
const start = /^http:\/\/ide-[a-f0-9]{32}\.localhost:[1-9][0-9]{3,4}\/start$/;
const scenario = process.env.OF_GROUP5_IDE_CASE;

const title = scenario === "dirty-cancel"
  ? "an unsaved detached edit cannot be previewed and closing discards it on the same lease"
  : "the detached IDE publishes one reviewed training change and the Source editor rolls it back";

test(title, async ({ page, baseURL, context }) => {
  const profile = process.env.OF_GROUP5_IDE;
  if (profile !== "running" && profile !== "unavailable") throw new Error("Disposable IDE profile required.");
  if (scenario !== undefined && (scenario !== "dirty-cancel" || profile !== "running"))
    throw new Error("The dirty-cancel scenario requires a running disposable IDE.");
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
  page.on("pageerror", () => errors++);

  if (!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{3,4}$/.test(baseURL) || Number(new URL(baseURL).port) < 1024)
    throw new Error("Use the trusted local Workbench origin.");
  let guestOrigin = "";
  let submissions = 0;
  await context.route("**/*", (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === baseURL && !url.pathname.startsWith("/api/v1/ai/")) return route.continue();
    if (
      profile === "running" &&
      start.test(url.href) &&
      Number(url.port) >= 1024 &&
      request.method() === "POST" &&
      request.isNavigationRequest() &&
      !guestOrigin &&
      !url.search &&
      !url.hash
    ) {
      submissions++;
      guestOrigin = url.origin;
      return route.continue();
    }
    if (
      guestOrigin &&
      url.origin === guestOrigin &&
      request.method() === "GET" &&
      (url.pathname.startsWith("/stable-") || url.pathname === "/" || url.pathname === "/favicon.ico")
    )
      return route.continue();
    errors++;
    return route.abort();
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
  await page.locator("#case-title").fill("IDE training " + randomUUID());
  await button(page, "Create case").click();

  const click = async (name: string) => button(page, name).click();
  await page
    .locator("#evidence-files")
    .setInputFiles({ name: "training.txt", mimeType: "text/plain", buffer: Buffer.from(exercise) });
  await click("Upload evidence");
  await expect(page.getByText("Evidence committed.")).toBeVisible();
  await click("Review");
  await expect(page.getByRole("region", {name:"Saved links"})).toBeVisible();
  await page.getByRole("tab", { name: "Source", exact: true }).click();
  await page.getByRole("checkbox", { name: "training.txt", exact: true }).check();
  await page.getByLabel("Repository label").fill("Training exercise");
  await click("Preview snapshot");
  await click("Commit snapshot");
  await click("Open member");
  await click("Open trusted workspace");
  const panel = page.getByRole("region", { name: "Trusted workspace" });
  const local = async (name: string) => panel.getByRole("button", { name, exact: true }).click();
  const [reservation] = await Promise.all([
    page.waitForRequest((request) => request.url().endsWith("/workbench/work") &&
      request.method() === "POST" && request.postDataJSON().action === "ide_preview"),
    local("Preview IDE permissions"),
  ]);
  const work = reservation.url();
  expect(new URL(work).origin).toBe(baseURL);
  expect(new URL(work).pathname).toMatch(/^\/api\/v1\/cases\/[a-f0-9-]{36}\/workbench\/work$/);
  const reserved = reservation.postDataJSON();
  await expect(panel).toContainText("Lease · planned");
  const lease = await panel.getByText(/^Lease ID [a-f0-9-]{36}$/).innerText();
  await expect(panel).toContainText("Approved extensions · none");
  await expect(button(page, "Start trusted IDE")).toBeDisabled();
  await expect(panel.locator("pre")).toHaveText(exercise);
  await page.setViewportSize({ width: 320, height: 850 });
  await expect
    .poll(() =>
      panel.evaluate(
        (el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1,
      ),
    )
    .toBe(true);
  await page.setViewportSize({ width: 1280, height: 900 });
  await panel.getByRole("checkbox", { name: /I approve this training project/ }).check();
  if (profile === "unavailable") {
    await local("Start trusted IDE");
    await expect(panel).toContainText("Lease · failed", { timeout: 45000 });
    await expect(panel.getByRole("button", { name: "Publish reviewed copy" })).toHaveCount(0);
    await local("Back to Source");
    expect(submissions).toBe(0);
    expect(errors).toBe(0);
    return;
  }
  await local("Start trusted IDE");
  await expect(button(page, "Open editor tab")).toBeEnabled({ timeout: 45000 });
  const [guest] = await Promise.all([context.waitForEvent("page", { timeout: 30000 }), local("Open editor tab")]);
  await guest.bringToFront();
  // A fresh browser may ask about folder trust after Explorer appears.
  // Keep the guest restricted. Never accept a generic dialog or enable tasks.
  const trust = guest.locator(".monaco-dialog-box").filter({
    hasText: "Do you trust the authors of the files in this folder?",
  });
  await guest.addLocatorHandler(trust, async () => {
    expect(new URL(guest.url()).origin).toBe(guestOrigin);
    await trust.getByText("No, I don't trust the authors", { exact: true }).click();
  }, { times: 1 });
  const file = guest.locator(".monaco-list-row").filter({ hasText: "training.txt" }).first();
  await expect(guest.locator(".monaco-workbench").first()).toBeVisible({ timeout: 40000 });
  if (!(await file.isVisible())) await guest.keyboard.press("Control+Shift+e");
  await file.dblclick({ timeout: 25000 });
  const editor = guest
    .locator(".view-lines")
    .filter({ hasText: /Workbench\s+training/ })
    .first();
  await expect(editor).toBeVisible({ timeout: 35000 });
  expect(await guest.evaluate(() => window.opener === null)).toBe(true);
  expect(submissions).toBe(1);
  // An actionability check handles a late trust prompt. Keep this window
  // bounded for an editor that is already in restricted mode.
  await trust.waitFor({ state: "visible", timeout: 7500 }).catch(() => {});
  await editor.click();
  await expect(trust).toBeHidden();
  await guest.keyboard.press("Control+End");
  await guest.keyboard.press("ArrowUp");
  await guest.keyboard.press("End");
  await guest.keyboard.type(" checked");
  await expect(
    guest
      .locator(".view-lines")
      .filter({ hasText: /Review\s+ready\s+checked/ })
      .first(),
  ).toBeVisible();
  await editor.click();
  await expect(trust).toBeHidden();
  const tab = guest.locator(".tabs-container .tab.active").filter({ hasText: "training.txt" });
  await expect(tab).toBeVisible();
  await expect(tab).toHaveClass(/\bdirty\b/);
  const prepare = button(page, "Prepare copy");
  const backToSource = async () => {
    await guest.close({ runBeforeUnload: false });
    await local("Back to Source");
    const open = button(page, "Open member");
    await expect(prepare.or(open).first()).toBeVisible();
    if (!(await prepare.isVisible())) await open.click();
    await expect(prepare).toBeEnabled();
  };
  if (scenario === "dirty-cancel") {
    await page.bringToFront();
    const id = lease.slice("Lease ID ".length);
    let failRecovery = true;
    let closeResult = "";
    const calls: string[] = [];
    // Keep full-state storage unavailable for the dirty return. Also interrupt
    // one scoped preflight and lose the reply to the single confirmed close.
    await page.route(work, async (route) => {
      const body = route.request().postDataJSON();
      calls.push(body.action);
      if (body.action === "state" || (body.action === "recovery" && failRecovery)) {
        failRecovery = false;
        return route.fulfill({ status: 503, json: { code: "workbench_storage" } });
      }
      if (body.action.startsWith("ide_")) {
        expect(body.expected_revision).toBe(reserved.expected_revision);
        expect(body.generation).toBe(reserved.payload.expected_generation);
        expect(body.action === "ide_status" ? body.payload.lease_id : body.payload.id).toBe(id);
      }
      if (body.action !== "ide_close") return route.fallback();
      const response = await route.fetch({ maxRedirects: 0 });
      try {
        expect(response.ok()).toBe(true);
        const result = (await response.json()).result;
        expect(result.id).toBe(id);
        closeResult = result.status;
      } finally {
        await response.dispose();
      }
      return route.abort("failed");
    });
    await local("Refresh IDE status");
    await expect(panel).toContainText("No IDE command was sent.");
    expect(calls).toEqual(["recovery"]);
    await expect(button(page, "Reconcile lease")).toHaveCount(0);
    await expect(button(page, "Close guest")).toHaveCount(0);
    await expect(tab).toHaveClass(/\bdirty\b/);
    await local("Refresh IDE status");
    await expect(panel).toContainText("Lease · running");
    await expect(panel).toContainText(lease);
    expect(calls).toEqual(["recovery", "recovery", "ide_status"]);
    await expect(panel).toContainText("cannot confirm that the editor is reachable");
    await expect(panel).toContainText("Wait for the unsaved indicator");
    const [refusal] = await Promise.all([
      page.waitForResponse((response) => response.url() === work &&
        response.request().postDataJSON().action === "ide_changes"),
      local("Preview IDE changes"),
    ]);
    expect(refusal.status()).toBe(409);
    await expect(panel).toContainText("No valid change was verified.");
    await expect(button(page, "Publish reviewed copy")).toHaveCount(0);
    await expect(button(page, "Reconcile lease")).toHaveCount(0);
    await local("Refresh IDE status");
    await expect(panel).toContainText("Lease · running");
    await expect(panel).toContainText(lease);
    await local("Close guest");
    await expect(panel).toContainText("discard any unpublished changes?");
    await local("Cancel");
    await expect(tab).toHaveClass(/\bdirty\b/);
    expect(calls).not.toContain("ide_close");
    await local("Close guest");
    await local("Confirm close");
    await expect(panel).toContainText("Closure is unconfirmed.", { timeout: 30000 });
    expect(["closed", "cleanup_pending"]).toContain(closeResult);
    await expect(button(page, "Confirm close")).toHaveCount(0);
    await expect(button(page, "Confirm reconciliation")).toHaveCount(0);
    await local("Refresh IDE status");
    await expect(panel).toContainText(/Lease · (closed|cleanup pending)/, { timeout: 30000 });
    await expect(panel).toContainText(lease);
    if (await panel.getByText("Lease · cleanup pending", { exact: true }).isVisible()) {
      await expect(panel).toContainText("Cleanup is incomplete.");
      await expect(button(page, "Confirm reconciliation")).toHaveCount(0);
      await local("Reconcile lease");
      await local("Confirm reconciliation");
    }
    await expect(panel).toContainText("Lease · closed", { timeout: 30000 });
    await expect(panel).toContainText(lease);
    await expect(panel).toContainText("The original is unchanged.");
    await expect(button(page, "Publish reviewed copy")).toHaveCount(0);
    expect(calls.filter((action) => action === "ide_close")).toHaveLength(1);
    expect(calls).not.toContain("state");
    expect(calls).not.toContain("ide_publish");
    await page.unroute(work);
    await backToSource();
    await expect(button(page, "Open revision 1")).toHaveCount(0);
    await prepare.click();
    await expect(page.getByLabel("Edited source")).toHaveValue(exercise);
    expect(submissions).toBe(1);
    expect(errors).toBe(0);
    return;
  }
  await guest.keyboard.press("Control+s");
  await expect(tab).toBeVisible();
  await expect(guest.locator(".tabs-container .tab.dirty")).toHaveCount(0);
  await page.bringToFront();
  await local("Refresh IDE status");
  await expect(panel).toContainText("Lease · running");
  await expect(panel).toContainText(lease);
  await expect(button(page, "Open editor tab")).toHaveCount(0);
  await local("Preview IDE changes");
  const preview = panel.getByRole("region", { name: "IDE change preview" });
  await expect(preview.locator("pre")).toHaveText(["Review ready", edited]);
  await expect(preview).toContainText("Result SHA-256 " + sha(result));
  await expect(button(page, "Publish reviewed copy")).toBeDisabled();
  await preview.getByRole("checkbox", { name: /I reviewed this exact change.*discard any unsaved edits/ }).check();
  await local("Publish reviewed copy");
  await expect(panel).toContainText("Lease · published", { timeout: 30000 });
  await expect(panel).toContainText(lease);
  await expect(panel).toContainText("Review copy saved");
  await backToSource();
  const revision = (n: number) => page.getByRole("region", { name: "Reversible copies" })
    .getByRole("listitem").filter({ has: button(page, "Open revision " + n) });
  await expect(revision(1)).toContainText("SHA-256 " + sha(result));
  await prepare.click();
  await expect(page.getByLabel("Edited source")).toHaveValue(result);
  await page.getByLabel("Change reason").fill("Restore the fixed training example.");
  await page.getByLabel("Rollback target").selectOption({ label: "Original member" });
  await click("Preview rollback");
  await click("Confirm rollback");
  await expect(revision(2)).toContainText("SHA-256 " + sha(exercise));
  await prepare.click();
  await expect(page.getByLabel("Edited source")).toHaveValue(exercise);
  expect(submissions).toBe(1);
  expect(errors).toBe(0);
});
