import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";
import { createHash } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { basename, isAbsolute, join, relative, resolve } from "node:path";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const reason = "Synthetic recovery decision — keep supplied coverage.";
const hash = (data: Buffer) => createHash("sha256").update(data).digest("hex");

test("restore a reviewed Defense export in a fresh profile and reproduce the decision evidence", async ({
  page,
  baseURL,
}) => {
  const root = process.env.OF_GROUP3_DIR;
  const password = process.env.OF_GROUP3_PASSWORD;
  const path = process.env.OF_GROUP3_RESTORE_PATH ?? "";
  if (!baseURL || !password || !root || !path || !isAbsolute(path) || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable recovery fixture required");
  // Only decode the small invented file produced by recovery.spec.ts. The
  // production intake does not deserialize an untrusted package in the UI.
  const expected = process.env.OF_GROUP3_RESTORE_SHA256 ?? "";
  if (!/^recovery-[a-f0-9-]{36}\.json$/.test(basename(path)) || !/^[a-f0-9]{64}$/.test(expected))
    throw new Error("Pinned recovery fixture required");
  const info = await lstat(path);
  if (!info.isFile() || info.nlink !== 1 || info.size === 0 || info.size > 1 << 20 ||
      relative(resolve(path), await realpath(path)) !== "") throw new Error("Expected the small exported fixture");
  const bytes = await readFile(path);
  expect(bytes.length).toBe(info.size);
  expect(hash(bytes)).toBe(expected);
  const bundle = JSON.parse(bytes.toString("utf8"));
  const snapshot = bundle.base.metadata.snapshot;
  const title = snapshot.case.title;
  const caseId = bundle.header.case_id;
  expect(title).toMatch(/^Recovery fixture [a-f0-9-]{36}$/);
  expect(caseId).toMatch(/^[a-f0-9-]{36}$/);
  expect(basename(path)).toBe("recovery-" + caseId + ".json");
  expect(bundle.format).toBe("omniforge-case-v3");
  expect(bundle.appendix.operations).toEqual([]);
  expect(bundle.appendix.entries).toHaveLength(2);
  const saved = bundle.appendix.entries.find((e: { kind: string }) => e.kind === "comparison");
  const original = snapshot.origins[0];
  expect(original.original_name).toBe("service-events.jsonl");
  const source = Buffer.from(bundle.base.originals[original.sha256], "base64");
  expect(hash(source)).toBe(original.sha256);

  // Edge can evict the inspector's copy of a no-store response during
  // navigation. Observe a clone as the application receives each reply.
  const replies: unknown[] = [];
  await page.exposeFunction("observeRestoreReply", (reply: unknown) => { replies.push(reply); });
  await page.addInitScript(() => {
    const send = window.fetch.bind(window);
    window.fetch = async (...args) => {
      const response = await send(...args);
      const url = new URL(response.url);
      if (url.origin === location.origin && /^\/api\/v1\/cases\/restore(?:\/preview)?$/.test(url.pathname)) {
        const view = window as unknown as { observeRestoreReply: (reply: unknown) => Promise<void> };
        await view.observeRestoreReply(await response.clone().json());
      }
      return response;
    };
  });
  let previews = 0,
    restores = 0,
    blocked = 0;
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.name));
  await page.route("**/*", (route) => {
    const req = route.request(),
      url = new URL(req.url());
    if (
      url.origin !== new URL(baseURL).origin ||
      url.pathname.startsWith("/api/v1/ai/") ||
      (/\/defense\/(?:sources|operations)(?:\/|$)/.test(url.pathname) && req.method() !== "GET")
    ) {
      blocked++;
      return route.abort();
    }
    if (url.pathname === "/api/v1/cases/restore/preview") previews++;
    if (url.pathname === "/api/v1/cases/restore") restores++;
    return route.continue();
  });

  await test.step("initialize or sign in to the empty disposable destination", async () => {
    const response = await page.request.get("/api/auth/status", { maxRedirects: 0 });
    expect(response.status()).toBe(200);
    const mode = await response.json();
    expect(mode).toMatchObject({ integrated: true, defense: true });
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
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    await expect(page.getByText("No cases in this workspace", { exact: true })).toBeVisible();
    await button(page, "Restore package").press("Enter");
    await expect(page.getByText(/Packages are unencrypted/)).toBeVisible();
  });

  const file = page.locator("#case-package");
  const review = page.getByRole("region", { name: "Package review" });
  const accept = page.getByRole("checkbox", { name: /^I reviewed this unencrypted file/ });
  const restore = button(page, "Restore case");
  async function preview() {
    await file.setInputFiles(path);
    const [response] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === "/api/v1/cases/restore/preview"),
      button(page, "Preview package").press("Enter"),
    ]);
    expect(response.status()).toBe(200);
    await expect.poll(() => replies.length).toBe(previews);
    const checked = replies[previews - 1];
    expect(checked).toMatchObject({
      case_id: caseId,
      title,
      revision: 2,
      format: bundle.format,
      sha256: hash(bytes),
      associations: 1,
      artifacts: 1,
      notes: 0,
      total_bytes: source.length,
      package_bytes: bytes.length,
      base_format: bundle.header.base_format,
      base_bytes: bundle.header.base_size,
      contains_investigation_history: bundle.header.base_format === "omniforge-case-v2",
      appendix_bytes: bundle.header.appendix_size,
      appendix_sha256: bundle.header.appendix_sha256,
      defense_entries: 2,
      defense_exposures: 1,
      defense_operations: 0,
    });
    for (const text of [
      title,
      caseId,
      hash(bytes),
      bundle.header.appendix_sha256,
      bytes.length + " bytes",
      "Saved records · 2",
      "Files marked as reviewed · 1",
      "Operation summaries · 0",
      "No jobs restart",
    ])
      await expect(review).toContainText(text);
    await expect(review).not.toContainText(reason);
    await expect(accept).not.toBeChecked();
    await expect(restore).toBeDisabled();
  }
  await test.step("verify preview and invalidate consent when the file changes", async () => {
    await preview();
    await page.setViewportSize({ width: 320, height: 920 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
    await accept.press("Space");
    await expect(restore).toBeEnabled();
    await file.setInputFiles({ name: "empty.json", mimeType: "application/json", buffer: Buffer.alloc(0) });
    await expect(review).toHaveCount(0);
    await expect(restore).toHaveCount(0);
    await expect(button(page, "Preview package")).toBeDisabled();
    expect([previews, restores]).toEqual([1, 0]);
    await page.setViewportSize({ width: 1280, height: 920 });
  });
  await test.step("restore the exact confirmed package once", async () => {
    await preview();
    await accept.check();
    const [response] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === "/api/v1/cases/restore"),
      restore.press("Enter"),
    ]);
    expect(response.status()).toBe(201);
    expect(response.request().headers()["x-omniforge-package-sha256"]).toBe(hash(bytes));
    await expect.poll(() => replies.length).toBe(3);
    expect(replies[2]).toMatchObject({ id: caseId, title, revision: 2 });
    await page.waitForURL((url) => url.searchParams.get("id") === caseId);
    await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible();
    expect([previews, restores]).toEqual([2, 1]);
  });
  const endpoint = "/defense/comparisons/" + saved.id;
  await test.step("reopen both rules and the recorded decision", async () => {
    await page.reload();
    await button(page, "Detection").click();
    await button(page, "History 1").click();
    const [response] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname.endsWith(endpoint)),
      page.getByRole("button", { name: /^Reopen Service start review · revision / }).click(),
    ]);
    expect(response.status()).toBe(200);
    const comparison = await response.json();
    expect(comparison).toMatchObject({
      case_id: caseId,
      id: saved.id,
      revision: 2,
      digest: saved.body.digest,
      restored: true,
      baseline: saved.body.selection.baseline,
      candidate: saved.body.selection.candidate,
      decisions: [{ decision: "keep_baseline", reason }],
    });
    expect(comparison.result).toEqual(saved.body.result);
    await expect(page.getByRole("listitem").getByText(reason, { exact: true })).toBeVisible();
    await expect(
      page.getByText("The candidate removes one false alarm and misses one additional positive.", { exact: true }),
    ).toBeVisible();
    await expect(page.getByText("8 in common", { exact: true })).toBeVisible();
  });
  await test.step("check both changed ranges in the restored original", async () => {
    for (const event of ["P3", "N2"]) {
      const row = saved.body.result.rows.find((r: { event_id: string }) => r.event_id === event);
      const expected = source.subarray(row.start, row.end);
      expect(hash(expected)).toBe(row.sha256);
      const open = page.getByRole("button", { name: new RegExp("^" + event + " ") });
      await open.press("Enter");
      const inspector = page.getByRole("region", { name: "Verified original" });
      await expect(inspector).toContainText("service-events.jsonl · bytes [" + row.start + ", " + row.end + ")");
      expect(await inspector.locator("mark").textContent()).toBe(expected.toString("utf8"));
      await inspector.getByText("Citation details").click();
      await expect(inspector).toContainText(row.sha256);
      await button(page, "Back to results").click();
      await expect(open).toBeFocused();
    }
  });
  await test.step("rerun locally only on explicit request", async () => {
    const [replay] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname.endsWith(endpoint + "/rerun")),
      button(page, "Rerun").click(),
    ]);
    expect(replay.status()).toBe(200);
    expect(await replay.json()).toMatchObject({
      rerun_of: saved.id,
      digest: saved.body.digest,
      result: { result_sha256: saved.body.result.result_sha256 },
    });
    await expect(page.getByText(/Reproduced the saved result/)).toBeVisible();
  });
  expect([previews, restores, blocked]).toEqual([2, 1, 0]);
  expect(errors).toEqual([]);
});
