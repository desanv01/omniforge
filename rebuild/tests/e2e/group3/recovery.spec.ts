import { createHash, randomUUID } from "node:crypto";
import { lstat, readFile, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const hash = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const reason = "Synthetic recovery decision — keep supplied coverage.";

test("recovery reviews exact private contents and downloads the confirmed v3 package", async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  const root = process.env.OF_GROUP3_DIR;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !isAbsolute(root) || root.length > 512 || root.startsWith("\\\\") ||
      resolve(root) === dirname(resolve(root)) || !(await lstat(root)).isDirectory() ||
      relative(resolve(root), await realpath(root)) !== "")
    throw new Error("Disposable fixture required");
  const errors: string[] = [];
  let blocked = 0;
  let reviews = 0;
  let saves = 0;
  let reviewedHash = "";
  let downloads = 0;
  let fault = "";
  let fixture: Buffer | undefined;
  let ownerGate: Promise<void> | undefined;
  let ownerChecks = 0;
  page.on("pageerror", (error) => errors.push(error.name));
  page.on("download", () => downloads++);
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/") || url.pathname.includes("/restore")) {
      blocked++;
      return route.abort();
    }
    if (ownerGate && url.pathname === "/api/auth/session") {
      ownerChecks++;
      await ownerGate;
    }
    const review = url.pathname.endsWith("/recovery-review");
    const save = url.pathname.endsWith("/recovery-package");
    if (review || save) {
      expect(request.method()).toBe("GET");
      expect(url.search).toBe("?expected_revision=2");
      if (review) reviews++;
      if (save) {
        saves++;
        expect(request.headers()["x-omniforge-package-sha256"]).toBe(reviewedHash);
      }
      if (save && fault === "denied") return route.fulfill({ status: 403, json: { code: "grant_required" } });
      if (save && fault === "changed" && fixture) {
        // Keep the exact approved header and length. A header-only check
        // would fail to catch this single-byte change.
        const altered = Buffer.from(fixture);
        altered[altered.length - 1] = 32;
        return route.fulfill({
          body: altered, contentType: "application/json", headers: { "X-OmniForge-Package-SHA256": hash(fixture) },
        });
      }
    }
    return route.continue();
  });

  const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
  expect(status.status()).toBe(200);
  expect(await status.json()).toMatchObject({ initialized: true, integrated: true, defense: true });
  await page.goto("/login/");
  await page.locator("#password").fill(password);
  await page.locator("#agree-terms").click();
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  const title = "Recovery fixture " + randomUUID();
  await button(page, "New case").click();
  await page.locator("#case-title").fill(title);
  await button(page, "Create case").click();
  await button(page, "Detection").click();
  await button(page, "Attach 8-event sample").click();
  await expect(page.getByText(/Eight invented service events attached/)).toBeVisible();
  await button(page, "Preview data quality").click();
  await button(page, "Freeze and compare").click();
  await page.locator("#detection-reason").fill(reason);
  await button(page, "Record decision").click();
  await expect(page.getByRole("listitem").getByText(reason, { exact: true })).toBeVisible();
  await button(page, "Recovery").press("Enter");
  const preview = button(page, "Preview recovery package");
  const panel = page.getByRole("region", { name: "Recovery package contents" });
  const accept = page.getByRole("checkbox", { name: "I will keep this unencrypted package private" });
  const save = button(page, "Download recovery package");

  async function review() {
    const [response] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname.endsWith("/recovery-review")),
      preview.press("Enter"),
    ]);
    expect(response.status()).toBe(200);
    const checked = await response.json();
    expect(checked).toMatchObject({
      title, revision: 2, format: "omniforge-case-v3", associations: 1, artifacts: 1, notes: 0,
      defense_entries: 2, defense_exposures: 1, defense_operations: 0, confirmation: checked.sha256,
    });
    expect(checked.case_id).toBe(new URL(page.url()).searchParams.get("id"));
    reviewedHash = checked.sha256;
    expect(checked.contains_investigation_history).toBe(checked.base_format === "omniforge-case-v2");
    await expect(panel).toContainText(title);
    await expect(panel).toContainText(checked.sha256);
    await expect(panel).toContainText(checked.appendix_sha256);
    await expect(panel).toContainText("Vault credentials");
    await expect(panel).not.toContainText(reason);
    await expect(accept).not.toBeChecked();
    await expect(save).toBeDisabled();
    return checked;
  }

  await test.step("review and consent are explicit and expire on clear, refresh and tab changes", async () => {
    await expect(preview).toBeVisible();
    expect([reviews, saves, downloads]).toEqual([0, 0, 0]);
    await review();
    await accept.press("Space");
    await expect(save).toBeEnabled();
    await review();
    await button(page, "Clear preview").click();
    await expect(panel).toHaveCount(0);
    await expect(preview).toBeFocused();
    await review();
    await accept.check();
    await button(page, "Case report").click();
    await button(page, "Recovery").click();
    await expect(panel).toHaveCount(0);
    expect([saves, downloads]).toEqual([0, 0]);
  });

  await test.step("verify the downloaded file, both sections, evidence bytes and decision", async () => {
    const checked = await review();
    await page.setViewportSize({ width: 320, height: 920 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
    await page.setViewportSize({ width: 1280, height: 920 });
    await accept.check();
    const [download] = await Promise.all([page.waitForEvent("download"), save.press("Enter")]);
    expect(download.suggestedFilename()).toBe("recovery-" + checked.case_id + ".json");
    fixture = await readFile(await download.path());
    expect(fixture.length).toBe(checked.package_bytes);
    expect(hash(fixture)).toBe(checked.sha256);
    // Only parse this small invented fixture. The product browser does not
    // decode a potentially 128 MiB package into a JSON object graph.
    expect(fixture.length).toBeLessThan(1 << 20);
    const bundle = JSON.parse(fixture.toString("utf8"));
    expect(bundle.format).toBe(checked.format);
    expect(bundle.header).toMatchObject({
      case_id: checked.case_id, case_revision: 2, base_format: checked.base_format,
      base_size: checked.base_bytes, appendix_size: checked.appendix_bytes, appendix_sha256: checked.appendix_sha256,
    });
    expect(hash(Buffer.from(JSON.stringify(bundle.header)))).toBe(bundle.header_sha256);
    const start = fixture.indexOf(10) + 1;
    expect(start).toBeGreaterThan(0);
    expect(hash(fixture.subarray(start, start + checked.base_bytes))).toBe(bundle.header.base_sha256);
    expect(hash(fixture.subarray(-checked.appendix_bytes - 2, -2))).toBe(checked.appendix_sha256);
    expect(bundle.base.metadata.snapshot.case.title).toBe(title);
    const origin = bundle.base.metadata.snapshot.origins[0];
    expect(origin.original_name).toBe("service-events.jsonl");
    const original = Buffer.from(bundle.base.originals[origin.sha256], "base64");
    expect(hash(original)).toBe(origin.sha256);
    expect(original.length).toBe(checked.total_bytes);
    expect(original.toString("utf8").trim().split("\n")).toHaveLength(8);
    expect(bundle.appendix.entries).toHaveLength(2);
    expect(bundle.appendix.entries).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "comparison" }),
      expect.objectContaining({ kind: "decision", body: expect.objectContaining({ reason }) }),
    ]));
    expect(bundle.appendix.exposures).toEqual([expect.objectContaining({ sha256: origin.sha256 })]);
    expect(bundle.appendix.operations).toEqual([]);
    expect(JSON.stringify(bundle.appendix)).not.toMatch(/"(authority_pin|approval_digest|credential_generation|key_hash)":/);
    expect([saves, downloads]).toEqual([1, 1]);

    // Carry only this exact synthetic case into a separate restore test.
    expect(checked.case_id).toMatch(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
    const retained = join(resolve(root), "recovery-" + checked.case_id + ".json");
    expect(dirname(retained)).toBe(resolve(root));
    await writeFile(retained, fixture, { flag: "wx", mode: 0o600 });
    expect(hash(await readFile(retained))).toBe(checked.sha256);
  });

  await test.step("a verified package cannot download during pending owner revalidation", async () => {
    const checked = await review();
    await accept.check();
    // Delay only the return of the real Web Crypto result for this package.
    await page.evaluate((size: number) => {
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      Object.defineProperty(crypto.subtle, "digest", {
        configurable: true,
        async value(...args: Parameters<SubtleCrypto["digest"]>) {
          const result = await digest(...args);
          if (args[0] === "SHA-256" && args[1].byteLength === size) {
            Reflect.deleteProperty(crypto.subtle, "digest");
            document.documentElement.setAttribute("data-recovery-held", "true");
            await new Promise<void>((resolve) => {
              window.addEventListener("release-recovery", () => resolve(), { once: true });
            });
            document.documentElement.removeAttribute("data-recovery-held");
          }
          return result;
        },
      });
    }, checked.package_bytes);
    await save.click();
    await expect(page.locator("html")).toHaveAttribute("data-recovery-held", "true");
    let resumeOwner!: () => void;
    ownerGate = new Promise<void>((resolve) => { resumeOwner = resolve; });
    try {
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      await expect.poll(() => ownerChecks).toBeGreaterThan(0);
      await expect(page.getByText("Checking case access…", { exact: true })).toBeVisible();
      const hidden = page.locator("[hidden] button").filter({ hasText: "Preview recovery package" });
      await expect(hidden).toBeDisabled();
      expect(await page.evaluate(() => document.hidden)).toBe(false);
      await page.evaluate(() => window.dispatchEvent(new Event("release-recovery")));
      await expect(hidden).toBeEnabled();
      expect([saves, downloads]).toEqual([2, 1]);
    } finally {
      ownerGate = undefined;
      resumeOwner();
    }
    await expect(preview).toBeVisible();
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(/Package digest verified/)).toHaveCount(0);
    expect(downloads).toBe(1);
  });

  await test.step("reject altered content and an access denial after preview", async () => {
    fault = "changed";
    await review();
    await accept.check();
    await save.click();
    await expect(page.getByText("The returned record did not match the request. Refresh and check the original.",
      { exact: true })).toBeVisible();
    await expect(panel).toHaveCount(0);
    fault = "denied";
    await review();
    await accept.check();
    await save.click();
    await expect(page.getByText(/You no longer have permission/)).toBeVisible();
    await expect(panel).toHaveCount(0);
    expect([saves, downloads]).toEqual([4, 1]);
  });
  expect(errors).toEqual([]);
  expect(blocked).toBe(0);
});
