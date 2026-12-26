import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const sha256 = (content: string) => createHash("sha256").update(content, "utf8").digest("hex");
const reason = "Résumé of synthetic review — **keep the baseline**";

test("case reports verify the preview, reauthorize download and retire private text", async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable fixture required");
  const errors: string[] = [];
  let blocked = 0;
  let downloads = 0;
  let requests = 0;
  let fault = "";
  let prior: Record<string, unknown> = {};
  page.on("pageerror", (error) => errors.push(error.name));
  page.on("download", () => downloads++);
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      blocked++;
      return route.abort();
    }
    if (url.pathname.endsWith("/defense/case-report")) {
      requests++;
      expect(request.method()).toBe("POST");
      expect(url.search).toBe("");
      if (fault === "revoked") return route.fulfill({ status: 403, json: { code: "grant_required" } });
      if (fault === "tampered") return route.fulfill({ json: { ...prior, sha256: "0".repeat(64) } });
      if (fault === "changed") {
        const content = prior.content + "\n";
        return route.fulfill({ json: { ...prior, content, sha256: sha256(content) } });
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
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Report fixture " + randomUUID());
  await button(page, "Create case").click();
  await button(page, "Detection").click();
  await button(page, "Attach 8-event sample").click();
  await expect(page.getByText(/Eight invented service events attached/)).toBeVisible();
  await button(page, "Preview data quality").click();
  await button(page, "Freeze and compare").click();
  await page.locator("#detection-reason").fill(reason);
  await button(page, "Record decision").click();
  await expect(page.getByRole("listitem").getByText(reason, { exact: true })).toBeVisible();
  await button(page, "Case report").press("Enter");
  const preview = button(page, "Preview report");
  const owner = page.getByRole("checkbox", { name: "Include owner text" });
  const text = page.getByRole("textbox", { name: "Report text" });
  const panel = page.getByRole("region", { name: "Verified report preview" });

  async function inspect(format: "markdown" | "json", privateText: boolean) {
    const [response] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname.endsWith("/defense/case-report")),
      preview.press("Enter"),
    ]);
    expect(response.status()).toBe(200);
    const body = await response.json();
    expect(response.request().postDataJSON()).toEqual({
      expected_case_revision: body.case_revision, format, include_owner_text: privateText,
    });
    expect(body).toMatchObject({ format, include_owner_text: privateText, sha256: sha256(body.content) });
    await expect(text).toHaveValue(body.content);
    await expect(text).toHaveJSProperty("readOnly", true);
    await expect(panel).toContainText(body.sha256);
    await expect(panel.locator("a, img, strong")).toHaveCount(0);
    prior = body;
    return body;
  }

  await test.step("redacted Markdown requires separate preview and save actions", async () => {
    await expect(owner).not.toBeChecked();
    await expect(page.getByRole("radio", { name: "Markdown" })).toBeChecked();
    expect(requests).toBe(0);
    const body = await inspect("markdown", false);
    expect(body.content).toContain("[redacted]");
    expect(body.content).not.toContain(reason);
    expect(downloads).toBe(0);
    const [file] = await Promise.all([page.waitForEvent("download"), button(page, "Download Markdown").click()]);
    expect(file.suggestedFilename()).toBe("case-review-redacted-" + body.sha256.slice(0, 12) + ".md");
    expect(await readFile(await file.path(), "utf8")).toBe(body.content);
    expect(requests).toBe(2);
    await page.setViewportSize({ width: 320, height: 920 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
    await page.setViewportSize({ width: 1280, height: 920 });
  });

  await test.step("private JSON is explicit, literal and discarded on scope changes", async () => {
    await owner.check();
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(/Private report\. Your questions/)).toBeVisible();
    await page.getByRole("radio", { name: "JSON" }).check();
    const body = await inspect("json", true);
    const report = JSON.parse(body.content);
    expect(report.sensitivity).toBe("private_owner_text");
    expect(report.comparisons[0].decisions[0].reason).toBe(reason);
    expect(downloads).toBe(1);
    const [file] = await Promise.all([page.waitForEvent("download"), button(page, "Download JSON").click()]);
    expect(file.suggestedFilename()).toBe("case-review-private-" + body.sha256.slice(0, 12) + ".json");
    expect(await readFile(await file.path(), "utf8")).toBe(body.content);
    await button(page, "Clear preview").click();
    await expect(panel).toHaveCount(0);
    await expect(owner).not.toBeChecked();
    await expect(preview).toBeFocused();
    await owner.check();
    await inspect("json", true);
    await button(page, "Advisories").click();
    await button(page, "Case report").click();
    await expect(owner).not.toBeChecked();
    await expect(panel).toHaveCount(0);
  });

  // Negative controls are injected only after both real fixture formats passed.
  await test.step("reject changed bytes, a bad digest and a newly denied download", async () => {
    await inspect("markdown", false);
    fault = "changed";
    await button(page, "Download Markdown").click();
    await expect(page.getByText(/The report changed/)).toBeVisible();
    await expect(panel).toHaveCount(0);
    fault = "tampered";
    await preview.click();
    await expect(page.getByText(/Report verification failed/)).toBeVisible();
    await expect(panel).toHaveCount(0);
    fault = "";
    await inspect("markdown", false);
    fault = "revoked";
    await button(page, "Download Markdown").click();
    await expect(page.getByText(/You no longer have permission/)).toBeVisible();
    await expect(panel).toHaveCount(0);
  });
  expect(downloads).toBe(2);
  expect(errors).toEqual([]);
  expect(blocked).toBe(0);
});
