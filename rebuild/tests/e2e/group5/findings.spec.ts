import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

function supplied(kind: string, records: Record<string, unknown>[]) {
  return {
    name: kind + ".json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({ version: 1, kind, records })),
  };
}
const exchange = supplied(
  "exchange",
  [1, 2].map((attempt) => ({
    id: "sample-" + attempt,
    entity: "handbook",
    method: "GET",
    attempt,
    status: 200,
    variant: "original",
    omissions: ["body", "headers"],
    recorded_at: attempt === 1 ? "2026-12-26T02:03:04+02:00" : "2026-12-26T00:04:04Z",
  })),
);
const logs = supplied("json_logs", [
  {
    event_id: "e1",
    entity: "demo",
    event_type: "login",
    outcome: "failure",
    ground_truth: "positive",
    timestamp: "2026-12-26T02:00:01+02:00",
    arrival: "2026-12-26T00:00:02Z",
  },
  { event_id: "e2", entity: "demo", event_type: "login", outcome: "success", ground_truth: "negative" },
  { event_id: "e3", event_type: "login" },
  { event_id: "e4", entity: "other", event_type: "login", outcome: "failure", ground_truth: "negative" },
]);

test("supplied findings, event revisions and scoped suggestion decisions", async ({ page, baseURL }) => {
  if (process.env.OF_GROUP5_FINDINGS !== "yes") throw new Error("Disposable findings fixture required.");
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
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      errors++;
      return route.abort();
    }
    return route.continue();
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
  await page.locator("#case-title").fill("Findings training " + randomUUID());
  await button(page, "Create case").click();
  await page.locator("#evidence-files").setInputFiles([exchange, logs]);
  await button(page, "Upload evidence").click();
  await expect(page.getByText("Committed 2 origins.")).toBeVisible();
  const click = async (name: string) => button(page, name).click();
  const select = async (name: string, value: string) =>
    page.getByRole("combobox", { name, exact: true }).selectOption(value);
  const fill = async (name: string, value: string) => page.getByLabel(name, { exact: true }).fill(value);
  const panel = page.getByRole("region", { name: "Case findings" });
  const timeline = panel.getByRole("region", { name: "Finding history" });
  const inspect = async (kind: string) => {
    const original = panel.getByRole("combobox", { name: "Supplied original" });
    const option = original.locator("option").filter({ hasText: kind + ".json" });
    await original.selectOption({ label: await option.innerText() });
    await select("Reader", kind);
    await click("Inspect original");
    await expect(panel.getByRole("combobox", { name: "Observation" })).toBeVisible();
  };
  // Hold the real initial read so an immediate section change cannot race the response.
  const caseId = new URL(page.url()).searchParams.get("id");
  expect(caseId).toBeTruthy();
  const work = `**/api/v1/cases/${caseId}/workbench/work`;
  const waiting = page.getByText("This section is busy. Try switching again when it’s ready.", { exact: true });
  const editing = page.getByText("Finish or discard the current edit before switching sections.", { exact: true });
  let release!: () => void;
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await page.route(
    work,
    async (route) => {
      await held;
      await route.fallback();
    },
    { times: 1 },
  );
  try {
    const [request] = await Promise.all([
      page.waitForRequest(work),
      button(page, "Case findings").press("Enter"),
    ]);
    expect(request.postDataJSON().action).toBe("state");
    await expect(panel.locator(":scope > [aria-busy]")).toHaveAttribute("aria-busy", "true");
    await click("Evidence and notes");
    await expect(waiting).toBeVisible();
    await expect(editing).toHaveCount(0);
    await expect(panel).toHaveAttribute("data-case-dirty", "true");
  } finally {
    release();
  }
  await expect(panel.locator(":scope > [aria-busy]")).toHaveAttribute("aria-busy", "false");
  await expect(panel).toHaveAttribute("data-case-dirty", "false");
  await expect(waiting).toHaveCount(0);
  await click("Evidence and notes");
  await expect(panel).toHaveCount(0);
  await click("Case findings");
  await inspect("exchange");
  await select("Observation", "1 · sample-1");
  await expect(panel).toContainText("source coverage");
  await click("New finding");
  await fill("Finding title", "Training status");
  await click("Evidence and notes");
  await expect(editing).toBeVisible();
  await expect(waiting).toHaveCount(0);
  await expect(panel.getByLabel("Finding title", { exact: true })).toHaveValue("Training status");
  await select("Severity", "high");
  await fill("Reason", "Initial supplied status appeared inconsistent.");
  await click("Confirm finding");
  await expect(timeline).toContainText("Revision 1");
  await expect(editing).toHaveCount(0);
  await click("Review finding");
  await expect(button(page, "Refresh findings")).toBeDisabled();
  await select("Review decision", "contradicts");
  await select("Severity", "low");
  await fill("Reason", "The supplied status agrees with the handbook.");
  await click("Confirm review");
  await expect(timeline).toContainText("Review · contradicts");
  await expect(timeline).toContainText("Severity high → low");
  await inspect("exchange");
  await select("Observation", "1 · sample-1");
  await expect(button(page, "Retest finding")).toBeDisabled();
  await select("Observation", "2 · sample-2");
  await click("Retest finding");
  await select("Retest outcome", "not_observed");
  await fill("Reason", "Later attempt had the expected status.");
  await click("Confirm retest");
  await expect(timeline).toContainText("Retest · not observed");
  await expect(timeline.getByRole("article")).toHaveCount(3);
  const scenarios = panel.getByRole("region", { name: "Saved scenarios" });
  for (const [i, mode] of ["replay", "shadow"].entries()) {
    await inspect("json_logs");
    await click("Compare events");
    await select("Comparison mode", mode);
    await select("Comparison field", "outcome");
    await select("Baseline value", "failure");
    await select("Candidate value", "success");
    await select("Filter field", "entity");
    await fill("Filter value", "demo");
    await click("Preview comparison");
    const preview = panel.getByRole("region", { name: "Event comparison" });
    await expect(preview).toContainText("1 excluded · 1 unknown filter results");
    await expect(preview).toContainText("2 of 3 evaluated · 1 unknown");
    if (i === 0) {
      await fill("Filter value", "other");
      await expect(button(page, "Confirm scenario revision")).toHaveCount(0);
      await fill("Filter value", "demo");
      await click("Preview comparison");
    }
    await click("Confirm scenario revision");
    await expect(scenarios.getByText("Revision " + (i + 1) + " · " + mode, { exact: false }).first()).toBeVisible();
  }
  await page.reload();
  await expect(scenarios).toContainText("Saved scenarios · 2");
  await page.setViewportSize({ width: 320, height: 850 });
  await expect
    .poll(() =>
      panel.evaluate(
        (el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1,
      ),
    )
    .toBe(true);
  await page.setViewportSize({ width: 1280, height: 900 });
  await button(page, "Evaluation").press("Enter");
  const evaluation = page.getByRole("region", { name: "Case evaluation" });
  const suggestions = evaluation.getByRole("region", { name: "Local suggestions" });
  const paired = evaluation.getByRole("region", { name: "Latest paired experiment" });
  const run = async () => {
    await click("Preview tuning");
    await expect(evaluation.getByRole("region", { name: "Synthetic experiment" })).toContainText(
      "Held-out answers remain unopened",
    );
    await expect(
      evaluation
        .getByRole("region", { name: "Synthetic experiment" })
        .getByRole("region", { name: "Held-out results" }),
    ).toHaveCount(0);
    await click("Confirm paired run");
    await expect(paired).toContainText("Held-out results");
  };
  await select("Suggestion scope", "documents");
  await click("Rank choices");
  await expect(suggestions).toContainText("No matching choices · exact-v1");
  await run();
  await expect(paired).toContainText("lexical-v1 · eligible");
  await expect(paired).toContainText("regression-v1 · rejected");
  await click("Choose challenger");
  await expect(button(page, "Refresh evaluation")).toBeDisabled();
  await expect(button(page, "Confirm promotion")).toBeDisabled();
  await select("Eligible challenger", "lexical-v1");
  await fill("Reason", "Improved held-out results on synthetic documents.");
  await click("Confirm promotion");
  await expect(suggestions).toContainText("Active rule · lexical-v1");
  await click("Rank choices");
  await expect(suggestions.getByRole("listitem")).toHaveText("Ready for Review · Choice 2");
  await select("Suggestion scope", "tasks");
  await click("Rank choices");
  await expect(suggestions).toContainText("No matching choices · exact-v1");
  await select("Suggestion scope", "detection");
  await run();
  await expect(paired).toContainText("lexical-v1 · inconclusive");
  await expect(button(page, "Choose challenger")).toHaveCount(0);
  await page.reload();
  await select("Suggestion scope", "documents");
  await expect(suggestions).toContainText("Active rule · lexical-v1");
  await click("Roll back rule");
  await fill("Reason", "Return to the baseline after the synthetic trial.");
  await click("Confirm rollback");
  await expect(suggestions).toContainText("Active rule · exact-v1");
  await expect(evaluation).toContainText("Run a fresh experiment");
  await click("Rank choices");
  await expect(suggestions).toContainText("No matching choices · exact-v1");
  await page.setViewportSize({ width: 320, height: 850 });
  await expect
    .poll(() =>
      evaluation.evaluate(
        (el) => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1,
      ),
    )
    .toBe(true);
  await page.evaluate(() => {
    window.dispatchEvent(new Event("focus"));
  });
  await expect(suggestions).toHaveCount(0);
  await expect(paired).toHaveCount(0);
  await expect(evaluation).toContainText("Refresh to check case access again.");
  expect(errors).toBe(0);
});
