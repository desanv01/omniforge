import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";
import { randomUUID } from "node:crypto";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const combo = (page: Page, name: string) => page.getByRole("combobox", { name, exact: true });
const field = (page: Page, name: string) => page.getByRole("textbox", { name, exact: true });
function fixture(name: string, rows: string[][], duplicateFirst = false) {
  const raw =
    rows
      .map(([event_id, label, operation], i) =>
        JSON.stringify({
          event_id,
          label,
          occurred_at: "2026-01-02T00:0" + i + ":00+00:00",
          ...(event_id === "T1" ? { ingested_at: "2026-01-01T23:59:59Z" } : {}),
          fields: { operation, service: "svc-" + event_id },
        }),
      )
      .join("\n") + "\n";
  const repeated = duplicateFirst ? raw.slice(0, raw.indexOf("\n") + 1) : "";
  return { name, mimeType: "application/x-ndjson", buffer: Buffer.from(raw + repeated) };
}
async function selectFile(page: Page, control: string, name: string) {
  const input = combo(page, control);
  const value = await input.locator("option").filter({ hasText: name }).getAttribute("value");
  if (!value) throw new Error("Missing synthetic original");
  await input.selectOption(value);
}
async function post(page: Page, path: string, name: string) {
  const trigger = button(page, name);
  await expect(trigger).toBeEnabled();
  const [response] = await Promise.all([
    page.waitForResponse(
      (r) => new URL(r.url()).pathname.endsWith("/defense/" + path) && r.request().method() === "POST",
      { timeout: 15_000 },
    ),
    trigger.click(),
  ]);
  expect(response.status(), name).toBe(200);
  return response.json();
}
async function save(page: Page, slot: string, parent?: string) {
  await field(page, slot + " reason").fill("Freeze the synthetic " + slot + " for review");
  const item = await post(
    page,
    parent ? "library/" + parent + "/revisions" : "library",
    "Save " + slot + (parent ? " v2" : ""),
  );
  await expect(
    page.getByRole("heading", { name: new RegExp("^" + slot + " · Saved v" + item.revision + "$", "i") }),
  ).toBeVisible();
  return item;
}

async function reviewOmissions(page: Page) {
  const panel = page.getByRole("region", { name: "Dataset exclusions" });
  const check = panel.getByRole("checkbox");
  await expect(check).toHaveCount(0);
  const result = await post(page, "library/exclusions", "Review exclusions");
  expect(result.excluded).toEqual([expect.objectContaining({ event_id: "E1", split: "evaluation", reason: "duplicate" })]);
  expect(Object.keys(result.excluded[0]).sort()).toEqual(["end", "event_id", "reason", "sha256", "split", "start"]);
  expect(JSON.stringify(result)).not.toMatch(/"label|projection_sha256|private_field|svc-|"(E2|E3|benign|attack|unknown)"/);
  await expect(panel.getByRole("listitem")).toContainText("E1 · Duplicate event");
  await expect(panel.getByRole("listitem")).toContainText("Evaluation · bytes [");
  await expect(check).not.toBeChecked();
  await check.press("Space");
  await expect(check).toBeChecked();
  return result;
}

test("Evidence lab preserves corrected labels, replay and historical versions", async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable fixture required");
  const errors: string[] = [];
  let blocked = 0;
  page.on("pageerror", (e) => errors.push(e.name));
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      blocked++;
      return route.abort();
    }
    return route.continue();
  });
  await test.step("create a disposable case and import two separate event sets", async () => {
    const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
    expect(status.status()).toBe(200);
    expect(await status.json()).toMatchObject({ initialized: true, integrated: true, defense: true });
    await page.goto("/login/");
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Evidence lab " + randomUUID());
    await button(page, "Create case").click();
    await page.locator("#evidence-files").setInputFiles([
      fixture("held.jsonl", [
        ["E1", "unknown", "start"],
        ["E2", "benign"],
        ["E3", "attack", "audit"],
      ], true),
      fixture("tuning.jsonl", [
        ["T1", "attack", "audit"],
        ["T2", "benign", "stop"],
      ]),
    ]);
    await button(page, "Upload evidence").click();
    await expect(page.getByText("Committed 2 origins.", { exact: true })).toBeVisible();
    await button(page, "Detection").click();
    await expect(button(page, "Evidence lab")).toBeEnabled();
    await button(page, "Evidence lab").press("Enter");
  });
  const dataset = await test.step("freeze the source map and evaluation split before seeing labels", async () => {
    await selectFile(page, "Evaluation file", "held.jsonl");
    await page.getByText("Time window, field mapping and tuning file", { exact: true }).click();
    for (const [i, [logical, source]] of [
      ["action", "operation"],
      ["service", "service"],
    ].entries()) {
      await button(page, "Map field").click();
      await field(page, "Rule field").nth(i).fill(logical);
      await field(page, "Source field").nth(i).fill(source);
    }
    const profile = await save(page, "profile");
    expect(profile.spec.options.field_map).toEqual({ action: "operation", service: "service" });
    await page.getByText(/^Profile v1 · 4 rows/).click();
    await expect(page.getByRole("heading", { name: "Primary dispositions · 4 supplied" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Overlapping flags · 3 accepted" })).toBeVisible();
    await button(page, "Dataset").click();
    await field(page, "dataset reason").fill("Review the exact exclusions");
    await expect(button(page, "Save dataset")).toBeDisabled();
    const standalone = await reviewOmissions(page);
    expect(standalone.tuning).toBeNull();
    expect(standalone).not.toHaveProperty("clock_disagreements");
    await expect(button(page, "Save dataset")).toBeEnabled();
    await selectFile(page, "Separate tuning file", "tuning.jsonl");
    await expect(button(page, "Save dataset")).toBeDisabled();
    await expect(page.getByRole("list", { name: "Excluded events" })).toHaveCount(0);
    const report = await post(page, "analyses/preview", "Check tuning quality");
    expect(report.accepted).toBe(2);
    expect(report.quality.clock_disagreement).toBe(1);
    await expect(button(page, "Save dataset")).toBeDisabled();
    const reviewed = await reviewOmissions(page);
    expect(reviewed.clock_disagreements).toEqual({ evaluation: 0, tuning: 1 });
    expect(reviewed.review_sha256).not.toBe(standalone.review_sha256);
    const first = await save(page, "dataset");
    expect(first).toMatchObject({
      revision: 1,
      prior_exposure: false,
      evaluation_reviewed: false,
      snapshot: { evaluation: 3, tuning: 2, excluded: 1, split_sha256: reviewed.split_sha256 },
    });
    return first;
  });
  await test.step("save the baseline and deliberately apply one local tuning suggestion", async () => {
    await button(page, "Rules").click();
    const baseline = await save(page, "baseline");
    await field(page, "Fields for suggestions").fill("action");
    const proposal = await post(page, "analyses/suggest", "Suggest conditions");
    expect(proposal).toMatchObject({
      status: "proposed",
      baseline_rule_sha256: baseline.snapshot.normalized_sha256,
      added_conditions: [{ field: "action", value: "audit" }],
    });
    await button(page, "Replace candidate draft").click();
    const candidate = await save(page, "candidate");
    expect(candidate.spec.rule).toEqual(proposal.candidate);
  });

  await test.step("viewing an original retires fresh evaluation even before any correction", async () => {
    await button(page, "Dataset").click();
    await page.getByText(/^Correct evaluation labels/).click();
    await combo(page, "Event").selectOption("E1");
    await expect(page.getByText(/Opening the original exposes its label/)).toBeVisible();
    await button(page, "Open original").click();
    const passage = page.getByRole("region", { name: "Verified source passage" });
    await expect(passage.locator("pre")).toContainText('"label":"unknown"');
    await button(page, "Version history").click();
    await page.getByRole("button", { name: /dataset · v1 · Current/i }).click();
    await expect(page.getByText(/Evaluation reviewed · unavailable for new tuning suggestions/)).toBeVisible();
    const split = await post(page, "library/exclusions", "Load dataset");
    expect(split.split_sha256).toBe(dataset.snapshot.split_sha256);
    expect(split.clock_disagreements).toEqual({ evaluation: 0, tuning: 1 });
    expect(JSON.stringify(split)).not.toMatch(/"label|svc-|"(T1|T2|benign|attack)"/);
    await expect(page.getByRole("heading", { name: /Freeze an event dataset/ })).toBeVisible();
    await expect(page.getByText("Clock disagreements · Evaluation 0 · Tuning 1", { exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Local record summary" })).toHaveCount(0);
    await button(page, "Rules").click();
    await expect(page.getByRole("region", { name: "Tuning suggestions" })).toBeVisible();
    await expect(button(page, "Suggest conditions")).toHaveCount(0);
  });
  const corrected = await test.step("record a reviewed label on a new dataset revision", async () => {
    await button(page, "Dataset").click();
    await page.getByText(/^Correct evaluation labels/).click();
    await combo(page, "Event").selectOption("E1");
    await combo(page, "Corrected label").selectOption("attack");
    await field(page, "Label evidence").fill("Synthetic exercise log identifies the first event.");
    await button(page, "Add correction to draft").click();
    const revising = await reviewOmissions(page);
    expect(revising.clock_disagreements).toEqual({ evaluation: 0, tuning: 1 });
    const next = await save(page, "dataset", dataset.id);
    expect(next).toMatchObject({ evaluation_reviewed: true, prior_exposure: true });
    expect(next.spec.corrections).toMatchObject([{ event_id: "E1", label: "attack" }]);
    expect(next.snapshot.label_revision_sha256).not.toBe(dataset.snapshot.label_revision_sha256);
    return next;
  });
  await test.step("filter local records by mapped field and replay the saved query", async () => {
    await button(page, "Source & filters").click();
    await button(page, "Add filter").click();
    await field(page, "Filter field 1").fill("action");
    await field(page, "Filter value 1").fill("start");
    await field(page, "Group by field").fill("service");
    await combo(page, "UTC buckets").selectOption("hour");
    const checks: unknown[] = [];
    page.on("request", (r) => {
      if (new URL(r.url()).pathname.endsWith("/defense/analyses/check-aggregate")) checks.push(r.postDataJSON());
    });
    const [request, result] = await Promise.all([
      page.waitForRequest(
        (r) => r.method() === "POST" && new URL(r.url()).pathname.endsWith("/defense/analyses/preview"),
        { timeout: 15000 },
      ),
      post(page, "analyses/preview", "Preview filter"),
    ]);
    expect(result).toMatchObject({
      accepted: 3,
      filtered: 1,
      unknown: 1,
      no_match: 1,
      groups: [{ value: "svc-E1", count: 1 }],
      buckets: [{ utc: "2026-01-02T00:00:00Z", count: 1 }],
    });
    const visible = page.getByRole("region", { name: "Local record summary" });
    await expect(visible.getByText("svc-E1", { exact: true })).toBeVisible();
    const unknown = visible.getByRole("region", { name: "Unknown filter results" });
    await expect(unknown.getByText(/Missing action/)).toHaveCount(0);
    const missing = await post(page, "analyses/unknowns", "Inspect unknown records");
    expect(missing).toMatchObject({
      total: 1,
      page: 1,
      result_sha256: result.receipt.result_sha256,
      replay: null,
      rows: [{ event_id: "E2", missing: ["action"] }],
    });
    expect(JSON.stringify(missing)).not.toMatch(/"label"|svc-|"(attack|benign|unknown)"/);
    await unknown.getByText(/Missing action/).click();
    await unknown.getByRole("button", { name: "Open original" }).click();
    await expect(unknown.locator("pre")).toContainText('"event_id":"E2"');
    await unknown.getByRole("button", { name: "Close passage" }).click();
    const excluded = visible.locator("details").filter({ has: page.getByText(/^Excluded records/) });
    await excluded.getByText(/^Excluded records/).click();
    await excluded.getByText(/· duplicates/).click();
    await excluded.getByRole("button", { name: "Open original" }).click();
    await expect(excluded.locator("pre")).toContainText('"event_id":"E1"');
    await excluded.getByRole("button", { name: "Close passage" }).click();
    await visible.getByText(/^UTC distribution/).click();
    await expect(visible.getByText(/2026-01-02T00:00:00Z · 1/)).toBeVisible();
    const enabled = process.env.OF_GROUP3_TOOLS === "yes";
    await expect(button(page, "Check aggregate counts")).toBeEnabled();
    expect(checks).toHaveLength(0);
    if (enabled) {
      const receipt = await post(page, "analyses/check-aggregate", "Check aggregate counts");
      expect(checks).toEqual([{ preview: request.postDataJSON(), result_sha256: result.receipt.result_sha256 }]);
      expect(receipt).toMatchObject({
        engine: "aggregate",
        state: "verified",
        settled: true,
        result_sha256: result.receipt.result_sha256,
        verification: {
          engine: "duckdb",
          reference_sha256: result.reference_sha256,
          grouped: true,
          accepted: 3,
          filtered: 1,
          group_count: 1,
          matched: true,
          closed: true,
        },
      });
      await expect(page.getByRole("region", { name: "Local check receipt" })).toContainText(
        "DuckDB 2.0.1 confirmed the preview counts.",
      );
    }
    const saved = await save(page, "filter");
    const replay = await post(page, "library/" + saved.id + "/replay", "Replay saved filter");
    expect(replay.preview.receipt.result_sha256).toBe(result.receipt.result_sha256);
    await expect(page.getByText(/Saved filter reproduced/)).toBeVisible();
    await visible.getByText("Data quality and fields", { exact: true }).click();
    await expect(visible.getByRole("heading", { name: "Primary dispositions · 4 supplied" })).toBeVisible();
    await expect(visible.getByRole("heading", { name: "Overlapping flags · 3 accepted" })).toBeVisible();
    await expect(unknown.getByText(/Missing action/)).toHaveCount(0);
    const repeated = await post(page, "analyses/unknowns", "Inspect unknown records");
    expect(repeated.replay).toEqual(replay.item);
    expect(repeated.rows).toEqual(missing.rows);
    await expect(unknown.getByText(/Missing action/)).toBeVisible();
    await expect(visible.getByText("svc-E1", { exact: true })).toBeVisible();
    await expect(button(page, "Check aggregate counts")).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Local check receipt" })).toHaveCount(0);
    expect(checks).toHaveLength(enabled ? 1 : 0);
    await field(page, "Filter value 1").fill("idle");
    await expect(unknown).toHaveCount(0);
  });
  await test.step("compare saved pins, then preserve corrected labels on rerun", async () => {
    await button(page, "Compare saved").click();
    await page.setViewportSize({ width: 320, height: 920 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
    await page.setViewportSize({ width: 1280, height: 920 });
    await expect(page.getByText("Clock disagreements · Evaluation 0 · Tuning 1", { exact: true })).toBeVisible();
    await expect(button(page, "Compare saved versions")).toBeDisabled();
    await page.getByRole("checkbox", { name: /exclusions in Dataset/ }).check();
    const comparison = await post(page, "comparisons", "Compare saved versions");
    expect(comparison.library.dataset).toEqual({ id: dataset.id, revision: 2, digest: corrected.digest });
    expect(comparison.result.rows).toContainEqual(expect.objectContaining({ event_id: "E1", label: "attack" }));
    expect(comparison.result.label_revision_sha256).toBe(corrected.snapshot.label_revision_sha256);
    await expect(page.getByText(/This comparison uses saved dataset revision 2/)).toBeVisible();
    await expect(button(page, "Edit as new")).toBeDisabled();
    const repeat = await post(page, "comparisons/" + comparison.id + "/rerun", "Rerun");
    expect(repeat.library).toEqual(comparison.library);
    expect(repeat.result).toEqual(comparison.result);
  });
  await test.step("inspect the superseded split and restore it by appending a third revision", async () => {
    await button(page, "Evidence lab").click();
    await button(page, "Version history").click();
    await page.getByRole("button", { name: /dataset · v1 · Previous/i }).click();
    await field(page, "Reason to restore").fill("Return to original exercise labels");
    const third = await post(page, "library/" + dataset.id + "/restore", "Restore as v3");
    expect(third).toMatchObject({
      id: dataset.id,
      revision: 3,
      prior_exposure: true,
      restored_from: { revision: 1, digest: dataset.digest },
      parent: { revision: 2, digest: corrected.digest },
      spec: { corrections: [] },
    });
    await expect(page.getByText("Restored from v1", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /dataset · v2 · Previous/i })).toBeVisible();
  });
  await test.step("an accepted clock conflict alone requires a separate save and comparison review", async () => {
    // Reuse a reviewed synthetic file as a separate clock fixture, with no independent evaluation claim.
    await button(page, "Source & filters").click();
    await selectFile(page, "Evaluation file", "tuning.jsonl");
    await save(page, "profile");
    await button(page, "Dataset").click();
    await field(page, "dataset reason").fill("Check the supplied clocks without exclusions");
    const panel = page.getByRole("region", { name: "Dataset exclusions" });
    await expect(panel).toContainText("Clock disagreements · Evaluation 1 · Tuning 0");
    await expect(button(page, "Save dataset")).toBeDisabled();
    const split = await post(page, "library/exclusions", "Review clock disagreements");
    expect(split).toMatchObject({ excluded: [], tuning: null, clock_disagreements: { evaluation: 1, tuning: 0 } });
    await expect(panel.getByRole("list")).toHaveCount(0);
    await expect(button(page, "Save dataset")).toBeDisabled();
    await panel.getByRole("checkbox", { name: /clock disagreements/ }).press("Space");
    const clock = await save(page, "dataset");
    expect(clock.spec.acknowledge_exclusions).toBe(true);
    expect(clock.snapshot).toMatchObject({ excluded: 0, evaluation: 2, split_sha256: split.split_sha256 });
    await button(page, "Rules").click();
    await save(page, "baseline");
    await save(page, "candidate");
    await button(page, "Compare saved").click();
    await expect(button(page, "Compare saved versions")).toBeDisabled();
    await page.getByRole("checkbox", { name: /clock disagreements/ }).press("Space");
    await expect(button(page, "Compare saved versions")).toBeEnabled();
    await button(page, "Dataset").click();
    await button(page, "Compare saved").click();
    await expect(button(page, "Compare saved versions")).toBeDisabled();
  });
  expect(errors).toEqual([]);
  expect(blocked).toBe(0);
});
