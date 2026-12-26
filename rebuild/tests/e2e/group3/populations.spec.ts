import { createHash, randomUUID } from "node:crypto";

import { expect, type Locator, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const changes = "Rule changes · 1 condition edit";
const tradeoff = "The candidate removes one false alarm and misses one additional positive.";
const ids = ["P1", "P2", "P3", "P4", "N1", "N2", "N3", "N4"];
type Variant = "eight" | "unlabelled" | "missing" | "ordinary" | "positive";

function fixture(variant: Variant) {
  const events = variant === "unlabelled" ? [...ids, "U9"]
    : variant === "ordinary" ? ids.slice(4) : variant === "positive" ? ids.slice(0, 4) : ids;
  const rows = events.map((event_id) => JSON.stringify({
    event_id,
    ...(variant === "ordinary" && event_id === "N1"
      ? { occurred_at: "2026-01-02T10:00:00Z", ingested_at: "2026-01-02T09:59:00Z" }
      : {}),
    label: event_id === "U9" ? undefined : event_id.startsWith("P") ? "attack" : "benign",
    fields: {
      service: "svc-" + event_id,
      action: ["P1", "P2", "P3", "N1", "N2", "U9"].includes(event_id) ? "start" : "stop",
      approved: variant === "missing" && event_id === "N2" ? undefined : !["P1", "P2", "N1", "U9"].includes(event_id),
    },
  }));
  return Buffer.from(rows.join("\n") + "\n");
}

async function measure(table: Locator, name: string, ...expected: string[]) {
  const row = table.getByRole("row").filter({ has: table.page().getByRole("rowheader", { name, exact: true }) });
  await expect(row.getByRole("cell")).toHaveText(expected);
}

async function addedCondition(page: Page) {
  const summary = page.getByText(changes, { exact: true });
  await summary.click();
  const edits = page.locator("details").filter({ has: summary });
  await expect(edits.getByRole("listitem")).toHaveCount(1);
  await expect(edits.getByText("Group 1 · Added", { exact: true })).toBeVisible();
  await expect(edits.locator("code")).toHaveText('approved equals "false" · ignore case');
  await summary.click();
}

test("rule changes, shared scoring, missing fields and empty classes", async ({ page, context, baseURL }) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable loopback fixture required");
  let errors = 0, blocked = 0;
  page.on("pageerror", () => errors++);
  await context.routeWebSocket("**/*", (socket) => {
    blocked++;
    return socket.close();
  });
  await context.route("**/*", (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (
      url.origin !== baseURL ||
      /^\/api\/(?:v1\/)?(?:ai|models?|providers?|chat)(?:\/|$)/.test(url.pathname) ||
      url.pathname.includes("/defense/sources/") ||
      (url.pathname.includes("/defense/") && request.method() !== "GET" &&
        (request.method() !== "POST" || !/\/defense\/(?:selections\/preview|comparisons)$/.test(url.pathname)))
    ) {
      blocked++;
      return route.abort();
    }
    return route.continue();
  });
  const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
  expect(status.status()).toBe(200);
  expect(await status.json()).toMatchObject({ integrated: true, initialized: true, defense: true });
  await page.goto("/login/");
  await page.locator("#password").fill(password);
  await page.locator("#agree-terms").click();
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL(/\/cases\/?$/);
  await button(page, "New case").click();
  await page.locator("#case-title").fill("Population review " + randomUUID());
  await button(page, "Create case").click();
  await button(page, "Detection").click();
  const caseId = new URL(page.url()).searchParams.get("id");
  expect(caseId).toMatch(/^[0-9a-f-]{36}$/);
  const path = "/api/v1/cases/" + caseId;
  const evaluation = page.getByRole("region", { name: "Evaluation", exact: true });
  const full = evaluation.locator(":scope > table");
  const events = page.getByRole("region", { name: "Event results" });
  const prefer = page.getByRole("radio", { name: "Prefer candidate" });
  const subset = evaluation.locator("details").filter({ hasText: "Scored subsets and unknowns" });

  async function freeze(variant: Variant, total: number, baseline: number, candidate: number) {
    if (variant !== "eight") await button(page, "Compare").click();
    const file = page.locator('input[type="file"][aria-label="Attach file"]');
    await expect(file).toBeEnabled();
    const buffer = fixture(variant);
    const digest = createHash("sha256").update(buffer).digest("hex");
    const [upload] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === path + "/artifacts" && r.request().method() === "POST"),
      file.setInputFiles({ name: variant + ".jsonl", mimeType: "application/x-ndjson", buffer }),
    ]);
    expect(upload.status()).toBe(201);
    const origin = await upload.json();
    expect(origin).toMatchObject({ case_id: caseId, sha256: digest, publication_status: "committed" });
    await expect(page.getByRole("combobox", { name: "Evaluation file", exact: true })).toHaveValue(origin.id);
    const title = "Population " + variant;
    await page.locator("#detection-title").fill(title);
    await expect(button(page, "Freeze and compare")).toBeDisabled();
    await button(page, "Preview data quality").click();
    await expect(page.getByText("Data quality · " + total + " of " + total + " accepted")).toBeVisible();
    if (variant === "ordinary") {
      await expect(button(page, "Freeze and compare")).toBeDisabled();
      await expect(page.getByText(/Ingest precedes the event on 1 accepted row/)).toBeVisible();
      await page.getByRole("checkbox", { name: /reviewed the clock disagreements/ }).check();
    }
    const [saved] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === path + "/defense/comparisons" &&
        r.request().method() === "POST"),
      button(page, "Freeze and compare").click(),
    ]);
    expect(saved.status()).toBe(200);
    const record = await saved.json();
    expect(record).toMatchObject({
      title, association_id: origin.id, sha256: digest,
      result: { source_sha256: digest, total, baseline: { scored: baseline }, candidate: { scored: candidate } },
    });
    await expect(page.getByRole("heading", { name: title, exact: true })).toBeVisible();
    await expect(evaluation.getByText("Baseline " + baseline + " scored", { exact: true })).toBeVisible();
    await expect(evaluation.getByText("Candidate " + candidate + " scored", { exact: true })).toBeVisible();
    await expect(evaluation.getByText(candidate + " in common", { exact: true })).toBeVisible();
    return record.result;
  }

  await test.step("inspect the draft and confirm its actual frozen edit", async () => {
    await addedCondition(page);
    const value = page.getByRole("textbox", { name: "Candidate group 1 condition 1 value" });
    await value.fill("stop");
    await page.getByText("Rule changes · 2 condition edits", { exact: true }).click();
    await expect(page.getByText("Group 1 · Changed", { exact: true })).toBeVisible();
    const edits = page.locator("details").filter({ hasText: "Rule changes · 2 condition edits" });
    await expect(edits.locator("code")).toHaveText([
      'action equals "start" · ignore case', 'action equals "stop" · ignore case', 'approved equals "false" · ignore case',
    ]);
    await value.fill("start");
    await expect(page.getByText(changes, { exact: true })).toBeVisible();
    await freeze("eight", 8, 8, 8);
    await addedCondition(page);
    await expect(page.getByText(tradeoff, { exact: true })).toBeVisible();
    await expect(prefer).toBeEnabled();
    await expect(page.getByRole("radio", { name: "Keep baseline" })).toBeChecked();
    await measure(full, "True positives", "3", "2", "−1");
    await measure(full, "False alarms", "2", "1", "−1");
    await measure(full, "True negatives", "2", "3", "+1");
    await measure(full, "Missed positives", "1", "2", "+1");
    await measure(full, "Precision", "60.0% (3/5)", "66.7% (2/3)", "+6.7 pp");
    await measure(full, "Recall", "75.0% (3/4)", "50.0% (2/4)", "−25 pp");
    await measure(full, "False-positive rate", "50.0% (2/4)", "25.0% (1/4)", "−25 pp");
  });

  await test.step("the unlabelled ninth row stays visible outside both scored subsets", async () => {
    const result = await freeze("unlabelled", 9, 8, 8);
    expect(result).toMatchObject({ comparable: true, paired: 8, quality: { unlabelled: 1 } });
    await measure(full, "Recall", "Unavailable", "Unavailable", "N/A");
    await subset.locator("summary").click();
    await measure(subset.getByRole("table"), "Recall", "75.0% (3/4)", "50.0% (2/4)");
    await events.getByRole("combobox", { name: "Show events" }).selectOption("excluded");
    const ninth = events.getByRole("button", { name: /^U9 / });
    await expect(ninth).toContainText("Unscored");
    await expect(ninth).toContainText("Unlabelled · Match → Match");
  });

  await test.step("a missing candidate field prevents a full verdict and requires an explicit intersection", async () => {
    const result = await freeze("missing", 8, 8, 7);
    expect(result).toMatchObject({
      comparable: false, same_eligibility: false, delta: null, paired: 7,
      candidate: { unknown_benign: 1, false_positive_rate: null }, intersection: { dropped: 1 },
    });
    await expect(page.getByText("Different events were scored. A direct verdict is unavailable.")).toBeVisible();
    await expect(page.getByText(tradeoff, { exact: true })).toHaveCount(0);
    await expect(prefer).toBeDisabled();
    await expect(evaluation.getByRole("columnheader", { name: "Change" })).toHaveCount(0);
    await measure(evaluation.getByRole("table", { name: "Baseline population only" }), "False alarms", "2");
    await evaluation.getByRole("combobox", { name: "Inspect one population" }).selectOption("Candidate");
    await expect(evaluation.getByText("7 scored · 0 unknown positives · 1 unknown ordinary events")).toBeVisible();
    const candidate = evaluation.getByRole("table", { name: "Candidate population only" });
    await measure(candidate, "False-positive rate", "Unavailable");
    await measure(candidate, "Recall", "50.0% (2/4)");
    const scored = evaluation.locator("details").filter({ hasText: "Candidate scored subset" });
    await scored.locator("summary").click();
    await expect(scored.getByText("33.3% (1/3)", { exact: true })).toBeVisible();
    await events.getByRole("combobox", { name: "Show events" }).selectOption("excluded");
    const missing = events.getByRole("button", { name: /^N2 / });
    await expect(missing).toContainText("Ordinary · Match → Unknown");
    await expect(missing).toContainText("Candidate missing approved");
    await missing.click();
    const original = page.getByRole("region", { name: "Verified original" });
    const row = JSON.parse(await original.locator("mark").innerText());
    expect(row).toEqual({ event_id: "N2", label: "benign", fields: { service: "svc-N2", action: "start" } });
    await button(page, "Back to results").click();
    const shared = evaluation.locator("details").filter({ hasText: "Compare only the 7 shared events" });
    await shared.locator("summary").click();
    await expect(shared).toContainText("Drops 1 from baseline and 0 from candidate.");
    await measure(shared.getByRole("table"), "Scored", "7", "7", "0");
    await measure(shared.getByRole("table"), "False alarms", "1", "1", "0");
    await measure(shared.getByRole("table"), "False-positive rate", "33.3% (1/3)", "33.3% (1/3)", "0 pp");
    await expect(prefer).toBeDisabled();
  });

  await test.step("zero denominators stay unavailable for both the population and subset", async () => {
    for (const [variant, name] of [["ordinary", "Recall"], ["positive", "False-positive rate"]] as const) {
      await freeze(variant, 4, 4, 4);
      await measure(full, name, "Unavailable", "Unavailable", "N/A");
      await subset.locator("summary").click();
      await measure(subset.getByRole("table"), name, "Unavailable", "Unavailable");
    }
  });
  expect([errors, blocked]).toEqual([0, 0]);
});
