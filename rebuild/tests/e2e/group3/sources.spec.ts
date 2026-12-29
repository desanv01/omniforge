import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";
import { createHash, randomUUID } from "node:crypto";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const field = (page: Page, name: string) => page.getByRole("textbox", { name, exact: true });
const combo = (page: Page, name: string) => page.getByRole("combobox", { name, exact: true });
const box = (page: Page, name: string) => page.getByRole("checkbox", { name, exact: true });
const hash = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");
const row = {
  event_id: "training-1",
  _time: "2024-05-01T08:03:00Z",
  _raw: JSON.stringify({ action: "start", service: "café" }),
};
const start = "2024-05-01T08:00:00Z",
  middle = "2024-05-01T09:00:00Z",
  end = "2024-05-01T10:00:00Z";
const source = JSON.stringify({ init_offset: 0, preview: false, messages: [], results: [row] });
const empty = JSON.stringify({ init_offset: 0, preview: false, messages: [], results: [] });

async function post(page: Page, path: string, trigger: string, expected = 200) {
  const [response] = await Promise.all([
    page.waitForResponse(
      (r) => r.request().method() === "POST" && new URL(r.url()).pathname.endsWith("/defense/" + path),
      { timeout: 15_000 },
    ),
    button(page, trigger).click(),
  ]);
  expect(response.status(), trigger).toBe(expected);
  return response.json();
}
async function select(page: Page, file: string, channel: string, from: string, until: string, observed: string) {
  const picker = combo(page, "Original export");
  const option = await picker.locator("option").filter({ hasText: file }).getAttribute("value");
  if (!option) throw new Error("Missing synthetic export");
  await picker.selectOption(option);
  await combo(page, "Channel").selectOption(channel);
  await field(page, "Source ID").fill("training");
  await field(page, "Window start").fill(from);
  await field(page, "Window end").fill(until);
  await field(page, "Observed at").fill(observed);
  await box(page, "I received the complete export").check();
}
test("review supplied windows, preserve audit ranges and refuse unavailable source requests", async ({
  page,
  baseURL,
}) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable fixture required");
  let blocked = 0;
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.name));
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/") || url.pathname.endsWith("/approve")) {
      blocked++;
      return route.abort();
    }
    return route.continue();
  });
  const csvRow = 'training-2,2024-05-01T08:04:00Z,"service, café\r\nconfirmed"';
  const tabular = "\uFEFFevent_id,_time,_raw\r\n" + csvRow + "\r\n";
  await test.step("sign in and save UTF-8 originals", async () => {
    const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
    expect(status.status()).toBe(200);
    const edition = await status.json();
    expect(edition).toMatchObject({ initialized: true, integrated: true, defense: true });
    await page.goto("/login/");
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    if (edition.workbench) await page.getByRole("link", { name: "Open Cases", exact: true }).click();
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Supplied observations " + randomUUID());
    await button(page, "Create case").click();
    await page.locator("#evidence-files").setInputFiles([
      { name: "events.json", mimeType: "application/json", buffer: Buffer.from(source) },
      { name: "later.json", mimeType: "application/json", buffer: Buffer.from(empty) },
      { name: "alerts.csv", mimeType: "text/csv", buffer: Buffer.from(tabular) },
      { name: "records.jsonl", mimeType: "application/x-ndjson", buffer: Buffer.from(JSON.stringify(row)+"\n") },
    ]);
    await button(page, "Upload evidence").click();
    await expect(page.getByText("Committed 4 origins.", { exact: true })).toBeVisible();
    await button(page, "Detection").click();
    await expect(button(page, "Source windows")).toBeEnabled();
    await button(page, "Source windows").press("Enter");
    await expect(page.getByText("No windows saved yet.", { exact: true })).toBeVisible();
  });
  await test.step("Splunk unconfigured, KEV scope visible, no approvals", async () => {
    await button(page, "Connection preview").click();
    await post(page, "sources/preview", "Preview source request", 409);
    await expect(page.getByText(/^Preview unavailable/)).toBeVisible();
    await expect(button(page, "Approve once")).toHaveCount(0);
    await combo(page, "Request type").selectOption("kev_refresh");
    const preview = await post(page, "sources/preview", "Preview source request");
    expect(preview).toMatchObject({
      available: false,
      status: { state: "awaiting_confirmation" },
      disclosure: { qualified: false, availability: "unavailable" },
    });
    const scope = page.getByRole("region", { name: "Request disclosure" });
    await expect(scope).toContainText(preview.disclosure.destination);
    await expect(scope).toContainText(preview.disclosure.leaving);
    await expect(scope.getByRole("link")).toHaveCount(0);
    await expect(button(page, "Approve once")).toBeDisabled();
    const activity = page.getByRole("region", { name: "Saved refresh activity" });
    await button(page, "Check saved activity").click();
    await expect(activity).toContainText("Open operation · awaiting confirmation");
    await expect(activity).toContainText("No attempt recorded");
    await expect(activity).toContainText("No successful refresh");
    const closed = await post(page, "sources/" + preview.status.id + "/control", "Close preview");
    expect(closed.state).toBe("canceled");
    await button(page, "Check saved activity").click();
    await expect(activity).toContainText("No open refresh");
    await expect(activity).toContainText("No attempt recorded");
    await expect(page.getByRole("region", { name: "Source operation" })).toContainText("canceled");
    await button(page, "Saved exports").click();
  });
  await test.step("admit multiline CSV and standalone JSON rows under distinct profiles", async () => {
    for (const [format, file, channel, record] of [
      ["csv", "alerts.csv", "alert", csvRow],
      ["jsonl", "records.jsonl", "audit", JSON.stringify(row)],
    ]) {
      await combo(page, "Export format").selectOption(format);
      await select(page, file, channel, start, middle, "2024-05-01T09:02:00Z");
      const saved = await post(page, "windows", "Save window");
      expect(saved.evidence).toMatchObject({
        profile: "supplied-event-" + format + "-v1", source_version:"owner-supplied-event-rows-v1",
        status: "observed_supplied_window", selection: { channel, format },
        events: [{ sha256: hash(record) }], source_coverage: "unknown",
      });
      const receipt = page.getByRole("region", { name: "Window evidence" });
      await receipt.getByText(/^Event 1 ·/).click();
      await receipt.getByRole("button", { name:"Open original", exact:true }).click();
      await expect(receipt.locator("pre")).toHaveText(record);
    }
    await combo(page, "Export format").selectOption("results");
  });
  const later = await test.step("empty supplied audit and unresolved alert stay distinct", async () => {
    await select(page, "later.json", "audit", middle, end, "2024-05-01T10:02:00Z");
    const w = await post(page, "windows", "Save window");
    expect(w.evidence.status).toBe("verified_empty_supplied_window");
    await select(page, "events.json", "alert", start, middle, "2024-05-01T09:02:00Z");
    await expect(box(page, "Create a new audit JSONL attachment")).toHaveCount(0);
    await box(page, "I received the complete export").uncheck();
    const alert = await post(page, "windows", "Save window");
    expect(alert).toMatchObject({
      projection: null,
      links: [],
      evidence: { status: "unresolved", selection: { channel: "alert" } },
    });
    await expect(page.getByText(/Unresolved reasons/)).toContainText("transport partial or truncated");
    return w;
  });
  const first = await test.step("explicitly create a separate audit JSONL and verify source bytes", async () => {
    await select(page, "events.json", "audit", start, middle, "2024-05-01T09:02:00Z");
    await box(page, "Create a new audit JSONL attachment").check();
    const w = await post(page, "windows", "Save and create audit JSONL");
    expect(w.evidence).toMatchObject({
      status: "observed_supplied_window",
      source_coverage: "unknown",
      actual_ingest: "unknown",
      selection: { origin: { sha256: hash(source) } },
    });
    expect(w.projection.association_id).not.toBe(w.evidence.selection.origin.association_id);
    expect(w.links).toHaveLength(1);
    expect(w.links[0].source.sha256).toBe(hash(JSON.stringify(row)));
    const evidence = page.getByRole("region", { name: "Window evidence" });
    await expect(evidence).toContainText("Refresh case to load the new file");
    await evidence.getByText(/^Event 1 ·/).click();
    await button(page, "Open original").click();
    await expect(evidence.locator("pre")).toHaveText(JSON.stringify(row));
    await button(page, "Refresh case").click();
    await expect(page.getByText(new RegExp("^Revision " + w.case_revision + " · Updated"))).toBeVisible();
    return w;
  });
  await test.step("reopen exact ID, follow projected record and compare adjacent windows", async () => {
    await field(page, "Window ID").fill(first.id);
    await button(page, "Open window").click();
    const evidence = page.getByRole("region", { name: "Window evidence" });
    await expect(evidence).toContainText("audit-projection.jsonl");
    await evidence.getByText(/^Event 1 ·/).click();
    await evidence.getByRole("button", { name: "Open original", exact: true }).nth(1).click();
    const projected = await evidence.locator("pre").innerText();
    expect(hash(projected)).toBe(first.links[0].projected.sha256);
    expect(JSON.parse(projected)).toMatchObject({
      event_id: first.links[0].event_id,
      fields: { action: "start", service: "café" },
    });
    await page.getByLabel("Later window ID", { exact: true }).fill(later.id);
    const summary = await post(page, "windows/compare", "Compare windows");
    expect(summary).toMatchObject({
      first_digest: first.evidence.digest,
      later_digest: later.evidence.digest,
      first_supplied_rows: 1,
      later_supplied_rows: 0,
      policy_effect: "not_established",
    });
    await expect(page.getByText(/Policy effect is not established/)).toBeVisible();
    await page.setViewportSize({ width: 320, height: 920 });
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
  });
  await test.step("follow one comparison through both files on a narrow screen", async () => {
    const section = combo(page, "Detection");
    await expect(section).toBeVisible();
    await section.selectOption({ label: "Compare" });
    await expect(section.locator("option:checked")).toHaveText("Compare");
    await combo(page, "Evaluation file").selectOption(first.projection.association_id);
    await field(page, "Comparison title").fill("Trace the supplied audit row");
    await button(page, "Preview data quality").click();
    await button(page, "Freeze and compare").click();
    await expect(page.getByText(new RegExp("supplied audit event from window " + first.id))).toBeVisible();
    await combo(page, "Show events").selectOption("all");
    await page.getByRole("button", { name: new RegExp("^" + first.links[0].event_id) }).click();
    const events = page.getByRole("region", { name: "Event results" });
    await expect(events.locator("mark").first()).toBeVisible();
    expect(hash(await events.locator("mark").first().innerText())).toBe(first.links[0].projected.sha256);
    await events.getByText("Supplied audit event", { exact: true }).click();
    await expect(events.locator("mark").nth(1)).toHaveText(JSON.stringify(row));
    await expect(events).toContainText(hash(source));
    await expect(events).toContainText(hash(JSON.stringify(row)));
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
  });
  expect(errors).toEqual([]);
  expect(blocked).toBe(0);
});
