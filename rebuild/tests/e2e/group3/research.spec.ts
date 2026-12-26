import { createHash, randomUUID } from "node:crypto";
import { expect, type Locator, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const button = (page: Page | Locator, name: string) => page.getByRole("button", { name, exact: true });
const combo = (page: Page, name: string) => page.getByRole("combobox", { name, exact: true });
const field = (page: Page, name: string) => page.getByRole("textbox", { name, exact: true });
const hash = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");
const cve = "CVE-2099-1001";
const notice = {
  cveID: cve, vendorProject: "Example", product: "Desk", vulnerabilityName: "Training notice",
  dateAdded: "2026-12-24", shortDescription: "Check local records.", requiredAction: "Review inventory.",
  dueDate: "2027-01-10", knownRansomwareCampaignUse: "Unknown", notes: "https://example.invalid/record",
  cwes: ["CWE-20"],
};
// An earlier decoy ID and multibyte text must not shift the chosen JSON
// object. Its offset is beyond the ordinary 2 MiB stage-evidence boundary.
const catalog = " ".repeat(2 << 20) + JSON.stringify({
  title: "Résumé · " + cve, catalogVersion: "2026.12.25.1", dateReleased: "2026-12-25T00:00:00Z",
  count: 1, vulnerabilities: [notice],
});
const inventory = JSON.stringify({
  schema_version: 1, revision: 1, captured_at: "2026-12-25T00:00:00Z",
  assertions: [{ asset_id: "host-1", vendor: "Example", product: "Desk", version: "1.4",
    basis: "observed", observed_at: "2026-12-24T12:00:00Z", source: "Lab file" }],
});
const lines = ["Résumé · synthetic inventory", "host-1 · Desk 1.4 recorded", "host-1 · Desk removed in alternate ledger"];
const log = lines.join("\r\n");
const mystery = "Do both local records support the inventory claim?";
const gap = "No independent update ledger for this interval.";
const disposition = "Review the inventory contradiction first.";

// Use the same file and exact byte offsets as the packaged app. In particular,
// character offsets would disagree after the accented header and CRLF.
function range(source: string, text: string) {
  const index = source.indexOf(text);
  expect(index).toBeGreaterThanOrEqual(0);
  const start = Buffer.byteLength(source.slice(0, index));
  return { start, end: start + Buffer.byteLength(text) };
}

async function chooseFile(page: Page, name: string, filename: string) {
  const select = combo(page, name);
  const value = await select.locator("option").filter({ hasText: filename }).getAttribute("value");
  if (!value) throw new Error("Synthetic case attachment unavailable");
  await select.selectOption(value);
}

async function observe(page: Page, path: string, method: "GET" | "POST", action: () => Promise<void>) {
  const [response] = await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname.endsWith("/defense/" + path) && r.request().method() === method,
      { timeout: 15_000 }),
    action(),
  ]);
  expect(response.status()).toBe(200);
  return response.json();
}

async function verifyPassage(page: Page, source: string, text: string) {
  const span = range(source, text);
  await field(page, "Start byte").fill(String(span.start));
  await field(page, "End byte").fill(String(span.end));
  await button(page, "Verify range").press("Enter");
  const verified = page.getByRole("region", { name: "Verified source passage" });
  await expect(verified.locator("pre")).toHaveText(text);
  await expect(verified).toContainText(hash(text));
}

async function narrow(page: Page) {
  await page.setViewportSize({ width: 320, height: 920 });
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
  await page.setViewportSize({ width: 1280, height: 920 });
}

test("saved advisory to cited investigation and durable local replay", async ({ page, baseURL }) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  if (!password || !baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes") throw new Error("Disposable fixture required");
  const errors: string[] = [];
  let blocked = 0;
  let executions = 0;
  let scenarioID = "";
  let firstDecision = "";
  let firstDigest = "";
  let catalogID = "";
  let catalogDigest = "";
  let decisionDigest = "";
  let rawDispatches = 0;
  page.on("pageerror", e => errors.push(e.name));
  await page.route("**/*", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      blocked++;
      return route.abort();
    }
    if (request.method() === "POST" && url.pathname.endsWith("/steps") && request.postDataJSON().step === "execute")
      executions++;
    if (request.method() === "POST" && url.pathname.includes("/defense/scenarios") &&
        request.postData()?.includes(notice.shortDescription)) rawDispatches++;
    return route.continue();
  });

  await test.step("sign in to the initialized fixture and commit invented originals", async () => {
    const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
    expect(status.status()).toBe(200);
    expect(await status.json()).toMatchObject({ initialized: true, integrated: true, defense: true });
    await page.goto("/login/");
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Offline research " + randomUUID());
    await button(page, "Create case").click();
    await page.locator("#evidence-files").setInputFiles([
      { name: "catalog.json", mimeType: "application/json", buffer: Buffer.from(catalog) },
      { name: "inventory.json", mimeType: "application/json", buffer: Buffer.from(inventory) },
      { name: "activity.log", mimeType: "text/plain", buffer: Buffer.from(log) },
    ]);
    await button(page, "Upload evidence").click();
    await expect(page.getByText("Committed 3 origins.", { exact: true })).toBeVisible();
    await button(page, "Detection").click();
  });

  await test.step("import inventory and KEV, inspect inert references and review a hint", async () => {
    await expect(button(page, "Advisories")).toBeEnabled();
    await button(page, "Advisories").press("Enter");
    for (const [kind, file, raw] of [["inventory", "inventory.json", inventory], ["kev", "catalog.json", catalog]]) {
      await combo(page, "Source").selectOption(kind);
      await chooseFile(page, "Saved snapshot", file);
      const body = await observe(page, "advisories/import", "POST", () => button(page, "Import snapshot").click());
      expect(body.snapshot).toMatchObject({ kind, revision: 1, total: 1, origin: { sha256: hash(raw) } });
      if (kind === "kev") {
        catalogID = body.snapshot.id;
        catalogDigest = body.snapshot.digest;
      }
      await expect(page.getByText("Snapshot imported.", { exact: true })).toBeVisible();
    }
    await page.getByRole("searchbox", { name: "Search advisories" }).fill(cve);
    await button(page, "Search").click();
    await page.getByRole("button", { name: /^CVE-2099-1001 / }).click();
    await expect(page.getByText(/Applicability is unknown/)).toBeVisible();
    await page.locator("summary").filter({ hasText: "Notes and references" }).click();
    await expect(page.locator("a[href*='example.invalid']")).toHaveCount(0);
    await expect(page.getByRole("region", {name:"Advisories"})).toContainText("https://example.invalid/record");
    await combo(page, "Review state").selectOption("needs_evidence");
    await combo(page, "Local priority").selectOption("high");
    await combo(page, "Link an asset").selectOption("host-1");
    await page.getByRole("checkbox", { name: /^Link advisory to / }).check();
    await field(page, "Review reason").fill(disposition);
    const result = await observe(page, "advisories/review", "POST", () => button(page, "Save review").click());
    expect(result.decision).toMatchObject({ id: cve, state: "needs_evidence", asset_id: "host-1", priority: "high", link_case: true });
    firstDecision = result.decision.decision_id;
    decisionDigest = result.decision.decision_sha256;
    firstDigest = result.decision.item_digest;
    await expect(page.getByText("Review recorded.", { exact: true })).toBeVisible();
    await page.locator("summary").filter({ hasText: "v1 · needs evidence" }).click();
    await expect(page.getByText(disposition, { exact: true })).toBeVisible();
    await narrow(page);
  });

  await test.step("select exact advisory bytes and establish dependent questions", async () => {
    await page.locator("summary").filter({ hasText: "Investigate reviewed advisory" }).press("Enter");
    const selected = JSON.stringify(notice);
    expect(range(catalog, selected).start).toBeGreaterThan(2 << 20);
    await expect(button(page, "Use in investigation")).toHaveCount(0);
    await button(page, "Verify range").press("Enter");
    await expect(page.getByRole("region", { name: "Verified source passage" }).locator("pre")).toHaveText(selected);
    await button(page, "Use in investigation").click();
    await expect(combo(page, "Basis")).toHaveValue("advisory");
    await field(page, "Investigation title").fill(mystery);
    await field(page, "step-1 question").fill("Was Desk in the activity log?");
    await field(page, "step-1 alternative explanation").fill("The inventory was stale.");
    await button(page, "Add stage").click();
    await field(page, "step-2 question").fill("Is there an independent record?");
    await field(page, "step-2 alternative explanation").fill("The source is incomplete.");
    await page.getByRole("checkbox", { name: /^step-1 / }).check();
    const entry = await observe(page, "scenarios", "POST", () => button(page, "Save investigation").click());
    scenarioID=entry.id;
    expect(entry.basis_citation).toMatchObject({ ...range(catalog, selected), sha256: hash(catalog) });
    expect(entry.advisory).toEqual({
      id: cve, item_revision: 1, item_digest: firstDigest, snapshot_id: catalogID,
      snapshot_revision: 1, decision_id: firstDecision, decision_revision: 1,
      snapshot_digest: catalogDigest, decision_sha256: decisionDigest,
      passage_kind: "record", passage_sha256: hash(selected),
    });
    expect(entry.history[0].definition.advisory).toEqual(entry.advisory);
    expect(JSON.stringify(entry)).not.toContain(notice.shortDescription);
    expect(entry.history[0].basis_sha256).toBe(hash(selected));
    await expect(page.getByText("step-2 · blocked", { exact: true })).toBeVisible();
  });

  await test.step("record a blocked failure, then check opposing evidence and history", async () => {
    const save = () => observe(page, "scenarios/" + scenarioID + "/reviews", "POST",
      () => button(page, "Save stage review").click());
    await button(page, "Review stage").nth(1).click();
    await expect(combo(page, "Conclusion").locator("option")).toHaveText(["insufficient", "failed"]);
    await combo(page, "Conclusion").selectOption("failed");
    await field(page, "Reason and confidence basis").fill("Missing source.");
    await expect(button(page, "Save stage review")).toBeDisabled();
    await field(page, "Gaps and missing intervals").fill(gap);
    const failed = await save();
    expect(failed.stages[1]).toMatchObject({ state: "failed", blocked_by: ["step-1"] });
    await expect(page.getByText("step-2 · failed", { exact: true })).toBeVisible();

    await button(page, "Review stage").first().click();
    await combo(page, "Conclusion").selectOption("observed");
    for (const i of [1, 2]) {
      await button(page, "Add citation").click();
      await chooseFile(page, "Citation file", "activity.log");
      await verifyPassage(page, log, lines[i]);
      await button(page, "Use passage").click();
      if (i === 2) await combo(page, "Evidence role").last().selectOption("contradictory");
      else await field(page, "Event time 1").fill("2026-12-24T12:00:00Z");
    }
    await field(page, "Reason and confidence basis").fill("A recorded installation and an opposing entry need follow-up.");
    await combo(page, "Detection").selectOption("inconclusive");
    const observation = await save();
    expect(observation.reviews[0].historical).toBe(true);
    expect(observation.reviews[1].evidence_sha256).toEqual([hash(lines[1]), hash(lines[2])]);
    expect(observation.timeline[0]).toMatchObject({ role: "supporting", historical: false });
    expect(observation.timeline[1]).toMatchObject({ role: "contradictory", occurred_at_utc: null });
    expect(observation.source_counts[0]).toMatchObject({ supporting: 1, contradictory: 1, missing_time: 1 });
    await expect(page.getByText("step-1 · observed", { exact: true })).toBeVisible();
    await expect(page.getByText("step-2 · pending", { exact: true })).toBeVisible();
    await combo(page, "Role").selectOption("contradictory");
    await expect(page.getByRole("heading", { name: "Evidence timeline · 1 of 2" })).toBeVisible();
    await expect(page.getByText("Time unknown", { exact: true })).toBeVisible();
    const timeline = page.getByRole("region", { name: "Evidence timeline", exact: true });
    await combo(page, "Role").selectOption("all");
    await combo(page, "Event time").selectOption("missing_time");
    await expect(timeline.getByRole("heading", { name: "Evidence timeline · 1 of 2" })).toBeVisible();
    await expect(timeline.getByText("Time unknown", { exact: true })).toBeVisible();
    await timeline.locator("summary").filter({ hasText: "Reviews with gaps · 1" }).press("Enter");
    await expect(timeline.getByText(gap, { exact: true })).toBeVisible();
    await expect(timeline.getByText("No citations in this review.")).toBeVisible();
    await page.locator("summary").filter({ hasText: "Review v2 · step-2 · failed · Historical" }).click();
    await expect(page.getByText("Gaps · " + gap, { exact: true })).toBeVisible();
    await narrow(page);
    await button(page, "Revise definition").click();
    await field(page, "Revision reason").fill("Ask about the missing ledger.");
    await field(page, "step-2 question").fill("Where is the independent update ledger?");
    const revised = await observe(page, "scenarios/" + scenarioID + "/revisions", "POST",
      () => button(page, "Save revision").click());
    expect(revised.definition_revision).toBe(4);
    expect(revised.timeline.map((row: {historical: boolean}) => row.historical)).toEqual([true, true]);
    await expect(page.getByText("step-2 · blocked", { exact: true })).toBeVisible();
    await expect(page.locator("summary").filter({ hasText: "Review v3 · step-1 · observed · Historical" })).toBeVisible();
  });

  await test.step("a later advisory review retires the pinned decision and permits explicit revision", async () => {
    await button(page, "Advisories").click();
    await page.getByRole("button", { name: /^CVE-2099-1001 / }).click();
    await field(page, "Review reason").fill("Review the revised local evidence.");
    const next = await observe(page, "advisories/review", "POST", () => button(page, "Save review").click());
    expect(next.decision).toMatchObject({ previous_id: firstDecision, revision: 2 });
    await expect(page.getByText("Review recorded.", { exact: true })).toBeVisible();
    await button(page, "Investigations").click();
    const old = await observe(page, "scenarios/" + scenarioID, "GET", () =>
      page.getByRole("button").filter({ hasText: mystery }).click());
    expect(old.stale).toBe(true);
    expect(old.advisory.decision_id).toBe(firstDecision);
    await expect(page.getByText(/This advisory basis is historical/)).toBeVisible();
    await expect(button(page, "Review stage")).toHaveCount(0);
    await button(page, "Revise definition").click();
    await field(page, "Revision reason").fill("Use the second review.");
    await expect(button(page, "Save revision")).toBeDisabled();
    await button(page, "Check current advisory").click();
    await button(page, "Verify range").click();
    await button(page, "Use in investigation").click();
    const updated = await observe(page, "scenarios/" + scenarioID + "/revisions", "POST",
      () => button(page, "Save revision").click());
    expect(updated.stale).toBe(false);
    expect(updated.advisory.decision_id).toBe(next.decision.decision_id);
    expect(updated.history[0].definition.advisory.decision_id).toBe(firstDecision);
    expect(updated.history[0].historical).toBe(true);
    await expect(button(page, "Review stage").first()).toBeVisible();
  });

  await test.step("compare the current timestamp with a filtered historical annotation on the same bytes", async () => {
    await button(page, "Review stage").first().click();
    await combo(page, "Conclusion").selectOption("observed");
    await button(page, "Add citation").click();
    await chooseFile(page, "Citation file", "activity.log");
    await verifyPassage(page, log, lines[1]);
    await button(page, "Use passage").click();
    await field(page, "Event time 1").fill("2026-12-24T12:00:00.000000001Z");
    await field(page, "Reason and confidence basis").fill("The supplied clocks disagree by one nanosecond.");
    const reviewed = await observe(page, "scenarios/" + scenarioID + "/reviews", "POST",
      () => button(page, "Save stage review").click());
    expect(reviewed.timeline.map((t: {time_conflict: boolean}) => t.time_conflict)).toEqual([true, true, false]);
    const timeline = page.getByRole("region", { name: "Evidence timeline", exact: true });
    await combo(page, "Event time").selectOption("conflicting_times");
    await combo(page, "Reviews").selectOption("current");
    await expect(timeline.getByRole("heading", { name: "Evidence timeline · 1 of 3" })).toBeVisible();
    const toggle = timeline.locator("summary").filter({ hasText: "Compare timestamps · 2 annotations · 1 outside filters" });
    await toggle.press("Enter");
    await expect(toggle).toBeFocused();
    const annotations = timeline.getByRole("list", { name: "Annotations on this range" });
    await expect(annotations).toContainText("Outside filters · step-1 · review 3");
    await expect(annotations).toContainText("2026-12-24T12:00:00.000000000Z");
    await expect(annotations).toContainText("2026-12-24T12:00:00.000000001Z");
    await narrow(page);
    await button(timeline, "Reset timeline filters").press("Enter");
    await expect(annotations).toHaveCount(0);
    await expect(timeline.getByRole("heading", { name: "Evidence timeline · 3 of 3" })).toBeVisible();
  });

  await test.step("reserve and pause a new saved comparison", async () => {
    await button(page, "Compare").click();
    await button(page, "Attach 8-event sample").click();
    await expect(page.getByText(/Eight invented service events attached/)).toBeVisible();
    await button(page, "Preview data quality").click();
    const original = await observe(page, "comparisons", "POST", () => button(page, "Freeze and compare").click());
    await button(page, "Plan replay").click();
    await expect(combo(page, "Saved comparison")).toHaveValue(original.id);
    const preview = await observe(page, "operations", "POST", () => button(page, "Preview replay").click());
    expect(preview).toMatchObject({ state:"previewed", external:false, generation:1,
      draft:{ comparison_id: original.id, request_sha256: original.digest } });
    const id = preview.id;
    const step = (name: string) => observe(page, "operations/" + id + "/steps", "POST", () => button(page, name).click());
    const reservation = await step("Reserve replay");
    expect(reservation).toMatchObject({state:"reserved", generation: 2, attempt_id: preview.attempt_id});
    const href = await page.getByRole("link", { name: "Open controls in another tab" }).getAttribute("href");
    if (!href || !href.startsWith("/cases/?source=core&id=") || !href.endsWith("&view=detection&operation="+id))
      throw new Error("Unexpected operation controls URL");
    const paused = await step("Pause");
    expect(paused).toMatchObject({state:"paused", generation:3, entry_id:null});
    await expect(button(page, "Resume")).toBeVisible();

    await test.step("reopen by ID, resume a new attempt and reconcile the committed result", async () => {
      await page.goto(href);
      await expect(button(page, "Resume")).toBeVisible();
      const panel = page.getByRole("region", { name: "Operation history" });
      await button(panel, "Queue").click();
      await expect(button(panel, "Previous")).toBeDisabled();
      await expect(button(panel, "Older")).toBeDisabled();
      const lookup = field(page, "Operation ID");
      await lookup.fill(id + "x");
      await expect(button(panel, "Open by ID")).toBeDisabled();
      await lookup.fill(id);
      const recovered = await observe(page, "operations/" + id, "GET", () => button(panel, "Open by ID").click());
      expect(recovered.status).toMatchObject({ id, state: "paused", generation: 3 });
      expect(executions).toBe(0);
      const resumed = await step("Resume");
      expect(resumed).toMatchObject({state:"reserved", generation:4});
      expect(resumed.attempt_id).not.toBe(preview.attempt_id);
      const committed = await step("Execute replay");
      expect(committed).toMatchObject({state:"committed", generation:7, attempt_id:resumed.attempt_id,
        result_sha256: original.result.result_sha256});
      expect(committed.entry_id).not.toBe(original.id);
      await expect(button(page, "Open verified result")).toBeVisible();
      await page.reload();
      await expect(page.getByRole("heading", { name: "Attempt history · 2" })).toBeVisible();
      await expect(page.locator("summary").filter({ hasText: "Attempt 1 · paused" })).toBeVisible();
      await expect(page.getByText("6. staged", {exact:true})).toBeVisible();
      await expect(page.getByText("7. committed", {exact:true})).toBeVisible();
      await expect(button(page, "Execute replay")).toHaveCount(0);
      await narrow(page);
      const result = await observe(page, "operations/" + id + "/result", "GET", () => button(page,"Open verified result").click());
      expect(result).toMatchObject({ id:committed.entry_id, rerun_of:original.id, digest:original.digest });
      await expect(page.getByText("8 in common", { exact: true })).toBeVisible();
      expect(executions).toBe(1);
    });
  });
  expect(errors).toEqual([]);
  expect(rawDispatches).toBe(0);
  expect(blocked).toBe(0);
});
