import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";
import { createHash, randomUUID } from "node:crypto";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const hash = (input: string) => createHash("sha256").update(input, "utf8").digest("hex");
const ingested = "2026-12-26T00:00:00Z";
// Same invented one-event XML and supplied time as NumericTests in
// test_defense_analysis.py. No host log or installed telemetry is read.
const xml = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
    <EventID>1</EventID><Version>5</Version><TimeCreated SystemTime="2026-12-08T03:20:11.123456789Z"/>
    <Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
    <EventData><Data Name="ProcessGuid">{12345678-AbCd-4000-9000-000000000001}</Data>
    <Data Name="ProcessId">41</Data></EventData></Event>`;

function rule(selection: Record<string, number | string>) {
  return JSON.stringify({
    title: "Invented event",
    id: "69dcd6c6-59bb-4a85-9949-2426aa181c33",
    logsource: { product: "windows", category: "process_creation" },
    detection: { selection, condition: "selection" },
  });
}

test("one supplied Sysmon event, explicit numeric review and optional local translation", async ({
  page,
  context,
  baseURL,
}) => {
  const password = process.env.OF_GROUP3_PASSWORD;
  const tools = process.env.OF_GROUP3_TOOLS === "yes";
  if (!password || !baseURL || new URL(baseURL).hostname !== "127.0.0.1" || process.env.OF_DISPOSABLE_FIXTURE !== "yes")
    throw new Error("Disposable loopback fixture required");
  let expectedPath = "",
    base = "",
    blocked = 0,
    errors = 0,
    numeric = 0,
    translations = 0;
  page.on("pageerror", () => errors++);
  await context.routeWebSocket("**/*", (ws) => {
    blocked++;
    return ws.close();
  });
  await context.route("**/*", (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (
      url.origin !== baseURL ||
      /^\/api\/(?:v1\/)?(?:ai|models?|providers?|chat)(?:\/|$)/.test(url.pathname) ||
      url.pathname.includes("/defense/sources/")
    ) {
      blocked++;
      return route.abort();
    }
    // Allow only the one local analysis explicitly invoked by this step.
    // Refuse incidental requests, including a second call on a stale result.
    if (url.pathname.includes("/defense/") && request.method() !== "GET") {
      if (!expectedPath || url.pathname !== expectedPath || request.method() !== "POST" || url.search) {
        blocked++;
        return route.abort();
      }
      expectedPath = "";
      if (url.pathname === base + "numeric") numeric++;
      else translations++;
    }
    return route.continue();
  });
  async function submit(kind: "numeric" | "check-sigma", status = 200) {
    const control = button(page, kind === "numeric" ? "Check numeric selection" : "Check Sigma translation");
    await expect(control).toBeEnabled();
    const path = base + kind;
    if (!base || (kind === "check-sigma" && !tools)) throw new Error("Local check was not selected");
    expectedPath = path;
    const [response] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === path, {
        timeout: 30000,
      }),
      control.press("Enter"),
    ]);
    expect(response.status(), kind).toBe(status);
    expect(expectedPath).toBe("");
    return { request: response.request().postDataJSON(), result: await response.json() };
  }

  const panel = page.getByRole("region", { name: "Numeric rule preview" });
  const input = panel.getByRole("textbox", { name: "Numeric JSON rule" });
  const permitted = panel.getByRole("checkbox", { name: "I own or have permission to use this rule." });
  const run = button(page, "Check numeric selection");
  const local = panel.getByRole("status");
  const optional = page.getByRole("region", { name: "Optional local verification" });
  const receipt = page.getByRole("region", { name: "Local check receipt" });
  const time = page.locator("#detection-ingested");

  const registration = await test.step("attach one synthetic UTF-8 XML file in the initialized workspace", async () => {
    const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
    expect(status.status()).toBe(200);
    expect(await status.json()).toMatchObject({ integrated: true, initialized: true, defense: true });
    await page.goto("/login/");
    await page.locator("#password").fill(password);
    await page.locator("#agree-terms").click();
    await page.locator('form button[type="submit"]').click();
    await page.waitForURL(/\/cases\/?$/);
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Numeric event " + randomUUID());
    await button(page, "Create case").click();
    const file = "invented-sysmon.txt";
    await page
      .locator("#evidence-files")
      .setInputFiles({ name: file, mimeType: "text/plain", buffer: Buffer.from(xml, "utf8") });
    const id = new URL(page.url()).searchParams.get("id");
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    const casePath = "/api/v1/cases/" + id;
    // The multipart commit advances the association separately from the case.
    // Bind the event to the published association and the client's fresh case.
    let published = false;
    const [upload, fresh] = await Promise.all([
      page.waitForResponse((r) => {
        if (r.request().method() !== "POST" || new URL(r.url()).pathname !== casePath + "/artifacts") return false;
        published = true;
        return true;
      }),
      page.waitForResponse(
        (r) => published && r.request().method() === "GET" && new URL(r.url()).pathname === casePath,
      ),
      button(page, "Upload evidence").click(),
    ]);
    expect(upload.status()).toBe(201);
    const committed = await upload.json();
    expect(committed).toMatchObject({
      case_id: id,
      original_name: file,
      publication_status: "committed",
      bytes: Buffer.byteLength(xml),
      sha256: hash(xml),
    });
    expect(committed.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(Number.isSafeInteger(committed.revision)).toBe(true);
    expect(committed.revision).toBeGreaterThan(0);
    expect(fresh.status()).toBe(200);
    const record = await fresh.json();
    expect(record).toMatchObject({
      id,
      revision: Number(new URL(upload.url()).searchParams.get("expected_revision")) + 1,
    });
    await expect(page.getByText("Evidence committed.", { exact: true })).toBeVisible();
    base = casePath + "/defense/analyses/";
    await button(page, "Detection").click();
    await expect(button(page, "Evidence lab")).toBeEnabled();
    await button(page, "Evidence lab").press("Enter");
    const picker = page.getByRole("combobox", { name: "Evaluation file", exact: true });
    const value = await picker.locator("option").filter({ hasText: file }).getAttribute("value");
    expect(value).toBe(committed.id);
    await picker.selectOption(committed.id);
    await page.getByRole("combobox", { name: "Format", exact: true }).selectOption("sysmon");
    await expect(time).toHaveValue("");
    await expect(panel).toHaveCount(0);
    await expect(page.getByText(/Sysmon requires a supplied ingest time/)).toBeVisible();
    await time.fill(ingested);
    await expect(panel).toContainText("One supplied Event 1, version 5.");
    await expect(panel).toContainText("All selected values must match.");
    await expect(input).toHaveAttribute("maxlength", "65536");
    await expect(permitted).not.toBeChecked();
    await expect(run).toBeDisabled();
    expect([numeric, translations, blocked]).toEqual([0, 0, 0]);
    return {
      expected_case_revision: record.revision,
      origin: { association_id: committed.id, association_revision: committed.revision, sha256: committed.sha256 },
    };
  });

  async function prepare(text: string) {
    await input.fill(text);
    await expect(permitted).not.toBeChecked();
    await expect(run).toBeDisabled();
    await expect(local).toHaveCount(0);
    await expect(optional).toHaveCount(0);
    await expect(receipt).toHaveCount(0);
    await permitted.press("Space");
    await expect(run).toBeEnabled();
  }
  await test.step("reject a quoted PID before any translation", async () => {
    const text = rule({ ProcessId: "41" });
    await prepare(text);
    const { request } = await submit("numeric", 422);
    expect(request).toEqual({ ...registration, owner_supplied_rule: true, ingested_at: ingested, rule_source: text });
    await expect(page.getByText(/^Check the file format, field names/)).toBeVisible();
    await expect(local).toHaveCount(0);
    await expect(optional).toHaveCount(0);
    expect(translations).toBe(0);
  });

  async function preview(
    selection: Record<string, number>,
    state: "no_match" | "unknown" | "match",
    missing: string[],
  ) {
    const text = rule(selection);
    await prepare(text);
    const { request, result } = await submit("numeric");
    expect(request).toEqual({
      ...registration,
      owner_supplied_rule: true,
      ingested_at: ingested,
      rule_source: text,
    });
    expect(result).toMatchObject({
      schema: "omniforge.supplied-numeric-preview.v1",
      profile: "windows-sysmon-process-create-xml-v1",
      start: 0,
      end: Buffer.byteLength(xml),
      source_sha256: hash(xml),
      rule_sha256: hash(text),
      status: state,
      missing,
      level: "offline_match",
      derivation: "derived_typed_numeric_fields",
      source_coverage: "unknown",
      actual_alert: "not_established",
      deployed_rule: "not_established",
      native_equivalence: "not_established",
    });
    expect(JSON.stringify(result)).not.toMatch(/ProcessGuid|Invented event|<Event/);
    await expect(local.locator("strong")).toHaveText(state.replaceAll("_", " ") + " · derived typed numeric fields");
    await expect(local).toContainText("Missing fields · " + (missing.join(", ") || "None identified"));
    await expect(local).toContainText(
      "Local only. Native equivalence, alert occurrence and deployment remain unconfirmed.",
    );
    await expect(local).toContainText(result.compiled_sha256);
    await expect(optional).toContainText("No query will run.");
    await expect(optional).toContainText("No external service is contacted.");
    await expect(button(page, "Check Sigma translation")).toBeEnabled();
    expect(translations).toBe(0);
    return { request, result };
  }
  await test.step("record a nonmatch and distinguish a missing parent", async () => {
    await preview({ ProcessId: 3 }, "no_match", []);
    await preview({ ParentProcessId: 1 }, "unknown", ["ParentProcessId"]);
  });
  const match = await test.step("confirm both integer predicates locally", () =>
    preview({ EventID: 1, ProcessId: 41 }, "match", []));

  if (tools)
    await test.step("verify one pinned translation as inert text", async () => {
      const { request, result } = await submit("check-sigma");
      expect(request).toEqual({ preview: match.request, result_sha256: match.result.result_sha256 });
      const query = "EventID=1 EventID=1 ProcessId=41";
      expect(result).toMatchObject({
        engine: "sigma",
        settled: true,
        state: "verified",
        reason: null,
        result_sha256: match.result.result_sha256,
        verification: {
          schema: "omniforge.sysmon-splunk-review.v1",
          pipeline: "sysmon",
          backend: "splunk.default",
          versions: { pysigma: "2.5.0", "pysigma-pipeline-sysmon": "3.1.0", "pysigma-backend-splunk": "3.3.0" },
          status: "translated_for_review",
          review_query: query,
          query_sha256: hash(query),
          source_sha256: hash(xml),
          rule_sha256: match.result.rule_sha256,
          rule_identity: match.result.rule_identity,
          local_result_sha256: match.result.result_sha256,
          evidence_sha256: match.result.evidence_sha256,
          compiled_sha256: match.result.compiled_sha256,
          local_status: "match",
          diagnostics: [
            "sysmon_event_id_repeated",
            "backend_field_mapping_unverified",
            "native_execution_not_performed",
          ],
          native_equivalence: "not_established",
          native_result: "not_observed",
          actual_alert: "not_established",
          deployed_rule: "not_established",
          source_coverage: "unknown",
          connector_allowed: false,
        },
      });
      await expect(receipt).toContainText("Translated for review only");
      await expect(receipt.locator("pre")).toHaveText(query);
      await expect(receipt).toContainText("The pipeline repeats your EventID=1 condition.");
      await expect(receipt).toContainText("The translated query has not been run.");
      await expect(receipt).toContainText("The local result remains match.");
      await expect(receipt.getByRole("link")).toHaveCount(0);
      await expect(receipt.locator("button, form")).toHaveCount(0);
      await expect(button(page, "Check Sigma translation")).toBeDisabled();
      await receipt.getByText("Operation and fingerprints", { exact: true }).click();
      for (const pin of [
        result.operation_id,
        "Local check settled",
        result.result_sha256,
        result.verification.query_sha256,
        match.result.evidence_sha256,
        match.result.rule_sha256,
      ])
        await expect(receipt).toContainText(pin);
      await page.setViewportSize({ width: 320, height: 920 });
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(321);
    });
  await test.step("retire preview and consent on draft edits and tab changes", async () => {
    await input.fill(rule({ ProcessId: 8 }));
    await expect(local).toHaveCount(0);
    await expect(receipt).toHaveCount(0);
    await expect(optional).toHaveCount(0);
    await expect(permitted).not.toBeChecked();
    await expect(run).toBeDisabled();
    await button(page, "Rules").click();
    await expect(panel).toHaveCount(0);
    await button(page, "Source & filters").click();
    await expect(permitted).not.toBeChecked();
    await expect(run).toBeDisabled();
    await expect(optional).toHaveCount(0);
    expect([numeric, translations, blocked, errors]).toEqual([4, tools ? 1 : 0, 0, 0]);
  });
});
