import { randomUUID } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";

import { expect, type Locator, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const count = 30;
const statusPath = "/api/v1/workbench/status";
const query = "Review ready";
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

type Search = {
  path: string;
  association: string;
  index: string;
  revision: number;
  grant: string;
  generation: number;
};

type Samples = { attempted: number; values: number[] };
const samples = (): Samples => ({ attempted: 0, values: [] });

function stats({ attempted, values }: Samples) {
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const round = (value: number) => Math.round(value * 10) / 10;
  return {
    n,
    failures: attempted - n,
    median: n ? round((sorted[Math.floor((n - 1) / 2)] + sorted[Math.floor(n / 2)]) / 2) : null,
    p95: n ? round(sorted[Math.ceil(n * 0.95) - 1]) : null,
    max: n ? round(sorted[n - 1]) : null,
  };
}

// Browser fetch to complete response body. Keep the synthetic session generation
// in the page. Neither request metadata nor response bodies enter the report.
async function apiSamples(page: Page, target: Samples, search?: Search) {
  const results = await page.evaluate(async ({ count, statusPath, query, search }) => {
    const local = { credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store" } as const;
    const session = await fetch("/api/auth/session", local);
    const owner = await session.json();
    if (!session.ok || !owner.authenticated || !owner.paired || !owner.session_id) throw new Error("Fixture session unavailable.");
    const body = search && JSON.stringify({
      action: "search",
      payload: { association_ids: [search.association], query, mode: "exact", offset: 0, limit: 25, generation: null },
      expected_revision: search.revision,
      access_revision: search.grant,
      generation: search.generation,
    });
    const values: number[] = [];
    let attempted = 0;
    for (let i = -1; i < count; i++) {
      if (i >= 0) attempted++;
      try {
        const headers = new Headers({ "X-OmniForge-Session": owner.session_id });
        if (search) {
          headers.set("Content-Type", "application/json");
          headers.set("Idempotency-Key", crypto.randomUUID());
        }
        const init = { ...local, method: search ? "POST" : "GET", body, headers, signal: AbortSignal.timeout(8000) };
        const start = performance.now();
        const response = await fetch(search?.path ?? statusPath, init);
        const text = await response.text();
        const elapsed = performance.now() - start;
        if (!response.ok || !Number.isFinite(elapsed) || elapsed < 0) throw new Error();
        const report = JSON.parse(text);
        if (search) {
          const result = report.result;
          const hit = result.hits[0];
          if (report.case_revision !== search.revision || report.access_revision !== search.grant ||
              report.generation !== search.generation || result.generation !== search.index ||
              result.mode !== "exact" || result.fallback !== false || result.offset !== 0 ||
              result.total !== 1 || result.hits.length !== 1 || hit.association_id !== search.association ||
              hit.text !== query || !hit.citable || hit.start_byte !== 0 || hit.end_byte !== query.length) throw new Error();
        } else if (report.edition !== "workbench" || !Number.isFinite(Date.parse(report.checked_at)) ||
            !["core", "storage"].every(id => report.services.some((s: { id: string; state: string }) => s.id === id && s.state === "ready"))) {
          throw new Error();
        }
        if (i >= 0) values.push(elapsed);
      } catch {
        // Avoid hammering an unavailable service. Do not replace failed attempts.
        if (i < 0 || attempted - values.length >= 3) break;
      }
    }
    return { attempted, values };
  }, { count, statusPath, query, search });
  Object.assign(target, results);
  expect(target.attempted).toBe(count);
}

// UI runs are independent of API runs. Start at the actual click, then wait for
// a new, visible DOM result and one paint opportunity. No Playwright round trip
// or locator polling is included in these browser-clock durations.
async function render(trigger: Locator, search?: Search) {
  return trigger.evaluate((element, { query, search }) => new Promise<number>((resolve, reject) => {
    const panel = element.closest("section");
    if (!panel || !(element instanceof HTMLButtonElement) || element.matches(":disabled")) {
      reject(new Error("Control unavailable."));
      return;
    }
    const selector = search ? 'section[aria-label="Research results"] tbody tr' : "time";
    const previous = panel.querySelector(selector);
    const start = performance.now();
    let frame = 0;
    const timeout = window.setTimeout(() => {
      cancelAnimationFrame(frame);
      reject(new Error("Fresh render unavailable."));
    }, 8000);
    function check() {
      const row = panel?.querySelector(selector);
      if (!row || row === previous || !row.getClientRects().length) {
        frame = requestAnimationFrame(check);
        return;
      }
      frame = requestAnimationFrame(() => {
        const elapsed = performance.now() - start;
        clearTimeout(timeout);
        const results = row.closest("section");
        const valid = search
          ? row.querySelector("td bdi")?.textContent === query &&
            row.querySelector("th")?.textContent?.includes(search.association) &&
            results?.querySelector("h4")?.textContent?.includes("Exact text") &&
            results?.textContent?.includes(search.index) && !results?.textContent?.includes("Using a fresh lookup")
          : Number.isFinite(Date.parse(row.getAttribute("datetime") ?? "")) && !!panel?.querySelector("dl");
        if (valid && row.isConnected && row.getClientRects().length && !document.hidden) resolve(elapsed);
        else reject(new Error("Rendered result did not match the fixture."));
      });
    }
    element.click();
    frame = requestAnimationFrame(check);
  }), { query, search });
}

async function uiSamples(page: Page, target: Samples, search?: Search) {
  const trigger = button(page, search ? "Search documents" : "Check again");
  const input = page.getByLabel("Research query");
  for (let i = -1; i < count; i++) {
    if (i >= 0) target.attempted++;
    if (search) {
      // Force the prior result to unmount outside the measured interval.
      await input.fill("");
      await input.fill(query);
      await expect(page.getByRole("region", { name: "Research results" })).toHaveCount(0);
    }
    await expect(trigger).toBeEnabled();
    const elapsed = await render(trigger, search);
    if (i >= 0) target.values.push(elapsed);
  }
  await expect(trigger).toBeEnabled();
}

test("warm Workbench status and first indexed match", async ({ page, context, baseURL }) => {
  test.skip(process.env.OF_GROUP5_METRICS !== "yes", "Opt-in measurements only.");
  test.setTimeout(240000);
  const root = process.env.OF_GROUP5_DIR;
  const password = process.env.OF_GROUP5_PASSWORD;
  if (!password || !baseURL || !/^https?:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(baseURL) ||
      new URL(baseURL).origin !== baseURL || process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
      !root || !/^OmniForge-Workbench-QA-[0-9]{8}-[a-zA-Z0-9]{1,39}$/.test(basename(root)) ||
      !isAbsolute(root) || root.startsWith("\\\\") || resolve(root) === dirname(resolve(root)) ||
      !(await lstat(root)).isDirectory() || relative(resolve(root), await realpath(root)) !== "")
    throw new Error("Use a disposable loopback Workbench fixture.");

  const statusApi = samples(), statusUi = samples(), searchApi = samples(), searchUi = samples();
  let pageErrors = 0, denied = 0;
  page.on("pageerror", () => pageErrors++);
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL || url.pathname.startsWith("/api/v1/ai/")) {
      denied++;
      return route.abort();
    }
    return route.continue();
  });
  await context.routeWebSocket("**/*", socket => { denied++; return socket.close(); });
  try {
    const mode = await (await page.request.get("/api/auth/status", { maxRedirects: 0 })).json();
    expect(mode).toMatchObject({ integrated: true, workbench: true });
    await page.setViewportSize({ width: 1440, height: 920 });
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
    await expect(page.getByRole("region", { name: "System health" }).locator("time")).toBeVisible();
    await expect(button(page, "Check again")).toBeEnabled();
    await apiSamples(page, statusApi);
    await uiSamples(page, statusUi);

    await page.getByRole("link", { name: "Open Cases" }).click();
    await button(page, "New case").click();
    await page.locator("#case-title").fill("Metrics training " + randomUUID());
    await button(page, "Create case").click();
    await page.locator("#evidence-files").setInputFiles({
      name: "metrics-training.txt", mimeType: "text/plain", buffer: Buffer.from(query + "\nSynthetic handoff.\n"),
    });
    await button(page, "Upload evidence").click();
    await expect(page.getByText("Evidence committed.")).toBeVisible();
    await button(page, "Research").click();
    const research = page.getByRole("region", { name: "Case research" });
    const selected = research.locator('input[id^="research-origin-"]');
    await selected.check();
    const association = (await selected.getAttribute("id"))?.slice("research-origin-".length);
    const caseId = new URL(page.url()).searchParams.get("id");
    if (!association || !uuid.test(association) || !caseId || !uuid.test(caseId)) throw new Error("Missing synthetic origin.");
    const path = "/api/v1/cases/" + caseId + "/workbench/work";
    const pending = page.waitForResponse(response => response.url() === baseURL + path &&
      response.request().method() === "POST" && response.request().postDataJSON().action === "index");
    await button(page, "Build index").click();
    const reply = await (await pending).json();
    await expect(research.getByText(/Index verified/)).toBeVisible();
    const search: Search = {
      path, association, index: reply.result.generation,
      revision: reply.case_revision, grant: reply.access_revision, generation: reply.generation,
    };
    if (!uuid.test(search.index) || !uuid.test(search.grant) || !Number.isSafeInteger(search.revision) ||
        !Number.isSafeInteger(search.generation)) throw new Error("Index verification failed.");
    await research.getByRole("radio", { name: "Exact text", exact: true }).check();
    await apiSamples(page, searchApi, search);
    await uiSamples(page, searchUi, search);
    expect(pageErrors + denied).toBe(0);
    for (const group of [statusApi, statusUi, searchApi, searchUi]) expect(group.values).toHaveLength(count);
  } finally {
    // Numeric evidence only, including partial runs.
    console.log("METRICS " + JSON.stringify({
      unit: "ms", planned: count, statusApi: stats(statusApi), searchApi: stats(searchApi),
      statusUi: stats(statusUi), searchUi: stats(searchUi), pageErrors, denied,
    }));
  }
});
