import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";
import { randomUUID } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const headline = "The candidate removes one false alarm and misses one additional positive.";
const title = "Service start review";
const repetitions = 30;
// 720x460 is the CSS reflow equivalent of 1440x920 at 200%. This does
// not exercise the browser's physical zoom control or rasterization.
const layouts = [
  [320, 920],
  [768, 920],
  [1024, 920],
  [1440, 920],
  [720, 460],
] as const;
type Sample = {
  apiMs: number;
  responseToPaintMs: number;
  keyToPaintMs: number;
  responseBytes: number;
  rowsInViewport: number;
};
function statistics(data: number[]) {
  if (!data.length) return { count: 0 };
  const values = [...data].sort((a, b) => a - b);
  const m = Math.floor(values.length / 2);
  return {
    count: values.length,
    median: values.length % 2 ? values[m] : (values[m - 1] + values[m]) / 2,
    p95: values[Math.ceil(0.95 * values.length) - 1],
    worst: values[values.length - 1],
  };
}

async function reflow(page: Page, width: number, height: number) {
  await page.setViewportSize({ width, height });
  const dimensions = await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
    const root = document.documentElement;
    const controls = document.querySelectorAll(
      '[aria-label="Detection workspace"] :is(button,input,select,textarea,summary)',
    );
    const clipped = [...controls].filter((node) => {
      const rect = node.getBoundingClientRect();
      if (!rect.width || !rect.height) return false;
      return (
        rect.left < -1 ||
        rect.right > root.clientWidth + 1 ||
        (node.tagName === "BUTTON" && node.scrollWidth > node.clientWidth + 1)
      );
    });
    return {
      width: innerWidth,
      height: innerHeight,
      overflow: Math.max(0, root.scrollWidth - root.clientWidth, document.body.scrollWidth - root.clientWidth),
      clipped: clipped.map((node) => node.getAttribute("aria-label") ?? node.tagName),
    };
  });
  expect.soft(dimensions.width).toBe(width);
  expect.soft(dimensions.height).toBe(height);
  expect.soft(dimensions.overflow, "horizontal overflow at " + width).toBeLessThanOrEqual(1);
  expect.soft(dimensions.clipped, "controls at " + width).toEqual([]);
  return dimensions.overflow;
}

async function keyboard(page: Page) {
  const results = page.getByRole("region", { name: "Event results" });
  const rows = results.getByRole("button");
  await expect(rows).toHaveCount(2);
  await expect(results.getByRole("combobox", { name: "Show events" })).toHaveValue("changed");
  await expect(results.getByRole("button", { name: /^P3 / })).toBeVisible();
  await expect(results.getByRole("button", { name: /^N2 / })).toBeVisible();
  await results.getByRole("searchbox", { name: "Filter event IDs" }).focus();
  await page.keyboard.press("Tab");
  await expect(rows.first()).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(rows.last()).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(rows.first()).toBeFocused();
  const id = await rows.first().locator("span.font-semibold").innerText();
  await page.keyboard.press("Enter");
  const inspector = page.getByRole("region", { name: "Verified original" });
  await expect(inspector).toBeVisible();
  await expect(inspector.locator("..")).toBeFocused();
  await expect(button(page, "Close original")).toBeEnabled();
  const row = JSON.parse(await inspector.locator("mark").innerText());
  expect(row).toMatchObject({ event_id: id, fields: { service: "svc-" + id } });
  return async () => {
    await page.keyboard.press("Tab");
    await expect(button(page, "Close original")).toBeFocused();
    await page.keyboard.press("Space");
    await expect(rows.first()).toBeFocused();
    await expect(inspector).toHaveCount(0);
  };
}

// Instrument before the key event. Use only the browser's monotonic clock.
// Resource Timing startTime..responseEnd includes local routing and response
// transfer. The second frame is a paint opportunity after the useful layout,
// not a GPU presentation timestamp. No Playwright polling enters the interval.
async function measure(page: Page, detail: string) {
  const open = button(page, "Reopen " + title);
  await expect(open).toBeEnabled();
  const observer = await page.evaluateHandle(
    ({ detail, title, headline }) => {
      const url = new URL(detail, location.origin).href;
      const previous = performance.getEntriesByName(url, "resource").length;
      const done = new Promise<Sample | null>((resolve) => {
        let key = -1,
          laidOut = false,
          frame = 0;
        const timer = setTimeout(() => finish(null), 6000);
        function finish(sample: Sample | null) {
          clearTimeout(timer);
          cancelAnimationFrame(frame);
          window.removeEventListener("keydown", start, true);
          resolve(sample);
        }
        function start(event: KeyboardEvent) {
          if (event.key !== "Enter" || key !== -1) return;
          key = performance.now();
          frame = requestAnimationFrame(check);
        }
        function check() {
          frame = requestAnimationFrame(check);
          const node = document.activeElement;
          const heading = node?.tagName === "H3" && node.textContent === title ? node : null;
          const area = heading?.closest('[aria-label="Detection workspace"]');
          const result = area?.querySelector('[aria-label="Event results"]');
          const rows = Array.from(result?.querySelectorAll<HTMLButtonElement>("li button:enabled") ?? []);
          const rendered = (element: Element) => {
            const rect = element.getBoundingClientRect();
            return rect.width > 0 && rect.height > 0 && getComputedStyle(element).visibility === "visible";
          };
          const inView = (element: Element) => {
            const rect = element.getBoundingClientRect();
            return rect.top < innerHeight && rect.bottom > 0 && rect.left < innerWidth && rect.right > 0;
          };
          if (
            !heading ||
            !area ||
            document.visibilityState !== "visible" ||
            !inView(heading) ||
            !rendered(heading) ||
            !Array.from(area.querySelectorAll("p")).some((p) => p.textContent === headline && rendered(p)) ||
            result?.querySelector<HTMLSelectElement>("select")?.value !== "changed" ||
            rows.length !== 2 ||
            !rows.every(rendered) ||
            !["P3", "N2"].every((id) => rows.some((row) => row.textContent?.startsWith(id)))
          ) {
            laidOut = false;
            return;
          }
          if (!laidOut) {
            laidOut = true;
            return;
          }
          const paint = performance.now();
          const resources = performance.getEntriesByName(url, "resource") as PerformanceResourceTiming[];
          const hit = resources[previous];
          if (
            resources.length !== previous + 1 ||
            !hit ||
            hit.initiatorType !== "fetch" ||
            hit.startTime < key ||
            hit.responseEnd < hit.startTime ||
            hit.responseEnd > paint
          ) {
            finish(null);
            return;
          }
          finish({
            apiMs: hit.responseEnd - hit.startTime,
            responseToPaintMs: paint - hit.responseEnd,
            keyToPaintMs: paint - key,
            responseBytes: hit.decodedBodySize,
            rowsInViewport: rows.filter(inView).length,
          });
        }
        window.addEventListener("keydown", start, true);
      });
      return { done };
    },
    { detail, title, headline },
  );
  try {
    await open.press("Enter");
    const sample = await observer.evaluate((o) => o.done);
    if (!sample) throw new Error("No unique completed comparison fetch and focused changed rows within budget");
    return sample;
  } finally {
    await observer.dispose();
  }
}

test("keyboard reflow and 30 warm saved comparison opens", async ({ page, context, baseURL }) => {
  const root = process.env.OF_GROUP3_DIR,
    password = process.env.OF_GROUP3_PASSWORD;
  if (
    !root ||
    !isAbsolute(root) ||
    !password ||
    !baseURL ||
    process.env.OF_DISPOSABLE_FIXTURE !== "yes" ||
    new URL(baseURL).hostname !== "127.0.0.1"
  )
    throw new Error("Disposable loopback fixture required");
  let detail = "",
    overview = "";
  let warm = false,
    attempted = 0;
  const counts = {
    requests: 0,
    nonLoopback: 0,
    otherOrigin: 0,
    provider: 0,
    sockets: 0,
    source: 0,
    pageErrors: 0,
    warmRequests: 0,
    warmWrites: 0,
    warmApiRequests: 0,
    warmRequestFailures: 0,
    warmHttpErrors: 0,
    comparisonGets: 0,
    overviewGets: 0,
    comparison200: 0,
    overview200: 0,
  };
  const samples: Sample[] = [],
    overflow: number[] = [];
  page.on("pageerror", () => {
    counts.pageErrors++;
  });
  context.on("requestfailed", () => {
    if (warm) counts.warmRequestFailures++;
  });
  context.on("response", (response) => {
    if (!warm) return;
    const path = new URL(response.url()).pathname;
    if (response.status() >= 400) counts.warmHttpErrors++;
    if (response.status() === 200) {
      if (path === detail) counts.comparison200++;
      if (path === overview) counts.overview200++;
    }
  });
  await context.routeWebSocket("**/*", (ws) => {
    counts.sockets++;
    return ws.close();
  });
  await context.route("**/*", (route) => {
    const req = route.request(),
      url = new URL(req.url()),
      path = url.pathname;
    counts.requests++;
    if (url.hostname !== "127.0.0.1") counts.nonLoopback++;
    const external = url.origin !== baseURL;
    const provider = /^\/api\/(?:v1\/)?(?:ai|providers?|models?|llm|chat)(?:\/|$)/.test(path);
    const source = path.includes("/defense/sources/");
    if (external) counts.otherOrigin++;
    if (provider) counts.provider++;
    if (source) counts.source++;
    if (warm) {
      counts.warmRequests++;
      if (path.startsWith("/api/")) counts.warmApiRequests++;
      if (req.method() !== "GET") {
        counts.warmWrites++;
        return route.abort();
      }
      if (path === detail) counts.comparisonGets++;
      if (path === overview) counts.overviewGets++;
    }
    if (external || source || provider) return route.abort();
    return route.continue();
  });

  const history = button(page, "History 1"),
    reopen = button(page, "Reopen " + title);
  async function dismiss() {
    await expect(history).toBeEnabled();
    await history.press("Enter");
    await expect(reopen).toBeEnabled();
    await expect(page.getByRole("region", { name: "Event results" })).toHaveCount(0);
  }
  try {
    await test.step("create one eight-event case on the initialized fixture", async () => {
      const status = await page.request.get("/api/auth/status", { maxRedirects: 0 });
      expect(status.status()).toBe(200);
      expect(await status.json()).toMatchObject({ integrated: true, defense: true, initialized: true });
      await page.goto("/login/");
      await page.locator("#password").fill(password);
      await page.locator("#agree-terms").click();
      await page.locator('form button[type="submit"]').click();
      await page.waitForURL(/\/cases\/?$/);
      await button(page, "New case").click();
      await page.locator("#case-title").fill("Comparison layout " + randomUUID());
      await button(page, "Create case").click();
      await button(page, "Detection").click();
      await button(page, "Attach 8-event sample").click();
      await expect(page.getByText(/Eight invented service events attached/)).toBeVisible();
      await button(page, "Preview data quality").click();
      const [frozen] = await Promise.all([
        page.waitForResponse(
          (r) => r.request().method() === "POST" && new URL(r.url()).pathname.endsWith("/defense/comparisons"),
        ),
        button(page, "Freeze and compare").click(),
      ]);
      expect(frozen.status()).toBe(200);
      const saved = await frozen.json();
      expect(saved).toMatchObject({ title, revision: 1, result: { total: 8 } });
      expect(saved.id).toMatch(/^[0-9a-f-]{36}$/);
      expect(saved.case_id).toBe(new URL(page.url()).searchParams.get("id"));
      const base = "/api/v1/cases/" + saved.case_id + "/defense/";
      detail = base + "comparisons/" + saved.id;
      overview = base + "overview";
      await expect(page.getByText(headline, { exact: true })).toBeVisible();
      await expect(page.getByText("8 in common", { exact: true })).toBeVisible();
    });
    await test.step("history, results and verified original at five CSS sizes", async () => {
      await dismiss();
      for (const [width, height] of layouts) overflow.push(await reflow(page, width, height));
      await reopen.press("Enter");
      await expect(page.getByRole("heading", { name: title, exact: true })).toBeFocused();
      await expect(page.getByText(headline, { exact: true })).toBeVisible();
      for (const [width, height] of layouts) {
        overflow.push(await reflow(page, width, height));
        const close = await keyboard(page);
        overflow.push(await reflow(page, width, height));
        await close();
      }
    });
    await test.step("30 warm reopen samples at 1440 by 920 with no writes", async () => {
      await page.setViewportSize({ width: 1440, height: 920 });
      await page.evaluate(() => performance.clearResourceTimings());
      warm = true;
      for (let i = 0; i < repetitions; i++) {
        attempted++;
        await dismiss();
        const sample = await measure(page, detail);
        expect(counts.comparison200).toBe(attempted);
        expect(counts.overview200).toBe(attempted);
        samples.push(sample);
      }
      warm = false;
      expect(counts).toMatchObject({
        comparisonGets: repetitions,
        overviewGets: repetitions,
        comparison200: repetitions,
        overview200: repetitions,
        otherOrigin: 0,
        provider: 0,
        sockets: 0,
        source: 0,
        nonLoopback: 0,
        warmWrites: 0,
        pageErrors: 0,
        warmHttpErrors: 0,
        warmRequestFailures: 0,
      });
    });
  } finally {
    // Preserve incomplete evidence on failure. No titles, identifiers, content,
    // URLs or browser/session data are written into this local measurement.
    const metrics = {
      planned: repetitions,
      attempted,
      completed: samples.length,
      failures: attempted - samples.length,
      unattempted: repetitions - attempted,
      ...counts,
      testErrorsBeforeWrite: test.info().errors.length,
      layoutChecks: overflow.length,
      maxHorizontalOverflowPx: Math.max(0, ...overflow),
      apiMs: statistics(samples.map((s) => s.apiMs)),
      responseToPaintMs: statistics(samples.map((s) => s.responseToPaintMs)),
      keyToPaintMs: statistics(samples.map((s) => s.keyToPaintMs)),
      decodedBodyBytes: statistics(samples.map((s) => s.responseBytes)),
      bothRowsInViewport: samples.filter((s) => s.rowsInViewport === 2).length,
    };
    await writeFile(join(root, "layout-metrics-" + randomUUID() + ".json"), JSON.stringify(metrics) + "\n", {
      flag: "wx",
    });
  }
});
