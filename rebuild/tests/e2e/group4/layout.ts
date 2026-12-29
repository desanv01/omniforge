import { writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

import { expect, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

const tools = ["Linked evidence", "Browser", "Source", "Source findings", "Relationships", "Activity", "Review report and package"] as const;
type Tool = (typeof tools)[number];
const tablist = (page: Page) => page.getByRole("tablist", { name: "Review tools", exact: true });
const chooser = (page: Page) => page.getByRole("combobox", { name: "Case section", exact: true });
const tab = (page: Page, name: Tool) => tablist(page).getByRole("tab", { name, exact: true });
const panel = (page: Page) => page.locator("#review-panel");
const button = (page: Page, name: string) => panel(page).getByRole("button", { name, exact: true }).first();
const repetitions = 30;

async function ready(page: Page, name: Tool) {
  if (await chooser(page).isVisible()) await expect(chooser(page)).toHaveValue("review/" + name);
  else await expect(tab(page, name)).toHaveAttribute("aria-selected", "true");
  await expect(panel(page)).toHaveAccessibleName(name);
  const action = {
    "Linked evidence": "Open link",
    Browser: "Open recording",
    Source: "Open member",
    "Source findings": "Open finding",
    Relationships: "Show relationships",
    "Review report and package": "Preview redacted report",
  };
  if (name === "Activity") {
    await expect(panel(page).getByRole("region", { name: "Review activity" }).getByRole("listitem").first()).toBeVisible();
    await expect(button(page, "Refresh review")).toBeEnabled();
  } else {
    await expect(button(page, action[name])).toBeVisible();
    await expect(button(page, action[name])).toBeEnabled();
  }
}

async function geometry(page: Page) {
  return page.getByRole("region", { name: "Review", exact: true }).evaluate(async (region) => {
    await document.fonts.ready;
    await new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
    const root = document.documentElement;
    const controls = Array.from(region.querySelectorAll<HTMLElement>("button, input, select, textarea, summary, a[href]"));
    const issues: { index: number; tag: string; clipped: boolean; unnamed: boolean; unreachable: boolean }[] = [];
    let visible = 0;
    for (const [index, el] of controls.entries()) {
      const rect = el.getBoundingClientRect();
      if (!el.getClientRects().length || getComputedStyle(el).visibility === "hidden") continue;
      visible++;
      // Only a code or table region may need its own horizontal scrollbar.
      let contained = false;
      let hidden = false;
      for (let parent = el.parentElement; parent; parent = parent.parentElement) {
        const overflow = getComputedStyle(parent).overflowX;
        if ((overflow === "scroll" || overflow === "auto") && parent.scrollWidth > parent.clientWidth + 1 &&
            (parent.matches("pre, code") || parent.querySelector("table"))) {
          contained = true;
          break;
        }
        if (overflow === "clip" || overflow === "hidden") {
          const box = parent.getBoundingClientRect();
          if (rect.left < box.left - 1 || rect.right > box.right + 1) hidden = true;
        }
        if (parent === region) break;
      }
      const clipped = hidden || rect.width < 1 || rect.height < 1 ||
        (!contained && (rect.left < -1 || rect.right > root.clientWidth + 1)) ||
        (el.tagName === "BUTTON" && (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1));
      const unnamed = !(el.getAttribute("aria-label")?.trim() || el.getAttribute("aria-labelledby") ||
        el.getAttribute("title") || el.textContent?.trim() || ("labels" in el && (el as HTMLInputElement).labels?.length));
      const unreachable = !el.matches(":disabled,[role=tab][aria-selected=false]") &&
        (el.tabIndex < 0 || !!el.closest("[inert],[aria-hidden=true]") || getComputedStyle(el).opacity === "0");
      if (clipped || unnamed || unreachable) issues.push({ index, tag: el.tagName, clipped, unnamed, unreachable });
    }
    return {
      width: innerWidth, height: innerHeight, visible, issues,
      overflow: Math.max(0, root.scrollWidth - root.clientWidth, document.body.scrollWidth - root.clientWidth),
      forced: matchMedia("(forced-colors: active)").matches,
      reduced: matchMedia("(prefers-reduced-motion: reduce)").matches,
    };
  });
}

const actions = {
  "Linked evidence": { button: "Open link", selector: '[aria-label="Linked evidence"] blockquote', requests: 1 },
  Source: { button: "Open member", selector: '[aria-label="Source reader"] pre', requests: 1 },
  Relationships: { button: "Show relationships", selector: '[aria-label="Verified relationships"] table button', requests: 2 },
} as const;
type Journey = keyof typeof actions;

async function timeOpen(page: Page, name: Journey) {
  const target = actions[name];
  const trigger = button(page, target.button);
  await expect(trigger).toBeEnabled();
  await expect(panel(page).locator(target.selector)).toHaveCount(0);
  await trigger.focus();
  await trigger.evaluate((el) => {
    performance.clearMarks("review-enter");
    performance.clearResourceTimings();
    el.addEventListener("keydown", () => performance.mark("review-enter"), { once: true });
  });
  await page.keyboard.press("Enter");
  // Poll actual rendered content. A loading indicator or reused prior result cannot end a sample.
  const handle = await page.waitForFunction(({ selector, requests }) => {
    const start = performance.getEntriesByName("review-enter")[0]?.startTime;
    const element = document.getElementById("review-panel")?.querySelector(selector);
    if (start === undefined || !element?.getClientRects().length || !element.textContent?.trim()) return false;
    const calls = (performance.getEntriesByType("resource") as PerformanceResourceTiming[]).filter((entry) =>
      entry.startTime >= start && entry.initiatorType === "fetch" && new URL(entry.name).pathname.includes("/review/"),
    );
    if (calls.length < requests) return false;
    const response = Math.max(...calls.map((entry) => entry.responseEnd));
    return new Promise<{ keyToFrameMs: number; apiMs: number; responseToFrameMs: number; requests: number }>((resolve) =>
      requestAnimationFrame(() => {
        const end = performance.now();
        resolve({
          keyToFrameMs: end - start,
          apiMs: calls.reduce((total, entry) => total + entry.duration, 0),
          responseToFrameMs: end - response,
          requests: calls.length,
        });
      }),
    );
  }, target, { polling: "raf", timeout: 15_000 });
  try {
    const result = await handle.jsonValue();
    if (!result) throw new Error("Missing Review timing");
    return result;
  } finally {
    await handle.dispose();
  }
}

function stats(samples: number[]) {
  if (!samples.length) return { count: 0 };
  const values = [...samples].sort((a, b) => a - b);
  const middle = Math.floor(values.length / 2);
  return {
    count: values.length,
    median: (values[middle] + values[Math.floor((values.length - 1) / 2)]) / 2,
    p95: values[Math.ceil(0.95 * values.length) - 1],
    worst: values[values.length - 1],
  };
}

// Call from the already authenticated synthetic journey. No writes, imports, previews or downloads.
export async function layout(page: Page) {
  if (process.env.OF_LAYOUT !== "yes") return;
  const root = process.env.OF_GROUP4_DIR;
  const viewport = page.viewportSize();
  if (process.env.OF_DISPOSABLE_FIXTURE !== "yes" || !root || !isAbsolute(root) || !viewport ||
      new URL(page.url()).hostname !== "127.0.0.1") throw new Error("Use a disposable local Review fixture");
  const initial = tablist(page).getByRole("tab", { selected: true });
  await expect(initial).toHaveCount(1);
  const original = (await initial.innerText()).trim() as Tool;
  if (!tools.includes(original)) throw new Error("Unexpected Review tab");
  const originalMedia = await page.evaluate(() => ({
    forcedColors: matchMedia("(forced-colors: active)").matches ? "active" as const : "none" as const,
    reducedMotion: matchMedia("(prefers-reduced-motion: reduce)").matches ? "reduce" as const : "no-preference" as const,
  }));
  const checks: Array<Awaited<ReturnType<typeof geometry>> & { tab: Tool }> = [];
  const times: Record<Journey, Awaited<ReturnType<typeof timeOpen>>[]> = { "Linked evidence": [], Source: [], Relationships: [] };
  const journeys = Object.keys(actions) as Journey[];
  let attempted = 0;
  try {
    const tabs = tablist(page).getByRole("tab");
    await expect(tabs).toHaveCount(tools.length);
    const order = (await tabs.allInnerTexts()).map((value) => value.trim()) as Tool[];
    expect(tools.every((name) => order.includes(name))).toBe(true);
    for (const [width, contrast] of [[320, false], [768, false], [1024, false], [1440, false], [320, true]] as const) {
      await page.setViewportSize({ width, height: 920 });
      await page.emulateMedia({ forcedColors: contrast ? "active" : "none", reducedMotion: contrast ? "reduce" : "no-preference" });
      const compact = await chooser(page).isVisible();
      if (width === 320) expect(compact).toBe(true);
      if (compact) {
        await expect(tablist(page)).toBeHidden();
        await chooser(page).focus();
        await chooser(page).selectOption("review/" + order[0]);
        await ready(page, order[0]);
      } else {
        await initial.focus();
        await page.keyboard.press("Home");
        await ready(page, order[0]);
        await page.keyboard.press("ArrowLeft");
        await ready(page, order[order.length - 1]);
      }
      for (const name of order) {
        if (compact) {
          if (name !== order[0]) await page.keyboard.press("ArrowDown");
        } else await page.keyboard.press("ArrowRight");
        await ready(page, name);
        if (compact) {
          await expect(chooser(page)).toBeFocused();
          await page.keyboard.press("Tab");
          await expect(page.getByRole("button", { name: "Close Review", exact: true })).toBeFocused();
          await page.keyboard.press("Shift+Tab");
          await expect(chooser(page)).toBeFocused();
        } else {
          await expect(tab(page, name)).toBeFocused();
          await expect(tablist(page).locator('[role="tab"][tabindex="0"]')).toHaveCount(1);
          await page.keyboard.press("Tab");
          expect(await panel(page).evaluate((el) => el.contains(document.activeElement))).toBe(true);
          await page.keyboard.press("Shift+Tab");
          await expect(tab(page, name)).toBeFocused();
        }
        const measured = await geometry(page);
        checks.push({ tab: name, ...measured });
        expect(measured).toMatchObject({ width, height: 920, forced: contrast, reduced: contrast });
        expect.soft(measured.overflow, `${name} page overflow at ${width}`).toBeLessThanOrEqual(1);
        expect.soft(measured.issues, `${name} controls at ${width}`).toEqual([]);
      }
      if (!compact) {
        await page.keyboard.press("End");
        await expect(tab(page, order[order.length - 1])).toBeFocused();
      }
    }
    await page.emulateMedia({ forcedColors: "none", reducedMotion: "no-preference" });
    await page.setViewportSize({ width: 1440, height: 920 });
    for (const name of journeys) {
      await tab(page, name).click();
      await ready(page, name);
      for (let index = 0; index < repetitions; index++) {
        if (name === "Relationships") {
          // Reopen the first page at a fixed root and radius. Changing the filter
          // invalidates the old projection without appending a declaration.
          const start = panel(page).getByRole("combobox", { name: "Start item" });
          if (index === 0) await start.selectOption({ index: 0 });
          const radius = panel(page).getByRole("combobox", { name: "Radius" });
          await radius.selectOption("2");
          await radius.selectOption("1");
        }
        attempted++;
        const sample = await timeOpen(page, name);
        if (name === "Linked evidence") {
          await expect(panel(page).locator("blockquote")).toHaveCount(2);
          await page.keyboard.press("Escape");
          await expect(button(page, "Open link")).toBeFocused();
        } else if (name === "Source") {
          await button(page, "Back to members").press("Enter");
          await expect(button(page, "Open member")).toBeFocused();
        } else {
          await expect(button(page, "Inspect relationship")).toBeEnabled();
        }
        times[name].push(sample);
      }
      if (name === "Relationships") {
        await button(page, "Inspect relationship").press("Enter");
        await button(page, "Back to relationships").press("Enter");
        await expect(button(page, "Inspect relationship")).toBeFocused();
      }
    }
  } finally {
    const completed = journeys.reduce((sum, name) => sum + times[name].length, 0);
    const result = {
      checks, attempted, completed, failures: attempted - completed, errors: test.info().errors.length,
      warm: { width: 1440, height: 920, plannedPerAction: repetitions,
        actions: journeys.map((name) => ({
          name, apiMs: stats(times[name].map((value) => value.apiMs)),
          keyToFrameMs: stats(times[name].map((value) => value.keyToFrameMs)),
          responseToFrameMs: stats(times[name].map((value) => value.responseToFrameMs)),
          requests: stats(times[name].map((value) => value.requests)),
        })),
      },
    };
    try {
      await writeFile(join(root, "layout.json"), JSON.stringify(result) + "\n", { flag: "wx" });
    } finally {
      if (!page.isClosed()) {
        await page.emulateMedia(originalMedia);
        await page.setViewportSize(viewport);
        await tab(page, original).click();
      }
    }
  }
}
