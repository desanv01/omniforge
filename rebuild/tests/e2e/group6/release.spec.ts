import { expect, type Locator, type Page, test } from "../../../apps/web/node_modules/@playwright/test";

import { endpoint, signIn } from "./fixture";
const summary = (page: Page) => page.getByRole("region", { name: "Release summary", exact: true });
const panel = (page: Page) => page.getByRole("region", { name: "Release and recovery", exact: true });
const refresh = (page: Page) => panel(page).getByRole("button", { name: "Refresh release status", exact: true });
const field = (region: Locator, label: string) => region.getByText(label, { exact: true }).locator("..").locator("dd");

test.skip(process.env.OF_GROUP6_RELEASE !== "yes", "Requires an isolated Group 6 release fixture.");

async function open(page: Page) {
  const button = summary(page).getByRole("button", { name: "Release and recovery", exact: true });
  await button.focus();
  await button.press("Enter");
  await expect(panel(page).getByRole("heading", { name: "Release and recovery", exact: true })).toBeVisible();
}

async function fits(region: Locator) {
  await expect
    .poll(() =>
      region.evaluate((el) => {
        const rect = el.getBoundingClientRect();
        return el.scrollWidth <= el.clientWidth + 1 && rect.left >= -1 && rect.right <= innerWidth + 1;
      }),
    )
    .toBe(true);
}

test("authenticated Home and Settings show the running local release read-only", async ({ page, baseURL }) => {
  const errors = await signIn(page, baseURL);
  const home = summary(page);
  await expect(field(home, "Running edition")).toHaveText(/^Personal 6 (?:•|-) Workbench · [0-9a-f]{10}$/);
  const current = await field(home, "Workspace").innerText();
  expect(current).toMatch(/^(Primary|Recovered copy) · [0-9a-f]{10}$/);
  for (const label of ["Last clean stop", "Last independently verified backup", "Storage available"]) {
    await expect(field(home, label)).toHaveText(/\S/);
  }
  await open(page);
  const report = panel(page);
  await expect(field(report, "Workspace")).toHaveText(current);
  const request = page.waitForResponse((response) => response.url() === baseURL + endpoint && response.ok());
  await refresh(page).press("Enter");
  const response = await request;
  expect(response.request().method()).toBe("GET");
  const live = await response.json();
  await expect(field(report, "Running edition")).toHaveText(live.edition);
  await expect(field(report, "Workspace")).toHaveText(live.workspace);
  await expect(report).toContainText(live.next_action);
  await expect(report).toContainText(live.return_route);
  await expect(report.getByRole("list", { name: "Release stages" }).getByRole("listitem")).toHaveCount(6);
  await expect(report.locator('[aria-current="step"]')).toHaveCount(1);
  await expect(report.locator("button")).toHaveCount(1);
  await expect(report.locator("input, select, textarea, a")).toHaveCount(0);
  expect(errors).toEqual([]);
});

test("synthetic differences, redaction, unknowns and failed refreshes at 320px", async ({ page, baseURL }) => {
  const sample = {
    edition: "Training edition",
    workspace: "North",
    last_clean_stop: "2026-12-27T01:02:03Z",
    verified_backup: null,
    free_bytes: 0,
    stage: "differences",
    checkpoint: "Dry run sealed",
    source: "Source A",
    destination: "Separate B",
    counts: { converted: 11, archived: 5, excluded: 0, unsupported: 2, conflicting: 1 },
    blockers: ["Missing attachment", "Reordered association"],
    next_action: "Compare the two inventories.",
    return_route: "Keep the original installation.",
    synthetic: true,
  };
  let body: unknown = sample;
  let hold: Promise<void> | undefined;
  let failed = false;
  let requests = 0;
  await page.route(new URL(endpoint, baseURL).href, async (route) => {
    requests++;
    if (route.request().method() !== "GET") throw new Error("Unexpected release write.");
    await hold;
    return failed ? route.fulfill({ status: 503, json: { detail: "PRIVATE_ERROR" } }) : route.fulfill({ json: body });
  });
  const errors = await signIn(page, baseURL);
  await page.setViewportSize({ width: 320, height: 720 });
  const home = summary(page);
  await expect(home).toContainText(sample.next_action);
  await expect(home).toContainText("Synthetic rehearsal");
  await expect(field(home, "Last independently verified backup")).toHaveText("Unknown");
  await expect(field(home, "Storage available")).toHaveText("0 bytes");
  await expect(home.locator("time")).toHaveAttribute("datetime", sample.last_clean_stop);
  await fits(home);
  await open(page);
  const report = panel(page);
  await expect(report.locator('[aria-current="step"]')).toContainText("Differences");
  for (const text of [sample.source, sample.destination, sample.checkpoint, sample.return_route, ...sample.blockers]) {
    await expect(report).toContainText(text);
  }
  for (const [label, count] of Object.entries(sample.counts))
    await expect(field(report, label)).toHaveText(String(count));
  const toggle = report.getByText("Redacted report preview", { exact: true });
  const before = requests;
  await toggle.press("Enter");
  const preview = report.locator("pre");
  await expect(preview).toBeVisible();
  const content = await preview.innerText();
  expect(JSON.parse(content)).toMatchObject({ stage: "differences", counts: sample.counts, blocker_count: 2 });
  for (const privateText of [
    sample.workspace,
    sample.source,
    sample.destination,
    sample.last_clean_stop,
    sample.checkpoint,
    sample.next_action,
    sample.return_route,
    ...sample.blockers,
  ]) {
    expect(content.includes(privateText)).toBe(false);
  }
  await fits(report);
  await toggle.press("Space");
  await expect(toggle).toBeFocused();
  await expect(preview).not.toBeVisible();
  expect(requests).toBe(before);

  let resume: () => void;
  hold = new Promise<void>((resolve) => {
    resume = resolve;
  });
  body = {
    ...sample,
    counts: null,
    source: null,
    destination: null,
    checkpoint: null,
    blockers: [],
    stage: "source",
    free_bytes: null,
    last_clean_stop: null,
    synthetic: false,
  };
  try {
    await refresh(page).press("Enter");
    await expect(refresh(page)).toBeDisabled();
    await expect(report).toContainText("Checking release status");
    await expect(report).not.toContainText(sample.source);
  } finally {
    resume!();
    hold = undefined;
  }
  await expect(report.locator('[aria-current="step"]')).toContainText("Source");
  await expect(report).toContainText("None reported.");
  for (const label of [
    "Storage available",
    "Source installation",
    "Separate destination",
    "Last reliable checkpoint",
    ...Object.keys(sample.counts),
  ])
    await expect(field(report, label)).toHaveText("Unknown");

  for (const unavailable of [true, false]) {
    failed = unavailable;
    body = { ...sample, destination: "C:\\PRIVATE_PATH\\store" };
    const pending = page.waitForResponse((response) => response.url() === baseURL + endpoint);
    await refresh(page).press("Enter");
    await pending;
    await expect(report).toContainText("Release status unavailable");
    await expect(report).not.toContainText(/PRIVATE_PATH|PRIVATE_ERROR|Source A|Training edition/);
    await expect(report.locator("pre")).toHaveCount(0);
  }
  body = { ...sample, stage: "decision", destination: "Z".repeat(120) };
  await refresh(page).press("Enter");
  await expect(report.locator('[aria-current="step"]')).toContainText("Decision");
  await expect(report.locator("button")).toHaveCount(1);
  await fits(report);
  expect(errors).toEqual([]);
});
