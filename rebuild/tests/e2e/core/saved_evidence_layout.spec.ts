import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Page } from '../../../apps/web/node_modules/@playwright/test';

const key = 'omniforge.evidence-layout.v1';
const caseId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const association = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const item = { id: caseId, title: 'Synthetic layout case', objective: 'Private synthetic objective', revision: 1, policy_profile_ref: 'local-read-only-v1', created_at: '2026-12-02T00:00:00Z', updated_at: '2026-12-02T00:00:00Z' };
const artifact = { id: association, case_id: caseId, artifact_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', source_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd', original_name: 'synthetic-layout.txt', bytes: 5, revision: 1, sha256: 'a'.repeat(64), media_type: 'text/plain', publication_status: 'committed', captured_at: null, imported_at: '2026-12-02T00:00:00Z' };

async function mock(page: Page) {
  const calls = { search: 0, range: 0 };
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url());
    expect(url.href).not.toContain('synthetic-layout-token');
    expect(await request.headerValue('authorization')).toBe('Bearer synthetic-layout-token');
    if (url.pathname.endsWith('/evidence/search')) {
      calls.search++;
      return route.fulfill({ json: { schema_version: 1, case_id: caseId, snapshot_identity: 'b'.repeat(64), query_fingerprint: 'c'.repeat(64), coverage: 'supplied_snapshot_only', total_matches: 1, has_more: false, next_cursor: null, matches: [{ association_id: association, revision: 1, sha256: artifact.sha256, start: 0, end: 5, location_id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee' }] } });
    }
    if (url.pathname.endsWith('/ranges')) { calls.range++; return route.fulfill({ contentType: 'application/octet-stream', body: 'omega' }); }
    if (url.pathname.endsWith('/artifacts')) return route.fulfill({ json: { items: [artifact], next_cursor: null } });
    if (url.pathname.includes('/artifacts/')) return route.fulfill({ json: artifact });
    return route.fulfill({ json: url.pathname.endsWith('/cases') ? { items: [item], next_cursor: null } : item });
  });
  return calls;
}
async function connect(page: Page) {
  await page.getByLabel('Access token').fill('synthetic-layout-token');
  await page.getByRole('button', { name: 'Connect to workspace' }).click();
  await page.getByRole('button', { name: /Synthetic layout case/ }).click();
  await expect(page.getByLabel('Evidence layout', { exact: true })).toBeVisible();
}
async function geometry(page: Page, stacked: boolean) {
  const source = await page.locator('.artifact-section').boundingBox();
  const inspector = await page.getByRole('region', { name: 'Artifact inspector' }).boundingBox();
  if (stacked) expect(inspector!.y).toBeGreaterThanOrEqual(source!.y + source!.height);
  else { expect(inspector!.x).toBeGreaterThan(source!.x); expect(inspector!.y).toBe(source!.y); }
}

test('saved panes preserve evidence state, keyboard focus, narrow fallback and reconnect after reload', async ({ page }) => {
  const calls = await mock(page); const errors: string[] = []; page.on('pageerror', error => errors.push(error.message));
  await page.setViewportSize({ width: 1600, height: 1000 });
  await page.goto(process.env.OF_LAYOUT_TEST_URL ?? '/'); await connect(page);
  const choice = page.getByLabel('Evidence layout', { exact: true });
  await expect(choice).toHaveValue('split'); await geometry(page, false);
  expect(await page.evaluate(() => localStorage.length)).toBe(0);
  await page.getByRole('checkbox', { name: 'Search synthetic-layout.txt', exact: true }).check();
  await page.getByLabel('Exact literal', { exact: true }).fill('omega');
  await page.getByRole('button', { name: 'Search selection', exact: true }).click();
  await page.getByRole('button', { name: 'Prefill byte range', exact: true }).click();
  await page.getByRole('button', { name: 'Read range', exact: true }).click();
  const preview = page.getByLabel('Exact range preview'); await expect(preview).toHaveText('omega');
  await choice.focus(); await choice.press('End'); await expect(choice).toHaveValue('stacked'); await expect(choice).toBeFocused();
  await geometry(page, true); await expect(preview).toHaveText('omega');
  await expect(page.getByLabel('Exact literal', { exact: true })).toHaveValue('omega');
  await expect(page.getByRole('list', { name: 'Selected evidence matches' })).toBeVisible();
  await expect(page.getByRole('checkbox', { name: 'Search synthetic-layout.txt', exact: true })).toBeChecked();
  expect(calls).toEqual({ search: 1, range: 1 });
  expect(await page.evaluate(() => Object.entries(localStorage))).toEqual([[key, 'stacked']]);
  await page.reload(); await expect(page.getByLabel('Access token')).toBeVisible();
  await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0);
  await connect(page); await expect(choice).toHaveValue('stacked'); await geometry(page, true);
  await choice.focus(); await choice.press('Home'); await expect(choice).toHaveValue('split');
  await page.setViewportSize({ width: 320, height: 700 }); await geometry(page, true);
  await expect(choice).toHaveValue('split');
  expect(await page.evaluate(() => localStorage.getItem('omniforge.evidence-layout.v1'))).toBe('split');
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  const bounds = await choice.boundingBox(); expect(bounds!.x).toBeGreaterThanOrEqual(0); expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  await page.setViewportSize({ width: 1600, height: 1000 }); await geometry(page, false);
  expect(errors).toEqual([]);
});

test('invalid and unavailable preference storage defaults safely without blocking the workspace', async ({ page }) => {
  await mock(page);
  await page.addInitScript(() => {
    const invalid = new URL(location.href).searchParams.get('invalid');
    if (invalid !== null) localStorage.setItem('omniforge.evidence-layout.v1', invalid);
  });
  for (const invalid of ['unknown', '{"layout":"stacked","token":"never-use"}', 'STACKED']) {
    await page.goto(`${process.env.OF_LAYOUT_TEST_URL ?? '/'}?invalid=${encodeURIComponent(invalid)}`);
    await connect(page); await expect(page.getByLabel('Evidence layout', { exact: true })).toHaveValue('split');
  }
  await page.addInitScript(() => Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Synthetic unavailable storage', 'SecurityError'); } }));
  await page.goto(process.env.OF_LAYOUT_TEST_URL ?? '/'); await connect(page);
  const choice = page.getByLabel('Evidence layout', { exact: true }); await expect(choice).toHaveValue('split');
  await choice.focus(); await choice.press('End'); await expect(choice).toHaveValue('stacked'); await expect(choice).toBeFocused();
  await expect(page.getByRole('status').filter({ hasText: 'Browser storage is unavailable.' })).toBeVisible();
  await page.getByRole('button', { name: 'All cases' }).click();
  await page.getByRole('button', { name: /Synthetic layout case/ }).click();
  await expect(choice).toHaveValue('stacked');
  await page.reload(); await connect(page); await expect(choice).toHaveValue('split');
});
