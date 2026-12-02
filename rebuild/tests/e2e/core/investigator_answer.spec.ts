import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Page, Route } from '../../../apps/web/node_modules/@playwright/test';

const caseId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, '0')}`;
const item = { id: caseId, title: 'Synthetic investigator case', objective: 'Protected saved objective', revision: 3, policy_profile_ref: 'local-read-only-v1', created_at: '2026-12-02T00:00:00Z', updated_at: '2026-12-02T00:00:00Z' };
const artifact = (n: number) => ({ id: id(n), case_id: caseId, artifact_id: id(n + 10), source_id: id(n + 20), original_name: `source-${n}.txt`, bytes: 5, revision: 1, sha256: 'a'.repeat(64), media_type: 'text/plain', publication_status: 'committed', captured_at: null, imported_at: '2026-12-02T00:00:00Z' });
const citation = { location_id: id(99), expected_sha256: 'a'.repeat(64) };
function response() {
  const unknown = { state: 'unknown', value: null };
  return { schema_version: 1, case_id: caseId, case_revision: 3, answer: { outcome: 'answered', reason: 'Synthetic supplied answer', observations: [{ text: '<img src=x onerror="window.SYNTHETIC_EXECUTED=true">', coverage: 'partial', citations: [citation] }], claims: [{ text: '<a href="https://invalid.example">Supplied claim</a>', verification: 'unverified', uncertainty: 'Synthetic uncertainty remains.', supporting: [citation], contradicting: [] }] }, usage: { calls: 1, charged_input: 0, charged_output: 0, cost: unknown, input_tokens: unknown, output_tokens: unknown, known_input_subtotal: 0, known_output_subtotal: 0, reserved_input: 0, reserved_output: 0, tool_bytes: 0 } };
}
async function setup(page: Page) {
  const state = { capability: 'absent', mode: 'success', pending: null as Route | null, bodies: [] as unknown[] };
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url());
    expect(await request.headerValue('authorization')).toBe('Bearer synthetic-investigator-token');
    expect(url.href).not.toContain('synthetic-investigator-token');
    if (url.pathname.endsWith('/capabilities')) return route.fulfill({ json: { schema_version: 1, features: state.capability === 'absent' ? {} : { investigator_answer: { status: state.capability, reason: 'PRIVATE_CAPABILITY_REASON' } } } });
    if (url.pathname.endsWith('/investigator/answer')) {
      expect(request.method()).toBe('POST'); expect(url.search).toBe(''); state.bodies.push(request.postDataJSON());
      expect(request.postDataJSON()).toEqual({ expected_case_revision: 3, association_ids: expect.any(Array), include_search: false, include_artifacts: false });
      if (state.mode === 'hold') { state.pending = route; return; }
      if (/^\d+$/.test(state.mode)) return route.fulfill({ status: Number(state.mode), json: { code: 'synthetic_error', message: 'PRIVATE_PROVIDER_DIAGNOSTIC', request_id: 'PRIVATE_REQUEST_ID', details: { path: 'PRIVATE_PATH' } } });
      const value = response();
      if (state.mode === 'revision') value.case_revision = 4;
      if (state.mode === 'case') value.case_id = id(500);
      if (state.mode === 'verified') value.answer.claims[0].verification = 'verified';
      if (state.mode === 'insufficient') { value.answer.outcome = 'insufficient_data'; value.answer.reason = 'No admitted evidence for this answer.'; value.answer.observations = []; value.answer.claims = []; }
      return route.fulfill({ json: value });
    }
    if (url.pathname.endsWith('/artifacts')) return route.fulfill({ json: { items: [artifact(1), artifact(2)], next_cursor: null } });
    return route.fulfill({ json: url.pathname.endsWith('/cases') ? { items: [item], next_cursor: null } : item });
  });
  await page.goto(process.env.OF_INVESTIGATOR_TEST_URL ?? '/');
  async function connect() { await page.getByLabel('Access token').fill('synthetic-investigator-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); }
  async function open() { await page.getByRole('button', { name: /Synthetic investigator case/ }).click(); await expect(page.getByRole('checkbox', { name: 'Search source-1.txt', exact: true })).toBeVisible(); }
  async function select() { await page.getByRole('checkbox', { name: 'Search source-1.txt', exact: true }).check(); }
  await connect(); await open();
  return { state, connect, open, select };
}

test('optional answer is gated, explicit, duplicate-safe and rendered as unverified plain text', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  const { state, open, select } = await setup(page);
  const request = page.getByRole('button', { name: 'Request investigator answer', exact: true });
  await select(); await expect(request).toHaveCount(0); expect(state.bodies).toEqual([]);
  for (const capability of ['unverified', 'unsupported', 'AVAILABLE']) {
    state.capability = capability; await page.getByRole('button', { name: 'All cases' }).click(); await open(); await select(); await expect(request).toHaveCount(0);
  }
  state.capability = 'available'; await page.getByRole('button', { name: 'All cases' }).click(); await open();
  await expect(request).toHaveCount(0); await select(); await expect(request).toBeVisible(); expect(state.bodies).toHaveLength(0);
  await expect(page.locator('body')).not.toContainText('PRIVATE_CAPABILITY_REASON');
  state.mode = 'hold'; await request.focus(); await request.press('Enter'); await expect(request).toBeDisabled(); await expect(request).toHaveAttribute('aria-busy', 'true');
  await expect.poll(() => state.bodies.length).toBe(1); expect(state.bodies[0]).toEqual({ expected_case_revision: 3, association_ids: [id(1)], include_search: false, include_artifacts: false });
  await request.evaluate(element => (element as HTMLButtonElement).click()); expect(state.bodies).toHaveLength(1);
  await page.getByRole('button', { name: 'Cancel answer request' }).focus();
  await state.pending!.fulfill({ json: response() });
  const region = page.getByRole('region', { name: 'Read-only investigator answer' });
  await expect(region.getByRole('status')).toContainText('Claims remain unverified');
  await expect(page.getByRole('button', { name: 'Clear answer', exact: true })).toBeFocused();
  await expect(region).toContainText('<img src=x onerror='); await expect(region).toContainText('Claim 1 · unverified');
  await expect(region).toContainText('partial coverage'); await expect(region).toContainText('Synthetic uncertainty remains.');
  await expect(region.locator('img, a, script')).toHaveCount(0); expect(await page.evaluate(() => 'SYNTHETIC_EXECUTED' in window)).toBe(false);
  await expect(region).toContainText(citation.location_id); await expect(region).toContainText(citation.expected_sha256);
  expect(await page.evaluate(() => Object.entries(localStorage))).toEqual([]); expect(await page.evaluate(() => Object.entries(sessionStorage))).toEqual([]);
  const bounds = await request.boundingBox(); expect(bounds!.x).toBeGreaterThanOrEqual(0); expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  state.mode = 'insufficient'; await request.click(); await expect(region.getByRole('status')).toContainText('Insufficient data.'); await expect(region).toContainText('No admitted evidence for this answer.');
  await expect(region).not.toContainText('Supplied claim');
});

test('optional answers clear on selection/case/session changes and safely handle refusal or malformed output', async ({ page }) => {
  const { state, open, select, connect } = await setup(page); state.capability = 'available';
  await page.getByRole('button', { name: 'All cases' }).click(); await open(); await select();
  const request = page.getByRole('button', { name: 'Request investigator answer', exact: true });
  const region = page.getByRole('region', { name: 'Read-only investigator answer' });
  for (const mode of ['revision', 'case', 'verified', '503']) {
    state.mode = mode; await request.click(); await expect(region.getByRole('status')).toContainText(mode === '503' ? 'No automatic retry' : 'could not be verified');
    await expect(region.locator('.investigator-result')).toHaveCount(0);
    for (const raw of ['PRIVATE_PROVIDER_DIAGNOSTIC', 'PRIVATE_REQUEST_ID', 'PRIVATE_PATH']) await expect(page.locator('body')).not.toContainText(raw);
  }
  state.mode = 'hold'; state.pending = null; await request.click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  await page.getByRole('checkbox', { name: 'Search source-2.txt', exact: true }).check();
  await state.pending!.fulfill({ json: response() }).catch(() => {});
  await expect(region.locator('.investigator-result')).toHaveCount(0); await expect(request).toBeEnabled();
  state.pending = null; await request.click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  await page.getByRole('button', { name: 'Cancel answer request' }).click();
  await expect(region.getByRole('status')).toContainText('server work may already have occurred');
  await state.pending!.fulfill({ json: response() }).catch(() => {}); await expect(region.locator('.investigator-result')).toHaveCount(0);
  state.mode = 'success'; await request.click(); await expect(region.locator('.investigator-result')).toBeVisible();
  await page.getByRole('checkbox', { name: 'Search source-1.txt', exact: true }).uncheck(); await expect(region.locator('.investigator-result')).toHaveCount(0);
  state.mode = 'hold'; state.pending = null; await request.click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  await page.getByRole('button', { name: 'All cases' }).click(); await state.pending!.fulfill({ json: response() }).catch(() => {}); await expect(region).toHaveCount(0);
  await open(); await select();
  state.pending = null; await request.click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click(); await state.pending!.fulfill({ json: response() }).catch(() => {});
  await expect(page.getByLabel('Access token')).toBeVisible(); await expect(region).toHaveCount(0);
  await connect(); await open(); await select();
  state.mode = '409'; await request.click(); await expect(request).toHaveCount(0); await expect(page.getByRole('button', { name: 'Refresh artifacts', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Refresh artifacts', exact: true }).click(); await select();
  state.mode = '404'; await request.click(); await expect(page.getByRole('heading', { name: 'Case unavailable', exact: true })).toBeVisible(); await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Load case', exact: true }).click(); await select();
  state.mode = '401'; await request.click(); await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(request).toHaveCount(0);
  await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click(); await expect(page.getByLabel('Access token')).toBeVisible();
});
