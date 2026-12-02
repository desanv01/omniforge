import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Page, Route } from '../../../apps/web/node_modules/@playwright/test';
import { readFile } from 'node:fs/promises';

const run = '11111111-1111-4111-8111-111111111111';
const other = '22222222-2222-4222-8222-222222222222';
const stamp = '2026-12-02T12:00:00.123456Z';
function timeline(after: number, empty = false) {
  const entries = empty ? [] : (after ? [3] : [1, 2]).map(sequence => ({ sequence, event_type: sequence === 1 ? 'queued' : sequence === 2 ? 'succeeded' : 'cleanup_received', occurred_at_original: '2026-12-02T20:00:00.123456+08:00', occurred_at_utc: stamp, attempt_id: null, terminal_looking_label: sequence === 2, cleanup_label: sequence === 3 }));
  const has_more = !empty && after === 0;
  return { schema_version: 1, authority: 'supplied_metadata_only', run_id: run, after_sequence: after, next_after: entries.at(-1)?.sequence ?? after, entries, has_more, partial: after !== 0 || has_more };
}
function report(after: number, empty = false) {
  const page = timeline(after, empty);
  return { schema_version: 1, authority: 'supplied_metadata_only', journal_completeness: 'not_attested_caller_boundaries_only', terminal_state: 'not_inferred_from_labels', cleanup: 'not_inferred_from_labels_or_absence', claim_verification: 'not_performed', association_relationships: 'not_attested', inaccessible_data: 'not_acquired', unresolved_evidence: false, partial_windows: page.partial, evidence: [], windows: [{ timeline: page, location_ids: [], reference_relationship: 'caller_supplied_not_attested' }] };
}
async function setup(page: Page) {
  const state = { mode: 'success', empty: false, pending: null as Route | null, reports: [] as number[], downloads: 0 };
  page.on('download', () => state.downloads++);
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url());
    expect(await request.headerValue('authorization')).toBe('Bearer synthetic-report-token');
    expect(url.href).not.toContain('synthetic-report-token'); expect(request.method()).toBe('GET');
    if (!url.pathname.endsWith('/timeline') && !url.pathname.endsWith('/report')) return route.fulfill({ json: { items: [], next_cursor: null } });
    const after = Number(url.searchParams.get('after')); expect(url.searchParams.get('limit')).toBe('25'); expect([...url.searchParams.keys()].sort()).toEqual(['after', 'limit']);
    if (url.pathname.endsWith('/timeline')) return route.fulfill({ json: { ...timeline(after, state.empty), raw: 'RAW_PAYLOAD_NEVER_EXPORT' } });
    state.reports.push(after);
    if (state.mode === 'hold') { state.pending = route; return; }
    if (/^\d+$/.test(state.mode)) return route.fulfill({ status: Number(state.mode), json: { code: 'synthetic_error', message: 'PRIVATE_RAW_ERROR', request_id: 'PRIVATE_REQUEST_ID', details: { path: 'PRIVATE_PATH' } } });
    const value = report(after, state.empty);
    if (state.mode === 'expanded') Object.assign(value, { body: 'PRIVATE_EVIDENCE_BODY' });
    if (state.mode === 'changed') value.windows[0].timeline.run_id = other;
    if (state.mode === 'unsafe') value.windows[0].timeline.next_after = 9007199254740992;
    if (state.mode === 'scope') value.windows[0].timeline.has_more = !value.windows[0].timeline.has_more;
    return route.fulfill({ json: value });
  });
  await page.goto(process.env.OF_REPORT_TEST_URL ?? '/');
  async function connect() { await page.getByLabel('Access token').fill('synthetic-report-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); await page.getByRole('button', { name: 'Run timeline', exact: true }).click(); }
  await connect();
  async function load() { await page.getByLabel('Known run ID (UUID)', { exact: true }).fill(run); await page.getByRole('button', { name: 'Load timeline', exact: true }).click(); await expect(page.getByRole('button', { name: 'Export visible window (JSON)', exact: true })).toBeVisible(); }
  return { state, connect, load };
}

test('portable JSON exports only an explicit authorized visible window, with empty and resume semantics', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  const { state, load } = await setup(page); await load();
  expect(state.reports).toEqual([]); expect(state.downloads).toBe(0);
  const exporting = page.getByRole('button', { name: 'Export visible window (JSON)', exact: true });
  async function download(after: number) {
    const waiting = page.waitForEvent('download'); await exporting.click(); const file = await waiting;
    expect(file.suggestedFilename()).toBe(`run-${run}-after-${after}.json`);
    const raw = await readFile((await file.path())!, 'utf8');
    for (const forbidden of ['synthetic-report-token', 'RAW_PAYLOAD', 'PRIVATE_', 'body']) expect(raw).not.toContain(forbidden);
    const value = JSON.parse(raw); expect(value).toEqual(report(after, state.empty));
    expect(value.evidence).toEqual([]); expect(value.windows[0].location_ids).toEqual([]);
    return value;
  }
  await download(0); await expect(page.getByRole('status')).toContainText('Partial window. Next page available; resume after sequence 2.');
  await page.getByRole('button', { name: 'Next page', exact: true }).click(); await expect(exporting).toBeVisible();
  const later = await download(2); expect(later.windows[0].timeline.entries.map((entry: { sequence: number }) => entry.sequence)).toEqual([3]);
  await expect(page.getByRole('status')).toContainText('No further entries in this response. Next boundary is sequence 3.');
  expect(state.reports).toEqual([0, 2]);
  state.empty = true; await load(); const empty = await download(0); expect(empty.windows[0].timeline.entries).toEqual([]);
  await expect(page.getByRole('status')).toContainText('0 visible events');
  expect(await page.evaluate(() => Object.entries(localStorage))).toEqual([]); expect(await page.evaluate(() => Object.entries(sessionStorage))).toEqual([]);
  const bounds = await exporting.boundingBox(); expect(bounds!.x).toBeGreaterThanOrEqual(0); expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
});

test('portable export rejects unsafe responses and ignores late work after window, edit and session changes', async ({ page }) => {
  const { state, load, connect } = await setup(page);
  const status = page.getByRole('status'), exporting = page.getByRole('button', { name: 'Export visible window (JSON)', exact: true });
  for (const mode of ['503', 'expanded', 'changed', 'unsafe', 'scope', '404', '409']) {
    state.mode = mode; await load(); await exporting.click();
    await expect(status).toContainText(mode === '503' ? 'Try exporting again.' : mode === '404' ? 'Portable report unavailable for this run.' : mode === '409' ? 'Restart from the first page.' : 'Reload this timeline page.');
    expect(state.downloads).toBe(0);
    for (const forbidden of ['PRIVATE_RAW_ERROR', 'PRIVATE_REQUEST_ID', 'PRIVATE_PATH', 'PRIVATE_EVIDENCE_BODY']) await expect(page.locator('body')).not.toContainText(forbidden);
    if (mode === '503') await expect(exporting).toBeEnabled(); else await expect(exporting).toHaveCount(0);
    if (mode === '409') await expect(page.getByRole('button', { name: 'Restart from first page' })).toBeVisible();
    if (mode === '404') await expect(page.getByRole('button', { name: 'Retry page' })).toHaveCount(0);
  }
  state.mode = 'hold'; state.pending = null; await load(); await exporting.click();
  await expect.poll(() => Boolean(state.pending)).toBe(true);
  const field = page.getByLabel('Known run ID (UUID)', { exact: true }); await field.focus();
  await state.pending!.fulfill({ json: { ...report(0), evidence: [null] } });
  await expect(status).toContainText('Reload this timeline page.'); await expect(field).toBeFocused();
  expect(state.downloads).toBe(0);
  for (const change of ['next', 'edit', 'navigate', 'disconnect']) {
    state.mode = 'hold'; state.pending = null; await load(); await exporting.click();
    await expect.poll(() => Boolean(state.pending)).toBe(true);
    if (change === 'next') await page.getByRole('button', { name: 'Next page', exact: true }).click();
    if (change === 'edit') await page.getByLabel('Known run ID (UUID)', { exact: true }).fill(other);
    if (change === 'navigate') await page.getByRole('button', { name: /^Cases/ }).click();
    if (change === 'disconnect') await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
    await state.pending!.fulfill({ json: report(0) }).catch(() => {});
    await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    expect(state.downloads).toBe(0);
    if (change === 'next') { await expect(page.getByRole('list', { name: 'Journal events' })).toContainText('Sequence 3'); await expect(status).not.toContainText('JSON exported'); }
    if (change === 'edit') await expect(page.getByLabel('Known run ID (UUID)', { exact: true })).toHaveValue(other);
    if (change === 'navigate') await page.getByRole('button', { name: 'Run timeline', exact: true }).click();
    if (change === 'disconnect') await connect();
  }
  for (const code of ['401', '403']) {
    state.mode = code; await load(); await exporting.click(); await expect(status).toContainText('Access needs to be renewed.');
    await expect(exporting).toHaveCount(0); expect(state.downloads).toBe(0);
    await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click(); await connect();
  }
});
