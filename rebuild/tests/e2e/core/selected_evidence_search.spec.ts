import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Route } from '../../../apps/web/node_modules/@playwright/test';
import type { ArtifactAssociation, Case } from '../../../packages/contracts/generated/types.gen';

const caseId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const id = (n: number) => `11111111-1111-4111-8111-${n.toString(16).padStart(12, '0')}`;
const item: Case = { id: caseId, title: 'Synthetic selected evidence', objective: 'Selected metadata only.', revision: 1, policy_profile_ref: 'local-read-only-v1', created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z' };
const artifact = (n: number, bytes = 256): ArtifactAssociation => ({ id: id(n), artifact_id: id(n + 100), source_id: id(n + 200), case_id: caseId, original_name: `source-${n}.txt`, media_type: n === 1 ? 'text/plain' : 'application/octet-stream', bytes, revision: 1, sha256: 'a'.repeat(64), publication_status: 'committed', captured_at: null, imported_at: '2026-12-01T00:00:00Z' });
const opaque = 'opaque_Cursor-25==';

test('selected evidence bounds, exact paging, stale clearing and explicit inspector reads', async ({ page }) => {
  let mode = 'normal', phase = 'normal', freshRevision = 1, refreshFailure = false;
  let caseAuth = true, holdCase = false; let pendingCase: Route | null = null;
  let pendingUpload: Route | null = null;
  let pending: Route | null = null; let ranges = 0;
  let rangeAuth = false;
  const searchBodies: { query: string; association_ids: string[]; cursor: string | null; limit: number }[] = [];
  const pageErrors: string[] = []; page.on('pageerror', error => pageErrors.push(error.message));
  function rows() {
    if (phase === 'emptycase') return [];
    if (phase === 'count') return Array.from({ length: 33 }, (_, n) => artifact(n + 1, 1));
    if (phase === 'aggregate') return Array.from({ length: 9 }, (_, n) => artifact(n + 1, 131072));
    return [artifact(1), artifact(2), { ...artifact(3), publication_status: 'pending' }, artifact(4, 0), artifact(5, 131073), artifact(6)];
  }
  function response(body: typeof searchBodies[number], alternateSnapshot = false) {
    const empty = mode === 'empty' || mode === 'boundary'; const second = body.cursor !== null;
    const length = new TextEncoder().encode(body.query).length;
    return { schema_version: 1, case_id: caseId, snapshot_identity: (alternateSnapshot ? 'd' : 'b').repeat(64), query_fingerprint: 'c'.repeat(64), coverage: 'supplied_snapshot_only', total_matches: empty ? 0 : 26, has_more: !empty && !second, next_cursor: !empty && !second ? opaque : null,
      matches: empty ? [] : Array.from({ length: second ? 1 : 25 }, (_, n) => { const position = second ? 25 : n; return { association_id: mode === 'bad_match' ? id(2) : body.association_ids[0], revision: 1, sha256: 'a'.repeat(64), start: position * length, end: position * length + length, location_id: id(position + 1000), raw: 'SYNTHETIC_RAW_MATCH_MUST_NOT_RENDER' }; }) };
  }
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.pathname.endsWith('/evidence/search')) {
      const body = request.postDataJSON(); searchBodies.push(body);
      expect(request.headers().authorization).toBe('Bearer synthetic-search-token');
      expect(url.searchParams.size).toBe(0); expect(url.href).not.toContain(body.query);
      if (mode === 'hold' || mode === 'hold-deny') { pending = route; return; }
      if (mode === 'auth' || mode === 'stale') return route.fulfill({ status: mode === 'auth' ? 401 : 409, json: { request_id: 'synthetic', message: 'SYNTHETIC_RAW_ERROR_MUST_NOT_RENDER', code: 'stale_selection' } });
      return route.fulfill({ json: response(body, mode === 'snapshot' && body.cursor !== null) });
    }
    if (url.pathname.endsWith('/ranges')) { ranges++; if (rangeAuth) return route.fulfill({ status: 401, json: { request_id: 'synthetic', message: 'SYNTHETIC_RANGE_AUTH_DIAGNOSTIC' } }); const a = Number(url.searchParams.get('start_byte')), b = Number(url.searchParams.get('end_byte')); return route.fulfill({ contentType: 'application/octet-stream', body: Buffer.from(' é '.repeat(100)).subarray(a, b) }); }
    if (/\/api\/v1\/artifacts\/[^/]+$/.test(url.pathname)) { const row = rows().find(row => row.id === url.pathname.split('/').at(-1))!; return route.fulfill({ json: { ...row, revision: freshRevision } }); }
    if (url.pathname.endsWith('/artifacts')) {
      if (request.method() === 'POST') { pendingUpload = route; return; }
      if (refreshFailure) return route.fulfill({ status: 503, json: { request_id: 'synthetic', message: 'SYNTHETIC_REFRESH_DIAGNOSTIC' } });
      const all = rows(); const later = url.searchParams.has('cursor'); const cut = phase === 'count' ? 20 : phase === 'aggregate' ? 9 : 5;
      return route.fulfill({ json: { items: later ? all.slice(cut) : all.slice(0, cut), next_cursor: !later && all.length > cut ? 'artifacts-next' : null } });
    }
    if (url.pathname === `/api/v1/cases/${caseId}`) {
      if (caseAuth) return route.fulfill({ status: 401, json: { request_id: 'synthetic', message: 'SYNTHETIC_CASE_AUTH_DIAGNOSTIC' } });
      if (holdCase) { pendingCase = route; return; }
    }
    return route.fulfill({ json: url.pathname.endsWith('/cases') ? { items: [item], next_cursor: null } : item });
  });
  await page.goto(process.env.OF_SEARCH_TEST_URL ?? '/');
  await page.getByLabel('Access token').fill('synthetic-search-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click();
  await page.getByRole('button', { name: /Synthetic selected evidence/ }).click();
  await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'No artifacts yet', exact: true })).toHaveCount(0);
  await page.screenshot({ path: 'test-results/selected-search-auth.png', fullPage: true });
  await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click(); caseAuth = false;
  await page.getByLabel('Access token').fill('synthetic-search-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); await page.getByRole('button', { name: /Synthetic selected evidence/ }).click();
  const check = (n: number) => page.getByRole('checkbox', { name: `Search source-${n}.txt`, exact: true });
  const query = page.getByLabel('Exact literal', { exact: true });
  const submit = page.getByRole('button', { name: 'Search selection', exact: true });
  const matches = page.getByRole('list', { name: 'Selected evidence matches' });
  await expect(check(3)).toBeDisabled(); await expect(check(4)).toBeDisabled(); await expect(check(5)).toBeDisabled();
  await expect(check(1)).toBeEnabled(); await expect(check(2)).toBeEnabled(); await expect(submit).toBeDisabled();
  expect(await check(1).evaluate(node => node.closest('button') === null)).toBe(true);
  await check(1).check(); await expect(page.getByRole('button', { name: 'Read range', exact: true })).toHaveCount(0);
  await query.fill('é'.repeat(129)); await submit.click(); await expect(query).toBeFocused(); expect(searchBodies).toHaveLength(0);
  mode = 'boundary'; await query.fill('é'.repeat(128)); await query.press('Enter'); await expect(page.getByRole('status')).toContainText('No matches'); expect(new TextEncoder().encode(searchBodies.at(-1)!.query).length).toBe(256);
  mode = 'normal'; const literal = ' é '; await query.fill(literal); await query.press('Enter');
  await expect(matches.locator('li')).toHaveCount(25); expect(searchBodies.at(-1)).toEqual({ query: literal, association_ids: [id(1)], cursor: null, limit: 25 });
  await expect(page.locator('body')).not.toContainText('SYNTHETIC_RAW_MATCH_MUST_NOT_RENDER');
  await page.getByRole('button', { name: 'Prefill byte range', exact: true }).first().click();
  await expect(page.getByLabel('Start', { exact: true })).toHaveValue('0'); await expect(page.getByLabel('End', { exact: true })).toHaveValue('4'); expect(ranges).toBe(0);
  await expect(page.getByLabel('Start', { exact: true })).toBeFocused(); await page.getByRole('button', { name: 'Read range', exact: true }).click();
  expect(await page.getByLabel('Exact range preview').textContent()).toBe(literal); expect(ranges).toBe(1);
  mode = 'hold-deny'; await query.press('Enter'); await expect.poll(() => pending !== null).toBe(true);
  await expect(page.getByLabel('Exact range preview')).toHaveCount(0); await expect(page.getByRole('button', { name: 'Read range', exact: true })).toHaveCount(0);
  await pending!.fulfill({ status: 404, json: { request_id: 'synthetic', message: 'SYNTHETIC_DENIED_DIAGNOSTIC' } }); pending = null;
  await expect(page.getByRole('heading', { name: 'Case unavailable', exact: true })).toBeVisible(); await expect(matches).toHaveCount(0);
  await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(page.getByText(item.objective, { exact: true })).toHaveCount(0);
  await expect(page.locator('.case-facts')).toHaveCount(0); await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toHaveCount(0); await expect(page.getByRole('heading', { name: 'No artifacts yet', exact: true })).toHaveCount(0);
  await page.screenshot({ path: 'test-results/selected-search-unavailable.png', fullPage: true });
  mode = 'normal'; await page.getByRole('button', { name: 'Load case', exact: true }).click(); await check(1).check(); await query.fill(literal); await query.press('Enter'); await expect(matches.locator('li')).toHaveCount(25);
  await page.getByRole('button', { name: 'Next search page', exact: true }).click();
  await expect(matches.locator('li')).toHaveCount(1); expect(searchBodies.at(-1)!.cursor).toBe(opaque); await expect(page.getByRole('button', { name: 'Next search page' })).toHaveCount(0);
  await query.fill('changed'); await expect(matches).toHaveCount(0); await expect(page.getByRole('button', { name: 'Read range', exact: true })).toHaveCount(0);
  mode = 'hold'; await query.press('Enter'); await expect.poll(() => pending !== null).toBe(true); await query.fill(literal);
  await pending!.fulfill({ json: response(searchBodies.at(-1)!) }).catch(() => {}); pending = null; await expect(matches).toHaveCount(0);
  mode = 'bad_match'; await query.press('Enter'); await expect(page.getByRole('status')).toContainText('could not be searched'); await expect(matches).toHaveCount(0);
  mode = 'normal'; await query.press('Enter'); await expect(matches).toBeVisible(); mode = 'snapshot'; await page.getByRole('button', { name: 'Next search page' }).click(); await expect(matches).toHaveCount(0);
  mode = 'normal'; await query.press('Enter'); await expect(matches).toBeVisible();
  await page.getByRole('button', { name: 'Load more artifacts', exact: true }).click(); await expect(check(6)).toBeVisible(); await expect(check(1)).toBeChecked(); await expect(matches).toHaveCount(0);
  await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect(check(1)).not.toBeChecked(); await check(1).check(); freshRevision = 2;
  await page.getByRole('button', { name: 'Load more artifacts', exact: true }).click(); await expect(page.getByRole('status')).toContainText('selection cleared'); await expect(check(1)).not.toBeChecked();
  freshRevision = 1; await page.getByRole('button', { name: 'Refresh artifacts', exact: true }).click(); await expect(check(1)).toBeEnabled(); await check(1).check(); await query.fill(literal); await query.press('Enter'); await expect(matches).toBeVisible();
  holdCase = true; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect.poll(() => pendingCase !== null).toBe(true);
  await expect(page.getByRole('heading', { name: 'Loading case', exact: true })).toBeVisible(); await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toHaveCount(0);
  holdCase = false; await pendingCase!.fulfill({ json: item }); pendingCase = null; await expect(check(1)).toBeEnabled();
  refreshFailure = true; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect(matches).toHaveCount(0); await expect(check(1)).toHaveCount(0); await expect(page.locator('body')).not.toContainText('SYNTHETIC_REFRESH_DIAGNOSTIC'); refreshFailure = false;
  await expect(page.getByRole('heading', { name: 'Case unavailable', exact: true })).toBeVisible(); await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(page.getByRole('heading', { name: 'No artifacts yet', exact: true })).toHaveCount(0);
  phase = 'count'; await page.getByRole('button', { name: 'Load case', exact: true }).click(); await page.getByRole('button', { name: 'Load more artifacts', exact: true }).click();
  await expect(check(33)).toBeVisible(); for (let n = 1; n <= 32; n++) await check(n).check(); await expect(check(33)).toBeDisabled(); await check(1).uncheck(); await expect(check(33)).toBeEnabled();
  phase = 'aggregate'; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect(check(9)).toBeVisible(); for (let n = 1; n <= 8; n++) await check(n).check(); await expect(check(9)).toBeDisabled();
  phase = 'normal'; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await check(1).check(); await query.fill(literal); mode = 'hold'; await query.press('Enter'); await expect.poll(() => pending !== null).toBe(true);
  await page.getByRole('button', { name: 'Run timeline', exact: true }).click(); await pending!.fulfill({ json: response(searchBodies.at(-1)!) }).catch(() => {}); pending = null;
  await page.getByRole('button', { name: /^Cases/ }).click(); await page.getByRole('button', { name: /Synthetic selected evidence/ }).click(); await expect(check(1)).not.toBeChecked();
  mode = 'stale'; await check(1).check(); await query.fill(literal); await query.press('Enter'); await expect(page.getByRole('status')).toContainText('selection cleared'); await expect(matches).toHaveCount(0);
  await page.getByRole('button', { name: 'Refresh artifacts', exact: true }).click(); mode = 'normal'; await check(1).check(); await query.fill(literal); await query.press('Enter'); await expect(matches).toBeVisible();
  await page.setViewportSize({ width: 320, height: 900 }); expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(page.getByRole('status')).toHaveAttribute('aria-atomic', 'true'); await page.screenshot({ path: 'test-results/selected-search-mobile.png', fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 }); await page.screenshot({ path: 'test-results/selected-search-desktop.png', fullPage: true });
  phase = 'emptycase'; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect(page.getByRole('heading', { name: 'No artifacts yet', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toBeEnabled(); await page.getByRole('button', { name: '+ Import artifact', exact: true }).click(); await expect(page.getByLabel('Source file')).toBeVisible();
  await page.getByLabel('Source file').setInputFiles({ name: 'synthetic-import.txt', mimeType: 'text/plain', buffer: Buffer.from('synthetic') });
  await page.getByRole('button', { name: 'Import artifact', exact: true }).click(); await expect.poll(() => pendingUpload !== null).toBe(true);
  await expect(page.getByRole('button', { name: 'Refresh', exact: true })).toBeDisabled(); await expect(page.getByRole('button', { name: 'Close import', exact: true })).toBeDisabled();
  await page.getByRole('button', { name: 'Interrupt upload', exact: true }).click(); await expect(page.getByRole('alert')).toContainText('Publication may have completed');
  await page.getByRole('button', { name: 'Close import', exact: true }).click();
  phase = 'normal'; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await check(1).check(); await query.fill(literal); await query.press('Enter'); await expect(matches).toBeVisible();
  caseAuth = true; await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible(); await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0); await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toHaveCount(0);
  caseAuth = false; await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click(); await page.getByLabel('Access token').fill('synthetic-search-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); await page.getByRole('button', { name: /Synthetic selected evidence/ }).click(); await check(1).check(); await query.fill(literal);
  mode = 'auth'; await query.press('Enter'); await expect(matches).toHaveCount(0); await expect(check(1)).toHaveCount(0); await expect(page.locator('body')).not.toContainText('SYNTHETIC_RAW_ERROR_MUST_NOT_RENDER');
  await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click(); await expect(page.getByLabel('Access token')).toHaveValue('');
  mode = 'normal'; await page.getByLabel('Access token').fill('synthetic-search-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); await page.getByRole('button', { name: /Synthetic selected evidence/ }).click();
  await check(1).check(); await query.fill(literal); await query.press('Enter'); await page.getByRole('button', { name: 'Prefill byte range' }).first().click();
  rangeAuth = true; await page.getByRole('button', { name: 'Read range', exact: true }).click(); await expect(matches).toHaveCount(0); await expect(check(1)).toHaveCount(0);
  await expect(page.locator('body')).not.toContainText('SYNTHETIC_RANGE_AUTH_DIAGNOSTIC'); await expect(page.getByRole('button', { name: 'Reconnect to workspace', exact: true })).toBeVisible(); expect(pageErrors).toEqual([]);
});

test('retired case metadata cannot return through parent navigation or late list reads', async ({ page }) => {
  let holdLists = false, denial = 404, listRequests = 0;
  let pendingList: Route | null = null;
  const errors: string[] = []; page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    if (url.pathname.endsWith('/timeline')) return route.fulfill({ status: 401, json: { request_id: 'synthetic', message: 'SYNTHETIC_PARENT_DIAGNOSTIC_MUST_NOT_RENDER' } });
    if (url.pathname.endsWith('/evidence/search')) return route.fulfill({ status: denial, json: { request_id: 'synthetic', message: 'SYNTHETIC_PARENT_DIAGNOSTIC_MUST_NOT_RENDER' } });
    if (url.pathname.endsWith('/cases')) {
      listRequests++;
      if (holdLists) { pendingList = route; return; }
      return route.fulfill({ json: { items: [item], next_cursor: null } });
    }
    if (url.pathname.endsWith('/artifacts')) return route.fulfill({ json: { items: [artifact(1)], next_cursor: null } });
    return route.fulfill({ json: item });
  });
  async function connect() {
    await page.getByLabel('Access token').fill('synthetic-parent-cache-token');
    await page.getByRole('button', { name: 'Connect to workspace' }).click();
    await expect(page.getByRole('button', { name: /Synthetic selected evidence/ })).toBeVisible();
  }
  async function hidden() {
    await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0);
    await expect(page.getByText(item.objective, { exact: true })).toHaveCount(0);
    await expect(page.locator('.case-facts')).toHaveCount(0); await expect(page.locator('.case-grid')).toHaveCount(0);
    await expect(page.getByRole('button', { name: '+ Import artifact', exact: true })).toHaveCount(0);
    await expect(page.getByRole('button', { name: '+ New case', exact: true })).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText('SYNTHETIC_PARENT_DIAGNOSTIC_MUST_NOT_RENDER');
  }
  await page.goto(process.env.OF_SEARCH_TEST_URL ?? '/'); await connect();
  for (const outcome of [404, 401]) {
    denial = outcome;
    await expect(page.getByRole('heading', { name: item.title, exact: true })).toBeVisible();
    await expect(page.getByText(item.objective, { exact: true })).toBeVisible();
    await expect(page.getByText('Rev 1', { exact: true })).toBeVisible();
    holdLists = true; await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await expect.poll(() => pendingList !== null).toBe(true);
    await page.getByRole('button', { name: /Synthetic selected evidence/ }).click();
    await page.getByRole('checkbox', { name: 'Search source-1.txt', exact: true }).check();
    await page.getByLabel('Exact literal', { exact: true }).fill('x'); await page.getByLabel('Exact literal', { exact: true }).press('Enter');
    await expect(page.getByRole('heading', { name: outcome === 401 ? 'Access needs renewal' : 'Case unavailable', exact: true })).toBeVisible();
    await hidden();
    await pendingList!.fulfill({ json: { items: [item], next_cursor: null } }).catch(() => {}); pendingList = null;
    const readsAtRetirement = listRequests;
    await page.getByRole('button', { name: /All cases$/ }).click(); await hidden();
    await page.getByRole('button', { name: /^Cases/ }).click(); await hidden();
    await page.locator('a.brand').click(); await hidden();
    await page.getByRole('button', { name: 'Run timeline', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Run timeline', exact: true })).toBeVisible();
    await page.getByRole('button', { name: /^Cases/ }).click(); await hidden();
    expect(listRequests).toBe(readsAtRetirement);
    holdLists = false;
    if (outcome === 401) {
      await expect(page.getByRole('button', { name: 'Refresh case access', exact: true })).toHaveCount(0);
      await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click();
      await expect(page.getByLabel('Access token')).toHaveValue(''); await connect();
    } else {
      await page.getByRole('button', { name: 'Refresh case access', exact: true }).click();
      await expect(page.getByRole('button', { name: /Synthetic selected evidence/ })).toBeVisible();
    }
    expect(listRequests).toBeGreaterThan(readsAtRetirement);
  }
  await page.getByRole('button', { name: 'Run timeline', exact: true }).click();
  await page.getByLabel('Known run ID (UUID)', { exact: true }).fill(caseId);
  await page.getByLabel('Known run ID (UUID)', { exact: true }).press('Enter');
  await expect(page.getByRole('status')).toContainText('Disconnect and reconnect');
  await expect(page.getByRole('heading', { name: 'Run timeline', exact: true })).toBeVisible();
  await page.getByRole('button', { name: /^Cases/ }).click(); await hidden();
  await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible();
  await page.locator('a.brand').click(); await hidden();
  expect(errors).toEqual([]);
});
