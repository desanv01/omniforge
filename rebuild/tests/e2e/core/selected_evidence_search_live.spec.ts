import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Response } from '../../../apps/web/node_modules/@playwright/test';
import { open } from 'node:fs/promises';
import { createHash } from 'node:crypto';

// Import/discovery is inert. Main alone supplies and releases the disposable
// fixture/runtime; ordinary test runs skip without this explicit opt-in.
test.use({ trace: 'off', screenshot: 'off', video: 'off' });
const literal = 'omega';
const selectedBytes = Buffer.from('omega|'.repeat(26), 'ascii');
const selectedHash = createHash('sha256').update(selectedBytes).digest('hex');
const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) && value !== '00000000-0000-0000-0000-000000000000';
const digest = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
function requireSafe(value: unknown): asserts value { if (!value) throw new Error('Coordinated selected-evidence fixture or observation failed.'); }
type Fixture = { schema_version: 1; token_file_path: string; case_id: string; selected_association_id: string; decoy_association_id: string; selected_name: string; decoy_name: string };

async function boundedText(path: string, cap: number) {
  const handle = await open(path, 'r');
  try {
    const stat = await handle.stat(); requireSafe(stat.isFile() && stat.size > 0 && stat.size <= cap);
    const bytes = Buffer.alloc(cap + 1); let length = 0;
    while (length < bytes.length) { const read = await handle.read(bytes, length, bytes.length - length, length); if (!read.bytesRead) break; length += read.bytesRead; }
    requireSafe(length > 0 && length <= cap);
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
  } finally { await handle.close(); }
}
function fixtureFrom(text: string): Fixture {
  const value = JSON.parse(text);
  const keys = ['schema_version', 'token_file_path', 'case_id', 'selected_association_id', 'decoy_association_id', 'selected_name', 'decoy_name'];
  requireSafe(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
  requireSafe(value.schema_version === 1 && typeof value.token_file_path === 'string' && value.token_file_path.length > 0 && value.token_file_path.length <= 2048 && !value.token_file_path.includes('\0'));
  requireSafe(uuid(value.case_id) && uuid(value.selected_association_id) && uuid(value.decoy_association_id) && value.selected_association_id !== value.decoy_association_id);
  requireSafe([value.selected_name, value.decoy_name].every(name => typeof name === 'string' && /^[A-Za-z0-9._ -]{1,120}$/.test(name) && name.trim().length > 0) && value.selected_name !== value.decoy_name);
  return value;
}
async function boundedJson(response: Response, cap: number) {
  const text = await response.text(); requireSafe(text.length > 0 && text.length <= cap); return JSON.parse(text);
}

test('coordinated local API searches only selected evidence and reads an explicit verified range', async ({ page }) => {
  test.skip(!process.env.OMNIFORGE_SELECTED_EVIDENCE_FIXTURE_FILE, 'Requires Main-owned selected-evidence runtime and explicit private fixture file.');
  let token = '';
  try {
    const fixture = fixtureFrom(await boundedText(process.env.OMNIFORGE_SELECTED_EVIDENCE_FIXTURE_FILE!, 4096));
    token = (await boundedText(fixture.token_file_path, 512)).trim();
    requireSafe(/^[A-Za-z0-9._~+/-]{1,256}=*$/.test(token) && token.length <= 256);
    const target = new URL(process.env.OF_SEARCH_TEST_URL ?? 'http://127.0.0.1:64110/');
    requireSafe(target.protocol === 'http:' && target.hostname === '127.0.0.1' && !target.username && !target.password && target.pathname === '/' && !target.search && !target.hash);
    let rangeRequests = 0, searchRequests = 0, pageErrors = 0;
    page.on('pageerror', () => { pageErrors++; });
    page.on('request', request => {
      const url = new URL(request.url());
      if (url.origin === target.origin && url.pathname.endsWith('/ranges')) rangeRequests++;
      if (url.origin === target.origin && url.pathname.endsWith('/evidence/search')) searchRequests++;
    });
    const responseFor = (path: string, method = 'GET') => page.waitForResponse(response => new URL(response.url()).origin === target.origin && new URL(response.url()).pathname === path && response.request().method() === method);
    await page.goto(target.href);
    await page.getByLabel('Access token', { exact: true }).fill(token); await page.getByRole('button', { name: 'Connect to workspace' }).click();
    // Use a fresh authorized list response, rather than duplicate/possibly older
    // connection-check data. The disposable principal's case is on the first page.
    const refresh = page.getByRole('button', { name: 'Refresh', exact: true }); await expect(refresh).toBeEnabled();
    const casesPending = responseFor('/api/v1/cases'); await refresh.click();
    const casesResponse = await casesPending; requireSafe(casesResponse.status() === 200);
    const cases = await boundedJson(casesResponse, 65536);
    requireSafe(Array.isArray(cases.items) && cases.items.length <= 20 && cases.items.filter((item: { id: string }) => item?.id === fixture.case_id).length === 1);
    const index = cases.items.findIndex((item: { id: string }) => item.id === fixture.case_id);
    await expect(page.locator('.case-card')).toHaveCount(cases.items.length);
    const casePending = responseFor(`/api/v1/cases/${fixture.case_id}`), artifactsPending = responseFor(`/api/v1/cases/${fixture.case_id}/artifacts`);
    await page.locator('.case-card').nth(index).click();
    const caseResponse = await casePending; requireSafe(caseResponse.status() === 200 && (await boundedJson(caseResponse, 16384)).id === fixture.case_id);
    const artifactsResponse = await artifactsPending; requireSafe(artifactsResponse.status() === 200);
    const artifacts = await boundedJson(artifactsResponse, 65536);
    requireSafe(Array.isArray(artifacts.items) && artifacts.items.length <= 20);
    const selected = artifacts.items.filter((item: { id: string }) => item?.id === fixture.selected_association_id);
    const decoy = artifacts.items.filter((item: { id: string }) => item?.id === fixture.decoy_association_id);
    requireSafe(selected.length === 1 && decoy.length === 1);
    requireSafe(selected[0].case_id === fixture.case_id && selected[0].publication_status === 'committed' && selected[0].media_type === 'text/plain' && selected[0].original_name === fixture.selected_name && selected[0].bytes === 156 && selected[0].sha256 === selectedHash && Number.isSafeInteger(selected[0].revision) && selected[0].revision > 0);
    requireSafe(decoy[0].case_id === fixture.case_id && decoy[0].publication_status === 'committed' && decoy[0].original_name === fixture.decoy_name && decoy[0].sha256 === selectedHash && decoy[0].bytes === 156);
    requireSafe(artifacts.items.filter((item: { original_name: string }) => item.original_name === fixture.selected_name).length === 1 && artifacts.items.filter((item: { original_name: string }) => item.original_name === fixture.decoy_name).length === 1);
    const chosen = page.getByRole('checkbox', { name: `Search ${fixture.selected_name}`, exact: true });
    const unchecked = page.getByRole('checkbox', { name: `Search ${fixture.decoy_name}`, exact: true });
    await expect(chosen).toBeEnabled(); await expect(unchecked).toBeEnabled();
    await chosen.check(); await expect(unchecked).not.toBeChecked();
    requireSafe(await page.getByRole('checkbox').evaluateAll(nodes => nodes.filter(node => (node as HTMLInputElement).checked).length === 1));
    const query = page.getByLabel('Exact literal', { exact: true }); await query.fill(literal);
    const matches = page.getByRole('list', { name: 'Selected evidence matches' });
    const allRanges: number[][] = [], locations = new Set<string>();
    let snapshot = '', fingerprint = '';
    async function verifySearch(response: Response, offset: number, count: number, cursor: string | null) {
      requireSafe(response.status() === 200);
      const request = response.request(), url = new URL(request.url());
      requireSafe(!url.search && !url.href.includes(token) && await request.headerValue('authorization') === `Bearer ${token}`);
      const input = request.postDataJSON();
      requireSafe(input && Object.keys(input).length === 4 && input.query === literal && input.limit === 25 && input.cursor === cursor && Array.isArray(input.association_ids) && input.association_ids.length === 1 && input.association_ids[0] === fixture.selected_association_id);
      requireSafe(/private/.test(response.headers()['cache-control'] ?? '') && /no-store/.test(response.headers()['cache-control'] ?? ''));
      const text = await response.text(); requireSafe(text.length <= 65536 && !text.includes(literal)); const body = JSON.parse(text);
      const allowed = ['schema_version', 'case_id', 'snapshot_identity', 'query_fingerprint', 'matches', 'total_matches', 'has_more', 'next_cursor', 'coverage'];
      requireSafe(body && Object.keys(body).length === allowed.length && allowed.every(key => Object.hasOwn(body, key)) && body.schema_version === 1 && body.case_id === fixture.case_id && body.coverage === 'supplied_snapshot_only' && body.total_matches === 26 && body.has_more === (offset === 0) && digest(body.snapshot_identity) && digest(body.query_fingerprint));
      if (offset === 0) { snapshot = body.snapshot_identity; fingerprint = body.query_fingerprint; requireSafe(typeof body.next_cursor === 'string' && body.next_cursor.length > 0 && body.next_cursor.length <= 100 && /^[A-Za-z0-9_-]+={0,2}$/.test(body.next_cursor)); }
      else requireSafe(body.snapshot_identity === snapshot && body.query_fingerprint === fingerprint && body.next_cursor === null);
      requireSafe(Array.isArray(body.matches) && body.matches.length === count);
      const matchKeys = ['association_id', 'revision', 'sha256', 'start', 'end', 'location_id'];
      for (let n = 0; n < count; n++) {
        const match = body.matches[n], start = (offset + n) * 6;
        requireSafe(match && Object.keys(match).length === matchKeys.length && matchKeys.every(key => Object.hasOwn(match, key)) && match.association_id === fixture.selected_association_id && match.association_id !== fixture.decoy_association_id && match.revision === selected[0].revision && match.sha256 === selectedHash && match.start === start && match.end === start + 5 && uuid(match.location_id) && !locations.has(match.location_id));
        locations.add(match.location_id); allRanges.push([match.start, match.end]);
      }
      await expect(matches.locator('li')).toHaveCount(count);
      for (let n = 0; n < count; n++) {
        const row = matches.locator('li').nth(n), start = (offset + n) * 6;
        await expect(row).toContainText(fixture.selected_association_id); await expect(row).not.toContainText(fixture.decoy_association_id);
        await expect(row).toContainText(`bytes [${start}, ${start + 5})`);
      }
      requireSafe(!(await page.locator('body').innerText()).includes(selectedBytes.toString('ascii')));
      return body;
    }
    const firstPending = responseFor(`/api/v1/cases/${fixture.case_id}/evidence/search`, 'POST'); await query.press('Enter');
    const first = await verifySearch(await firstPending, 0, 25, null); requireSafe(rangeRequests === 0);
    const secondPending = responseFor(`/api/v1/cases/${fixture.case_id}/evidence/search`, 'POST'); await page.getByRole('button', { name: 'Next search page', exact: true }).click();
    await verifySearch(await secondPending, 25, 1, first.next_cursor);
    requireSafe(allRanges.length === 26 && allRanges.every((pair, n) => pair[0] === n * 6 && pair[1] === n * 6 + 5));
    await expect(page.getByRole('button', { name: 'Next search page', exact: true })).toHaveCount(0);
    requireSafe(searchRequests === 2 && rangeRequests === 0);
    await page.getByRole('button', { name: 'Prefill byte range', exact: true }).click();
    await expect(page.getByLabel('Start', { exact: true })).toHaveValue('150'); await expect(page.getByLabel('End', { exact: true })).toHaveValue('155');
    requireSafe(rangeRequests === 0);
    const rangePending = responseFor(`/api/v1/artifacts/${fixture.selected_association_id}/ranges`);
    await page.getByRole('button', { name: 'Read range', exact: true }).click();
    const range = await rangePending, rangeUrl = new URL(range.request().url());
    requireSafe(range.status() === 200 && rangeRequests === 1 && rangeUrl.searchParams.get('start_byte') === '150' && rangeUrl.searchParams.get('end_byte') === '155' && !rangeUrl.href.includes(token) && await range.request().headerValue('authorization') === `Bearer ${token}`);
    const headers = range.headers(); requireSafe(headers['x-artifact-sha256'] === selectedHash && headers['x-start-byte'] === '150' && headers['x-end-byte'] === '155' && headers['x-total-bytes'] === '156');
    requireSafe((await range.body()).equals(Buffer.from(literal, 'ascii')));
    await expect(page.getByLabel('Exact range preview')).toBeVisible(); requireSafe(await page.getByLabel('Exact range preview').textContent() === literal);
    await chosen.uncheck(); await expect(matches).toHaveCount(0); await expect(page.getByLabel('Exact range preview')).toHaveCount(0); await expect(page.getByRole('button', { name: 'Read range', exact: true })).toHaveCount(0); await expect(unchecked).not.toBeChecked();
    requireSafe(searchRequests === 2 && rangeRequests === 1 && pageErrors === 0 && await page.evaluate(() => localStorage.length === 0 && sessionStorage.length === 0));
    await page.getByRole('button', { name: 'Disconnect', exact: true }).click(); await expect(page.getByLabel('Access token', { exact: true })).toHaveValue('');
  } catch {
    await page.goto('about:blank').catch(() => {});
    throw new Error('Coordinated selected-evidence browser check failed; inspect the Main-owned private runtime safely.');
  } finally { token = ''; await page.goto('about:blank').catch(() => {}); }
});
