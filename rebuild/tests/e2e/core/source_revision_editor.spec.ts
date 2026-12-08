import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Page, Route } from '../../../apps/web/node_modules/@playwright/test';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const caseId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const one = '11111111-1111-4111-8111-111111111111', two = '22222222-2222-4222-8222-222222222222';
const body = Buffer.from('\ufeffvalue = 1\r\n# <script>inert</script>\r\n');
const hash = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
const item = { id: caseId, title: 'Synthetic source revision', objective: 'Preserve original evidence', revision: 3, policy_profile_ref: 'local-read-only-v1', created_at: '2026-12-08T00:00:00Z', updated_at: '2026-12-08T00:00:00Z' };
async function setup(page: Page) {
  const state = { content: body, mode: 'normal', pending: null as Route | null, ranges: 0, downloads: 0 };
  const artifact = (id: string) => ({ id, case_id: caseId, artifact_id: id, source_id: id, original_name: id === one ? 'fixture.py' : 'second.py', bytes: state.content.length, revision: 7, sha256: hash(state.content), media_type: 'application/octet-stream', publication_status: 'committed', captured_at: null, imported_at: '2026-12-08T00:00:00Z' });
  page.on('download', () => state.downloads++);
  await page.route('**/api/**', async route => {
    const request = route.request(), url = new URL(request.url());
    expect(request.method()).toBe('GET'); expect(await request.headerValue('authorization')).toBe('Bearer synthetic-editor-token');
    expect(url.href).not.toContain('synthetic-editor-token');
    if (url.pathname.endsWith('/capabilities')) return route.fulfill({ json: { schema_version: 1, features: {} } });
    if (url.pathname.endsWith('/ranges')) {
      state.ranges++; expect(url.searchParams.get('start_byte')).toBe('0'); expect(url.searchParams.get('end_byte')).toBe(String(state.content.length));
      if (state.mode === 'hold-range') { state.pending = route; return; }
      return route.fulfill({ contentType: 'application/octet-stream', body: state.mode === 'digest' ? Buffer.alloc(state.content.length, 120) : state.content });
    }
    if (url.pathname.endsWith('/artifacts')) return route.fulfill({ json: { items: [artifact(one), artifact(two)], next_cursor: null } });
    if (/\/artifacts\/[^/]+$/.test(url.pathname)) {
      if (state.mode === 'hold-metadata') { state.pending = route; return; }
      if (state.mode === '401' || state.mode === '404') return route.fulfill({ status: Number(state.mode), json: { message: 'PRIVATE_RAW_SOURCE_ERROR', request_id: 'PRIVATE_PATH' } });
      return route.fulfill({ json: { ...artifact(url.pathname.split('/').at(-1)!), revision: state.mode === 'stale' ? 8 : 7 } });
    }
    expect(url.pathname === '/api/v1/cases' || url.pathname === `/api/v1/cases/${caseId}`).toBe(true);
    return route.fulfill({ json: url.pathname.endsWith('/cases') ? { items: [item], next_cursor: null } : item });
  });
  await page.goto(process.env.OF_SOURCE_EDITOR_TEST_URL ?? '/');
  async function connect() { await page.getByLabel('Access token').fill('synthetic-editor-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); }
  async function select(id = one) { await page.getByRole('button', { name: new RegExp(id === one ? 'fixture.py' : 'second.py') }).click(); }
  async function refresh() { await page.getByRole('button', { name: 'Refresh', exact: true }).click(); await select(); }
  await connect(); await page.getByRole('button', { name: /Synthetic source revision/ }).click(); await select();
  return { state, artifact, connect, select, refresh };
}

test('verified versioned source keeps originals separate and exports an unapplied bounded UTF-8 proposal', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  const { state } = await setup(page); const region = page.getByRole('region', { name: 'Source revision editor' });
  expect(state.ranges).toBe(0); await expect(region.getByLabel('Mutable draft', { exact: true })).toHaveCount(0);
  const open = region.getByRole('button', { name: 'Open selected source' }); await open.focus(); await open.press('Enter');
  const draft = region.getByLabel('Mutable draft', { exact: true }); await expect(draft).toHaveValue('value = 1\n# <script>inert</script>\n');
  await expect(region.getByRole('heading', { name: 'Source revision editor' })).toBeFocused();
  await expect(region).toContainText('revision 7 · case revision 3'); await expect(region).toContainText('BOM preserved'); await expect(region).toContainText('CRLF preserved');
  const original = region.getByLabel('Immutable original source'); await expect(original).toContainText('value = 1');
  await draft.focus(); await draft.press('Tab'); await expect(region.getByLabel('Relative source path for later snapshot validation')).toBeFocused();
  const changed = 'value = 2\n# café <img src=x>\n'; await draft.fill(changed);
  await region.getByRole('button', { name: 'Review line comparison' }).click(); await expect(region).toContainText('Removed: value = 1'); await expect(region).toContainText('Added: value = 2');
  await expect(region.locator('script,img')).toHaveCount(0); await expect(original).toContainText('value = 1');
  const exporting = region.getByRole('button', { name: 'Export draft proposal (JSON)' });
  await region.getByLabel('Relative source path for later snapshot validation').fill('../outside.py'); await expect(exporting).toBeDisabled();
  await region.getByLabel('Relative source path for later snapshot validation').fill('src/fixture.py');
  await region.getByRole('button', { name: 'Reset draft' }).click(); await expect(draft).toHaveValue('value = 1\n# <script>inert</script>\n'); await expect(exporting).toBeDisabled();
  await draft.fill(changed);
  const waiting = page.waitForEvent('download'); await exporting.click(); const file = await waiting;
  const raw = await readFile((await file.path())!, 'utf8'), proposal = JSON.parse(raw);
  expect(file.suggestedFilename()).toBe(`source-edit-${one}-rev-7.json`);
  expect(proposal.kind).toBe('unapplied_source_edit_proposal'); expect(proposal.source_snapshot_sha256).toBeNull(); expect(proposal.snapshot_validation).toBe('not_performed');
  expect(proposal.required_validation).toBe('build_source_snapshot_then_preview_remediation'); expect(proposal.application).toBe('not_performed'); expect(proposal.execution).toBe('not_performed');
  expect(proposal.base).toMatchObject({ case_id: caseId, case_revision: 3, association_id: one, association_revision: 7, original_sha256: hash(body), original_bytes: body.length });
  const candidate = Buffer.from('\ufeff' + changed.replace(/\n/g, '\r\n'));
  expect(proposal.edits).toEqual([{ path: 'src/fixture.py', original_sha256: hash(body), start: 0, end: body.length, replacement_base64: candidate.toString('base64') }]);
  expect(proposal.candidate).toEqual({ sha256: hash(candidate), bytes: candidate.length, encoding: 'utf-8', newline: 'CRLF', bom: true });
  expect(raw).not.toContain('synthetic-editor-token'); expect(state.content).toEqual(body); expect(state.ranges).toBe(1);
  expect(await page.evaluate(() => Object.entries(localStorage))).toEqual([]); expect(await page.evaluate(() => Object.entries(sessionStorage))).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await draft.fill('é'.repeat(40000)); await expect(region.getByRole('status')).toContainText('Draft exceeds 65,536'); await expect(exporting).toBeDisabled();
  await region.getByRole('button', { name: 'Clear editor', exact: true }).click(); await expect(draft).toHaveCount(0);
  await page.reload(); await expect(page.getByLabel('Access token')).toHaveValue(''); await expect(region).toHaveCount(0);
});

test('empty, unsupported, stale and denied source states discard drafts and ignore late responses', async ({ page }) => {
  const { state, artifact, select, refresh } = await setup(page); const region = page.getByRole('region', { name: 'Source revision editor' });
  const open = region.getByRole('button', { name: 'Open selected source' }), draft = region.getByLabel('Mutable draft', { exact: true });
  state.content = Buffer.alloc(0); await refresh(); await open.click(); await expect(draft).toHaveValue(''); await expect(region.getByRole('status')).toContainText('Verified empty original'); expect(state.ranges).toBe(0);
  for (const [content, mode] of [[Buffer.from([255]), 'normal'], [body, 'digest'], [Buffer.from('a\r\nb\n'), 'normal']] as const) {
    state.content = content; state.mode = mode; await refresh(); await open.click(); await expect(region.getByRole('status')).toContainText('not a supported complete UTF-8'); await expect(draft).toHaveCount(0);
  }
  state.content = Buffer.alloc(65537, 120); state.mode = 'normal'; await refresh(); await expect(open).toBeDisabled(); await expect(region.getByRole('status')).toContainText('not an eligible committed source');
  state.content = body; await refresh(); await open.click(); await expect(draft).toBeVisible(); await draft.fill('changed');
  state.mode = 'stale'; await region.getByRole('button', { name: 'Export draft proposal (JSON)' }).click(); await expect(region.getByRole('status')).toContainText('revision changed'); await expect(draft).toHaveCount(0); expect(state.downloads).toBe(0);
  state.mode = 'normal'; await region.getByRole('button', { name: 'Refresh source metadata' }).click(); await select();
  state.mode = 'hold-range'; await open.click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  await select(two); await state.pending!.fulfill({ body, contentType: 'application/octet-stream' }).catch(() => {}); await expect(draft).toHaveCount(0);
  state.mode = 'normal'; await open.click(); await expect(draft).toBeVisible(); await draft.fill('changed second');
  state.mode = 'hold-metadata'; state.pending = null; await region.getByRole('button', { name: 'Export draft proposal (JSON)' }).click(); await expect.poll(() => Boolean(state.pending)).toBe(true);
  const held = state.pending!;
  const completion = new Promise<void>(resolve => {
    const settled = (request: ReturnType<Route['request']>) => {
      if (request !== held.request()) return;
      page.off('requestfinished', settled); page.off('requestfailed', settled); resolve();
    };
    page.on('requestfinished', settled); page.on('requestfailed', settled);
  });
  await page.getByRole('button', { name: 'All cases' }).click();
  await held.fulfill({ json: artifact(two) }).catch(() => {});
  await completion;
  // Settle browser promise/crypto work and the rendering task before checking
  // for a download; the released metadata is valid for the removed editor.
  await page.evaluate(async () => {
    await crypto.subtle.digest('SHA-256', new Uint8Array([1]));
    await new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
  });
  expect(state.downloads).toBe(0); await expect(region).toHaveCount(0);
  state.mode = 'normal'; await page.getByRole('button', { name: /Synthetic source revision/ }).click(); await select();
  state.mode = '404'; await open.click(); await expect(page.getByRole('heading', { name: 'Case unavailable', exact: true })).toBeVisible(); await expect(page.getByRole('heading', { name: item.title, exact: true })).toHaveCount(0);
  state.mode = 'normal'; await page.getByRole('button', { name: 'Load case', exact: true }).click(); await select();
  state.mode = '401'; await open.click(); await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible(); await expect(region).toHaveCount(0);
  await expect(page.locator('body')).not.toContainText('PRIVATE_RAW_SOURCE_ERROR'); await expect(page.locator('body')).not.toContainText('PRIVATE_PATH');
});
