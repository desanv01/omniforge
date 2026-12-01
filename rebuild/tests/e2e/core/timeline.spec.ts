import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Route } from '../../../apps/web/node_modules/@playwright/test';

const run = '11111111-1111-4111-8111-111111111111';
const other = '22222222-2222-4222-8222-222222222222';
const stamp = '2026-12-01T09:08:07.123456Z';
function entry(sequence: number, event_type = 'queued') {
  return { sequence, event_type, occurred_at_original: stamp, occurred_at_utc: stamp,
    attempt_id: null, terminal_looking_label: event_type === 'succeeded', cleanup_label: event_type.startsWith('cleanup_'), payload: 'SYNTHETIC_PAYLOAD_MUST_NOT_RENDER' };
}
function projection(id: string, after: number, entries: ReturnType<typeof entry>[], more = false) {
  return { schema_version: 1, authority: 'supplied_metadata_only', run_id: id, after_sequence: after,
    next_after: entries.at(-1)?.sequence ?? after, partial: after !== 0 || more, has_more: more, entries };
}

test('timeline metadata paging, fixed failures, focus, stale cancellation and Cases navigation', async ({ page }) => {
  let mode = 'success'; let pending: Route | null = null;
  let caseReads = 0;
  const requests: { id: string; after: string | null }[] = [];
  const errors: string[] = []; page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    expect(url.href).not.toContain('synthetic-timeline-token');
    if (!url.pathname.endsWith('/timeline')) { caseReads++; expect(route.request().headers().authorization).toBe('Bearer synthetic-timeline-token'); return route.fulfill({ json: { items: [], next_cursor: null } }); }
    const id = url.pathname.split('/').at(-2)!; const after = Number(url.searchParams.get('after'));
    requests.push({ id, after: url.searchParams.get('after') });
    expect(url.searchParams.get('limit')).toBe('25');
    expect(route.request().headers().authorization).toBe('Bearer synthetic-timeline-token');
    if (mode === 'hold') { pending = route; return; }
    if (['404', '401', '403', '409', '503'].includes(mode)) return route.fulfill({ status: Number(mode), json: { message: 'SYNTHETIC_RAW_ERROR_MUST_NOT_RENDER', code: mode === '409' ? 'event_cursor_ahead' : 'not_found', request_id: 'SYNTHETIC_PRIVATE_ID', details: { path: 'SYNTHETIC_PRIVATE_PATH' } } });
    if (mode === 'unsafe') return route.fulfill({ json: { ...projection(id, after, []), next_after: 9007199254740992 } });
    if (mode === 'mismatch') return route.fulfill({ json: projection(other, after, [entry(1)]) });
    if (mode === 'empty') return route.fulfill({ json: projection(id, after, []) });
    return route.fulfill({ json: after === 0 ? projection(id, 0, [entry(1), entry(2, 'running')], true) : projection(id, after, [entry(3, 'succeeded'), entry(4, 'cleanup_received')]) });
  });
  await page.goto(process.env.OF_TIMELINE_TEST_URL ?? '/');
  await page.getByLabel('Access token').fill('synthetic-timeline-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click();
  const navigation = page.getByRole('button', { name: 'Run timeline', exact: true });
  await navigation.click();
  await expect(navigation).toHaveAttribute('aria-current', 'page');
  const heading = page.getByRole('heading', { name: 'Run timeline', exact: true }); await expect(heading).toBeFocused();
  const idField = page.getByLabel('Known run ID (UUID)', { exact: true });
  await idField.fill('bad-id'); await idField.press('Enter'); await expect(idField).toBeFocused(); await expect(idField).toHaveAttribute('aria-invalid', 'true'); expect(requests).toHaveLength(0);
  await idField.fill(run); await idField.press('Enter');
  const journal = page.getByRole('list', { name: 'Journal events' });
  await expect(journal).toContainText('Sequence 1'); await expect(journal).toContainText('Sequence 2');
  await expect(page.locator('time').first()).toHaveAttribute('datetime', stamp); await expect(page.locator('time').first()).toHaveText(stamp);
  await expect(page.getByRole('status')).toContainText('Partial view.');
  await expect(page.getByRole('button', { name: 'Restart from first page' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Next page', exact: true }).click();
  await expect(heading).toBeFocused(); await expect(journal).toContainText('Sequence 3'); await expect(journal).not.toContainText('Sequence 1');
  await expect(journal).toContainText('current run status is not established'); await expect(journal).toContainText('cleanup verification is not established');
  await expect(page.getByRole('button', { name: 'Next page' })).toHaveCount(0);
  expect(requests.slice(0, 2)).toEqual([{ id: run, after: '0' }, { id: run, after: '2' }]);
  await page.getByRole('button', { name: 'Restart from first page', exact: true }).click(); await expect(journal).toContainText('Sequence 1'); await expect(heading).toBeFocused();

  mode = 'hold'; await page.getByRole('button', { name: 'Next page' }).click();
  await expect.poll(() => pending !== null).toBe(true); await expect(heading).toBeFocused();
  await idField.focus(); await pending!.fulfill({ json: projection(run, 2, [entry(3, 'succeeded')]) }); pending = null;
  await expect(journal).toContainText('Sequence 3'); await expect(idField).toBeFocused();

  for (const [failure, expected] of [['404', 'Timeline unavailable for this run.'], ['401', 'Disconnect and reconnect'], ['403', 'Disconnect and reconnect'], ['409', 'cursor is ahead'], ['503', 'could not be loaded'], ['unsafe', 'could not be verified'], ['mismatch', 'could not be verified']]) {
    mode = failure; await page.getByRole('button', { name: 'Load timeline', exact: true }).click();
    await expect(page.getByRole('status')).toContainText(expected); await expect(journal).toHaveCount(0);
    const retry = page.getByRole('button', { name: 'Retry page', exact: true });
    const restart = page.getByRole('button', { name: 'Restart from first page', exact: true });
    const reconnect = page.getByRole('button', { name: 'Reconnect to workspace', exact: true });
    await expect(retry).toHaveCount(['503', 'unsafe', 'mismatch'].includes(failure) ? 1 : 0);
    await expect(restart).toHaveCount(failure === '409' ? 1 : 0);
    await expect(reconnect).toHaveCount(['401', '403'].includes(failure) ? 1 : 0);
    if (failure === '409') { mode = 'success'; await restart.click(); await expect(journal).toContainText('Sequence 1'); expect(requests.at(-1)?.after).toBe('0'); }
    await expect(page.locator('body')).not.toContainText('SYNTHETIC_RAW_ERROR_MUST_NOT_RENDER');
    await expect(page.locator('body')).not.toContainText('SYNTHETIC_PRIVATE');
    if (failure === '401' || failure === '403') {
      // Auth retirement intentionally withholds Cases until a fresh positive
      // connection. Do not run the later authorized focus journey in this session.
      await page.getByRole('button', { name: /^Cases/ }).click();
      await expect(page.getByRole('heading', { name: 'Access needs renewal', exact: true })).toBeVisible();
      await expect(page.getByRole('heading', { name: 'Cases.', exact: true })).toHaveCount(0);
      await expect(page.getByRole('button', { name: '+ New case', exact: true })).toHaveCount(0);
      const beforeReconnect = caseReads;
      await page.getByRole('button', { name: 'Reconnect to workspace', exact: true }).click();
      await expect(page.getByLabel('Access token')).toHaveValue(''); mode = 'success';
      await page.getByLabel('Access token').fill('synthetic-timeline-token');
      await page.getByRole('button', { name: 'Connect to workspace' }).click();
      await expect(page.getByRole('heading', { name: 'Cases.', exact: true })).toBeVisible();
      expect(caseReads).toBeGreaterThan(beforeReconnect);
      await navigation.click(); await expect(heading).toBeFocused(); await idField.fill(run);
    }
  }
  mode = 'empty'; await page.getByRole('button', { name: 'Retry page' }).click(); await expect(page.getByRole('heading', { name: 'No journal events' })).toBeVisible(); await expect(heading).toBeFocused();

  mode = 'hold'; await idField.fill(other); await idField.press('Enter');
  await expect.poll(() => pending !== null).toBe(true); await expect(page.getByRole('status')).toHaveText('Loading timeline metadata…');
  await expect(page.getByRole('heading', { name: 'No journal events' })).toHaveCount(0);
  await idField.fill(run); await expect(page.getByRole('status')).toHaveText('No timeline page loaded.');
  await pending!.fulfill({ json: projection(other, 0, [entry(1)]) }).catch(() => {}); pending = null;
  await expect(journal).toHaveCount(0);
  await idField.press('Enter'); await expect.poll(() => pending !== null).toBe(true);
  await page.getByRole('button', { name: /^Cases/ }).click(); await expect(page.getByRole('heading', { name: 'Cases.' })).toBeFocused();
  await pending!.fulfill({ json: projection(run, 0, [entry(1)]) }).catch(() => {}); pending = null;
  await navigation.click(); await expect(idField).toHaveValue(''); await expect(journal).toHaveCount(0);
  mode = 'success'; await idField.fill(run); await idField.press('Enter'); await expect(journal).toBeVisible();
  await page.setViewportSize({ width: 320, height: 900 }); expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(page.getByRole('status')).toHaveAttribute('aria-atomic', 'true');
  await expect(page.locator('body')).not.toContainText('SYNTHETIC_PAYLOAD_MUST_NOT_RENDER');
  await page.screenshot({ path: 'test-results/timeline-mobile.png', fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.screenshot({ path: 'test-results/timeline-desktop.png', fullPage: true });
  mode = 'hold'; await idField.press('Enter'); await expect.poll(() => pending !== null).toBe(true);
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click(); await expect(page.getByLabel('Access token')).toHaveValue('');
  await pending!.fulfill({ json: projection(run, 0, [entry(1)]) }).catch(() => {}); pending = null;
  await page.getByLabel('Access token').fill('synthetic-timeline-token'); await page.getByRole('button', { name: 'Connect to workspace' }).click(); await navigation.click();
  await expect(idField).toHaveValue(''); await expect(journal).toHaveCount(0);
  mode = '401'; await idField.fill(run); await idField.press('Enter'); await page.getByRole('button', { name: 'Reconnect to workspace' }).click();
  await expect(page.getByLabel('Access token')).toHaveValue(''); expect(errors).toEqual([]);
});
