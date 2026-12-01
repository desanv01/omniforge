import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Response } from '../../../apps/web/node_modules/@playwright/test';
import { open } from 'node:fs/promises';

// No file access, fixture discovery, HTTP or browser work occurs at import time.
// Main supplies and executes this opt-in fixture during its owned runtime window.
test.use({ trace: 'off', screenshot: 'off', video: 'off' });

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const nil = '00000000-0000-0000-0000-000000000000';
const finalType = 'cleanup_received';
const eventLabels: Record<string, string> = { queued: 'Queued', running: 'Running', lease_renewed: 'Lease renewed', succeeded: 'Succeeded', cleanup_received: 'Cleanup received' };
type Fixture = { schema_version: 1; token_file_path: string; allowed_run_id: string; inaccessible_run_id: string; nonexistent_run_id: string; expected_final_event_type: typeof finalType; raw_payload_sentinel: string };
function requireSafe(value: unknown): asserts value { if (!value) throw new Error('Coordinated timeline fixture or observation failed.'); }

async function boundedText(path: string, cap: number) {
  const handle = await open(path, 'r');
  try {
    const stat = await handle.stat(); requireSafe(stat.isFile() && stat.size > 0 && stat.size <= cap);
    const bytes = Buffer.alloc(cap + 1); let length = 0;
    while (length < bytes.length) {
      const read = await handle.read(bytes, length, bytes.length - length, length);
      if (!read.bytesRead) break; length += read.bytesRead;
    }
    requireSafe(length > 0 && length <= cap);
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
  } finally { await handle.close(); }
}

function fixtureFrom(text: string): Fixture {
  const value = JSON.parse(text);
  const keys = ['schema_version', 'token_file_path', 'allowed_run_id', 'inaccessible_run_id', 'nonexistent_run_id', 'expected_final_event_type', 'raw_payload_sentinel'];
  requireSafe(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
  requireSafe(value.schema_version === 1 && typeof value.token_file_path === 'string' && value.token_file_path.length > 0 && value.token_file_path.length <= 2048 && !value.token_file_path.includes('\0'));
  const ids = [value.allowed_run_id, value.inaccessible_run_id, value.nonexistent_run_id];
  requireSafe(ids.every(id => typeof id === 'string' && UUID.test(id) && id !== nil) && new Set(ids).size === 3);
  requireSafe(value.expected_final_event_type === finalType && typeof value.raw_payload_sentinel === 'string' && /^[A-Z0-9_]{16,96}$/.test(value.raw_payload_sentinel));
  return value;
}

test('coordinated local API serves 26 journal events with exact paging and indistinguishable denied runs', async ({ page }) => {
  test.skip(!process.env.OMNIFORGE_TIMELINE_FIXTURE_FILE, 'Requires Main-owned synthetic timeline runtime and explicit private fixture file.');
  let token = '';
  try {
    const fixture = fixtureFrom(await boundedText(process.env.OMNIFORGE_TIMELINE_FIXTURE_FILE!, 4096));
    token = (await boundedText(fixture.token_file_path, 512)).trim();
    requireSafe(/^[A-Za-z0-9._~+/-]{1,256}=*$/.test(token) && token.length <= 256);
    const target = new URL(process.env.OF_TIMELINE_TEST_URL ?? 'http://127.0.0.1:64110/');
    requireSafe(target.protocol === 'http:' && target.hostname === '127.0.0.1' && !target.username && !target.password && target.pathname === '/' && !target.search && !target.hash);
    let pageErrors = 0; page.on('pageerror', () => { pageErrors++; });
    await page.goto(target.href);
    requireSafe(new URL(page.url()).origin === target.origin);
    await page.getByLabel('Access token', { exact: true }).fill(token);
    await page.getByRole('button', { name: 'Connect to workspace' }).click();
    await page.getByRole('button', { name: 'Run timeline', exact: true }).click();
    const id = page.getByLabel('Known run ID (UUID)', { exact: true });
    const journal = page.getByRole('list', { name: 'Journal events' });
    const responseFor = (runId: string) => page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.origin === target.origin && url.pathname === `/api/v1/runs/${runId}/timeline` && response.request().method() === 'GET';
    });
    async function load(runId: string) {
      await id.fill(runId); const pending = responseFor(runId); await id.press('Enter'); return pending;
    }
    async function noDisclosure() {
      const visible = await page.locator('body').innerText();
      requireSafe(!visible.includes(fixture.raw_payload_sentinel) && !visible.includes(token));
    }
    async function verifyPage(response: Response, after: number, count: number, more: boolean) {
      requireSafe(response.status() === 200);
      const url = new URL(response.request().url());
      requireSafe(url.searchParams.get('after') === String(after) && url.searchParams.get('limit') === '25' && !url.href.includes(token));
      requireSafe(await response.request().headerValue('authorization') === `Bearer ${token}`);
      requireSafe(/private/.test(response.headers()['cache-control'] ?? '') && /no-store/.test(response.headers()['cache-control'] ?? ''));
      const text = await response.text(); requireSafe(text.length <= 65536 && !text.includes(fixture.raw_payload_sentinel));
      const body = JSON.parse(text);
      requireSafe(body.run_id === fixture.allowed_run_id && body.schema_version === 1 && body.authority === 'supplied_metadata_only' && body.after_sequence === after && body.next_after === after + count && body.has_more === more && body.partial === (after !== 0 || more));
      requireSafe(Array.isArray(body.entries) && body.entries.length === count);
      const allowed = ['sequence', 'event_type', 'attempt_id', 'occurred_at_original', 'occurred_at_utc', 'terminal_looking_label', 'cleanup_label'];
      for (let index = 0; index < count; index++) {
        const entry = body.entries[index]; const sequence = after + index + 1;
        const expectedType = sequence === 1 ? 'queued' : sequence === 2 ? 'running' : sequence <= 24 ? 'lease_renewed' : sequence === 25 ? 'succeeded' : fixture.expected_final_event_type;
        requireSafe(entry && Object.keys(entry).length === allowed.length && allowed.every(key => Object.hasOwn(entry, key)) && entry.sequence === sequence && entry.event_type === expectedType);
        requireSafe(entry.terminal_looking_label === (sequence === 25) && entry.cleanup_label === (sequence === 26));
      }
      await expect(journal.locator('li')).toHaveCount(count);
      for (let index = 0; index < count; index++) {
        const entry = body.entries[index]; const row = journal.locator('li').nth(index);
        await expect(row.getByText(`Sequence ${entry.sequence}`, { exact: true })).toBeVisible();
        await expect(row.getByRole('heading', { level: 2 })).toHaveText(`${eventLabels[entry.event_type]} event label`);
        await expect(row.locator('time')).toHaveAttribute('datetime', entry.occurred_at_utc);
        await expect(row.locator('time')).toHaveText(entry.occurred_at_utc);
      }
      await noDisclosure();
    }

    await verifyPage(await load(fixture.allowed_run_id), 0, 25, true);
    await expect(page.getByRole('button', { name: 'Restart from first page', exact: true })).toHaveCount(0);
    await expect(journal).toContainText('Terminal-looking label; current run status is not established.');
    const next = responseFor(fixture.allowed_run_id); await page.getByRole('button', { name: 'Next page', exact: true }).click();
    await verifyPage(await next, 25, 1, false);
    await expect(page.getByRole('button', { name: 'Next page', exact: true })).toHaveCount(0);
    await expect(page.getByRole('status')).toContainText('No further entries in this response.');
    await expect(journal).toContainText('Cleanup label; cleanup verification is not established.');
    const restart = responseFor(fixture.allowed_run_id); await page.getByRole('button', { name: 'Restart from first page', exact: true }).click();
    await verifyPage(await restart, 0, 25, true);

    for (const denied of [fixture.inaccessible_run_id, fixture.nonexistent_run_id]) {
      const response = await load(denied); requireSafe(response.status() === 404);
      const text = await response.text(); requireSafe(text.length <= 4096 && !text.includes(fixture.raw_payload_sentinel));
      const refusal = JSON.parse(text);
      requireSafe(refusal.code === 'not_found' && refusal.category === 'not_found' && refusal.message === 'Resource not found');
      await expect(page.getByRole('status')).toHaveText('Timeline unavailable for this run.');
      await expect(journal).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Retry page', exact: true })).toHaveCount(0);
      await expect(page.getByRole('button', { name: 'Restart from first page', exact: true })).toHaveCount(0);
      await noDisclosure();
    }
    requireSafe(pageErrors === 0);
    requireSafe(await page.evaluate(() => localStorage.length === 0 && sessionStorage.length === 0));
    await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
    await expect(page.getByLabel('Access token', { exact: true })).toHaveValue('');
  } catch {
    // Do not expose parser/locator/transport diagnostics, private paths, response
    // bodies or token values through the reporter or a failure DOM snapshot.
    await page.goto('about:blank').catch(() => {});
    throw new Error('Coordinated timeline browser check failed; inspect the Main-owned private runtime safely.');
  } finally {
    token = '';
    await page.goto('about:blank').catch(() => {});
  }
});
