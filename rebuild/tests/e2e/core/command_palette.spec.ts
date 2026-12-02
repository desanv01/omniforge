import { test, expect } from '../../../apps/web/node_modules/@playwright/test';
import type { Route } from '../../../apps/web/node_modules/@playwright/test';

test('workspace commands use current controls, keyboard focus and retired authority at 320px', async ({ page }) => {
  let deny = false, hold = false, pending: Route | undefined;
  const errors: string[] = []; page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    expect(route.request().method()).toBe('GET');
    expect(route.request().url()).not.toContain('synthetic-command-token');
    expect(await route.request().headerValue('authorization')).toBe('Bearer synthetic-command-token');
    if (hold) { pending = route; return; }
    return route.fulfill(deny ? { status: 401, json: { code: 'unauthorized', message: 'Synthetic denial', request_id: 'synthetic' } } : { json: { items: [], next_cursor: null } });
  });
  await page.setViewportSize({ width: 320, height: 700 });
  await page.goto(process.env.OF_COMMAND_TEST_URL ?? '/');
  await expect(page.getByRole('button', { name: /^Commands/ })).toHaveCount(0);
  await page.getByLabel('Access token').fill('synthetic-command-token');
  await page.getByRole('button', { name: 'Connect to workspace' }).click();
  const trigger = page.getByRole('button', { name: /^Commands/ });
  const dialog = page.getByRole('dialog', { name: 'Workspace commands' });
  const search = page.getByRole('combobox', { name: 'Find an action' });
  await trigger.focus(); await page.keyboard.press('Control+k');
  await expect(search).toBeFocused();
  await expect(dialog.getByRole('option', { name: 'Create a new case' })).toBeVisible();
  const initialBounds = await dialog.boundingBox();
  expect(initialBounds!.x).toBeGreaterThanOrEqual(0); expect(initialBounds!.x + initialBounds!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await search.fill('disconnect');
  const composingEnterPrevented = await search.evaluate(element => {
    const key = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true, isComposing: true });
    element.dispatchEvent(key); return key.defaultPrevented;
  });
  expect(composingEnterPrevented).toBe(false);
  await expect(dialog).toBeVisible(); await expect(search).toBeFocused();
  await expect(page.getByLabel('Access token')).toHaveCount(0);
  const finalCompositionPrevented = await search.evaluate(element => {
    const key = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true, keyCode: 229 });
    element.dispatchEvent(key); return key.defaultPrevented;
  });
  expect(finalCompositionPrevented).toBe(false); await expect(dialog).toBeVisible();
  await search.fill('open');
  for (const key of ['ArrowDown', 'ArrowUp']) {
    const prevented = await search.evaluate((element, key) => {
      const event = new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, isComposing: true });
      element.dispatchEvent(event); return event.defaultPrevented;
    }, key);
    expect(prevented).toBe(false);
    await expect(dialog.getByRole('option', { name: 'Open cases', exact: true })).toHaveAttribute('aria-selected', 'true');
  }
  await search.fill('no such action'); await expect(dialog.getByRole('status')).toHaveText('No available actions match.');
  await search.press('Enter'); await expect(dialog).toBeVisible();
  await search.fill('open'); await search.press('ArrowDown');
  await expect(dialog.getByRole('option', { name: 'Open run timeline' })).toHaveAttribute('aria-selected', 'true');
  await search.press('ArrowUp'); await search.press('ArrowDown'); await search.press('Enter');
  await expect(dialog).not.toBeVisible();
  await expect(page.getByRole('heading', { name: 'Run timeline', exact: true })).toBeFocused();
  await trigger.click(); await expect(dialog.getByRole('option', { name: 'Create a new case' })).toHaveCount(0);
  await search.press('Tab'); await expect(dialog.getByRole('button', { name: 'Close commands' })).toBeFocused();
  await page.keyboard.press('Tab'); await expect(search).toBeFocused();
  await search.press('Shift+Tab'); await expect(dialog.getByRole('button', { name: 'Close commands' })).toBeFocused();
  await page.keyboard.press('Shift+Tab'); await expect(search).toBeFocused();
  await search.press('Escape'); await expect(trigger).toBeFocused();
  const runField = page.getByLabel('Known run ID (UUID)', { exact: true });
  await runField.focus(); await page.keyboard.press('Meta+k'); await search.press('Escape'); await expect(runField).toBeFocused();
  await trigger.click(); await dialog.getByRole('button', { name: 'Close commands' }).click();
  await runField.focus(); await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(runField).toBeFocused();
  await trigger.click(); await search.fill('open cases'); await search.press('Enter');
  await trigger.click(); await search.fill('create'); await search.press('Enter');
  await expect(page.getByRole('heading', { name: 'Create a case' })).toBeFocused();
  await trigger.click(); await expect(dialog.getByRole('option', { name: 'Create a new case' })).toHaveCount(0);
  await search.fill('open cases'); await search.press('Enter');
  // An outstanding refresh loses authority while the palette is open. Its
  // removed actions cannot revive the old view or issue an unauthorized read.
  hold = true; await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect.poll(() => Boolean(pending)).toBe(true);
  await trigger.click(); await expect(dialog.getByRole('option', { name: 'Refresh case library' })).toHaveCount(0);
  await search.fill('create');
  hold = false; deny = true;
  await pending!.fulfill({ status: 401, json: { code: 'unauthorized', message: 'Synthetic denial', request_id: 'synthetic' } });
  await expect(dialog.getByRole('option', { name: 'Create a new case' })).toHaveCount(0);
  await search.press('Enter'); await expect(dialog).toBeVisible();
  await search.fill('reconnect'); await expect(dialog.getByRole('option', { name: 'Reconnect to workspace' })).toBeVisible();
  const bounds = await dialog.boundingBox(); expect(bounds!.x).toBeGreaterThanOrEqual(0); expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await search.press('Escape'); await expect(trigger).toBeFocused();
  await page.getByRole('button', { name: 'Cases', exact: false }).first().click();
  await expect(page.getByRole('heading', { name: 'Access needs renewal' })).toBeVisible();
  await trigger.click(); await search.fill('reconnect'); await search.press('Enter');
  await expect(page.getByLabel('Access token')).toBeVisible(); await expect(trigger).toHaveCount(0);
  expect(errors).toEqual([]);
});
