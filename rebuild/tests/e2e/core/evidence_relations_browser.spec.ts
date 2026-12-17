import { test, expect } from '../../../apps/web/node_modules/@playwright/test';

const fixturePath = '/fixtures/evidence-relations-browser.html';
const alternateURL = process.env.OF_RELATIONS_TEST_URL;
const artifact = 'Select artifact 11111111-1111-4111-8111-000000000002';
const association = 'Select association 11111111-1111-4111-8111-000000000003';
test.beforeEach(async ({ page, baseURL }) => {
  const fixtureURL = new URL(alternateURL ?? fixturePath, baseURL);
  if (fixtureURL.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(fixtureURL.hostname) || fixtureURL.username || fixtureURL.password) {
    throw new Error('Relation browser fixture requires an uncredentialed HTTP loopback URL');
  }
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    return url.origin === fixtureURL.origin ? route.continue() : route.abort();
  });
  await page.goto(alternateURL ?? fixturePath);
  await expect(page.getByRole('button', { name: 'Load selected relations' })).toBeVisible();
});

test('native keyboard selection preserves unverified semantics and user focus', async ({ page }) => {
  await page.evaluate(() => (window as any).relationFixture.hold(true));
  await page.keyboard.press('Tab');
  const load = page.getByRole('button', { name: 'Load selected relations' });
  await expect(load).toBeFocused(); await page.keyboard.press('Enter');
  await expect(load).toBeDisabled();
  await expect(page.getByRole('heading', { name: 'Evidence relations and selected assets' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'After relation view' })).toBeFocused();
  await page.evaluate(() => (window as any).relationFixture.release());
  await expect(page.getByRole('status')).toContainText('Relation metadata ready');
  await expect(page.getByRole('button', { name: 'After relation view' })).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(page.getByRole('button', { name: association, exact: true })).toBeFocused();
  await page.keyboard.press('Space');
  await expect(page.getByRole('region', { name: 'Selected endpoint metadata' })).toContainText('Selected association');
  await expect(page.getByRole('button', { name: association, exact: true })).toBeFocused();
  await page.keyboard.press('Shift+Tab'); await page.keyboard.press('Enter');
  await expect(page.getByRole('button', { name: artifact, exact: true })).toBeFocused();
  await expect(page.getByRole('region', { name: 'Selected endpoint metadata' })).toContainText('Selected artifact');
  await expect(page.getByRole('heading', { name: 'inferred · references · unverified' })).toBeVisible();
  await expect(page.getByText('Truth unknown; metadata linked, content unverified.', { exact: false })).toBeVisible();
  expect(await page.evaluate(() => (window as any).relationFixture.stats().calls)).toBe(1);
});

test('batched retirement clears visible selection and rejects valid late metadata after abort or removal', async ({ page }) => {
  const load = page.getByRole('button', { name: 'Load selected relations' });
  await load.click(); await page.getByRole('button', { name: artifact, exact: true }).click();
  await page.evaluate(() => (window as any).relationFixture.cycle());
  await expect(page.getByRole('button', { name: artifact, exact: true })).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Selected endpoint metadata' })).not.toContainText('Selected artifact');
  await expect(page.getByRole('status')).toContainText('Selection or authority changed');
  await page.evaluate(() => (window as any).relationFixture.hold(true));
  await load.click(); await expect(load).toBeDisabled();
  await page.evaluate(() => (window as any).relationFixture.cycle());
  await page.evaluate(() => (window as any).relationFixture.release());
  await expect(page.getByRole('status')).toContainText('Selection or authority changed');
  await expect(page.getByRole('button', { name: artifact, exact: true })).toHaveCount(0);
  expect(await page.evaluate(() => (window as any).relationFixture.stats().aborted)).toBeGreaterThan(0);
  await load.click(); await expect(load).toBeDisabled();
  await page.evaluate(() => (window as any).relationFixture.retire());
  await expect(load).toHaveCount(0);
  await page.evaluate(() => (window as any).relationFixture.release());
  await page.evaluate(() => (window as any).relationFixture.restore());
  await expect(page.getByRole('button', { name: artifact, exact: true })).toHaveCount(0);
  await load.click(); await expect(load).toBeDisabled();
  await page.evaluate(() => (window as any).relationFixture.hide());
  await expect(load).toHaveCount(0);
  await page.evaluate(() => (window as any).relationFixture.release());
  await expect(page.getByRole('heading', { name: 'Evidence relations and selected assets' })).toHaveCount(0);
  expect(await page.evaluate(() => (window as any).relationFixture.stats())).toMatchObject({ calls: 4, subscribers: 0 });
});
