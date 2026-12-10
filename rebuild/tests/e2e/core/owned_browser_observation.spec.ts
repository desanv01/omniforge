import { expect, test } from '../../../apps/web/node_modules/@playwright/test';
import { observeFixedBrowserFixture } from '../../../apps/web/src/owned-browser-observation';

test('captures repeatable local evidence and releases each Chromium session', async ({
  playwright, launchOptions, headless, channel,
}) => {
  async function captureInTestBrowser() {
    const browser = await playwright.chromium.launch({ ...launchOptions, headless, channel });
    let observation: Awaited<ReturnType<typeof observeFixedBrowserFixture>>;
    try {
      observation = await observeFixedBrowserFixture(browser);
      expect(browser.contexts()).toHaveLength(0);
    } finally {
      await browser.close();
    }
    expect(browser.isConnected()).toBe(false);
    return observation;
  }

  const first = await captureInTestBrowser();
  expect(first.browserVersion).toMatch(/^\d{1,5}(?:\.\d{1,5}){1,3}$/);
  expect(first).toEqual({
    schemaVersion: 1,
    fixtureId: 'owned-browser-observation-v1',
    fixtureSha256: '8af1e8a3f62e9e0713c74185e843450750a9f5ebeb8ac8fe612258af0d08ec3e',
    observationSha256: 'd146cfbc57d1a1e39a18ab3bb0bbe65f0d3de1260b445d3be1d20c295359820a',
    browser: 'chromium',
    browserVersion: first.browserVersion,
    documentLocation: 'about:blank',
    unexpectedActivity: false,
  });
  expect(await captureInTestBrowser()).toEqual(first);
});
