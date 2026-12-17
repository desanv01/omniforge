import { expect, test } from '../../../apps/web/node_modules/@playwright/test';
import { observeFixedBrowserHttpFixture } from '../../../apps/web/src/owned-browser-http-observation';

test('observes one in-memory HTTP exchange and closes the owned Chromium session', async ({
  playwright, launchOptions, headless, channel,
}) => {
  const browser = await playwright.chromium.launch({ ...launchOptions, headless, channel });
  let observation: Awaited<ReturnType<typeof observeFixedBrowserHttpFixture>>;
  let expectedVersion: string;
  try {
    const session = await browser.newBrowserCDPSession();
    try {
      const { product } = await session.send('Browser.getVersion');
      expect(product).toMatch(/^(?:HeadlessChrome|Chrome)\/[1-9]\d{0,4}(?:\.\d{1,5}){3}$/);
      expectedVersion = product.split('/')[1];
    } finally {
      await session.detach();
    }
    observation = await observeFixedBrowserHttpFixture(browser);
    expect(browser.contexts()).toHaveLength(0);
  } finally {
    await browser.close();
  }
  expect(browser.isConnected()).toBe(false);
  expect(observation).toEqual({
    schemaVersion: 1,
    fixtureId: 'owned-browser-http-observation-v1',
    originalFixtureSha256: '8af1e8a3f62e9e0713c74185e843450750a9f5ebeb8ac8fe612258af0d08ec3e',
    fixtureSha256: '9fe697567515dbfdacb03fe8386f3da7621dd353b6dee7eeefe108f48aec0648',
    browser: 'chromium',
    browserVersion: expectedVersion,
    documentLocation: 'about:blank',
    exchange: {
      requestOrder: 1,
      responseOrder: 2,
      method: 'GET',
      path: '/fixture/receipt',
      status: 200,
      bodySha256: 'de99dc1f2ecda853739266c00ecb6b1f2f21701c7ceeadeb171b179c04972cff',
    },
  });
});
