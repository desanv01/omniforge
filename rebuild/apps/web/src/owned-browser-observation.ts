import { chromium, type Browser, type Page } from '@playwright/test';

const fixtureId = 'owned-browser-observation-v1';
const fixture = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'">
  <title>Local browser evidence</title>
</head>
<body>
  <main>
    <h1>Fixed observation</h1>
    <p>Local fixture ready.</p>
  </main>
</body>
</html>`;
const timeoutMs = 5_000;

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Run only from a trusted Node process. The caller supplies no page content or browser options.
export async function captureOwnedBrowserObservation() {
  const browser = await chromium.launch({ headless: true, chromiumSandbox: true, timeout: timeoutMs });
  let observation: Awaited<ReturnType<typeof observeFixedBrowserFixture>>;
  try {
    observation = await observeFixedBrowserFixture(browser);
  } finally {
    await browser.close();
  }
  if (browser.isConnected()) {
    throw new Error('Fixed browser fixture did not disconnect from Chromium');
  }
  return { ...observation, resourcesClosed: true as const };
}

// The trusted caller owns this dedicated Chromium process. The observation owns its context.
export async function observeFixedBrowserFixture(browser: Browser) {
  if (browser.browserType().name() !== 'chromium' || browser.contexts().length !== 0) {
    throw new Error('The fixed fixture requires a dedicated Chromium browser');
  }
  const browserVersion = browser.version();
  if (!/^[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}$/.test(browserVersion)) {
    throw new Error('Chromium returned an unexpected version format');
  }
  const context = await browser.newContext({
    acceptDownloads: false,
    javaScriptEnabled: false,
    offline: true,
    serviceWorkers: 'block',
  });
  let observationSha256: string;
  let page: Page;
  let contextClosed = false;
  let unexpectedActivity = false;
  try {
    context.on('close', () => { contextClosed = true; });
    await context.route('**/*', (route) => {
      unexpectedActivity = true;
      return route.abort('blockedbyclient');
    });
    await context.routeWebSocket('**/*', (socket) => {
      unexpectedActivity = true;
      return socket.close();
    });
    page = await context.newPage();
    page.setDefaultTimeout(timeoutMs);
    page.on('framenavigated', () => { unexpectedActivity = true; });

    await page.setContent(fixture, { waitUntil: 'load' });
    const title = await page.title();
    const heading = await page.getByRole('heading', { level: 1 }).textContent();
    const paragraph = await page.locator('main > p').textContent();
    if (title !== 'Local browser evidence' || heading !== 'Fixed observation' || paragraph !== 'Local fixture ready.') {
      throw new Error('Fixed browser fixture did not render the expected content');
    }
    if (page.url() !== 'about:blank' || context.pages().length !== 1) {
      throw new Error('Fixed browser fixture left its expected offline document');
    }

    observationSha256 = await sha256(JSON.stringify([title, heading, paragraph]));
  } finally {
    await context.close();
  }
  if (!page.isClosed() || !contextClosed || browser.contexts().length !== 0) {
    throw new Error('Fixed browser fixture did not release its page and context');
  }
  if (unexpectedActivity) {
    throw new Error('Fixed browser fixture attempted a request or navigation');
  }
  return {
    schemaVersion: 1 as const,
    fixtureId,
    fixtureSha256: await sha256(fixture),
    observationSha256,
    browser: 'chromium' as const,
    browserVersion,
    documentLocation: 'about:blank' as const,
    unexpectedActivity: false as const,
  };
}
