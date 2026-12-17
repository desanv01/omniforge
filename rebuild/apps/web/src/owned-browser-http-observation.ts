import { chromium, type Browser, type Page, type Request } from '@playwright/test';

const origin = 'https://owned-browser-observation.invalid';
const path = '/fixture/receipt';
const url = origin + path;
const standaloneBrowserVersion = '156.0.8078.4';
const body = 'synthetic browser receipt\n';
const timeoutMs = 5_000;

// P06.01's exact document. Its only revision below is the fixed connect-src permission.
const originalFixture = `<!doctype html>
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
const originalFixtureSha256 = '8af1e8a3f62e9e0713c74185e843450750a9f5ebeb8ac8fe612258af0d08ec3e';
const fixture = originalFixture.replace("base-uri 'none'", `connect-src ${url}; base-uri 'none'`);

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Run from trusted Node code. This entry point accepts no caller input.
export async function captureOwnedBrowserHttpObservation() {
  const browser = await chromium.launch({ headless: true, chromiumSandbox: true, timeout: timeoutMs });
  let observation: Awaited<ReturnType<typeof observeFixedBrowserHttpFixture>>;
  try {
    if (browser.version() !== standaloneBrowserVersion) {
      throw new Error('The fixed Chromium version is required');
    }
    observation = await observeFixedBrowserHttpFixture(browser);
  } finally {
    await browser.close();
  }
  if (browser.isConnected()) {
    throw new Error('The synthetic browser session did not disconnect from Chromium');
  }
  return { ...observation, resourcesClosed: true as const };
}

// The trusted caller owns this dedicated Chromium process. The observation owns its context.
export async function observeFixedBrowserHttpFixture(browser: Browser) {
  if (browser.browserType().name() !== 'chromium' || browser.contexts().length !== 0) {
    throw new Error('The fixed HTTP fixture requires a dedicated Chromium browser');
  }
  if (await sha256(originalFixture) !== originalFixtureSha256) {
    throw new Error('The base browser fixture changed');
  }
  const browserVersion = browser.version();
  if (!/^[1-9]\d{0,4}(?:\.\d{1,5}){3}$/.test(browserVersion)) {
    throw new Error('Invalid Chromium version');
  }
  const context = await browser.newContext({
    acceptDownloads: false,
    javaScriptEnabled: false,
    offline: true,
    serviceWorkers: 'block',
  });
  let page: Page;
  const activity: { armed: boolean; intercepted?: Request; responseSeen: boolean } = {
    armed: false,
    responseSeen: false,
  };
  let contextClosed = false;
  let unexpectedActivity = false;
  let observed: { status: number; body: string };
  try {
    context.on('close', () => { contextClosed = true; });
    await context.route('**/*', async (route) => {
      const request = route.request();
      if (!activity.armed || activity.intercepted || unexpectedActivity || request.url() !== url ||
          request.method() !== 'GET' || request.resourceType() !== 'fetch' ||
          request.isNavigationRequest() || request.frame() !== page.mainFrame() ||
          request.redirectedFrom() || request.postData() !== null) {
        unexpectedActivity = true;
        await route.abort('blockedbyclient');
        return;
      }
      activity.intercepted = request;
      await route.fulfill({
        status: 200,
        contentType: 'text/plain; charset=utf-8',
        headers: { 'access-control-allow-origin': 'null', 'cache-control': 'no-store' },
        body,
      });
    });
    await context.routeWebSocket('**/*', (socket) => {
      unexpectedActivity = true;
      return socket.close();
    });
    page = await context.newPage();
    page.on('framenavigated', () => { unexpectedActivity = true; });
    context.on('page', () => { unexpectedActivity = true; });
    page.on('response', (response) => {
      if (activity.responseSeen || response.request() !== activity.intercepted || response.status() !== 200) {
        unexpectedActivity = true;
        return;
      }
      activity.responseSeen = true;
    });

    await page.setContent(fixture, { waitUntil: 'load', timeout: timeoutMs });
    if (await page.title() !== 'Local browser evidence' || page.url() !== 'about:blank' ||
        context.pages().length !== 1 || unexpectedActivity) {
      throw new Error('The fixed browser document had unexpected activity before capture');
    }
    activity.armed = true;
    observed = await page.evaluate(async ({ fixtureUrl, deadline }) => {
      const response = await fetch(fixtureUrl, {
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        signal: AbortSignal.timeout(deadline),
      });
      return { status: response.status, body: await response.text() };
    }, { fixtureUrl: url, deadline: timeoutMs });
    if (observed.status !== 200 || observed.body !== body ||
        page.url() !== 'about:blank' || context.pages().length !== 1) {
      throw new Error('The browser did not observe the fixed synthetic response');
    }
  } finally {
    await context.close();
  }
  if (!page.isClosed() || !contextClosed || browser.contexts().length !== 0) {
    throw new Error('The synthetic browser session did not release its page and context');
  }
  if (unexpectedActivity || !activity.intercepted || !activity.responseSeen) {
    throw new Error('The synthetic browser session did not complete cleanly');
  }
  return {
    schemaVersion: 1 as const,
    fixtureId: 'owned-browser-http-observation-v1' as const,
    originalFixtureSha256,
    fixtureSha256: await sha256(fixture),
    browser: 'chromium' as const,
    browserVersion,
    documentLocation: 'about:blank' as const,
    exchange: {
      requestOrder: 1 as const,
      responseOrder: 2 as const,
      method: 'GET' as const,
      path,
      status: observed.status,
      bodySha256: await sha256(observed.body),
    },
  };
}
