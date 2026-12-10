# Synthetic browser HTTP observation

`captureOwnedBrowserHttpObservation()` opens a sandboxed Chromium 156.0.8078.4 process and loads the fixed P06.01 HTML in a fresh offline context at `about:blank`. It verifies the original fixture digest before loading the page. The derived document adds a Content Security Policy permission for the single fixed synthetic fetch.

After the document loads, trusted Playwright code issues one credential-free GET. The context intercepts it and fulfills it from memory with status 200 and a fixed UTF-8 body. The route only accepts the armed request from the original main frame with the exact internal URL, method, and resource type. Other requests are aborted, routed WebSockets are closed, and unexpected requests, responses, frame navigations, and pages prevent a receipt. The browser correlates the response event to that request, reads the body, and verifies the exact status and text.

The receipt stores the original and derived fixture digests, pinned engine and version, the fixed path and method, the observed status, and the SHA-256 digest of the validated body encoded as UTF-8. Request order 1 precedes response order 2, using logical sequence numbers independent of the clock. The receipt includes the initial document location and confirmed closure status.

## Verification on 10 December 2026

- The original focused Playwright spec passed in one sandboxed, offline Chromium session on Windows. It asserted the full receipt, including all three digest values, ordering, and closure status.
- The capture verified that the page was closed, the context emitted its close event, the browser had no remaining contexts, and Playwright disconnected from Chromium. The Playwright process log showed Chromium exit code 0 and completion of temporary directory cleanup.
- The focused strict TypeScript check passed for the new source and spec. Denial branches were inspected in source, with the runtime run limited to the single expected exchange.

## CI launch compatibility

The spec now launches and closes its own Chromium process using the existing Playwright test settings, which use Playwright's default process mode in the nonroot `cases-ui` container. The no-argument entry point still explicitly enables Chromium sandboxing. Both paths use the same fixed observation and offline context.

The corrected spec passed in one Windows Chromium session with the runner's normal settings and matched the original receipt fields and digests. The corrected spec verified an empty context list and browser disconnection. Playwright recorded Chromium exit code 0 and completion of temporary directory cleanup. The focused strict TypeScript check passed on the corrected source and spec. Container verification is pending.

Run from `apps/web` with the pinned Chromium installed. Set `PLAYWRIGHT_BROWSERS_PATH` if the browser is stored outside the default cache.

```powershell
node node_modules/playwright/cli.js test owned_browser_http_observation.spec.ts
node node_modules/typescript/bin/tsc --ignoreConfig --noEmit --strict --skipLibCheck --module esnext --moduleResolution bundler --target es2022 src/owned-browser-http-observation.ts ../../tests/e2e/core/owned_browser_http_observation.spec.ts
```
