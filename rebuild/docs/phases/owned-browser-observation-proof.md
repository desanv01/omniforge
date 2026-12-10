# Owned browser observation

`captureOwnedBrowserObservation()` is a Node-side entry point with no arguments. It starts a sandboxed, headless Chromium process and creates one ephemeral context and one page. Playwright writes the fixed, inert HTML into the initial `about:blank` document.

The context stays offline, aborts all routed requests, and closes routed WebSockets without connecting to a server. Page JavaScript, service workers, and downloads are disabled. The fixture's Content Security Policy blocks resource loads, base URI changes, and form actions. The observation fails if Playwright sees a request through the routes or any frame navigation.

The versioned result includes SHA-256 digests of the exact UTF-8 fixture and of the UTF-8 JSON array containing its observed title, heading, and paragraph in that order. The three strings must match their specific expected values before hashing. The result contains the fixed document location, browser family, a validated numeric browser version, and activity and closure status. The result carries no page text or browser profile data.

## Verification on 9 December 2026

- The original focused Playwright spec passed in two consecutive sandboxed Chromium sessions on Windows. It checked both digests, the exact evidence fields, version format, document location, closure status, and equality between sessions.
- During both sessions Playwright observed browser exit code zero and completed temporary directory cleanup. The capture also checked page closure, the context close event, the browser's empty context list, and browser disconnection.
- The first run in the managed Windows shell ended during Chromium startup. Playwright observed process exit and temporary directory cleanup. The approved retry used the installed Playwright Chromium with Chromium sandboxing enabled and completed successfully.
- A strict, focused TypeScript check of the entry point and spec passed. The full web type check reported missing generated investigator contracts and missing exports in the shared generated contracts, with diagnostics in existing app files.

## CI launch compatibility on 10 December 2026

The nonroot `cases-ui` container in PR 192 reported `No usable sandbox!` when the original spec forced Chromium process sandboxing. The no-argument capture still explicitly enables process sandboxing. The spec now starts and closes its own Chromium processes using the existing Playwright test launch settings, which use Playwright's default process mode in that container. Both entry points use the same fixed capture and offline context controls.

The focused spec passed on Windows with the runner's normal launch settings after this change. Both test-owned Chromium processes exited with code 0 and Playwright completed temporary directory cleanup for both. The spec still checks the exact receipt and repeatability, and asserts an empty context list and browser disconnection for each launch. The corrected commit awaits the required container check.

Run from `apps/web` with Playwright and its matching Chromium already available. Set `PLAYWRIGHT_BROWSERS_PATH` if Chromium is stored outside Playwright's default cache.

```powershell
node node_modules/playwright/cli.js test owned_browser_observation.spec.ts
node node_modules/typescript/bin/tsc --ignoreConfig --noEmit --strict --skipLibCheck --module esnext --moduleResolution bundler --target es2022 src/owned-browser-observation.ts ../../tests/e2e/core/owned_browser_observation.spec.ts
```

The runtime proof covers observation and shutdown of the fixed offline fixture. The request and navigation guards were inspected in source.
