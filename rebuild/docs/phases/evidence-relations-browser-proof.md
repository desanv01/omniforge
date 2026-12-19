# Evidence relation view: synthetic browser proof

17 December 2026. P10.09 focused browser coverage; no product mount or permission change.

## Changed scope

- `apps/web/fixtures/evidence-relations-browser.html`: isolated test entry.
- `apps/web/fixtures/evidence-relations-browser.tsx`: invented metadata and explicit trusted selector, with held responses and retirement notifications.
- `tests/e2e/core/evidence_relations_browser.spec.ts`: two real-browser journeys.
- This proof.

The existing model, view, CSS, configuration, dependencies and generated clients were unchanged. The reviewed model/view were copied from the sibling source because they were absent from the current delivery snapshot. Their exact identities were preserved in the isolated candidate:

| Source | SHA-256 |
|---|---|
| evidence-relations-model.ts | `247a4f8b499a4b599d6199f896d30433ebfef2d2fee3afc82f44437dcccd6f05` |
| evidence-relations-view.tsx | `b3dde0260176feaa920b3ed11da39fe5af643f933834495787a50f220fdb240c` |

## Actual verification

One installed Playwright/Edge run against an owned private loopback Vite candidate: **2 passed (10.5s), exit 0**. Isolated output and full log were retained privately. The verified owned server process was stopped after the run; listener absence was checked. No dependency install, API/provider request, credential, database, Git or CI action occurred.

The first journey uses Tab/Enter to load, verifies the loading heading receives focus before the trigger is disabled, moves focus away, then proves completion does not steal it. Shift+Tab reaches native endpoint buttons; Space and Enter select association/artifact identities without moving focus or making another selector call. The inferred/unverified and unknown-truth labels remain visible.

The second journey selects visible metadata, issues synchronous A→B→A notifications through the actual component subscription, and proves rows and selected detail retire. A pending load is then retired by the same batched transition; the selector deliberately returns valid matching metadata despite abort, and no rows return. Null authority hides the view; restoration does not revive old rows. Removing the component during another pending load removes the subscription and rejects the held completion. Four explicit loads occur, with no speculative load from retirement or restoration.

The tests now run by default using relative `/fixtures/evidence-relations-browser.html` and the existing Playwright `baseURL`. There is no opt-in skip. An optional `OF_RELATIONS_TEST_URL` supports local development; the resolved URL must use HTTP loopback with no credentials. Browser requests are restricted to the fixture's exact origin. Set `OF_BROWSER_CHANNEL=msedge` for the verified installed browser. Serve the fixture HTML from the candidate's existing Vite app and run only `evidence_relations_browser.spec.ts`, passing a dedicated `--output` directory. No shared configuration is needed.

### Default-discovery correction

A second focused installed Edge run explicitly removed `OF_RELATIONS_TEST_URL` and served the fixture on the verified-free existing default port: **2 passed (19.1s), exit 0**, with unique private output. Both journeys executed through relative navigation and Playwright baseURL. The owned server was then stopped and listener absence checked. Only the spec and this proof changed; the fixture and reviewed model/view stayed frozen. The original run/log and freeze remain historical evidence. The prior opt-in spec hash was `759076087a78d661b2cd372db771ad614792c905e5f56a20b6462d2b6c35cde5`.

## Freeze

| New source/test | SHA-256 |
|---|---|
| evidence-relations-browser.html | `3bd64c52ca3dd645c8335d9a366b268d5058b470b01fec66e1ced95c6e7880e5` |
| evidence-relations-browser.tsx | `30955a3012ecffd98f435e2bd57fd70a0c8c809325affc4b463881252a8b0f17` |
| evidence_relations_browser.spec.ts | `40d07d6ccdf6a6b15e3c07da86dd095653580a83459805a9c382ddfe74f9f9e4` |

## Limits and integration handoff

This proves the browser component lifecycle and keyboard selection with invented trusted metadata. It does not prove server authorization, a mounted relation API, source content verification, broader asset discovery, responsive bounds or full browser-engine compatibility. A reviewed server-produced selection and proof must still be wired by an authorized owner before a default-visible product entry exists. Inference remains unverified metadata and confers no access grant. Main owns source integration and any required CI coverage.
