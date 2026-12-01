# Coordinated selected-evidence browser fixture

OF-P10-COORDINATED-SELECTED-EVIDENCE-BROWSER-A prepares one opt-in real-browser
journey for the shipped selected-evidence workspace. This delivery is source
preparation, not an executed browser/API/PostgreSQL result. Main owns exact
synthetic seeding, the approved disposable runtime, execution, CI and settlement.

New spec: tests/e2e/core/selected_evidence_search_live.spec.ts.
Exact test name:
`coordinated local API searches only selected evidence and reads an explicit verified range`.

## Closed private fixture

The test skips unless OMNIFORGE_SELECTED_EVIDENCE_FIXTURE_FILE is explicitly set.
Import and discovery perform no file reads, browser or network operations. The
test body admits bounded UTF-8 JSON, at most4096 bytes, with exactly these fields:

```json
{
  "schema_version": 1,
  "token_file_path": "<Main-supplied private synthetic token file>",
  "case_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "selected_association_id": "11111111-1111-4111-8111-111111111111",
  "decoy_association_id": "22222222-2222-4222-8222-222222222222",
  "selected_name": "omega-selected.txt",
  "decoy_name": "omega-decoy.txt"
}
```

These UUIDs are placeholders, not actual stored identities. Main chooses canonical
lowercase non-nil IDs and distinct association IDs. Names must be distinct, unique
on the loaded artifact page, nonblank and1–120 ASCII filename characters from
letters, digits, dot, underscore, space or hyphen. Token path is bounded to2048
characters. Only that explicitly supplied token file is read, at most512 UTF-8
bytes; its trimmed bearer value must be1–256 RFC6750-style token characters.
Neither private fixture nor token belongs in public source or test attachments.

OF_SEARCH_TEST_URL may identify Main's existing same-origin frontend proxy. It is
restricted to HTTP127.0.0.1 with root path and no userinfo, query or fragment;
the default is the existing64110 convention. This spec opens no listener and
never configures the backend or an external target.

## Exact seeder prerequisites

Main supplies one currently authenticated principal with a read grant on the
seeded case. That case must appear on its initial20-item Cases page. Both named
committed artifact associations must appear on that case's initial20-item artifact
page. This bounded, known fixture avoids unbounded case or artifact discovery.

The selected artifact is text/plain with exact original ASCII bytes:
`omega|` repeated26 times,156 bytes total. It must have the SHA-256 of those exact
bytes and a safe positive association revision. The case/association IDs, name,
publication, media, size and digest are compared with real authenticated metadata.

Main's accepted runner seeds the second committed artifact as identical156-byte
content under a distinct association in the same case. The spec positively checks
its exact expected size and SHA-256, not just digest shape or general eligibility.
It deliberately does not read decoy ranges or claim an independent decoy byte read.
It leaves that matching decoy unchecked and proves its ID is excluded from both
requests and all returned matches.

Query is the fixed exact literal `omega` (5 bytes), not `omega|`. All26 expected
half-open ranges are `[6*i, 6*i+5)` for i0–25: `[0,5)` through `[150,155)`.
The fixture format, literal/source distinction, expected ranges and sample names
were sent to Main for controller coordination. A seeder/schema adjustment must
produce an explicit source revision, not an undocumented changed expectation.

## Prepared browser assertions

There is no page.route interception, mocked HTTP, backend mutation or direct
API-request seeding. The test connects through the shipped auth entry, explicitly
refreshes Cases and observes real generated-client case/artifact responses to bind
the known fixture. It selects only the intended native checkbox.

- Both real POST bodies contain exactly query, one selected association ID,
  cursor and limit25. Credentials remain in Authorization, never query strings.
  Both auth observations use awaited Playwright request.headerValue rather than
  the shorthand headers collection, which can omit security-related headers.
- First response contains25 matches and a bounded opaque next cursor. Second
  request preserves that exact cursor and receives1 final match/no-more/null next.
- Both responses have closed metadata-only fields, selected-only coverage,
  total26 and stable snapshot/query fingerprints. Every match binds the selected
  ID/revision/digest and exact expected range, with26 unique location UUIDs.
- All expected ranges are also checked in the corresponding visible result rows.
  The decoy ID never appears in the match list. Search response wire contains
  neither literal echoes nor snippets/original source bytes.
- No range HTTP occurs during selection, query, either search page or Prefill.
  The final match prefills150/155. Only an explicit Read range then requests that
  selected association with those exact bounds.
- The real range response is200 with expected full-artifact SHA-256 and
  start/end/total headers. Its exact5 returned bytes and visible preview equal
  `omega`. This observes the shipped verified-range endpoint; it does not add a
  browser whole-artifact read or independently reimplement the backend verifier.
- Deselect removes matches, inspector/read action and prior bytes; decoy remains
  unchecked. Exactly2 search POSTs and1 explicit range request occurred. Page
  errors and local/session storage entries are absent; disconnect clears auth.

Trace, screenshots and video are disabled in this spec, including credential entry
and original-byte preview. Failure paths navigate to blank before raising one
fixed error without attaching the original parser/transport/locator exception.
Successful settlement also blanks the page and drops the token variable. Main
should retain only sanitized outcome receipts, not fixture/token/raw responses.

## Inert preparation and later execution

The worker's only verification command is installed-tool discovery:

```powershell
Set-Location apps/web
node node_modules/@playwright/test/cli.js test selected_evidence_search_live.spec.ts --list
```

Main later supplies the approved private fixture, source/runtime and existing
supported headless browser, then runs that exact spec during its released window.
The test itself never starts, installs, provisions, migrates, deletes or settles
an application/database. The worker has not read the private fixture or token,
performed actual browser/HTTP/DB work, or changed shipped UI/tests/configuration,
dependencies, shared generated source or Git. Actual authority, raw seeding,
verified storage and end-to-end acceptance remain Main's unexecuted next proof.

Actual preparation evidence: installed Playwright discovery exited0 and listed
exactly1 test in1 file at selected_evidence_search_live.spec.ts:40. No test body,
private file/token read, browser, HTTP request or backend operation was executed.
This is inert discovery evidence only; the real assertions remain unexecuted.

V2 compatibility correction, before Main's runtime: both Authorization checks
use awaited headerValue and the decoy admission requires the same expected
156-byte size/hash as the selected artifact. Existing no-capture, fixed-error,
pagination, exclusion, explicit-range and clearing assertions are retained.
V2 inert discovery also exited0 and listed exactly1 test in1 file at the same
test entry. No runtime or private-file access occurred during the correction.

## Native browser verification

Main linked this test to the clean Windows installation profile and pinned all
395 application files to the merged application revision. Main created a fresh
private PostgreSQL instance, ran the shipped migration, seed and doctor, and
used the running authenticated API to commit two distinct associations carrying
the same 156 original bytes.

One headless Edge test passed in 5.9 seconds. It observed both real authenticated
search pages of 25 and 1, all 26 half-open ranges for the selected association,
and exclusion of the matching decoy. No range request occurred during search or
prefill. The explicit Read range action returned the selected association's
verified bytes `omega` at `[150,155)`. Deselecting cleared matches and bytes.
The fixed list reporter had step and debug logging disabled, and the private
browser log contained no bearer value.

The frontend and API listeners stopped. The supported profile confirmed that
the dedicated PostgreSQL instance stopped with a clean exit. The synthetic
installation was retained. This verifies the selected-artifact search and range
journey. Whole-case indexing, deletion synchronization and migration remain
separate acceptance work.
