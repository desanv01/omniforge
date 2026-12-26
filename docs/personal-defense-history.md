# Defense profile access to historical records

Open **Cases → Historical** to review the independent and finding-linked cases in this installation's Go history database. A fresh profile can be empty. The original JSON export may contain complete log files. Handle it as private evidence. The other historical routes below describe server access. They do not imply a new browser screen for each operation.

## Access and recovery

The Windows launcher chooses the separate defense edition and a loopback address. It provides an owner pipe, a private history database URL and a pinned local core pairing. The defense edition rejects mixed investigation mode, an enabled traffic proxy, a non-loopback address and fallback to a missing pairing. An explicit history-only launch requires an absent pairing. In that mode the same authenticated history reads remain available and case service calls return 503.

The edition uses a separate host-only, HttpOnly, SameSite Strict session cookie under `/api`. Its distinct name avoids replacing earlier installations' cookies on other ports. The server checks the loopback peer, local origin, owner password state, current session and public generation. Core and historical requests must send the generation returned by `GET /api/auth/session` in `X-OmniForge-Session`. A missing or retired generation returns 401. A rejected origin or caller-supplied bearer credential returns 403. Refresh the session before retrying a read.

The app signs the owner out on restart. A read interrupted by logout or shutdown must be reopened after sign-in. Discard partial downloads. Recheck the original record and download again. The historical routes create no resumable jobs. Case packages do not import or restore this separate history database. Retain the originating installation for historical exports and never turn a numeric ID into a case UUID.

## Server route ledger

All paths here start with `/api/`. All historical routes accept **GET only**. Each bracketed identifier represents a canonical positive decimal integer within the signed 64-bit range. Invalid IDs return 422. Access applies to this profile's owner and history database. No historical record grants access to a core case.

| Area | Permitted relative paths | Result and limits |
| --- | --- | --- |
| Defense | `defensive/cases`, `defensive/cases/{id}`, `defensive/cases/{id}/export` | List, preview and original case export. Uploaded file contents stay out of the preview. |
| Recorded runs | Under `defensive/cases/{id}/runs` allow the list, `/{runID}` and `/{runID}/export` | Original run detail and export. No task resumes or new run starts. |
| Closed Loop | Under each of `closed-loop/iterations` and `closed-loop/live-cycles` allow the list, `/{id}` and `/{id}/export` | Retain original evaluation semantics. The iteration export includes the stored tuning and evaluation logs. The live-cycle detail can show current local execution metadata. |
| Purple and Sources | `purple/overview`, `purple/sources` | Local overview and saved source descriptions. The serialized source excludes the encrypted secret. Reading a description does not test the connection. |
| Inventory | `assets`, `assets/counts` | Local lists and counts. No enrichment. |
| Findings | Under `exploration/findings` allow the list, `/groups`, `/asset-tree`, `/stats`, `/export`, `/retests/active`, `/{id}` and `/{id}/retests` | Local summaries, detail, existing findings export formats and recorded retests. Task runtimes are absent. Use the global findings list. |
| Finding defense | Under `exploration/findings/{id}/defense` allow the detail, `/executions`, `/executions/compare`, `/executions/{executionID}/export`, `/replays` and `/replays/{runID}/export` | Review or compare recorded results and export original evidence. No execution or replay starts. |
| Finding investigations | Under `exploration/findings/{id}/investigations` allow the list, `/{investigationID}` and `/{investigationID}/export`. Under the selected investigation's `/agent-runs` allow the list, `/{runID}` and `/{runID}/export` | Review retained evidence and prior run results. No collection or model access. |
| Hunting and remote integrations | None | No inherited Hunting endpoint, cloud range bridge, update check, provider, task, connector test, arbitrary URL or query proxy is available. |

The server registers the reads individually. A different method or unregistered path returns 404 or 405 for an authenticated caller with the current generation. The auth lifecycle is separate. Health, initialization status, owner setup and login remain available before sign-in. Session discovery, password change and logout require the current authenticated cookie. The private owner-check endpoint also requires a valid proof bound to the active paired session. Static application files support GET and HEAD.

## Paired case operations

The restricted application retains the [original case operations](personal-cases.md), including case creation, attachments, exact byte ranges, evidence search, notes, reports, package export and restore. The initial comparison routes under `/api/v1/cases/{id}/defense/` use canonical lowercase nonzero UUIDs for both case and comparison. They accept no query parameters.

| Method | Paths |
| --- | --- |
| GET | `overview`, `comparisons/{comparison}`, `reports/{comparison}.md` |
| POST | `selections/preview`, `comparisons`, `comparisons/{comparison}/decisions`, `comparisons/{comparison}/rerun` |

The bridge limits these requests to 2 MiB and buffers up to 16 MiB of response data before rechecking the session and releasing any report. The core can apply smaller limits. Oversized requests return 413 before dispatch. An oversized or incomplete core response returns 502. Reopen the case to reconcile an uncertain write before retrying. The browser's cookies and supplied owner binding stay out of the paired request. The server supplies its own pairing identity and active binding.

## Local evidence and optional checks

The same paired session protects the following operations under the case's `defense/` prefix. All reads check the current case grant. Writes require a current write grant and an idempotency key. POST lookups keep private filters out of URLs.

| Area | GET | POST |
| --- | --- | --- |
| Evidence lab | `library`, `library/{id}`, `library/{id}/versions/{revision}` | `library`, version, restore and replay actions. `analyses/preview`, `analyses/numeric`, `analyses/suggest`, `analyses/check-aggregate`, `analyses/check-sigma` |
| Supplied observations | `windows`, `windows/{id}` | `windows`, `windows/compare` |
| Connected work | `sources/{id}`, `sources/{id}/result` | `sources/preview`, `sources/{id}/approve`, `sources/{id}/control` |
| Investigations and advisories | `scenarios`, `scenarios/{id}` | `scenarios`, revision and review actions, `advisories/import`, `advisories/list`, `advisories/item`, `advisories/review` |
| Work and reporting | `operations`, `operation-pages/{page}`, `operations/{id}`, `operations/{id}/result` | `operations`, `operations/{id}/steps`, `case-report` |

### Supplied windows

Attach a saved results envelope or newline-delimited export. Choose **Source windows**, the exact association, time interval, observation time, source identifier and channel. The interval includes the start and excludes the end. The upper bounds are one day, 1 MiB and 200 rows. Review terminal status separately from actual ingestion. An empty supplied window makes no claim about events absent from the file.

Only a complete audit window with a supported structured payload can produce a new JSONL association. Each projected event links back to an exact byte range of the original. Refresh the case to select the new association in **Evidence lab**. Both files count as previously examined. Alerts remain separate. Compare later intervals as observations only. A later count cannot establish the effect of a policy change.

The installed edition supplies no connection profiles, live public feed or credential lookup. A missing source stays unavailable. Isolated tests inject a scripted peer or mirror and invented identity metadata. They exercise explicit approval, immutable scope, a single dispatch, publication, cancellation and lost-reply handling. No result here certifies a real source, production alert or deployed rule.

### Local checks

On Windows, add `-IncludeDefenseChecks` to **PrepareDefense** for a new profile to install the separate locked environment. The ordinary comparison needs neither tool. Keep the installation and interpreter under private trusted custody. Do not replace executables, libraries or the optional environment while in use.

1. Run a source preview. Choose **Check aggregate counts** to compare the admitted numeric projection against a fixed local DuckDB calculation. User SQL, paths, labels and source text are excluded from that calculation.
2. For a supplied Sysmon Event 1 version 5 export, explicitly review the supported numeric condition. The optional pySigma step checks only the fixed translation profile. It never installs or submits a rule. Unsupported mappings remain unavailable.
3. A timeout, refused permission, changed preview, missing dependency or uncertain process shutdown cannot produce a verified result. Reconcile an interrupted request before deciding on a new attempt. Preserve the same key when the response delivery alone is uncertain.

### Reports

Choose **Case report** and review the content before saving. Markdown and JSON omit owner prose by default. A private report can include owner explanations. Even redacted reports contain evidence identifiers, times and derived measurements. Treat both as sensitive. The report is a summary and cannot restore the case.

## Verification scope

`server/defense_profile_test.go` uses an isolated in-memory settings table, a synthetic historical iteration and an in-process HTTP transport. It exercises the paired routes, current owner proof, launch restrictions, history-only recovery, generation retirement, blocked direct actions, export separation and transfer limits. The route ledger also reflects source inspection of the registered handlers. Native Windows startup, all PostgreSQL queries, browser navigation, historical migration and an authorized real source read require their own evidence.
