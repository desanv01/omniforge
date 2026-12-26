# Workbench operations

Open **Operations** in Workbench and choose **Check operations**. The current paired owner session is required. Checks run on demand without contacting a provider. Refresh after a restart or after switching windows. The displayed values describe one snapshot.

## Interpret the checks

- **Storage forecast** shows free and used space on the evidence volume. The estimate counts whole 128 MiB blocks after preserving a 256 MiB reserve. Other files, database growth and staging overhead reduce useful capacity. It cannot predict a date when space will run out. If the reserve is low, free space outside the managed stores. If the probe fails, check the evidence volume and folder permissions.
- **Recovery** shows the last independently verified restore receipt for this profile and the full hours elapsed since verification. The protected receipt omits archive creation time. If verification is missing, keep the installation intact and verify a backup in a separate profile. The last clean stop comes from the managed launcher. An absent, malformed or future timestamp is unconfirmed.
- **Local queues** counts currently granted Review actions, Workbench tasks and editor leases. Planned items have a live deadline. Active includes startup and cancellation requests. Cleanup pending needs reconciliation from the originating case. Counts are limited to 10,000 combined entries. The database query has a 1.5 second statement timeout. An unavailable count gives no assurance that work has stopped.
- **Core process** reports cumulative CPU seconds, active Python threads, interpreter version, core schema revision and portable case format. These measurements exclude the browser, database and container engine. AI and telemetry remain disabled.
- **Recent operations** shows at most 12 fixed diagnostic event codes with UTC timestamps for this session. The process keeps a 64-entry memory ring across sessions. It never reads service logs, exception messages or case contents. Restarting clears the ring.

## Save a support file

Use the browser for downloads. The optional desktop viewer blocks them. Choose **Preview support file** to collect a new snapshot. Inspect the exact JSON, byte length, SHA-256 digest and expiry. It contains the checks above and omits credentials, raw logs, paths, identifiers, case data, archive hashes and delivery addresses. Even these counters and times can reveal local activity. Keep the file private.

Choose **Approve download** within 90 seconds to request `workbench-support.json`. The browser verifies the returned length, digest and exact preview text before requesting a local save. Nothing is transmitted to support. Files remain wherever the browser saves them until you remove them. On an interrupted response, check the browser first. Prepare and approve a fresh preview if needed. Dismissing clears the browser view. A new preview supersedes the previous one for that session.

## Local API

The managed Go gateway supplies the owner binding. The paired core verifies session and workspace at admission and again before release. No query parameters are accepted. Each POST requires a new `Idempotency-Key`, an `application/json` body and at most 512 body bytes.

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /api/v1/workbench/diagnostics` | None | Current operational counters and redacted events |
| `POST /api/v1/workbench/support-bundle/preview` | `{}` | Exact content, byte length, digest, single-use nonce and expiry |
| `POST /api/v1/workbench/support-bundle/download` | `{"nonce":"…","sha256":"…"}` | Approved JSON bytes including the final newline, at most 16 KiB |

Preview tickets are held only in memory, with one per session and at most 16 overall. Expired tickets cannot authorize release and are pruned on the next preview. Tickets are bound to the installation, workspace generation, principal and session. A matching nonce is consumed atomically before the final owner check. Concurrent requests cannot both release the document. Expiry, scope change, digest mismatch, reused preview key or restart requires a fresh approval. No operation sends the document to a remote recipient.
