# Workbench offline integrations

All nine integrations start disabled. Workbench stays usable with every integration off. Enable one for the current case, request a preview, inspect the synthetic sample and its limits, then confirm that preview. Every run is manual. There is no polling, remote traffic, credential lookup, live telemetry or background retry. The destination is a training identity. Success proves only the local simulation.

## Permissions

| ID | Direction | Separate permission | Optional prior observation |
| --- | --- | --- | --- |
| `splunk` | sync | `logs.splunk.read` | `json_logs` |
| `windows` | sync | `logs.windows.read` | `windows_events` |
| `search` | sync | `search.read` | None |
| `advisory` | sync | `advisory.read` | None |
| `inventory` | sync | `inventory.read` | `inventory` |
| `outbound` | outbound | `notifications.send` | None |
| `inbound` | inbound | `status.receive` | None |
| `telemetry` | outbound | `telemetry.send` | None |
| `local` | local | `inbox.subscribe` | Any supported finding |

Enabling `local` or `inbound` starts a manual subscription. A successful confirmation adds one fixed **ready** status to the local inbox. It cannot edit a case, deliver a command or trigger any further action. A pause cancels pending approval and hides results while preserving the cursor. Disable or revoke also resets the cursor. All transitions change the consent version. Re-enabling starts a new consent period and leaves earlier notifications hidden. Changed workspace identity, generation or case access invalidates previous authority. Enable explicitly under the current grant before continuing.

## Service contract

`connections.execute(transaction, binding, key, action, payload, *, connection_id=None, publish=None)` runs behind the authenticated case route. The server supplies a fresh case and owner transaction with access checks and locking, the session binding as a lowercase SHA-256 digest and the publication callback. The client selects a registry ID only. Each write needs a distinct idempotency key of 1–128 visible ASCII characters. Reuse it only to retry an identical operation in the same session. Never put secrets, addresses or recipient data into requests.

| Action | Exact JSON body | Other inputs |
| --- | --- | --- |
| `status` | `{}` | No ID or key |
| `enable`, `pause`, `disable`, `revoke` | `{consent_version}` | Selected ID and key |
| `preview` | `{consent_version, expected_revision, expected_generation, scenario}` | Selected ID and key. Optionally add `source_id` for the kinds above |
| `confirm` | `{consent_version, id, approval_digest}` | Selected ID and key. Copy all three fields from the approved preview |
| `read` | `{consent_version, id}` | Subscription ID and key. Use the matching inbox item UUID as `id` |

Versions and generations are nonnegative integers. Use the current case revision starting at 1 and latest Workbench record generation starting at 0. An optional source is the canonical UUID of a prior `finding` or `finding_retest` in the same case and workspace. Omit the field when unused. The preview links that observation for provenance. It never sends the original record or files.

Each successful call returns `{connections, inbox, outcome, preview}`.

* `connections[]` contains `id, label, direction, permission, state, consent_version, cursor, manual, live`. States are `enabled`, `paused`, `disabled` and `revoked`. Only enabled entries expose their cursor. Every entry has `manual=true` and `live=false`.
* `inbox[]` contains `id, connection_id, status, received_at, read`. It shows the latest 50 ready entries from the last 30 days under current, enabled consent. Times are UTC. The visibility window does not delete local audit history.
* `outcome` is `status`, a resulting state, `preview`, `read` or a scripted outcome below.
* `preview` is null except on preview. Display `id, connection_id, owner_id, case_id, workspace_id, consent_version, scenario, permission, destination, fields, sample, omissions, window, limits, cost_ceiling, retention, source_id, source, proof, expires_at`. Preserve the opaque `approval_digest` for confirmation. Fields and omissions are arrays of strings. The sample is a single synthetic object. Limits are `{records: 1, bytes: 4096, seconds: 30}`. Cost must be known and zero. Proof is `offline_fixture`. Source and its ID are nullable. A linked source contains `record_id, association_id, kind, observation_id, captured_at`, with a nullable capture time.

Approval expires in two minutes. A new preview replaces the previous one for this integration. Refresh after a conflict (409) and inspect a new preview. Invalid fields or selectors return 422. The case, grant, session, consent, cursor and pending approval are checked again after the scripted reply. A failed confirmation never advances the cursor.

## Evidence and recovery

The fixture uses a fixed training window on 2 January 2026 and deterministic samples. Select `success`, `missing`, `denied`, `expired`, `late`, `partial`, `unknown_cost` or `duplicate` to exercise each outcome. Only a complete, authentic, timely, zero-cost success at the next sequence can commit. Each policy has its own ephemeral in-process signing key. Incoming and outgoing identities and journals are separate. No message bodies or commands enter the journals.

Sync and outbound success publish a validated v5 `integration_receipt` in the same transaction as the local event and cursor. It contains the fixed training observation, permission, version, training window, offline proof, training-only freshness and optional provenance link. The server must publish through `publish(links, row, operation_hash, request_hash)` on the same connection. The service checks the saved entry before advancing. Inbound and local success write only local status and administrative state.

Install `connections.DDL` in the core database. Exclude the data of all five `connections.LOCAL_TABLES` from backups and verify they are empty on restore. These are `workbench_connections`, `workbench_connection_ops`, `workbench_sync`, `workbench_outbox` and `workbench_inbox`. Portable receipts remain historical evidence. They grant no consent, replay, delivery, subscription or resume authority.

Run `python -B -m unittest tests.contracts.workbench.test_connections` from `rebuild` for synthetic contract tests. They use a transaction double and cannot establish database integration or live connector support.
