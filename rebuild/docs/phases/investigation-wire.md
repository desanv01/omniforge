# Personal investigation API

The personal Windows profile pairs the existing browser login with the local case service. The service requires the explicit `0012_ai_journal` schema, paired principal, admitted engine and supervised investigation runtime together. The ordinary case workspace keeps its existing routes. The personal profile adds 20 method and path combinations under `/api/v1/ai` and one investigation package download.

## Where the contract lives

| Component | Responsibility |
| --- | --- |
| [Go gateway](../../../server/core_routes.go) and [owner session](../../../server/owner_session.go) | Allow listed routes and query names, check the cookie and public session generation, then construct the separate internal request. |
| [Application](../../services/api/app.py), [AI router](../../services/api/ai_routes.py) and [workspace](../../services/api/case_workspace.py) | Mount the personal routes together. Authenticate before reading AI request bodies. |
| [Disclosure](../../services/api/ai_disclosure.py), [runtime](../../services/api/ai_runtime.py) and [journal](../../services/api/runs/ai_journal.py) | Validate strict requests, build the provider payload locally, check current authority, preserve one-use approvals and account for each attempt. |
| [Cases client](../../../web/src/features/cases/client.ts) and [investigation client](../../../web/src/features/investigations/api.ts) | Use the same-origin session, validate response fields, verify the body digest, reopen original ranges and enforce the selected case and turn identities. |

The browser supplies `X-OmniForge-Session` from its authenticated session and uses same-origin cookies. Go supplies the paired service credential, principal and internal owner binding. An AI command cannot choose a destination, model, principal or provider credential. The browser never needs the provider key.

Identifiers in the tables are canonical nonzero UUIDs at the Go boundary. AI POSTs use `application/json` and a maximum of 32,768 bytes across all chunks. Duplicate names, malformed JSON and unexpected fields are rejected. A request with no arguments still sends `{}`. Responses containing caller data stay private to the session.

## Routes and UI actions

Paths below are relative to `/api/v1/ai`. The gateway uses concrete operation actions. FastAPI represents pause and cancel with one path parameter restricted to those two literals.

| Method | Path | Request and response |
| --- | --- | --- |
| GET | `/status` | Local status and budget for AI & privacy. Returns `model`, `credential`, `generation`, `transport`, `price_revision`, `spent_microusd`, `reserved_microusd`, `daily_limit_microusd` and `holds`. Each visible hold identifies its operation, role, creation time and maximum reservation. |
| POST | `/previews` | Prepare the exact disclosure from a request plan. No external send. |
| POST | `/previews/{id}/approve` | Send only `sha256` in the body and a required `Idempotency-Key` header. Returns an operation. The UI generates a fresh UUID per preview and never retries an ambiguous send automatically. |
| GET | `/operations/{id}` | Read the authorized operation. Polling only observes the existing attempt. |
| GET | `/operations/{id}/events` | Optional `after` sequence, default zero. Returns ordered `items` with `sequence`, `type` and `created_at`. |
| GET | `/operations/{id}/report.md` | Download a completed result and its evidence metadata as Markdown. No extra inference. |
| POST | `/operations/{id}/pause`, `/operations/{id}/cancel` | Empty object. Stop before dispatch or request cancellation of work in flight. Returns the observed operation. |
| POST | `/operations/{id}/reconcile` | Require `{"confirm":true}`. Count the full unresolved reservation against the local budget and return the operation. This does not confirm a provider invoice or repeat the call. |
| POST | `/operations/{id}/review` | A completed case turn accepts `decision` of `agree`, `disagree` or `comment` and `text` of at most 2,000 characters. The owner review stays separate from the AI result. |
| POST | `/operations/{id}/promote` | Empty object. Record an explicit link from the eligible completed branch to its parent and return the branch operation. |
| GET | `/threads` | Optional `case_id`. Omit it for standalone chat. Each item contains `id`, `title`, `archived`, `updated_at` and `restored`. The browser filters archived rows locally. |
| GET | `/threads/{id}` | Returns `id`, `title`, `archived`, `restored`, ordered operation `items` and `promotions`. Promotion records carry `operation_id`, `parent_id` and `created_at`. A restored promotion may have a null time. |
| POST | `/threads/{id}/edit` | Require `action` of `rename`, `archive`, `unarchive` or `delete`. Only rename accepts a title of 1–120 characters. |
| GET | `/sets` | Required `case_id`. Each saved selection contains `id`, `title`, `case_revision`, `passages` and `created_at`. |
| POST | `/sets` | Require a UUID `Idempotency-Key` and `case_id`, `case_revision`, `title`, `passages`. Reusing a selection rechecks the revision and each original. |
| POST | `/sets/{id}/remove` | Empty object. Delete the saved selection while leaving the evidence intact. |
| GET | `/memory` | Required `case_id`. Active entries contain `id`, `text`, `created_at`, nullable `expires_at` and nullable `supersedes`. |
| POST | `/memory` | Require a UUID `Idempotency-Key`, `case_id` and `text` of 1–2,000 characters. Optional `expires_days` is 1–365. Optional `replaces_id` retires the earlier version. Selecting a new entry for disclosure is explicit. |
| POST | `/memory/{id}/remove` | Empty object. Retire the specified entry. |

Thread edits, set writes and memory writes return `{"ok":true}`. An absent acknowledgment is insufficient to infer success. Reopen current records before taking another action.

## Disclosure and result shapes

The plan requires `role` and `question` and accepts `case_id`, `case_revision`, `passages`, `parent_id`, `branch` and `memory_ids`. The question limit is 2,000 characters. Investigator and chat questions must contain text. Chat and diagnostic requests have no case, passages or memory. A diagnostic has no parent. A side thread requires a parent. Verifier and reporter requests inherit the reviewed evidence and require a separate preview and approval each.

A case selection pins `association_id`, `revision`, file `sha256`, inclusive `start` and exclusive `end` in original bytes. The initial investigator request needs at least one passage. Select at most eight distinct ranges, 4,096 bytes each and 12,000 combined, plus at most four distinct memory IDs. The server checks committed originals and complete UTF-8 boundaries. Two origins can share file content and still have distinct citations.

The preview returns `id`, `role`, `body`, `sha256`, `expires_at`, `estimated_input`, `max_tokens`, `reserved_microusd`, `redactions` and `passages`. Hash the UTF-8 bytes of the returned body string directly. Reformatting its JSON changes the bytes. The serialized request contains the fixed `deepseek-flash` model, system and user messages in order and the output limit. The local passage mapping adds `alias` and `passage_sha256`. The UI compares these bindings to the exact original ranges before showing the disclosure. A declined or expired preview grants no dispatch.

Each public operation projects these fields.

| Purpose | Fields |
| --- | --- |
| Identity and context | `id`, nullable `case_id`, `thread_id`, nullable `parent_id`, `role`, `question`, `created_at`, `passages` |
| State | `status`, nullable `reason`, `settling`, `restored`, `branch`, `promoted` |
| Outcome | Nullable `result`, `review`, `usage`, `cost_microusd` and the original `reserved_microusd` |

A diagnostic without a conversation uses its operation ID for the projected thread ID. Read diagnostic holds through status. A canceled operation with `settling=true` still needs observation. An uncertain attempt retains its hold until explicit reconciliation or settlement. A fresh request starts with a fresh preview. Numeric costs use millionths of a US dollar. Unknown usage and cost remain distinct from zero. Cached input is part of the input total.

A completed result has `outcome` of `answered` or `insufficient_data`, a `summary`, `claims` and `gaps`. Each claim has `text`, `supporting` and `contradicting` alias lists, and `uncertainty`. Every supplied alias must resolve to the operation's passage map. The UI reopens precise cited bytes and treats conclusions as unverified interpretations.

## Portable history

`GET /api/v1/cases/{id}/investigation-package?expected_revision=N` requires the current positive revision. It exports a sensitive package containing originals and case investigation history. The original case package route remains separate. Both formats use the existing `/api/v1/cases/restore/preview` and `/api/v1/cases/restore` endpoints in the enabled profile. Restore uses the reviewed package hash in `X-OmniForge-Package-SHA256` and an idempotency key. Imported history is read-only and carries no reusable approval.

## Regression coverage

Run the focused test from `rebuild/` in the locked environment.

```text
python -B -m unittest discover -s tests/contracts/identity -p test_ai_wire.py -v
```

Seven focused tests passed in the Windows environment. The tests mount the real routers with inert dependencies, enumerate generated paths and parameters, and exercise all 20 AI actions through in-process ASGI with a rejecting principal. They also check chunk limits, duplicate names, strict request shapes, exact local serialization, citation references and the public operation projection.

The service reads AI bodies through a bounded stream dependency. Its OpenAPI route descriptions alone do not enumerate all JSON body and response fields. The tests exercise the actual Pydantic parsers and projection helpers separately. The Go allowlist and TypeScript client were compared during source review. Executing Go forwarding, authenticated storage, the installed browser and provider transport requires separate integration evidence.
