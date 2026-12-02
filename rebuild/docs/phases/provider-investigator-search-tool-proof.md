# Opt-in investigator search tool composition

Assignment: OF-P03-INVESTIGATOR-SEARCH-TOOL-COMPOSITION-A, 2 December 2026.

## Change

`answer` accepts optional keyword-only `evidence_search: CaseEvidenceSearch`.
This exact trusted dataclass declares a fixed nonzero case UUID and the callable
returned by the delivered `bind_evidence_search` boundary. Its case and callable
are captured once before provider/secret work. Wrong type, wrong case, non-UUID
case or non-callable execution fail with fixed forbidden and zero dispatch.
The application must bind that callable to the same principal, current authority
and selected evidence; neither the model nor a request supplies the capability.

Absent search capability, the default range-only and optional artifact-list
instructions and tool sets retain their previous behavior. With search enabled,
only the additional shipped closed `SearchCase` schema is advertised. Search can
coexist with artifact listing. The prompt explicitly describes metadata as
candidates that confer no new range or citation authority.

Search wire arguments use the existing 4096-byte, one-object, duplicate-key and
non-finite-number rejecting decoder and shipped typed parser. Query UTF-8 is also
limited to the delivered exact-search 256-byte bound before charging or callback.
The complete 64 KiB candidate-page output bound is conservatively reserved before
the capability runs, charged against the same cumulative `tool_bytes` counter as
listing and range reads, and never refunded on small/empty results or failure.
The existing model call/input/output reservations, reported usage reconciliation,
unknown cost/usage treatment and secret-buffer clearing are unchanged.

Profile authority and cancel/deadline checkpoints run before invoking search and
after it returns. Projection is followed by another checkpoint and profile
authority check before the tool message is appended. The delivered boundary
independently owns its fresh selection-authority checks. A boundary forbidden
maps to forbidden; other boundary or callback exceptions become fixed
tool_failure. No raw callback exception or supplied output detail enters errors.

`_search_content` accepts only exact `SearchCandidates`/`Match` objects and captures
one scalar mapping for each page/row. It serializes an explicit metadata allowlist
rather than invoking a supplied serializer. It rechecks fixed case, query
fingerprint, hash shape, candidate-only/coverage/schema markers, bounded totals,
requested page size, strict revision/offset types, byte length of the literal
match, exact deterministic location UUID, ordering/duplicates, scoped canonical
cursor context/progress and the 64 KiB final ASCII JSON bound. The trusted
delivered boundary remains responsible for selection-membership and declared
artifact-size validation; the loop additionally enforces the exact-search item
size bound.

Search never writes to admitted `locations` or `seen`. Its location IDs remain
candidates, even when they identify the same association as existing evidence.
The existing exact admitted-range read and successful-read citation checks remain
the only answer-loop admission path. No routes or automatic binder were added.

## Executed focused evidence

Using the existing interpreter with bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_provider -v
```

One full focused module run: **33 tests passed in 0.709 seconds, exit 0**.
This includes the previous 24 range/listing/provider tests and nine search tests.
The HTTPS status test mocks the stdlib connection; it performs no network I/O.

New evidence covers opt-out and malformed/wrong-case capabilities before secret
lookup, metadata-only fake model roundtrip, exact full-page charging and usage,
combined list/search/admitted-range operation with a valid existing citation,
refusal of the actual returned candidate ID for both range and citation (also
with no admitted locations), wire/type/UTF-8 rejection before callback/charge,
shared cumulative budget exhaustion before callback, no charge refund, selection
authority revocation, profile revocation, cancellation and timeout after search,
fixed callback errors, invalid candidate outputs and unchanged cursor forwarding.
Successful fake rounds also verify synthetic secret values were cleared.

## Scope and limits

Only `services/api/providers/answer.py`,
`tests/contracts/providers/test_provider.py` and this proof changed. Delivered
boundary/contracts, application routes, core binders and generated sources were
read only. No database, live model, OS secret store, credential, network, install,
service or Git operation occurred. All test inputs and transports were synthetic.

This is an explicitly injected answer-loop capability, not an application route
or production principal/selection composition. Main retains independent review,
integration and required CI. Capability provenance, callback duration and external
resource budgets remain caller responsibilities. Synchronous callbacks are
checked around execution and cannot be interrupted while running. Metadata and
cursors alone prove no authorization or evidence correctness. No real provider
or database search proof is claimed.
