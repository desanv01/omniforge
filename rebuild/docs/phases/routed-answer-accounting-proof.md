# Routed answer usage replacement

Implemented isolated adapter with supplied original-attempt fixtures; default
application mounting remains unchanged. New source/test/this proof only. No
gateway, routed operation, shared answer, app or journal edits.

replace_routed_answer_usage consumes existing ProviderResult, RoutedOperationReceipt
and server-owned AdmittedRouteOperation. It revalidates canonical/base Snapshot
metadata and binds exact run/configuration revision, global Budget, profile
manifest, current round and role, retaining the identical prior-round prefix.
The receipt's supplied Usage must exactly equal recomputed canonical row Usage;
an aggregate/wrapper value cannot substitute for the original dispatch records.
Missing canonical rows or foreign/malformed scope refuse rather than invent0.

Result is the existing ProviderResult DTO shape. Calls, reserved/charged tokens,
known/unknown measurements, known subtotals and unknown cost replace the wrapper
fields completely. Nothing is added to the old wrapper aggregate. Reapplying the
same receipt is idempotent. A later round replaces with the entire cumulative
canonical snapshot once; it does not add prior rounds again. The existing answer
owner's cumulative tool_bytes are preserved once, bounded and checked against
the same global Budget. This is a separate evidence-tool counter; no gateway tool
execution or new monetary-price assumption is introduced.

An already validated same-operation Answer may survive only completed receipt,
exact durable-readback and connection-settled flags, all-final rows, no wrapper
error and no canonical call/token/tool overrun. Pending/blocked/unknown/refused
release strips the Answer while retaining original conservative charges and
unknown usage. Existing canceled/error outcomes remain; budget overrun returns
budget with observed spending retained, not clamped. No raw gateway response is
parsed or transformed into an evidence-backed answer here.

Provenance is the trusted app owner's existing receipt/binding/context, not
cryptographic attestation or independently refreshed grants. This function does
not authorize a request or connect an arbitrary Answer to provider bytes. The
answer owner must supply an already evidence/schema/authority-validated result
for THIS operation; combining an unrelated Answer and receipt is outside that
internal ownership contract. Current scope, physical operation settlement and
response release remain with the accepted routed operation. Snapshot metadata
and matching UUIDs alone grant no provider execution or answer release authority.

Observed verification on existing Python, one focused module selection:

    python -B -m unittest tests.contracts.providers.test_routed_answer_accounting

4 tests passed in0.015 seconds, explicit propagated process exit0. Synthetic
original rows represent one unknown timed-out attempt plus one known completed
fallback. Replacement yields calls2/charged input2500 rather than wrapper9000
plus gateway charges, known input subtotal25 and unknown full input total,
reserved output200, unchanged cumulative tool bytes7 and unknown price. Same
receipt replay is identical. A later round yields cumulative calls3/input3900,
known subtotal55 without readding previous totals. Additional cases cover
pending/blocked/readback/close refusal preserving spend and suppressing answers,
cancellation, actual reported token overrun, foreign run/revision/round and forged
aggregate refusal. Role binding was then tightened; only that affected foreign-
scope test reran and passed in0.002 seconds, exit0, including wrong role. No
combined final four-test run is claimed, and no failures occurred.

These tests use supplied metadata and validated synthetic Answer objects, not a
model/provider or persistence runtime. No live provider, real credentials, app
mount, production DB, shared state, Git or workflow mutation occurred.

Remaining integration: the existing answer round still owns its original counter
updates. Its owner must explicitly invoke this replacement at the settled routed
operation boundary and persist the resulting canonical Usage instead of adding
the old wrapper counters. Durable journal transaction/recovery and current run/
case/policy grant admission remain existing separate ownership gates. No default
route or app endpoint is enabled by this adapter.

Source SHA256:
`78a1c9d9587f46e20c486a08319d25cae594b9623171ff8a95d307852cd3874d`.
Test SHA256:
`387f0d15ad161c3f132b6d0e044f966540a71f6da37e797e68c3cc8e6315f8e7`.
Freeze for independent review; Main owns delivery and actual mounting.
