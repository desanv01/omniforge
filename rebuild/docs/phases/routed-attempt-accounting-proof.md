# Routed attempt accounting composition

Status: source and scripted/persistence evidence; application mounting remains
pending. Only the three new assigned files changed. Gateway, answer, journal,
schemas, dependencies and prior receipts remain untouched.

The app-owned Snapshot binds run UUID, configuration revision, validated global
Budget and an explicit profile/revision manifest. Record identity is the tuple
(run UUID, configuration revision, round, original gateway ordinal). Non-dispatched
blocked records retain their ordinal so gaps cannot disappear; only dispatched
records contribute calls and spending. Incoming GatewayResult aggregates are
deliberately ignored: usage is derived once from original Attempt rows, never
added to gateway totals or answer wrapper reservations. Supplied metadata is
trusted internal product input, not current execution authority or a signature.

Reconcile accepts cumulative prefixes for the current round, with sequential
round/ordinal checks and bounded record/call inventory. Identical replay is a
no-op. Only the last pending row can finalize at the same identity; profile,
role, dispatch and reservations must remain unchanged and charges cannot shrink.
Final row mutation, shrinking prefix, duplicate/gapped ordinal, skipped round,
foreign run/configuration revision or unlisted profile revision refuses. A pending
row must remain last and prevents another round. No provider dispatch/retry is
implemented here. Wall time is supplied explicitly by the trusted operation
owner; restored snapshots do not reset or prove an elapsed-time clock.

Record validation requires charged=max(reserved, reported-known), known/unknown
token semantics, closed role/error/status, calls matching dispatch and no tool
bytes or known cost. Aggregate Usage preserves independent unknown directions,
known subtotals and conservative reservations. Unknown attempts cannot become
free calls on restart. Admission subtracts canonical charges/calls from the
original global Budget; overrun, pending, cancellation or elapsed deadline yields
no remaining Budget. This component never clamps away observed overrun. Evidence
tool-byte accounting remains with existing tools and must be composed separately;
the gateway records zero tool bytes. Cost remains unknown without pricing proof.

Bounded JSON restore revalidates the snapshot and expected run/revision; it is
not a file reader, transactional persistence adapter or tamper-authentication
mechanism. Persistence ownership/atomic checkpointing belongs to the application.
No prompt, response, credential, endpoint or raw provider exception is stored.

Actual verification on existing Python: the five-method focused AccountingTests
selection ran in0.038 seconds. Four methods passed; the owned SQLite test's
assertions passed but temporary-file cleanup failed on Windows because a sqlite
transaction context does not close its connection. Connections were corrected
to explicit contextlib.closing ownership; only that affected persistence method
was rerun and passed in0.023 seconds, exit0. No combined final five-method pass
is claimed. The earlier Python shell invocation reported exit0 despite unittest
failure; actual unittest FAILED output is retained as the evidence above.

Cases cover pending-to-final same row, identical replay, canonical budget across
two rounds, unknown subtotal/overrun, canceled/deadline/pending admission denial,
gaps/duplicates/foreign run/revision/profile/final mutation, and the actual
RoutingGateway with scripted induced unavailability/fallback from the existing
gateway fixture. Its two original dispatched attempts reconcile once and replay
without incrementing totals. The SQLite test created a fresh synthetic database
in an owned temporary directory, committed a pending JSON blob, closed/reopened
connections, restored matching run/revision and verified pending charged state
still denies admission. It used stdlib SQLite only, no app database or production
data. Final corrected test closes both connections and its temporary directory.
No external provider, credential, local/remote model runtime, network, Git or
migration action occurred.

Exact mounting gap: gateway publishes in-memory last_result before dispatch but
has no durable checkpoint callback. The answer round independently counts a
single transport call/reservation and cannot currently intake routed original
attempts or replace its wrapper charge. Thus wrapping gateway in Transport.complete
alone is unsafe: it can hide fallback spending or double count it. A reviewed
operation-owned transaction/checkpoint hook must persist the pending Snapshot
before each original dispatch, reconcile final rows at the same key, and mount
this canonical Usage into the answer/journal instead of adding wrapper usage.
The current adapter cannot guarantee survival of an uncheckpointed process crash;
its restart guarantee applies to the persisted snapshots proven above. Persisted
pending records block redispatch until an authoritative settlement/reconciliation
policy exists. No migration or second ledger was introduced into product storage.

Source SHA256:
`999c373db14a90271002cd223dc06c8191a8e82dc7aa6ad9c050d0e1b57222b2`.
Test SHA256:
`9bb9da6e9c56a13056c8901a7af297a81a08484f7c23da5e42fd195cc8c8a7f4`.
Freeze for independent review; Main owns integration and any further release.

## Restore-validation delta

Independent review found restored measurements could carry arbitrary provenance,
and a dispatched final-unknown row could retain zero reservations/charges.
Record validation now requires the exact actual-gateway token measurement
provenance: provider reported; not independently metered for dispatched rows,
and not dispatched for non-dispatched rows. This applies to both token directions
and every status/state, including final unknown and pending. Token values are
bounded to the gateway's signed63-bit report range. Snapshot contains only these
two Measurement columns; gateway cost remains required unknown at ingestion.

Dispatched reservations must satisfy input1025..66560 (strictly above the1024
wire overhead, at most65536 wire bytes plus1024) and output1..512. Existing
charged=max(reserved, reported-known) still applies. Non-dispatched records keep
known0/zero reservations and charges. This closes zero-charge final unknown
restore without rejecting valid reported overruns: report counts above the
reservation/global budget stay recorded and admission remains budget-denied.
No reservation check is substituted for current provider authority.

The prior synthetic input reservation1000 was below the actual gateway minimum;
fixtures now use1200 and their expected cumulative charges reflect that change.
One focused complete accounting module run:6 tests passed in0.031 seconds,
actual process exit0 propagated explicitly through the shell. The added restore
matrix forges both token provenance fields in dispatched/non-dispatched rows,
and input0/1/1024/66561 and output0/513 for pending and final-unknown rows with
matching forged charges; every case refuses. Legitimate pending/final unknown
roundtrips and20000-token overrun survive. Existing replay, foreign identity,
scripted fallback and explicitly closed owned SQLite restart tests passed in the
same run. No actual provider/network/Git action or product edit beyond these
three accounting files occurred. Earlier failed cleanup evidence remains above.

Corrected source SHA256:
`041915a7d8fd5df18a16121b0c979cc38cbb214d13b99b64931e52bed7341e30`.
Corrected test SHA256:
`78cb581040118fb4f51cabcf4777cab0c5156377eadc667778a0af5f2cb99610`.
Mounting/checkpoint limitations remain unchanged; freeze for delta review.
