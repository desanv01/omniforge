# Detached application-owned routed operation composition

Default off, new module/test/proof only. No existing gateway/accounting/SQLite,
answer/app/journal/store, migration or workflow changed. The composition uses
server admission/current-binding and owned-connection factory ports; it is not
an HTTP binding or default application mount.

AdmittedRouteOperation carries server operation Snapshot, existing ReadOnlyContext,
round, role and owned root. Snapshot retains original global Budget, run/config
revision and allowed profile revisions. The server admit port produces it;
serialized request fields cannot manufacture a bound callable authority/context.
The current port must reread actual server run ownership and return an equal
binding at SQLite freshness boundaries; existing context.authorize_profile still
performs current case/profile authority. The ports in these tests are detached
inert server stand-ins, not an actual persisted grant proof.

Enabled composition revalidates snapshot, pending/global admission and role/
profile catalog membership before connecting. The factory must return a new
exclusively owned exact SQLite connection for an explicitly provisioned round.
Connection is retained before adapter inspection and closed exactly once on all
return/control paths. The adapter must read precisely the admitted baseline;
there is no automatic create, reset or reuse of existing round data. Setup time
is measured monotonically and conservatively rounded up/subtracted with supplied
prior elapsed time before handing the remaining budget to gateway. Server scope
and persistence callbacks must themselves be bounded by the operation owner;
the synchronous composition cannot preempt them.

The reviewed RoutingCheckpoint and SQLite adapter enforce original pending
exclusive claims and same-row finalization. A raw request uses only server-owned
context objective as a user message; this is a narrow chat/routing composition,
not an answer/evidence/tool loop. Completed disposition requires gateway success
and exact canonical durable readback. Receipt exposes canonical Usage derived
once from original Snapshot rows, including earlier rounds, without adding
gateway aggregate or answer wrapper totals. The future answer owner must REPLACE
its duplicate wrapper accounting with this canonical usage, not sum both.
Receipt's gateway_result/raw data are excluded from repr but remain explicit
private caller data; they are not validated evidence-linked Answer objects.

Commit ambiguity yields unknown, no successful disposition and no durable-readback
claim. Where possible an in-memory conservative snapshot reconciles gateway
original attempts, retaining pending reservations instead of presenting zero
spend; this is not proof those bytes committed. The last acknowledged snapshot
remains the fallback accounting evidence if reconciliation fails. Restored pending
still cannot be redispatched. Ordinary failures become fixed refused/unknown
dispositions, with no raw exception/credential output. Control interruptions close
the exact connection then rethrow; gateway last_result and already committed
storage remain owned evidence, not a successful receipt. Close failure marks
settlement false/unknown and is not retried.

Observed initial focused module:3 tests passed in0.130 seconds, explicit process
exit0. Cases exercise actual fake-routed unavailability/fallback with two calls,
known subtotal25/aggregate unknown plus exact canonical charges, durable snapshot
reopen, and closed owned connections; default off without admission/connection;
revoked admission before connect; and a persistence conflict. The conflict fixture
was then made deterministic: during inert credential retrieval, a second owned
connection commits a VALID non-dispatched settled metadata row from the original
baseline. The original pending exclusive CAS refuses before provider control.
Only that changed test reran and passed in0.052 seconds, exit0. No second final
combined three-test result is claimed. No failures occurred. Connections are
explicitly closed before owned TemporaryDirectory removal and tests verify
closed handles reject SQL. No paid/live provider, real credential, app/production
DB, local/remote inference, network, Git or workflow activity occurred.

Exact remaining application provenance/mount gap: existing ReadOnlyContext has
case identity and profile-grant closure but no persisted run-owner/run-to-case
link, route-policy revision authority or server round claim. Snapshot identities
are metadata, not grants. The application must implement authenticated server
admit/current ports joining principal/current run ownership, case, immutable
budget/profile revisions, selected role policy and round, plus a separately
provisioned private SQLite factory/root lifecycle. This module intentionally
accepts those detached trusted ports; it does not weaken or invent those missing
fields. No client bool/profile label or matching UUID grants execution. Default
mount remains disabled until that ownership implementation and independent
integration proof exist. Answer/journal owner must separately integrate usage
replacement and evidence/schema/tool authority; this composition alone supplies
neither app acceptance nor live-provider execution authorization.

Source SHA256:
`02a66a66c6ca26fd9b7e9cd4e5e3a3b6d3af76dd819e7c506b9b419ec88d992a`.
Test SHA256:
`297ff8ed9613d4502e5c7956f1999f067d632b71435bab2b6a37a0bee8b5bf7f`.
Freeze for independent review; Main owns delivery and actual mounting.

## Result release and invocation provenance correction

Review held the initial composition because its receipt could retain a raw
gateway response after durable-readback or connection-close refusal, and its
exception path could adopt shared gateway.last_result from an earlier call.
The previous scripted evidence remains above; it did not cover these windows.

The composition now captures only this invocation's checkpoint callback result
for exception-path accounting. It never reads shared gateway.last_result.
Without a local callback or direct return there is no gateway result to adopt,
even if another call left a successful shared result. The last acknowledged
canonical snapshot remains usable spend evidence. Unknown commit may reconcile
this invocation's conservative callback rows without claiming durable bytes.

Provider response release now requires completed disposition, exact durable
readback, current binding/cancellation checks and successful owned SQLite close.
An additional current-binding/cancellation check follows close before release.
Any refusal/unknown receipt strips response and selected_profile from its gateway
metadata while retaining attempts and canonical spend. No failed-close retry is
introduced. The small internal close helper performs only the original exact
connection.close; it exists to exercise ambiguous-close behavior with inert tests.
It is not a caller-provided replacement or a second resource custodian.

One focused changed module run:6 tests passed in0.400 seconds, explicit process
exit0. Three added methods cover scope revocation at the second adapter read
(post-provider final readback), preserving known31 input tokens/one call while
returning no response; synthetic close ambiguity after physically closing the
owned connection, exactly one close attempt, preserving known32 tokens/one call
with settlement=false and no response; and stale successful shared last_result
followed by same-gateway reentry refusal or initial elapsed-budget refusal,
neither adopting earlier response/spend. Existing actual scripted fallback,
competing valid metadata CAS refusal and disabled/revoked admission tests passed
in the same run. The close test injects ambiguity after real close so test handles
and temporary directory settle; it does not claim physical closure on arbitrary
native failure. No actual provider, production data, app mount or Git occurred.

Corrected source SHA256:
`e73169eee9203168a8f9a0bd3b4d5358acc091f1ae65a9cb8f0302e9ceb354d2`.
Corrected test SHA256:
`a31167884349af21a846bf63a819b414977b0f075a58f3b1a010124abe5d58d5`.
Same three owned paths only; freeze for independent delta review.
