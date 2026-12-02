# Prepared synthetic archive-batch resource fixture

OF-P12-SYNTHETIC-ARCHIVE-BATCH-DRY-RUN-PREP-A, 2 December 2026.
Source preparation only. PostgreSQL, publisher and reader assertions below have
not been executed. Only three inert setup tests ran. Main owns independent review,
resource allocation/identity, integration and any actual disposable runtime window.

`tests.integration.operations.legacy_case_archive_batch_fixture.exercise(resource,
fixture_id)` accepts an explicitly injected `backup_restore_fixture.Resource`
and nonzero exact UUID. There is no runtime entry point, config discovery, default
engine/root, service/WSL command, source discovery or database allocation/drop.
Running this module directly invokes inert unittest checks only.

## Resource and lifetime requirements

Main must supply a newly allocated, migrated synthetic PostgreSQL database and
new private artifact root, positively correlated with its owned CI service using
the accepted `run_backup_restore` identity route. This fixture reuses the accepted
`run_legacy_case_apply` helpers and delivered `backup_restore_fixture` qualification.
Those dependencies must be integrated unchanged alongside the batch API; no
duplicate driver, ledger or alternate endpoint selector is introduced.

Before application work the injected resource passes exact type/engine URL and
owned database-name binding; canonical root/effective-owner/private-mode/device/
inode/staging/blob qualification; a pinned checkout guard matching current database,
OID, cluster identifier, server address/port and current/session role; and migrated
schema identity. All application-table multisets must be empty, the six selected
table counts zero, and staging/blobs directories empty. This rejects reused data
rather than adopting it. Main remains responsible for independently establishing
the expected cluster/OID/session-role and owning allocation before injection.

The checkout guard is installed only on this supplied engine after binding/root
checks and removed in finally after a zero-checkout assertion, including refusal.
The fixture neither disposes the caller's engine nor removes its root/database.
On success Main must dispose it, verify no sessions, correlate identity again and
settle only its owned database/root according to the accepted controller. On
failure Main retains runtime evidence and settles through that same ownership
route. No forced session termination, production cleanup or blanket deletion is
implemented here. Statement/connect/lock bounds come from the shipped engine;
an overall runtime deadline and process settlement remain Main's responsibility.

## Prepared genuine SQL composition

Three small invented records share a per-fixture synthetic source namespace and
have different source IDs: minimal mapped fields plus an unknown flag; Unicode
and multiline mapped text plus invented findings; and nested invented run/grant
state. Their complete UTF-8 exports total less than 4096 bytes. No existing legacy
case, credential, file or dataset participates. Each projection retains unmapped
fields and unassessed state rather than claiming parity for them.

One synthetic principal/token digest is inserted. The trusted bound port calls
the shipped single-case apply operation on the exact injected engine/root and
principal, with current resource qualification before each invocation. There are
no fake product functions in the future genuine SQL path except the explicitly
scoped publication-interruption port used for the second source.

The first batch applies source 1 through the actual publisher. For source 2, the
accepted scoped pre-publisher interruption raises expected publication-unavailable
once after staging, then restores the publisher. The batch must report exactly
applied/pending/not_attempted in input order and call only sources 1 and 2.
The fixture requires pending association revision 1, one 202 marker, no final
second blob, table counts `(1,2,2,2,2,2)`, and a full exact real reader check for
the committed first archive.

Explicit replay uses the restored real publisher for all three sources and must
return applied/applied/applied with replay flags true/true/false. First and pending
case/association/artifact identities remain stable; every actual outcome retains
`complete=False`, unmapped fields and unassessed state. Three full shipped
`bind_read_range` checks verify original bytes, SHA-256 and lengths, committed
association revision 2, artifact/case identities and selected write grants.
Final selected counts must be `(1,3,3,3,3,3)` with three 201 markers.

A further full replay must preserve all item identities, expose replay flags true
for every item and leave the complete database row multiset unchanged. Changed
bytes for existing source 2 then replay source 1, must provoke the actual
single-case `conflict` code, yield applied/uncertain/not_attempted and never invoke
source 3. Duplicate-source whole-batch admission must invoke no port. A separate
KeyboardInterrupt injected before source 2 application must preserve source 1's
replay receipt and stop with applied/uncertain/not_attempted. This is a controlled
port interruption, not process-crash, power-loss or storage durability proof.

After negative/interrupt paths the committed row multiset must remain exactly
unchanged. Original seeded principal and unrelated table rows are retained;
schema_projection must match its original value (that helper excludes ACLs).
Final qualification and zero checkout are required. The only returned receipt is
fixed JSON-compatible counts/booleans and explicit interruption/cutover limits,
with no private bytes, paths, SQL diagnostics, tokens or source titles.

## Actual inert evidence and open gates

Existing pinned phase1 Python, sibling PYTHONPATH, bytecode disabled:

```text
python -B -m unittest tests.integration.operations.legacy_case_archive_batch_fixture.InertTests -v
Ran 3 tests in 0.011s
OK
```

The first and only run passed: real supplied-byte projection of the three invented
bounded shapes; wrong-resource refusal before touching a fake engine; and mocked
checkout-guard installation/qualification refusal/final zero-checkout/remove order.
After this run a source-only assertion tightened the future genuine-SQL conflict
path to require the observed single-case `conflict` code; no inert path changed,
so no unchanged test rerun was performed. No actual DB/engine/root/reader/publisher
or service execution is claimed. No integration blocker was found; Main must
include the previously accepted single-case CI helper and ownership fixture.

Only the two assigned files were created. No legacy/source acquisition, user-data
change, credentials/config access, network, installation, WSL, Git, canonical state
or shared source edit occurred. Batch atomicity, complete migration, unknown state
mapping, provenance authenticity, production migration and cutover remain
unattested. Independent source review, Main integration/CI and representative
owned-resource execution are still required.
