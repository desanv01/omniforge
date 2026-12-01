# Quiescent synthetic backup/restore fixture preparation

Assignment: OF-P11-QUIESCENT-BACKUP-RESTORE-FIXTURE-A. Status: source prepared;
actual PostgreSQL dump/restore drill **unexecuted by this owner**.

Only `tests/integration/operations/backup_restore_fixture.py` and this proof are
owned by this assignment. Main owns provisioning, migrations, controller,
quiescence, dump/restore, supplied bundle creation and separation, resource
settlement and independent acceptance. No database, real config/data/credential,
service, network, installation, Git or hosted operation occurred here.

## Explicit callable contract

The module has no default resource discovery or executable drill. Its direct
execution refuses runtime. Import has no engine creation, root access or seeding.

```python
DatabaseIdentity(database_name, role, database_oid, system_identifier,
                 server_address, server_port)
OwnedRoot(path, device, inode)  # pathlib.Path; actual pinned POSIX stat values
Resource(engine, identity, client_port, root)
make_plan(fixture_id) -> Plan
seed_source(source, target, plan) -> Observation
observe(resource, plan) -> Observation
compare_observations(plan, source_observation, restored_observation) -> dict
negative_reader_checks(resource, plan) -> dict
verify_supplied_bundle(binary_stream, expected_manifest_sha256) -> dict
```

Plan is immutable: `fixture_id`, `principal_id`, `case_id`, `token_hash`,
`artifacts`, `missing_association`. Each artifact is the tuple `(artifact UUID,
association UUID, source UUID, exact bytes)`. Every ID is deterministic UUIDv5
under the supplied nonzero fixture UUID. The token hash is synthetic; it is not
an enrollment or a real credential. A forged/noncanonical Plan is refused.

Observation is immutable: `fixture_id: UUID`, `rows_sha256: str`,
`counts: tuple[(table_name, int)]`,
`verified_members: tuple[(association_UUID_string, sha256, byte_count)]`,
`checked_out: int`. Member order is ascending association UUID. The comparison
admits only the exact expected observation on both sides, including zero
checkouts. It emits bounded identity/digest/count metadata, never artifact bytes.

The caller must supply independent engines and independently identified fresh
databases. Two distinct databases in the same positively correlated synthetic
cluster are admitted: names and `(system_identifier, database_oid)` must differ,
engines must be distinct objects, and private roots must have distinct pinned
device/inode identities and no path containment. A separate port/cluster is not
required. Database names must match
`omniforge_rebuild_backup_[a-z0-9_]{1,35}`. Engines use `postgresql+psycopg`,
literal `127.0.0.1`, explicit client port/database/user, no URL query, and a pool
exposing `checkedout()`. Main must set finite connection, statement and lock
timeouts on its engines; the fixture does not manufacture or dispose engines.

Before seeding, read-only transactions compare current database/user, database
OID, `pg_control_system().system_identifier`, server address and server port
against supplied expected values. Main must independently establish those pins
and provide the synthetic role read access to `pg_control_system`; the fixture
does not grant permissions. Forwarded client and actual server ports are separate
fields. Both source and target are positively checked, even when target has no
schema yet. An admission failure must stop the controller; never substitute
observed values silently to make the same failing attempt pass.

Roots must already exist on POSIX, be canonical absolute paths outside this code
tree, and contain owned private `staging` and `blobs` directories. The three
directories must be nonsymlinks, owned by current effective UID, with no group or
other permission bits. Main pins each root's device/inode. No supplied arbitrary
artifact paths are accepted. No discovery or broad recursive inventory occurs.

## Exact synthetic state

Source migration must equal shipped `services.api.db.MIGRATION`
(`0009_provider_diagnostics` at preparation). The five selected tables must be
empty before seeding. All selected table totals after seeding/restore must be:

| Table | Exact total |
| --- | ---: |
| principals | 1 |
| cases | 1 |
| case_grants | 1 |
| artifacts | 2 |
| artifact_associations | 2 |

This deliberately requires dedicated fixture databases. It does not accept a
mixed application database by filtering unrelated rows away. Rows include one
current read grant with `can_write=False`, a revision-1 case, two revision-1
committed associations, and original supplied capture-time provenance. The fixed
capture/import/case timestamps are `2026-12-01T00:00:00+00:00`. Selected principal,
case, grant and joined association/artifact fields are compared exactly and
digested as canonical JSON with UUID strings and normalized UTC timestamps.

Exact content A is `b'OmniForge synthetic dump drill artifact A\x00\xff\r\n'`:
45 bytes, SHA-256
`38f4a585ad614fc6b2f6860f510919d785862a5212d264cdcb53526407a19cba`.
Exact content B is `bytes(range(256)) + b'\x00synthetic artifact B\xfe'`:
278 bytes, SHA-256
`961f06322a57ec3b3b62de83e05d4b4b31d97f39989ad3cc8eb28ac70151164e`.
Together they are 323 exact binary bytes, including NUL, non-UTF-8 and CR/LF.

For inert reference fixture UUID `00000000-0000-0000-0000-00000000007b`:

| Identity | UUID |
| --- | --- |
| Principal | efdf933a-6bff-564a-97d2-0de1f986d51d |
| Case | 63c1ae45-370f-53b4-8d74-0c497bc62153 |
| Artifact A | 3a5c5e76-0a1e-5150-910c-7f73185b8fc5 |
| Association A | d8c49a9e-c014-5b94-8a31-37177de51ba9 |
| Source A | 846f5bc1-e112-526d-911c-300e3e072939 |
| Artifact B | 2b82c3f3-60c6-5a27-a90e-3582f9893d9b |
| Association B | 7a3db214-c121-5881-9984-af06f0f950c0 |
| Source B | d90d8d22-d72d-5ad1-aac4-f595cb0d3e32 |
| Absent association | 878687f1-6376-5d9f-8888-bf2f769e10cf |

Reference selected-row digest:
`ddc46583b3683b06e650b8cccecaffd3a846e2a8db503dcf5ef688bbd0c0648a`.
Main may use a fresh fixture UUID and record all derived IDs from its Plan.

## Expected Main-owned drill sequence

1. Independently provision and pin fresh isolated source/blank target databases,
   engines and private roots. Apply shipped migrations to source only. Freeze
   controller/tool identities, enforce finite runtime bounds and keep other
   writers absent. Construct explicit Resource objects and one Plan.
2. Call `seed_source(source, target, plan)`. It positively checks both resources,
   requires empty source tables/staging/blobs, writes exactly two exclusive
   `blobs/<sha256>` files with nofollow/mode 0600 and file/directory fsync, inserts
   exact synthetic rows in one transaction, checks counts, and returns the source
   observation. Target is never written by this module.
3. Observe source and call `negative_reader_checks(source, plan)` while quiescent.
   Main takes the actual PG dump and the two exact artifact members and builds
   its shipped integrity bundle, with independently retained manifest identity.
   Dump/snapshot consistency is a Main-owned boundary outside this fixture.
4. Pass the exact received bundle stream and retained digest to
   `verify_supplied_bundle`. It delegates to shipped `verify_bundle`, including
   canonical manifest/ordering, member lengths/hashes, and exact EOF. Main must
   safely separate the same verified bytes, restore the actual dump into blank
   target and exclusively populate target content-addressed files. No extraction,
   archive creation, dump command or target write is provided by this module.
5. Call `observe(target, plan)`, then
   `compare_observations(plan, source_observation, target_observation)` and
   `negative_reader_checks(target, plan)`. Observation uses read-only SQL for
   exact selected row/relationship checks, closes that connection, and invokes
   actual shipped `bind_read_range` with the current principal/case grant for each
   entire small artifact. It requires exact returned bytes, not just metadata.
   A wrong expected digest must yield `evidence_hash_conflict`; the fixed absent
   association must yield `evidence_not_found`. Changed blob bytes are rejected by
   the reader or by the fixture's exact content equality.
6. Main closes/disposes its own engines, settles dump/restore children and
   external resources, and records actual proof separately. Every fixture-owned
   SQL context closes, explicit observation transactions roll back, and each
   operational call requires zero checked-out connections after its work. This
   does not claim external engine disposal or whole-runtime settlement.

Pure comparison also rejects changed row digest, altered artifact digest/size
and missing member observations. Do not mutate a real target merely to run a
negative. The supplied in-memory checks exercise those failures without writes.
On seed failure, SQL context rollback is attempted normally; partial exclusive
artifact files remain preserved. No fixture cleanup, deletion or automatic retry
occurs. Main must retain evidence and decide disposition. Exceptions should be
recorded by fixed stage/code only, without raw database exception or engine URL.

## Executed preparation evidence

Existing installed Python 3.11.15; bytecode disabled; sibling on PYTHONPATH.
Final changed focused invocation from the sibling root:

```text
python -B -m unittest discover -s tests/integration/operations -p backup_restore_fixture.py -v
Ran 4 tests in 0.009s
OK
```

The four tests cover deterministic plan and pure positive/negative comparison;
same-cluster distinct database/root separation and unsettled pool refusal;
actual shipped case reader with inert DBAPI-result/path ports and in-memory exact
bytes plus same-size corruption/wrong digest/missing association; actual shipped
bundle verifier with in-memory binary payload and corruption. No engine, DBAPI
connection, physical root or file was constructed by these tests. The bundle
payload is explicitly an inert placeholder, **not a PostgreSQL dump**.

An earlier preparation invocation's output was unavailable at the context
boundary; it is not counted as accepted evidence. The reported four-test result
is the observed focused run after the same-cluster correction. A subsequent
inert metadata import printed the reference IDs/digests above successfully.
The final source-only docstring clarification does not alter behavior.

These checks establish prepared behavior only. Actual source seed, quiescent
dump, received bundle separation, target restore, real reader verification and
external resource settlement remain unexecuted here. They do not establish
production snapshot consistency, production restore/recovery coverage, credential
recovery, encryption, concurrent writer safety, or legacy cutover readiness.
Shipped bundle receipts retain their explicit snapshot/credentials/restore
`unverified` fields even if Main later establishes selected synthetic restoration.
