# Selected restore preservation

`infra.backup.restore_preservation` links the shipped backup integrity bundle
to a before-and-after observation for an isolated P11/P12 recovery fixture.
Version 1 covers principals, cases, case grants, artifacts, and artifact
associations. The proof includes the selected nonsecret row metadata, object
relationships, and bytes independently read through each observed association.

## Fixture controller contract

1. Independently pin both resources as `ResourceIdentity` values using the
   observed PostgreSQL cluster system ID, database OID and name, and the
   artifact root device and inode. The two databases and their roots must
   be distinct. Keep the resource isolation, read-only observation, and
   settlement checks from `backup_restore_fixture`.
2. While the source is quiescent, gather an `Observation` with the actual
   source identity, the backup snapshot ID, complete counts for all five
   tables in scope, the selected row and association metadata digests, and
   one full artifact read result per association. Keep the same projection
   for the restored observation. Use the actual table counts for the isolated
   fixture, string IDs, and `(principal_id, case_id)` as the case-grant key.
   Canonicalize the explicitly selected metadata before hashing and omit
   credentials, including principal token hashes. The synthetic test projects
   the principal label, case fields, grant fields, and association metadata
   such as revision and capture provenance from the existing fixture.
3. Call `observation_sha256(before)` to validate and freeze the source
   observation before restore. Independently retain version-1
   `AuthorizedBackup` with both resource identities, the backup and snapshot
   IDs, the canonical manifest SHA-256, the SHA-256 of the exact bundle wire,
   and the source observation SHA-256. Retain these pins under controller
   custody outside the restore target. Each artifact manifest member uses
   the association's declared source ID, SHA-256, and size.
4. Verify the received bundle before restoring and feed those same verified
   bytes to the isolated restore. After restore, independently gather the
   destination observation and record zero checked-out connections. Open the
   retained bundle at its beginning and call
   `validate_restore(authorization, declaration, stream, before, after)`.
   The validator leaves the caller's stream open and consumes it through
   EOF on success. The controller owns resource access and settlement.

The canonical observation hash binds the schema version, physical resource
identity, snapshot ID, counts, row keys and metadata digests, object and
association records, read digests and sizes, and checked-out connection count.
Input ordering does not affect the hash. Duplicate keys are refused. The
baseline must have at least one case, complete table totals, resolvable grant
and association endpoints, and exactly one matching read per association.
The validator checks the destination against that frozen baseline after
independently checking the destination identity. It rebuilds the supplied
declaration with the shipped manifest contract and streams the original wire
through the shipped bundle verifier. Each scoped row or association collection
is bounded to 256 entries and the artifact member limit comes from the shipped
manifest contract.

A successful receipt contains only hashes, sorted table counts, and the
verified association count. A failure raises `PreservationError` with fixed
`(category, scope)` findings. Missing items, count changes, conflicting
values, and unknown items or schema versions have distinct categories. Graph
comparisons can report multiple findings for one mismatch. Absent or
unverifiable custody precludes a receipt.

## Focused verification

```text
python -B -m unittest discover -s tests/contracts/backup -p test_restore_preservation.py -v
Ran 7 tests in 0.026s
OK
```

The synthetic fixture reuses the shipped quiescent fixture's derived IDs,
selected row values and two distinct binary artifacts in in-memory
observations. Checks cover source and destination identity, canonical
ordering, missing or changed evidence, same-count association swaps, and
exact bundle and manifest custody. The database dump member is an inert
placeholder. An isolated PostgreSQL restore and independent controller
collection of actual evidence remain pending. The receipt is scoped to
caller-supplied observations and the retained authorization.
