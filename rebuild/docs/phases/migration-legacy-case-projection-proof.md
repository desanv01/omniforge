# Supplied legacy defensive-case projection

OF-P12-LEGACY-CASE-PROJECTION-A, 1 December 2026.

`project_legacy_case` maps one supplied JSON export of the Go `DefensiveCase` DTO into an immutable, incomplete case candidate. The caller supplies the source installation identity, authoritative positive case ID and creation timestamp. The result retains the exact original bytes and their SHA-256 for a later durable archive.

## Source and destination contract

The mapping follows `db/defensive_cases.go` and `db/schema.sql` in the tracked legacy application. `defensive_cases` uses a positive BIGSERIAL key, optional finding ID, object payload and server creation timestamp. The DTO encodes its case ID as a JSON string. `GetDefensiveCase` supplies the authoritative row ID and timestamp after decoding its payload. This projection accepts that exported DTO shape. A raw stored payload with its pre-insert zero ID/time needs a separately supplied row-envelope adapter.

The candidate carries a UUID, title, objective and normalized creation time. Title maps directly and `question` maps to objective using the rebuild `CaseCreate` limits of 200 and 4000 characters. It supplies no case revision, policy profile, status or updated time. Those fields need an explicitly reviewed importer before constructing a complete rebuild `Case`.

The stable UUID uses UUIDv5 with the URL namespace and a canonical JSON tuple containing the mapping version, source installation, `defensive_cases` and positive legacy ID. A changed title or JSON formatting preserves that destination identity. Different source installations receive different identities. Source identity reuses `SourceIdentity.from_provenance` and the existing `Provenance` contract.

## Supplied-byte admission and disposition

The input accepts immutable bytes up to 256 KiB, strict UTF-8 and one JSON object. All four mapped fields are required. The case ID must be a canonical positive decimal string within signed 64-bit range and must agree with the caller's supplied ID. The source installation uses the existing bounded portable identity policy.

Creation times reuse `parse_capture`: explicit RFC3339 offset, at most six fractional digits and normalization to UTC. Both the exported and separately supplied timestamp spellings are retained, and their instants must agree. Unsupported nanosecond precision refuses without truncation. The title and research question are preserved exactly after validation.

Duplicate keys at every object depth, surrogate code points, nonfinite numbers, malformed JSON and invalid UTF-8 refuse with fixed diagnostics. The tree is bounded to depth 16, 4096 nodes, 128 fields per object, 100 characters per field name and 65,536 characters per string. JSON integers are bounded to signed 64-bit values. Payload text and raw parser errors are excluded from exception messages.

Every supplied root field outside `id`, `title`, `question` and `created_at` appears in the sorted `unmapped_fields` tuple. Its complete value remains in the exact original bytes. The result also records finding links, grants, credentials, runs and supplemental legacy state as unassessed, even when absent from the supplied object. A linked finding receives no destination link or inferred authority. The fixed disposition is `candidate_requires_archival_and_mapping`, with `complete=false`. This is projection evidence and an archive obligation. It creates no converted migration-ledger record or durable archive receipt.

## Executed focused proof

One invocation used the existing installed Python 3.11.15 environment from the sibling root, with bytecode writes disabled.

```text
python -B -m unittest discover -s tests/contracts/migration -p test_legacy_case.py -v
Ran 6 tests in 0.014s
OK
exit 0
```

The six cases exercise exact byte/hash retention and explicit unconverted fields including finding, grant, credential and run fixtures; immutable candidate disposition; stable identities across payload revisions and formatting; installation separation; noncanonical, oversized and disagreeing IDs; timestamp equivalence, disagreement and unsupported formats; nested duplicate keys, malformed encoding/JSON and numeric overflow; size, depth, node and case-text bounds. All supplied inputs are synthetic. The command exercised the normal sibling package imports and reused the existing timestamp and migration identity contracts.

Durable archival, importer authority, row-envelope acquisition, supplemental state mapping, application integration, persistence, live legacy verification and cutover remain later gates.
