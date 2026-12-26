# Group 6 source inventory

These engineering tools accept **isolated synthetic inputs only**. They never select an installation,
open a PostgreSQL connection, initialize a store, enroll credentials or authorize publication.
Run from a full pinned source checkout under `rebuild`. The earlier Go declarations and Alembic
migration scripts must be present. Declaration pins use UTF-8 with normalized newlines.

## Compare each store

1. Use an independent clean synthetic reference created from the selected edition's pinned code.
   Match the history startup path. A historical reader can omit `llm_records` and `llm_usage`.
   Each is reported separately. Never initialize a missing object on an observed source.
2. The controller owns writer settlement, the capture identity, trusted search path,
   matching engine settings and transaction lifetimes. On each already-open psycopg connection
   start a repeatable-read or serializable **read-only** transaction using default tuple rows.
   Call `infra.migration.source6_schema.postgres_snapshot(connection, store="history")`
   or use `store="core"`. The history schema has no migration table. The selected release and
   code pin identify it. Core requires exactly one Alembic revision.
3. Call `assert_declarations(reference)` to check pinned tables, fields and types.
   Call `compare_schema(reference, observed)` and require `matches` to be true. This second check
   compares column positions, nullability, defaults, generated and identity attributes,
   constraints including keys and foreign keys, sequences and ownership, views, triggers,
   routine definitions and indexes. A possible rename remains an unresolved removal and addition.
   The reference is trusted controller input. A self-comparison provides no independent proof.
   Keep raw snapshots private since definitions can contain sensitive text. Only the aggregate
   differences report is suitable for further redaction.
4. For traffic use `sqlite_snapshot(connection)` on a settled, isolated SQLite copy in an
   explicit query-only transaction. Select a reference with matching FTS support.
   Optional virtual and shadow tables are bound by their exact schema SQL. Never activate a
   virtual table on an unknown store. Run `source6_files.traffic_inventory(connection, reference,
   declared)` on the same transaction to check inline lengths, spilled bodies, both bucket layouts,
   orphaned references and truncated previews. No traffic content is returned.

## Field and file accounting

`source6_schema.field_register(store, migration=None)` returns every table and field keyed to
`POLICIES`. Each entry specifies disposition, reason and verification method. Pass the exact
revision for core. History has 62 ordinary tables and two conditional tables, totaling 698
fields. At 0019 core has 54 tables including the revision table. Traffic has 20 ordinary
fields plus optional full-text content. Derived index storage is disposable.
The register concerns source fields. A converted policy requires successful row validation.
An unsupported policy blocks transfer of populated fields until separate safe preservation
or a reviewed conversion exists. No archive is claimed. Count `reentry` separately from
ordinary exclusions without reading reference values. No permission, queue, integration,
session or secret is restored.

`source6_files.file_inventory(root, declared)` accepts a stopped trusted synthetic directory
and a complete private mapping from relative POSIX names to kind, bytes and sha256.
See `KINDS` for supported categories. Restricted config references require null bytes and
digest and are counted without opening contents. All other inputs must already be approved as
nonsecret synthetic files. Unknown names, links, reparse points, hardlinks, SQLite WAL, shared
memory or rollback journals stop the scan. Retry only with a separately settled copy.
Equal content retains separate manifest entries. This tool assumes an exclusively held tree,
without concurrent directory replacement.

`seal_inventory` binds the expected store set, common source and freeze IDs, zero pending writes,
observed snapshots and checked file inventory to a deterministic digest. The controller supplies
the stopped-state attestations and independently verifies row inventories and ordered links.
A seal alone proves neither writer settlement nor conversion.

## Synthetic case adapter

`source6.case_item(row, scope="North", ordinal=1)` accepts id, finding_id, payload as captured
UTF-8 text or bytes from `payload::text`, and created_at as an aware datetime or RFC3339 text.
The database row owns identity and time. The embedded Go values remain zero because serialization
precedes INSERT. Preserve the exact captured JSONB rendering. PostgreSQL has already discarded
the original wire whitespace and input timezone, so only the captured offset can be asserted.
The immutable case is revision 1. Resolve any finding reference in the candidate's scoped
registry. Never infer a grant or a policy from the case state.

`synthetic_case_row(1)` demonstrates the only approved nested profile, with optional synthetic
finding context and no event, file or provider content. Unknown fields, different nested
content, ambiguous JSON, contradictory identity or time, and values over 256 KiB stop projection.
Text screening is defense in depth. It cannot prove arbitrary free text is nonsecret.
The adapter is unsuitable for personal inputs. Portable Go exports use their own reader.

Run `python -B -m unittest discover -s tests/contracts/migration -p "test_source6*.py" -v`.
The unit tests use generated metadata and an in-memory SQLite database. PostgreSQL observations
are separate integration evidence.
