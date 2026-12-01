# Legacy case projection operator dry run

OF-P12-LEGACY-CASE-DRY-RUN-A, 1 December 2026.

The standalone command reads one bounded JSON request from stdin and emits one deterministic metadata summary on stdout. It reuses the shipped legacy case projection and its source identity, timestamp, exact-byte digest and unmapped-state behavior.

```text
python -B infra/migration/legacy_case_dry_run.py
```

The command accepts no arguments. The request has exactly `schema_version`, `kind` and `cases`. Version must be integer 1 and kind must be `legacy_defensive_case_projection_dry_run`. Each case envelope has exactly `source_system`, `source_id`, `created_at` and `original_base64`. The source installation is caller-supplied and checked for format. `project_legacy_case` checks that the case ID and creation instant agree with the decoded exported DTO.

## Admission and limits

Input is at most 2 MiB of strict UTF-8 JSON, read in chunks of at most 64 KiB. A read stops after at most the input cap plus one byte. Nesting is checked before JSON parsing and capped at depth eight. Duplicate JSON keys at every level, unsupported floats/nonfinite numbers, extra envelope keys and wrong types refuse with a fixed diagnostic. The batch contains between one and 16 cases.

Original export bytes use strict canonical standard base64, with padding and pad bits checked by a round trip. Each decoded export is at most 256 KiB and total decoded original bytes are at most 1 MiB. Original DTO admission retains the shipped depth, size, string, identifier and timestamp policy. NUL in projected title or objective is rejected because Go `defenseText` and PostgreSQL text/JSON cannot represent it as accepted stored case text. NUL in summary field names also refuses. The existing projection rejects surrogate code points.

A source tuple of installation, entity and positive ID may occur only once, including repeated identical exports and conflicting revisions. Separate installations may use the same positive ID. Destination identity collisions also refuse. Valid output is sorted by source tuple, independent of batch order. The whole batch is validated and serialized before output, with a 256-KiB encoded-result cap. Any validation failure returns no partial successful summary.

## Summary and operator semantics

The result kind is `legacy_defensive_case_dry_run_summary`. Rows contain the validated source identity, deterministic candidate UUID, original SHA-256 and byte length, mapping disposition, completeness flag, unmapped root field names and unassessed state categories. The result also identifies the mapping version and dry-run disposition. It excludes original byte bodies, base64, titles, objectives, capture text and supplemental field values.

The summary explicitly records case conversion, archive, authority, relationships and state as unperformed. It is review metadata for a later importer. The caller must retain the supplied exact originals for subsequent durable archival. A dry-run result provides no archival receipt, database case, grant, relationship conversion, state conversion or cutover acceptance. The operator identity and creation time remain supplied assertions validated for internal agreement.

Exit 0 means a complete bounded summary. Exit 2 emits only `legacy_case_dry_run_invalid_input` and newline to stderr. Exit 74 represents a stream failure and emits only `legacy_case_dry_run_io_failure` and newline when stderr remains available. Errors omit raw arguments, parser diagnostics, paths and source contents. Executable stdout/stderr use direct descriptor writes, so a failed pipe leaves no buffered result to reflush during interpreter shutdown. An already unavailable stderr is settled with exit 74. A pipe failure after an OS write may expose a partial transport result; only complete valid JSON accompanied by exit 0 is a successful summary.

## Executed synthetic proof

One focused suite ran in the existing Python 3.11.15 environment from the sibling root, with bytecode writes disabled.

```text
python -B -m unittest discover -s tests/contracts/migration -p test_legacy_case_dry_run.py -v
Ran 8 tests in 3.207s
OK
exit 0
```

The suite executes the actual command for successful summary, malformed input and an output pipe whose only reader closes before input. It verifies exact result/diagnostic exits, original digest and length, explicit unmapped fields and omission of synthetic private text/base64. In-process command tests cover deterministic batch order, exact/conflicting duplicate source IDs, installation separation, closed request shapes, timestamp/ID disagreement, base64 canonicality, NUL storage refusal, JSON duplicate/encoding/depth errors, batch/per-export/aggregate/read bounds, fixed argument errors and read failures. A valid near-aggregate-limit batch and an over-limit batch exercise the decoded-byte budget. The normal summary remains within the declared output cap.

All data is supplied synthetic content. The command resolves its own code location for imports and opens no operator-supplied path. Durable archive writes, storage integration, authoritative source acquisition and migration execution remain separate work.
