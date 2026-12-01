# Offline source capture comparison proof

OF-P07-SOURCE-CAPTURE-COMPARE-A; retained Worker B; 1 December 2026.
Disposition: synthetic implementation frozen for Main review. No captured code
was executed and no actual source tree was acquired.

## Exact owned source

Only the following four assigned sibling paths belong to this delivery:

- `infra/source/verify_bundle.py`: 7411 bytes, SHA-256
  `de750306626e4ffda64853891636213b1635115d83197e99704b6d2877146a8b`.
- `infra/source/compare_bundles.py`: 5116 bytes, SHA-256
  `62a4759548e0458005e68887a097690ab3e71279be51808c23daae654f1708aa`.
- `tests/contracts/source/test_compare_bundles.py`: 11768 bytes, SHA-256
  `b38c8d894f68a215ad17ba9272099cd22cd0fe74d5230a541e156136eed01ae9`.
- This proof; its final hash is reported separately to avoid self-reference.

The minimal shared refactor renames the old verification core to
`verify_snapshot(raw)` and returns its actual rebuilt `SourceSnapshot` only after
every existing check passes. `verify_document(raw)` calls that core and constructs
the same metadata-only receipt as before. No validation, output fields, CLI
arguments, framing, error handling or old tests were changed in the verifier.
The snapshot is never taken directly from unverified caller metadata.

## Command and framing

Normal invocation from the sibling root is:

```text
python -B -m infra.source.compare_bundles
```

Direct execution of `infra/source/compare_bundles.py` also works using the existing
code-root bootstrap convention and normal package imports. No arguments are
accepted. Supply exactly two compact UTF-8 source bundle JSON records, each
terminated by LF, then exact EOF. Left and right are positional labels, not a
claim about chronological order. No wrapper, filename, acquisition instruction or
output destination is part of the input contract.

Each raw JSON record is bounded to the existing verifier's 12 MiB maximum, plus
one framing LF. Bounded `readline` calls consume at most the limit plus one LF and
one over-limit detection byte. Compact records reject JSON whitespace outside
strings, including CRLF, leading/trailing whitespace and pretty-printed input.
Object key order is unrestricted. Escaped characters inside JSON strings are
handled as string content. Each record goes through the existing strict verifier,
which enforces closed fields, unique JSON keys, bounded depth and numbers,
canonical base64, hashes/sizes and a rebuilt canonical supplied-set snapshot.
After two records, a one-byte read must return exact EOF. An extra record,
newline, space or binary byte is refused without success output.

The existing per-bundle bounds remain: 64 files, 1 MiB per file, 8 MiB aggregate
content, 64 KiB snapshot metadata, portable paths of at most 240 characters, and
depth at most 16. Both bounded verified snapshots are held for comparison; file
contents never become comparison output. No path is opened or resolved from any
bundle field. Python's normal imports of installed/local code remain necessary.

## Comparison and meaning

Comparison requires matching snapshot schema version and matching provenance
`source_system`, `source_entity`, `source_id`, `migration_version` and
`source_schema_version`. Unknown source schema matches unknown source schema but
cannot alias a named version. Different source revisions, commits and captures
are permitted and retained as each side's metadata. This is structural agreement
with supplied provenance, not authentication of that provenance or its author.

The union of exact case-sensitive paths is sorted lexically for deterministic
output. Each row reports `both_present`, `left_only` or `right_only`; absent sides
are null. Present sides expose only digest, byte length and executable flag.
Both-present rows compare digest plus length as content identity and compare
executable flags independently. One-side-only comparison booleans are null.
Different path casing across bundles is two observations; no rename inference is
made even for identical content. Empty bundles produce an empty observation list.

Output includes the matching source/schema/mapping identity, each side's snapshot
and tree hashes/UUID, file count, revision/commit and capture metadata, counts by
presence, and at most 128 observation rows. No bodies or base64 are returned.
Scope is `observed_path_content_and_executable_agreement`, enumeration is
`supplied_sets`, and tree completeness, rename, deletion, remediation and provenance
authenticity remain explicitly `unverified`. A one-side-only path is neither a
deletion nor proof of a fixed finding. A matching path is not proof of remediation,
safe execution, current filesystem state or complete tree equality.

The complete JSON result plus LF is serialized and checked against a 128 KiB
output bound before the first write. Exit 0 follows complete write/flush; invalid
input is exit 2 with fixed `source_bundle_compare_invalid_input` plus LF. I/O
failure is exit 74 with fixed `source_bundle_compare_io_failure` plus LF when the
error sink works. An unwritable error sink also returns 74. Diagnostics interpolate
no input or exception text. Both executable output channels use the established
direct descriptor writer to avoid shutdown reflush changing exit status. Caller
sinks can still contain a partial receipt after an output failure; callers must
require exit 0 and a complete result. Caller streams are not closed.

## Actual focused synthetic window

Used the existing scheduler-runtime Python on Windows, without installation:

```text
C:/Users/Dv/Desktop/OmniForge/analysis/coordination/scheduler-runtime/venv/Scripts/python.exe -B -X faulthandler -c "import unittest; loader=unittest.TestLoader(); suite=unittest.TestSuite([loader.discover('tests/contracts/source', pattern='test_compare_bundles.py'), loader.discover('tests/contracts/source', pattern='test_verify_bundle.py')]); result=unittest.TextTestRunner(verbosity=2, failfast=True).run(suite); raise SystemExit(not result.wasSuccessful())"
```

Working directory: sibling `omniforge-rebuild`. One execution window, initial
receipt `cc3d2f`, session 75426, completion receipt `6c3395`: **exit 0, 17 tests
passed in 10.009s, no skips**. This is 8 new comparison tests plus all 9 unchanged
existing verifier regression tests. No failed execution or rerun occurred.

New tests cover full module and direct-script commands with binary supplied
content; wrong source and content tampering; both/one-side presence; content and
mode differences; deterministic metadata-only output; every matching provenance
boundary, nullable schema and permitted revision/commit/capture changes;
recomputed identity/capture/claim tamper refusal on either side; compact LF framing,
incomplete/trailing input, encoding and argument refusal; exact per-record limits;
empty sets, case-sensitive paths and 128 maximal-length observed paths; exact
output limit admission and one-byte-lower refusal without output; input I/O errors;
actual closed stdout/stderr settling at 74; and metadata receipt compatibility
after verified snapshot extraction. Valid in-process comparison blocks path
opens, network sockets and subprocess creation to guard against acquisition or
execution. Actual subprocesses run only the installed Python verifier/comparison
code on synthetic stdin, never contained file bodies.

Old verifier regression coverage remains unchanged, including populated/empty
actual commands, tamper, hashes/lengths/canonical base64, closed metadata shapes,
identity/capture/reference recomputation, fixed stream failures and both closed
output pipes. The old command still accepts its prior whole-stdin JSON contract;
only the new comparison command requires two compact LF records.

## Limits and settlement

Results are Windows evidence only; no Linux or CI result is claimed. No real
source/legacy content acquisition, contained code execution, network, DB, service,
credential operation, install, Git, hosted action or unassigned shared edit
occurred. Synthetic child processes were bounded by timeouts, closed and reaped.
The command waits for caller EOF with no wall-clock deadline. Verification proves
agreement with declared integrity metadata, not origin or independent provenance
authenticity. Main owns independent review, integration and subsequent releases.
The four assigned paths are frozen pending that review.
