# Python structure coverage composition

This pure composition registers exact passive Python declaration spans in a
supplied-source coverage ledger for one explicitly selected member. It performs
no supplied-code execution, scanning or acquisition and makes no finding or
parser/analyzer completeness claim.

## Exact files

- `packages/contracts/source/python_structure_coverage.py`: 4639 bytes; SHA-256
  `85be974522c4f859e415d4e05cde453de7bc26d6280dee5663af9f1e24b499df`.
- `tests/contracts/source/test_python_structure_coverage.py`: 10212 bytes; SHA-256
  `bca6b1d35b70cec5e9f955de3193cdef5c77ed264d1f9eb9610ad0fb6a4f7ba3`.
- `docs/phases/python-structure-coverage-proof.md`: this proof; final hash is
  reported separately to avoid self-reference.

Only these three new files belong to the change. Existing snapshot, navigation
and coverage contracts remain unchanged read-only dependencies. No ownership
overlap or material public-contract mismatch was found.

## Public composition

`build_python_structure_coverage(snapshot_input, *, expected_snapshot_sha256,
path, member_sha256, member_bytes)` takes original supplied `SourceTreeRequest`
input and independently expected snapshot/member context. It first invokes the
public snapshot builder, then reconstructs a privately owned builder input from
that admitted immutable snapshot. The public `locate_python_structure` validates
the expected identities and parses only the selected member. The public
`build_coverage` receives the same admitted immutable snapshot and exactly one
selected-member observation. Mutable caller provenance cannot change the replay
context between navigation and coverage.

The selected member's coverage row binds exact snapshot/path/member digest and
original length. Every other member becomes `unreported` under the shipped
coverage builder. Method identity is `stdlib-python-structure`, with version
`v1-python-` plus the actual Python parser patch version. The parser's existing
Python 3.11 runtime/grammar restriction and byte-position semantics are unchanged.
Only exact half-open original byte intervals become evidence references; symbol,
module and function-body text are absent from the composed result.

Locations sharing the same start/end interval normalize to one reference. For
example, multiple module labels in one import statement refer to the same whole
statement span. Deduplication preserves every distinct interval and does not
truncate the declaration list. Distinct overlapping nested spans remain distinct,
as allowed by the coverage contract. References sort deterministically.

The frozen result has three explicit outcomes:

- `registered_spans`: all distinct intervals fit both coverage reference bounds;
  the selected row is `processed` / `declared_processed` with every distinct span.
- `no_spans`: navigation succeeded with no declaration/import locations; the row
  is `processed` / `declared_processed` with no references. Empty, comment-only
  or nondeclaration syntax can produce this outcome.
- `span_overflow`: navigation succeeded, but its distinct intervals exceed the
  coverage per-row or total reference limit. The selected row is `skipped` /
  `method_limit` with zero references. No prefix or partial span set is registered.

The result retains declaration count, distinct interval count, parser version,
outcome and the immutable public ledger. Counts distinguish shared spans, genuine
absence and registration overflow. A navigation parser/node/location limit remains
a fixed refusal; it is not mislabeled as successful no-span analysis or coverage
overflow. The wrapper and ledger projections explicitly keep execution/module
resolution `not_performed`, findings and parser/analysis completeness `unverified`,
and the ledger's repository-completeness limitations. Processed is the existing
coverage declaration status, not proof of complete or effective analysis.

## Bounds and failures

All shipped snapshot bounds remain: 64 members, 1 MiB per member, 8 MiB aggregate
member bytes, 64 KiB snapshot metadata and portable paths. Navigation retains its
64 KiB selected-member, 4096-node, depth-64, 256-location and 200-character-label
bounds. Coverage keeps 8 references per row and 256 overall; one selected row
cannot exceed either limit. Ledger and composed metadata are each bounded to
128 KiB. The result contains metadata only, not the source snapshot or source
bytes. The in-process parser still has no hard process/time isolation; post-parse
node/depth checks do not change that inherited limitation.

Only existing public fixed error classes/codes are used. Dependency errors are
replaced after leaving the original handler, copying only a recognized bounded
primitive code from an exact known public error type. Unknown exceptions and
forged messages normalize to a fixed phase-specific existing code. Original error
messages, causes and contexts are not retained in the public exception chain.
This does not erase ordinary input references from traceback frame locals. A
result exceeding its metadata cap raises the existing `metadata_limit` refusal.
No partial result or ledger returns on refusal.

## Focused synthetic evidence

Portable command, using the existing installed Python 3.11 environment:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_python_structure_coverage.py -f -v
```

Actual Windows result: **exit 0; 8 tests passed in 0.104s; no skips, failures or
reruns**. Only this focused module ran for the change.

Tests cover exact multibyte-column/CRLF/nested byte-span registration against
public navigation; unreported nonselected members; empty/comment/expression
no-span cases; complete registration at eight intervals; nine-interval overflow
with no partial references; total-reference-limit behavior; multiple import labels
deduplicating to one interval; fixed snapshot/member/syntax/encoding/parser-limit
refusals; immutable content-free metadata; 64-member reporting, deterministic
member reordering and exact output-size boundaries; private provenance replay
despite mutation of the original caller DTO; blocked opens, sockets, execution and
subprocess creation during valid composition; and injected source-bearing or
forged dependency errors with empty public context/cause chains.

All source bytes were newly supplied inert synthetics. No scanner, attack or
exploit analysis, supplied-code execution, runtime/WSL operation, live data,
acquisition, DB, network, installation, Git, hosting or shared-source edit occurred.
There are no temporary resources or child processes to settle. Linux, CI and
independent review are not claimed. Files are frozen pending review/integration.
