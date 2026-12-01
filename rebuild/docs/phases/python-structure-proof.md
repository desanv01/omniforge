# Initial Python structural locations

This pure initial Python structural slice extracts declaration metadata and exact
original byte spans from one explicitly selected supplied member. It does not
execute, import, resolve, scan or assess the supplied program.

## Exact files

- `packages/contracts/source/python_structure.py`: 7258 bytes; SHA-256
  `7c3c2b04379fc3d3c741f247de8e9ccb2f8b857a68b174f5b52082e25c833cad`.
- `tests/contracts/source/test_python_structure.py`: 10396 bytes; SHA-256
  `708b98917afd9adc4f246ee52cce9bcfe9ad02439851441aa0d5c0e630dc5f66`.
- `docs/phases/python-structure-proof.md`: this proof; its final hash is reported
  separately to avoid self-reference.

Only these three new files changed. Existing snapshot code and dependencies are
read-only and unchanged.

## Admission and version scope

`locate_python_structure(snapshot_input, *, expected_snapshot_sha256, path,
member_sha256, member_bytes)` receives the shipped `SourceTreeRequest` reconstructed
from already supplied captured immutable bytes and provenance. It invokes the
public `build_source_snapshot` to obtain an admitted immutable snapshot. This API
accepts builder input rather than a caller-assembled output snapshot object; a
caller with a captured snapshot supplies its original members/provenance/capture
and exact expected snapshot digest. All existing snapshot validation, identity,
portable-path and metadata rules apply before parsing.

The expected snapshot hash, exact existing case-sensitive path, member SHA-256 and
original size must all match the admitted snapshot. Non-integer/boolean sizes,
unknown paths, stale hashes and invalid snapshot inputs refuse before parsing.
The method parses only the explicitly selected member, regardless of other
members' syntax or extension. No supplied path is opened or imported.

Runtime is restricted to Python 3.11, with `ast.parse` in module mode and
`feature_version=(3, 11)`. Metadata records the actual runtime patch version.
Observed runtime was Python 3.11.15 on Windows. This is not a cross-version Python
parser or a statement of compatibility with later grammar releases. Strict UTF-8
is required, supported line endings are LF/CRLF, and UTF-8 BOMs, bare CR and
non-UTF-8 encoding declarations are explicitly outside this initial contract.
The standard-library encoding detector checks declarations without transcoding;
strict decoding precedes parsing. UTF-8 encoding declarations are allowed.

## Span semantics and declarations

Python documents AST positions as one-based lines and UTF-8 byte columns, with the
end position after the final token. The implementation builds original byte-line
starts from LF boundaries, retaining CRLF bytes, then adds those AST columns.
Consequently spans address original supplied bytes rather than decoded character
indices. These semantics and optional end positions are described in the
[official Python 3.11 AST position documentation](https://docs.python.org/3.11/library/ast.html#ast.AST).

Returned immutable locations contain only kind, bounded declared label and exact
half-open `[start, end)` byte range. Kinds are `function`, `async_function`, `class`,
`import` and `import_from`. Nested declarations are included. Function/class ranges
start at their declaration keyword and end at the final body token, excluding
decorator lines and trailing newline. Nested spans may overlap their enclosing
declaration; these are navigation ranges, not disjoint coverage intervals.

Each plain import module receives a location using the whole import statement's
span. A multi-module statement can therefore produce several module labels with
the same byte range. A from-import reports only the declared source module,
including relative dots; it does not enumerate imported names, preserve aliases
or resolve any module. Labels follow AST identifier normalization and need not
equal the original identifier spelling, while byte spans always refer to original
bytes. No source segment or function body is returned.

Locations sort deterministically by start/end/kind/label. The frozen metadata-only
result binds all locations to snapshot/member identity and length. Fresh metadata
contains parser/grammar version, node count and explicit `not_performed` execution
and module-resolution markers; semantic validity and analysis completeness remain
`unverified`. Valid AST construction is weaker than valid runnable Python: parsing
can admit constructs that later semantic compilation would reject. The
[official parser documentation](https://docs.python.org/3.11/library/ast.html#ast.parse)
also describes this distinction and parser stack/resource limitations.

## Bounds and fixed failures

The selected member is at most 64 KiB, within existing snapshot bounds of 64
members, 1 MiB per snapshot member and 8 MiB aggregate member bytes. At most 4096
AST nodes, traversal depth 64, 256 returned locations, 200 characters per label,
and 128 KiB result metadata are admitted. Empty/comment-only files can yield no
locations. All ranges must be concrete valid integer positions within original
byte lines, with a positive span.

Node and depth limits are enforced after the standard parser constructs the AST;
the file-size check precedes parsing. This is an in-process parser, not a hard
memory/time/process sandbox. Parser recursion/memory errors normalize to a fixed
limit error, but hostile parser crash isolation and wall-clock deadlines are not
implemented or claimed. Long before a result is returned, excessive structures
and result metadata refuse with no partial location result.

`PythonStructureError` uses fixed messages/codes `unsupported_runtime`,
`invalid_snapshot`, `invalid_context`, `unsupported_encoding`, `invalid_syntax`
and `structure_limit`. Parser errors never reflect source, filenames, syntax
excerpts or raw exception messages. Builder, decoder and parser handlers record
only a fixed error code; the public error is raised after leaving each handler.
Its exception context and cause are empty rather than merely hidden in formatting,
so the exception chain retains neither parser source text nor decoder byte objects.
A fixed synthetic parser filename is used internally. This is an exception-chain
guarantee, not removal of caller source inputs from ordinary traceback frame locals.

## Focused synthetic evidence

Portable command, using the existing installed Python 3.11 environment:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_python_structure.py -f -v
```

The initial focused execution stopped after six methods on a fixture setup error:
the import guard prevented `unittest.mock` from resolving subsequent patch targets.
A bounded fixture correction installed that guard last, preserving all guards
before extraction. No implementation behavior or expectation was weakened.
The corrected focused execution completed: **exit 0; 8 tests passed in 0.085s;
no skips**. No other module or repeated unchanged execution was run.

Review subsequently identified that formatting suppression alone retained the
original parser/decoder exception in `__context__`. The bounded correction moves
fixed refusal outside each original handler and applies the same rule to builder
failures, with decoder resource errors also normalized. One changed focused pass
completed: **exit 0; 8 tests passed in 0.097s; no skips or rerun**.

Tests cover multibyte columns before same-line imports, exact LF and CRLF byte
slices, non-ASCII names, nested classes/async/functions, decorator exclusion,
multi-line spans, multi-module/from-import declarations, normalized identifier
labels, deterministic immutable body-free metadata, exact snapshot/member binding,
unsupported encodings/newlines/BOM, invalid syntax and newer grammar refusal,
empty/comment-only and AST-only semantic scope, selected-file/node/depth/location/
label/metadata caps, runtime refusal, and injected parser memory/recursion failures.
A valid extraction blocks file opens, sockets, runtime import helpers, execution
and subprocess creation; undefined decorators/calls and missing imported modules
are recorded without execution. An unselected binary member is not parsed.
Extended assertions require both `__context__` and `__cause__` to be empty for
malformed syntax, actual UTF-8 decoding failure, builder failure and injected
parser/encoding-detector recursion or memory errors. The builder regression uses
a source-bearing exception to check that the public exception cannot retain it
through its cause or context.

All fixture bytes were newly supplied inert synthetics. Implementation and tests
performed no filesystem acquisition, supplied code execution/import, disassembly,
scanner, external backend, installation, DB, network or Git operation. Only the
official AST documentation was consulted for language semantics. No temporary
files or child processes require settlement. Windows evidence only; Linux/CI and
independent review remain separate. Files are frozen for review and integration.
