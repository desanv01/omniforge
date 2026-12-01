# Read-only investigator evidence tool arguments

This standalone contract describes exactly four argument shapes: list_case_artifacts,
read_evidence_range, search_case and inspect_run. It performs no queries, grant checks,
evidence access or provider operations. Authenticated principal/case/grant context must
be furnished separately by a later trusted execution boundary, with current checks
before reads. Possession of an association/run ID or hash is not authorization.

parse_tool_arguments accepts a selected operation and an already decoded object.
Requests are frozen typed models with extra fields forbidden and strict scalar types.
No case/identity/role/token/scope override is accepted. Invalid operation/input raises
fixed InvalidToolArguments(code=invalid_tool_arguments), without reflecting raw input.
Use this safe parser at the untrusted boundary; direct Pydantic validation exceptions
are not public error envelopes. Raw JSON decoding, duplicate-key detection and wire
size limits remain the future caller's duty.

IDs reuse UUID typing and require canonical lowercase hyphenated spelling (or a
trusted UUID object). Byte ranges use zero-based half-open bounds, positive length
at most1MiB, integer offsets up to signed64-bit maximum, and expected lowercase SHA256.
This matches the existing core range convention. Actual association total length,
committed state, hash integrity and case grant must be checked by later execution.

List/search paging defaults25, maximum100, bounded opaque cursor syntax up to100
characters. It does not decode or authenticate cursor scope. Search text is literal,
1..256characters, nonblank, excluding C0 controls, DEL and surrogate code points. It performs no normalization
or regex/SQL/query-language execution is performed. Regex-looking punctuation stays
literal. inspect_run accepts only its typed run_id; event replay/cancel is outside
this tool's argument shape.

supported_tool_schemas returns fresh closed parameter schemas for the four supported
local operations. These are supported argument definitions, not provider/tool-call
capability flags or proof of executable tools. The schemas describe structure. The safe parser also enforces canonical UUID spelling and cross-field range and search checks. Existing portable evidence models,
provider adapters, API/storage/runtime and shared dependencies remain unchanged.

Focused synthetic checks cover positive typed requests/defaults, every tool's scope/
unknown-field rejection, malformed UUID/hash/range/bool/coercion/excess limits,
bounded literal search/paging, safe errors and fresh closed schemas. Command from
the sibling source root with an already prepared Python environment:

```text
python -B -m unittest discover -s tests/contracts/investigation -p test_evidence_tools.py -v
```

Executed focused suite:6tests passed in0.016s, exit0, using the existing prepared
interpreter. No failed/repeated run. Independent review accepted the standalone argument scope for delivery.

No application, service, database, acquisition, filesystem target or external call is
part of this contract. Query implementations, actual grant authority, result/citation
schemas, durable execution, provider integration and UI are separate later releases.
