# Provider evidence argument boundary

This slice connects the delivered typed read_evidence_range argument contract to
the existing provider path. The provider-facing function name and four wire fields
remain location_id, expected_sha256, start_byte and end_byte. No association/case/
principal/role/token overrides are added. The other three standalone tool schemas
are not exposed or executed by this provider integration.

Before interpreting arguments, the parser requires a string of at most4096 UTF-8
bytes (and at most4096 characters), exactly one JSON object and exactly the four
fields. Duplicate keys, including escaped equivalents, nonstandard NaN/Infinity,
extra/trailing JSON, wrong root types, malformed JSON/IDs and excessive nesting
fail with fixed invalid_schema. No raw argument input is reflected. The overall
provider response byte cap remains the transport's separate responsibility.

Resolve location_id only against the trusted context's admitted location map. As
before, unknown location, altered hash/range or non-integer range scalars fail
forbidden before evidence reads. Then adapt the matched location's trusted
association_id and wire hash/bounds through the standalone typed range validator.
The latter enforces strict UUID/hash/integer/half-open/max1MiB/signed64-bit offset
rules. Wire cannot choose an association independently. Actual grants, committed
blob length/full hash and source authority still belong to the injected core reader.

Budget reservation order, provider usage capture before error/cancellation, authority
checks before/after secret retrieval and before publication, exact-byte/base64 tool
responses, supported errors and result envelope are retained. Invalid wire consumes
the already-dispatched model call/known usage, but no tool-byte reservation/read.
No additional model call, retry, query or grant authority is introduced.

Focused fake module command from sibling source root:

```text
python -B -m unittest discover -s tests/contracts/providers -p test_provider.py -v
```

New cases exercise duplicate/escaped keys, malformed/wrong roots, byte/character
limits, nested/trailing values, nonstandard constants, scope/association injection,
malformed IDs/types, safe errors and retained usage/no reads. Existing valid mock,
exact range/citation/budget/cancellation/error fixtures remain included. No real
provider/store/credentials/application/service/database/network or installation is
used; HTTPS tests use mocked stdlib connections. Typed package/core routes and
shared dependencies remain unchanged. Live/current-core integration remains separate.

Executed once with the existing prepared interpreter:18tests passed in0.474s,
exit0. No failed/repeated run. Independent review accepted the bounded integration and its focused evidence.
