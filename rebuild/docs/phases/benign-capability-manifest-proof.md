# Benign capability manifest v1

OF-P05.01 now has a closed inert declaration for the fixed tool
`omniforge.fixture.artifact-integrity`, revision `1`, operation
`compare-supplied-sha256`. It accepts supplied expected SHA-256 and byte length as
parameters. It does not accept artifact bytes, paths, targets, commands or tools.
No executor, invocation, input adapter or privilege grant is provided.

Frozen records declare octet-stream input up to 1 MiB and JSON output from 256 to
4096 bytes; wall/CPU budgets are integer milliseconds from 1 to 1000, CPU no larger
than wall, with memory from 64 KiB to 16 MiB. Expected input length must fit its
declared cap, including zero-length input. These are validated declarations, not
runtime enforcement or a claim that an operation has completed. Network, hardware,
host filesystem, process launch and shell privileges must all be exactly false.

Canonical sorted ASCII JSON, prefixed by the versioned identity domain and NUL,
produces a SHA-256 identity and domain-based UUIDv5. Every admitted parameter and
limit participates; the pinned schema/tool/revision/operation/media participate as
well. Metadata is fresh portable JSON and has a fixed finite shape below 2048
bytes. It contains declared expected digest and length, no artifact content or host
observations. Its status is `inert_declaration`; integrity is `not_evaluated`.
The manifest alone establishes neither byte integrity nor execution authority.

Validation uses fixed error codes/messages for supported record, parameter, media,
tool, privilege and budget refusals. Boolean integer aliases, nonfinite numbers,
subclass record injection and mutable nested records are refused. There is no
external JSON/parser or CLI surface; callers use the typed immutable records.

Focused synthetic suite covers determinism, each parameter/limit identity change,
frozen/fresh metadata, empty and binary declarations, closed types, fixed tool/media,
privileges, numeric boundaries and contradictory lengths. One focused invocation
passed all 9 tests in 0.008s, exit 0, on 1 December 2026. Command from the rebuild
root: `python -B -m unittest discover -s tests/contracts/capabilities -p test_manifest.py -v`.
No artifact read, process launch, command, target/network,
credentials, service, install, shared scheduler/backend/CI edit or hosted operation.
