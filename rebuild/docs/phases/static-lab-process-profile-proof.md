# Fixed benign static CLI stream boundary

8 December 2026. This is the inner stream contract for E8, default off. It has no
process launcher, shell, native acquisition, filesystem input/output, model,
network, credential or isolation implementation. Physical runtime release is
Main-owned. It reuses the known inert header-only fixture and the shipped passive
`infra.native.pe_inventory_cli.report`, which calls `pe_sections.inventory`.

Only `--fixed-benign-static-fixture` enables the CLI stream handler. Missing,
repeated, additional or dynamic flags refuse before consulting any stream. The
pure `receive` API likewise requires literal `enabled=True`. This opt-in is no
attestation of a sandbox, process, trusted sender, current lease or native owner.

## Closed frame and result

A request is exactly eight ASCII magic bytes `OFSLREQ1`, a four-byte unsigned
big-endian length of 1,024, the 32 raw bytes of SHA256
`6a0bfcd236691bc5137d5a619aace7a9827856d73f9a408de6d36e60058ebb36`,
and exactly those 1,024 known invented PE header/zero-data bytes. Total is 1,068
bytes. No caller-controlled file name, selector, parser, command, manifest or
alternate input is accepted. The builder has no input argument. Immutable bytes
are rehashed before parsing, and real stream EOF is required after the body.
Trailing bytes, including a second frame or a byte arriving after the complete
body but before pipe closure, refuse without calling the parser or writing a
response. A real blocking binary pipe must be supplied by its external owner;
`b''` from a dishonest synthetic source cannot establish future absence.

The response contains the exact shipped passive inventory JSON, capped at 16 KiB,
framed with `OFSLRES1`, its actual big-endian length, and its raw SHA256 digest.
The frozen `Response` contains immutable metadata/frame bytes, input/output
digests and counts plus fixed scope and `native_ownership=unqualified`. Section
geometry is metadata; no section names, payload bytes, caller paths, diagnostics,
authenticity, safety, execution or citation authority is invented. The shipped
projection retains execution-not-performed and unverified authenticity/safety.

Short positive reads/writes are handled using the remaining finite count. Bad
types, oversized reads, premature EOF, zero/invalid writes or failed flush refuse.
Input, output and error streams remain caller-owned. A zero return requires full
write and flush; it does not attest pipe-handle closure, child exit, external
output identity or process-tree settlement. Input refusal emits no stdout.
Output errors can leave a partial or even fully buffered frame with a nonzero
return. The future parent must require complete framing/digest, positive exit,
EOF and owned cleanup; bytes alone cannot constitute success. Raw exception or
input data is never reflected through diagnostics. Control interruptions
propagate for the outer owner to settle; no async-cancellation guarantee exists.

## Exact native reuse mismatch and remaining binding

The shipped `infra/provider_process/contracts.py` Manifest admits only the fixed
`windows_process_dummy.py`; its Target enumeration is dummy wait/tree/settlement.
Its Ledger documents three model-only null standard handles, not pipe endpoints.
`infra/provider_process/windows_job.py.native_api` explicitly refuses. The Job
policy has pre-registered output slots, but these are not a qualified pipe
transport for this fixture and cannot be relabelled as such.

The separately qualified private Windows Job observation was bound to its exact
worker command, creation-time Job list, handle list and native source. It does
not qualify this CLI, stdin writer/stdout reader, pipe EOF or its output storage.
No dummy manifest exception, alternate arbitrary command, monkeypatched native
table, private source loader or duplicated process implementation is added here.

Main must separately admit a fixed interpreter/tool/source roster and bind this
exact worker to a reviewed native owner with persistent acquisition output cells,
creation-time Job membership, exact inherited pipe endpoints, noninheritable
parent endpoints, fixed fixture stdin plus positive writer closure, independently
bounded stdout/stderr capture, absolute deadline/cancel, root/descendant wait,
once-only handle/reader cleanup and unique per-session output/reset custody.
Acquisition-return ambiguity and arbitrary asynchronous interruption are not
covered by the current pure stream boundary. This preparation creates no pipe,
file, child, native handle or session directory and cannot settle any of them.

EOF reads, writes and flush can block. Finite frame caps are not a hard deadline,
CPU/RSS quota, network denial or native-I/O preemption. The existing in-process
static lab has a separate file/reset lease and is not automatically composed
with this transport. OS/private-ACL/hostile-input isolation, durable crash
recovery and malware/dynamic execution remain unqualified. This fixed harmless
parser profile does not promote an ordinary container into a malware host.

## Verification

One focused invocation with sibling PYTHONPATH, existing installed Python and
bytecode disabled:

```text
python -B -m unittest tests.contracts.lab.test_static_fixture_process_profile -v
Ran 8 tests in 0.011s
OK
```

Exit 0, zero failures/errors/skips. No failed run, repeated suite or earlier
static-lab test rerun occurred. The tests exercise the actual pure frame handler
and shipped passive parser with in-memory streams. They cover fixed request and
immutable exact response, default/dynamic selection refusal before streams,
fragmented reads/short writes and borrowed stream lifetime, incorrect magic/
length/hash/body/truncation/trailing/second-frame refusal before parser, a delayed
trailing-byte observation before EOF, bad read types/oversupply/I/O, partial or
failed output/flush, diagnostic failure and propagated control interruption.

The delayed-byte test is a sequential stream model, not a real timed pipe or
concurrent reader. No native process, pipe, acquisition, executable artifact,
file input/output, network, dependency install, credentials, DB, WSL or Git
operation occurred. The test-module duration is not a worker execution budget
or performance measurement. Native binding and physical runtime remain held.
