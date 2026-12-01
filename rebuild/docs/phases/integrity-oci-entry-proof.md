# Fixed integrity OCI entry proof

Assignment: OF-P05-FIXED-INTEGRITY-OCI-ENTRY-A. Date: 1 December 2026.

The new fixed `services.worker.integrity_entry` module consumes one binary stdin stream. Its first LF-terminated line is a UTF-8 JSON declaration of at most 4096 bytes, excluding the LF. The exact top-level keys are `schema_version` (exact integer 1), `manifest` (the complete shipped inert `CapabilityManifest.metadata()` record), and `supplied_bytes` (exact integer from zero through 1 MiB, also within the admitted input ceiling). Compact or spaced JSON is accepted; duplicate keys at any depth, non-finite JSON constants, unknown/missing keys and invalid nested schemas are refused. The nested records pass through existing constructors, and canonical comparison with fresh metadata verifies identity and the unchanged inert status/verdict. No caller-selected operation or program is accepted.

Immediately after the header LF, stdin must contain exactly `supplied_bytes` binary bytes and EOF. Binary content may contain any byte including LF/NUL. Short reads are accumulated within the byte ceiling; premature EOF, trailing bytes and malformed reads are refused. The supplied transport length is independent of the manifest's expected length, allowing the existing evaluator to report a length mismatch. The exact immutable bytes are passed to the unchanged supplied integrity evaluator, which enforces its input and encoded-output limits and emits its original canonical receipt and manifest identity.

Success writes only those receipt bytes to stdout, without an appended newline, and exits 0. Invalid input, declarations, extra argv or evaluator refusals emit only `{"error":"integrity_entry_invalid_input"}` on stderr and exit 2. Pipe read/write/flush failures receive the fixed `{"error":"integrity_entry_io_failure"}` diagnostic and exit 3 where stderr remains writable. Writes loop until complete and reject zero/invalid progress. An output failure after a partial write can leave an incomplete stdout receipt; consumers must require exit 0 and complete valid JSON. An unwritable stderr cannot guarantee delivery of its diagnostic. Raw input and exception text are never echoed.

The Dockerfile uses the existing pinned Linux Python base `python@sha256:d29f48a31a8b408ed19272ca1e7b10ebae13b240a27e862d3d4217c528e2e0c3`. Its rebuild-root context copies only the admitted manifest, evaluator and entry sources into `/fixture`. It has no RUN, dependency installation, generic executor or shell entry, and uses numeric user 65532:65532. The fixed entry argv is `python -E -s -S -B -m services.worker.integrity_entry` with empty CMD. Extra supplied arguments are refused by the entry. The image definition does not itself establish runtime isolation; Main owns the separate build and isolated OCI profile proof.

## Executed evidence and limits

One focused suite ran with the already installed scheduler Python environment and rebuild PYTHONPATH, suppressing bytecode writes:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/capabilities -p test_integrity_entry.py -v
Ran 8 tests in 1.297s
OK
```

Eight passing tests cover empty/binary/exact 1 MiB input and evaluator-identical receipts; hash/length mismatches and output-cap refusal; truncation, trailing bytes and header bounds; closed, duplicate, forged and malformed declarations; identity preservation and fixed argv; short/failed/invalid reads, short/stalled/failed writes and failed flush; two actual installed-Python binary CLI invocations (success and trailing-byte refusal); and the pinned image definition's fixed instruction/argv structure. No failed test attempt or correction occurred in this focused run.

CPU, wall time and memory declarations retain their existing meanings and remain **not_evaluated**. Python startup, bounded parsing, buffering and waiting for stdin EOF are not a resource enforcement mechanism. Main must impose and separately prove the isolated profile's timeout, memory, CPU, filesystem and network controls. This delivery performs only the harmless supplied-data comparison; it does not prove artifact acquisition, authenticity or provenance. No Docker/image build, pull, installation, live runtime/service, network, DB, host mount, credential read, Git or hosted operation was performed. The only child processes were the two explicit synthetic installed-Python CLI tests. Existing manifest/evaluator sources remain unchanged. Independent review, image construction and runtime acceptance remain Main-owned.

The four assigned new files are the entry module, image definition, focused tests and this proof; their SHA-256 freeze is reported to Main separately so this proof does not self-reference its hash.

## Review correction v2 — closed output peers

The v1 freeze and its eight-test result above remain historical evidence. Independent review held v1 because buffered standard output/error could retain bytes after a failed OS pipe flush and retry at interpreter shutdown, producing raw BrokenPipe diagnostics or exit 120. The v2 entry uses a standalone descriptor adapter calling `os.write` with a no-op flush for default stdout/stderr. `_write_all` still completes short writes and injected streams retain their existing semantics. No failed bytes are retained in Python's buffered standard streams for a shutdown retry. Closed framing, canonical receipt bytes, the image definition and existing manifest/evaluator sources are unchanged.

One revised focused run used the same command/environment shown above:

```text
Ran 9 tests in 1.472s
OK
```

The added regression launches two actual installed-Python CLI processes with an OS pipe whose read peer was closed before launch: valid input with closed stdout exits exactly 3 and emits only the fixed I/O diagnostic to captured stderr; invalid input with closed stderr exits exactly 3 and leaves captured stdout empty. Neither returns 120 or leaks raw diagnostics into the observable stream. The unavailable closed stream cannot be captured. The revised run executes four synthetic CLI subprocesses total (the original two plus both closed-peer cases), and all original tests remain passing. No Docker/image build, pull, installation, service, live runtime, network, DB, Git or hosted operation occurred. Resource enforcement remains unmeasured and Main-owned. The v2 four-file hash freeze supersedes v1 for review.
