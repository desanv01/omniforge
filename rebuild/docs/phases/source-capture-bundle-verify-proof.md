# Source bundle receiving verifier

1 December 2026. OF-P07-SOURCE-BUNDLE-VERIFY-A adds a receiving operator command for the exact v1 wire emitted by the shipped capture-bundle producer:

```text
python -B -m infra.source.verify_bundle < bundle.json > verification.json
```

The command reads standard input and recomputes the supplied snapshot from canonical base64 original bytes. It opens no supplied pathname and can verify on a non-POSIX host. Shipped source snapshot and capture contracts remain read-only. The verifier imports their definitions and the established descriptor-backed stream adapter. It never calls acquisition.

## Admission and bounds

Input is at most12MiB including whitespace and newline, matching the producer's maximum encoded output. Read requests are bounded, with at most one extra byte consumed to identify an oversized stream. Strict UTF-8 JSON must contain one document. Duplicate decoded keys at any level, malformed/trailing input, floating numbers, nonfinite constants, excess integer spelling and depth above8 refuse through the shipped strict parser helpers.

Top-level keys are exactly `schema_version`, `kind`, `profile`, `snapshot` and `content`. Version is exact integer1, kind is `source_capture_bundle` and profile is exactly `posix-dirfd-nofollow-v1`. Snapshot, provenance, capture, file reference, blob reference and content entries each have their exact closed v1 field sets. Enumeration must be `supplied_set`, matching the producer's explicit-member contract.

Snapshot metadata is capped at64KiB. At most64 file references,64 blob references and64 unique content entries are accepted. Each content item has a lower-case64-hex SHA256, exact integer size0–1MiB and base64 text of the exact size-derived encoded length. The running declared unique-byte total is checked against8MiB before decoding each entry. Decode uses strict standard base64 and requires re-encoding to equal the input spelling. This rejects whitespace, alternate alphabet, excess padding and nonzero unused padding bits. Actual decoded length and SHA256 must agree.

Member lengths and aggregate member bytes, including repeated content at different paths, are revalidated by the source snapshot builder. Its1MiB member/8MiB aggregate/64-member limits, path and collision policy and metadata/provenance rules apply. Member depth also retains the producer's16-component limit. Source provenance uses strict existing DTO validation and refuses unpaired surrogate code points. Capture fields are reconstructed from the original capture lexeme and compared in full.

Input is buffered for bounded JSON parsing and reconstruction. The code may hold the encoded document, decoded bytes and canonical comparison records together. Document limits bound these inputs and generated structures, while upstream allocation, complete RSS and time waiting for stdin EOF or stdout readiness require separate operating controls.

## Full reconstruction

The receiver creates supplied `SourceFileInput` records from verified decoded content and the declared member metadata, then calls the shipped snapshot builder. It recomputes original content digests and lengths, path/executable tree identity, provenance/capture snapshot identity, provisional UUIDs, totals, file order and portable content references.

Canonical JSON bytes of the full claimed snapshot metadata must equal the rebuilt metadata. This comparison preserves scalar type distinctions, including booleans versus integers. It checks every claimed ID, digest, version, count, capture field, provenance value and reference, without relying on Python's looser numeric equality. The complete content digest set must equal the rebuilt set, and the content array must equal the producer's canonical unique digest order. Extra, missing, duplicate, unused or reordered members/references/content refuse. JSON object key order and whitespace may vary.

The bundle is checked for internal byte and metadata consistency. A sender can construct a different fully consistent bundle, including caller-supplied provenance and a profile declaration. Origin authentication, actual POSIX acquisition, capture completeness, current source state and authorization require separate trusted evidence. Hash consistency alone cannot establish those properties.

## Derived result and diagnostics

After full verification, stdout receives one compact canonical JSON document with LF, capped at4096bytes. Fields are `schema_version`, `kind`, `profile`, `integrity`, `snapshot_id`, `tree_sha256`, `snapshot_sha256`, `file_count`, `blob_count`, `total_member_bytes` and `distinct_content_bytes`. Kind is `source_capture_bundle_verification` and integrity is `verified_bundle_contents`. The result omits source bytes, base64, paths, provenance strings and acquisition-local observations.

| Exit | Fixed stderr line | Outcome |
|---|---|---|
|0|empty|Complete verification result emitted|
|2|`source_bundle_verify_invalid_input`|Arguments, input contract, integrity comparison or result bound refused|
|74|`source_bundle_verify_io_failure`|Input/output stream failure|

Diagnostics include only the fixed line and LF. Invalid input produces empty stdout. Stream failure may leave a partial external write and requires the nonzero status to be retained. Executable stdout and stderr both use the shipped direct descriptor adapter, so failed pipe bytes are kept out of Python's buffered stream shutdown. Reusable injected binary streams retain the same semantics.

## Actual focused evidence

The existing pinned Windows CPython3.11.15 environment ran the new focused suite once from the rebuild root:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_verify_bundle.py -f -v
```

**9 tests passed in9.307s, exit0, with no skips.** All methods reported `ok`. No failed or repeated invocation occurred.

Fixtures call the shipped producer's `document` function with a synthetic supplied capture result, creating genuine producer-format wire from the shipped snapshot contract. They include duplicate-content paths, binary bytes and an empty member, plus an entirely empty snapshot. This supplies a wire round trip without acquiring local files. Actual receiving subprocesses accept populated and empty documents and reject changed identity and unexpected arguments. Actual closed-stdout and closed-stderr subprocess cases observe exit74, with the fixed diagnostic or empty stdout as applicable.

Tamper cases cover byte/hash/length disagreement, noncanonical base64 including padding-bit aliases, missing/duplicate/unused/reordered sets, IDs, paths, kind/executable metadata, counts, provenance/revision/capture fields, unsupported profile/enumeration, boolean aliases, extra fields and malformed JSON. Lowered test bounds exercise retained-input, decoded-total and result refusals without large fixtures. A successful in-process check traps selected filesystem, network and process entrypoints, demonstrating that no supplied path is opened by verification.

Main owns independent review, Git/CI and delivery. Durable storage, replay registration, case grants, authenticated provenance, current filesystem state, source scanning and UI integration remain separate gates.
