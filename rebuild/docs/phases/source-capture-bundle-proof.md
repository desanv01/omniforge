# Source capture bundle command

1 December 2026. OF-P07-SOURCE-CAPTURE-BUNDLE-A connects the shipped explicit-member POSIX capture and immutable source snapshot to one operator command. From the rebuild root:

```text
python -B -m infra.source.capture_bundle < request.json > bundle.json
```

The request arrives only through standard input. Command-line arguments produce a fixed refusal. The command reads only the explicitly selected source members through the existing capture profile. It returns one versioned JSON bundle with snapshot metadata and one base64 entry per unique content digest. There is no discovery or output-file management in this command.

## Closed request

Input is one strict UTF-8 JSON document of at most64KiB, with maximum nesting8. Duplicate keys at any level, trailing documents, BOM, malformed UTF-8, nonfinite constants and floating numbers refuse. Integer tokens are limited to8 characters and schema version must be exact integer1. Unknown and missing fields refuse. The complete request shape is:

```json
{
  "schema_version": 1,
  "root": "/selected-fixture",
  "paths": ["a.py", "b.py"],
  "provenance": {
    "source_system": "synthetic",
    "source_entity": "source_tree",
    "source_id": "bundle-fixture",
    "source_commit": null,
    "source_schema_version": null,
    "source_revision": "v1",
    "migration_version": "v1"
  },
  "captured_at_original": null
}
```

All provenance keys shown above are required, including the nullable optional values. Existing provenance, capture-time, portable metadata and path validation are reused. Unpaired surrogate code points in provenance refuse before filesystem access. Root follows the existing absolute POSIX policy with at most4096 UTF-8 bytes,32 components and no ambiguous empty/dot/traversal components. Paths are an explicit list of at most64 portable members and at most16 components per member. The shipped snapshot builder checks names, duplicate/case/directory collisions and provenance through a discarded empty-byte admission snapshot. All request checks complete before acquisition begins.

Capture retains the original `posix-dirfd-nofollow-v1` behavior and bounds. Per-file and aggregate limits remain1MiB and8MiB. Descriptor-relative no-follow reads, regular-file/link/filesystem refusal, retained binding checks, observable-change errors and descriptor settlement belong to the shipped capture module. This command adds no alternative acquisition profile. Windows reports unavailable profile after valid request admission.

## Bundle and output

Output contains exactly `schema_version`, `kind`, `profile`, `snapshot` and `content`. Schema version is1, kind is `source_capture_bundle` and profile is the selected capture profile. `snapshot` is the existing snapshot's fresh metadata projection. Each `content` entry contains exactly `sha256`, `bytes` and strict standard base64 text under `base64`. Entries follow the snapshot's unique digest order. Repeated bytes at distinct paths retain all snapshot members and share one content entry. Original binary bytes, BOMs and newline spelling are preserved.

The host root and filesystem-local observations, including device/inode and observed filesystem times, are omitted from acquisition metadata. Supplied provenance and logical member names remain in the snapshot. Original file content is deliberately carried in base64, so any string already present in the selected bytes is preserved as content.

The complete bundle is serialized before output starts, with sorted JSON keys, compact separators, ASCII escaping, finite values and one trailing LF. Maximum encoded output is12MiB. This accommodates the shipped8MiB unique-content ceiling plus base64 expansion and bounded metadata. Input and result limits bound retained document sizes. They are neither a complete RSS measurement nor a time bound on waiting for standard-input EOF or output readiness. A validation/capture refusal writes no bundle. A failed stream can leave a partial external write, and its exit status prevents treating that write as successful.

| Exit | Fixed stderr line | Meaning |
|---|---|---|
|0|empty|Complete bundle output and flush succeeded|
|2|`source_bundle_invalid_request`|Arguments, request contract or encoded-output bound refused|
|69|`source_bundle_unsupported_profile`|Requested capture profile is unavailable on this host|
|69|`source_bundle_capture_refused`|The existing capture boundary refused or could not confirm settlement|
|74|`source_bundle_io_failure`|Input/output stream failed|

Errors include only the fixed line and LF. They exclude raw arguments, root/member paths, content, exception text and filesystem identifiers. Success requires exit0 and complete output. Direct executable stdout uses `os.write` with checked partial-write progress. Failed pipe bytes never enter Python's buffered stdout, preserving the established exit74 convention. Diagnostic stream failure returns74 with best-effort output.

## Executed evidence and pending platform proof

The existing pinned Windows CPython3.11.15 environment ran only the new focused module once, using normal package imports from the rebuild root:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_capture_bundle.py -f -v
```

**11 methods completed in3.019s, exit0, with8 passed and3 explicit POSIX skips.** There was no failing or repeated invocation. Actual subprocess cases checked malformed request, unexpected arguments and valid-request refusal on the unsupported Windows host. In-memory tests used a supplied synthetic capture result to check exact decoded bytes, stable snapshot metadata, duplicate-content projection, root/local-observation omission, strict shapes/encoding/depth/byte limits before acquisition, fixed capture errors, output bound, short writes and stream failure diagnostics. The injected result does not establish native acquisition on Windows.

Three prepared POSIX subprocess cases create only synthetic temporary files. They check successful exact bundle capture, selected-symlink refusal and a closed stdout reader before valid input arrives. The last case requires actual exit74 and the exact one-line diagnostic. These cases did not execute on this Windows host. On supported Linux the Windows-specific unsupported-host case skips while the other ten methods should execute. Main owns hosted Linux proof and Git delivery.

The temporary fixtures use the existing temp allocation or a selected existing `OMNIFORGE_SOURCE_CAPTURE_TEST_ROOT`. Child commands are bounded by test timeouts and only owned children are settled. Source originals remain byte-identical in the successful capture fixture. Source/capture contracts and dependencies were read-only in this slice. Persistent storage, uploads, artifact grants, revision acquisition, discovery, scanner execution, real-data policy and Phase7 integration remain separate gates.

## Diagnostic pipe correction

Independent review found that executable stderr still used Python's buffered stream. If its reader had closed, failed diagnostic bytes could remain queued for interpreter shutdown and override the documented exit74. Main preserved the original three files and11-method result before this correction.

The executable now supplies the existing direct descriptor adapter for stderr as well as stdout. The reusable `main` injected-stream interface is preserved. Diagnostic EPIPE returns74 through the existing fixed failure path, with no queued stderr payload for shutdown.

One new actual subprocess regression closes the stderr reader before sending a small malformed request, observes exit74 and verifies empty stdout. It retains the existing bounded owned-child cleanup pattern. The changed focused suite ran once with the same pinned interpreter and command. **12 methods completed in4.786s, exit0, with9 passed and3 explicit POSIX skips.** The actual closed-stderr regression passed on Windows. All other executed methods reported `ok`.

The original11-method checkpoint above remains historical. Supported Linux now has11 expected executed methods and one unsupported-host skip. The three actual POSIX capture, symlink and closed-stdout cases remain pending Main's Linux proof from this Windows run.
