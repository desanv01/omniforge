# Explicit-member local source capture

1 December 2026. OF-P07-LOCAL-SOURCE-CAPTURE-A adds `capture_source(root, paths, provenance, captured_at_original=None)` with the existing supplied snapshot contract. The result is a frozen `LocalSourceCapture` containing profile, immutable snapshot and per-file observations. Input paths are an explicit tuple. Only those members are opened for content. The callable performs no discovery, repository scan or directory enumeration.

## Supported profile and bounds

Profile `posix-dirfd-nofollow-v1` requires POSIX and actual support for descriptor-relative open/stat, no-follow stat, `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC` and `O_NONBLOCK`. An unavailable profile raises fixed `unsupported_profile` before filesystem access. Portable manifest and provenance validation happens first through the shipped snapshot builder, using empty placeholder bytes solely for admission. The final snapshot is rebuilt from actual captured bytes and frozen provenance. The placeholder result is never returned as captured evidence.

Root is an explicitly selected absolute UTF-8 POSIX path of at most4096 encoded bytes and32 components. Ambiguous empty/dot/traversal components refuse. The root walk starts at `/` and opens each component relative to the retained parent with no-follow directory flags. Intermediate members use the same descriptor-relative walk. Requested paths inherit the snapshot's portable ASCII/collision policy, with at most16 components each. The final member has a no-follow stat followed by a no-follow, nonblocking, read-only open and matching `fstat` before any content read.

Only single-link regular files with the same reported device ID as the selected root are admitted. Known symlinks, directories, FIFOs, multiply linked files and changes in device ID are refused. Files are capped at1MiB and the explicit set at64 members/8MiB aggregate member bytes. File content is read in blocks of at most65536bytes, with at most one extra byte used to detect growth beyond the admitted size. Excess bytes cause refusal before retention. Empty files and explicitly empty sets are supported. All payloads feed the existing snapshot integrity, deduplication, executable-bit, identity and metadata rules.

At most128 directory descriptors, including root ancestors, and64 file descriptors are retained. Their parent/name bindings remain available until final revalidation. The descriptor bound can refuse a structurally valid64-member manifest with too many distinct directories. Opening or filesystem errors are sanitized to fixed contract errors. File payload lookup and portable artifact projections use the accepted snapshot API.

## Observable change and settlement

Files are compared by device, inode, mode, link count, size, nanosecond mtime and ctime before open, after reading and during final revalidation. Final no-follow stat verifies each selected member still has its original parent/name binding. Directory device/inode/mode and parent bindings are checked through retained descriptors. This catches the specified observable in-place changes, equal-byte replacements and directory replacements in the prepared fixtures. Unrelated directory membership is outside the requested set, and directory mtime is deliberately excluded.

All acquired descriptors are recorded immediately and closed in reverse order before a successful return. A close error prevents success and raises `cleanup_unconfirmed`. Structured `unsettled_descriptors` retains the affected numeric identities for the owning operator. Close is never automatically retried after an uncertain outcome because a descriptor number can be reused. The focused close-failure fixture closes the real descriptor before injecting acknowledgement loss, exercising the uncertain result classification without retaining a real fixture leak.

File observations include requested relative path, device/inode, mode, size and mtime/ctime. They are local metadata alongside the snapshot. The snapshot keeps its caller-supplied provenance and capture lexeme, and always marks enumeration `supplied_set`. The callable does not manufacture a Git revision, source-system authority or repository completeness. Root paths are omitted from returned metadata and error messages. A future exporter must select the local observation fields it is authorized to publish.

## Residual filesystem limits

The profile assumes a responsive local POSIX filesystem and a root whose mutation policy is controlled by the caller. Metadata checks establish the observed identities and changes. They cannot establish a globally atomic multi-file snapshot or prevent a change after the final check. Network filesystem behavior, inode reuse, mount manipulation, compromised metadata reporting and privileged hostile writers need separate profiles or custody evidence. Root and ordinary reads may update filesystem access timestamps, while original bytes are read-only in the implementation.

No-follow flags enforce link refusal at open boundaries. A concurrent hostile replacement by a special file can still cause an attempted open before its descriptor metadata is refused. No content read occurs until regular-file identity matches. Nonblocking open reduces FIFO blocking but supplies no hard deadline for arbitrary synchronous filesystem calls. The implementation does not claim to sandbox filesystem effects or terminate an interrupted syscall.

## Focused local evidence

The existing pinned CPython3.11.15 Windows interpreter ran this new module once from the rebuild root using normal package imports:

```text
python -B -X faulthandler -m unittest discover -s tests/contracts/source -p test_capture.py -f -v
```

The process exited0. Unittest reported **12 methods in0.012s, with3 passed and9 explicit POSIX skips**. The executed methods verified unavailable-profile refusal before open, portable manifest refusal before filesystem access and actual unsupported-host refusal. This host supplied no successful POSIX acquisition evidence. No failed or repeated test invocation occurred.

Nine prepared POSIX methods use only synthetic temporary trees. They cover selected-byte success and empty sets with discovery functions trapped, file/intermediate/root symlinks, directory/FIFO/hardlink refusal, size/directory bounds, observable mutation during read, equal-byte file replacement, directory replacement, a symlink swap before open, and closure/uncertain-close behavior. Fixtures use the existing temporary allocation or an explicitly supplied existing `OMNIFORGE_SOURCE_CAPTURE_TEST_ROOT`, create a temporary child and remove only their own fixtures. The successful fixture checks that selected and unselected original bytes remain unchanged.

Main owns hosted Linux execution. On a supported Linux host the Windows-specific unsupported-host method skips, while the two platform-independent methods and nine POSIX methods are expected to execute. Real supported-profile results, fixture settlement and source hashes must be reviewed before treating POSIX capture as verified. Database integration, durable publication, source revision acquisition, scanners, credential/legacy inputs and UI remain separate gates.
