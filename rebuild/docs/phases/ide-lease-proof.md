# Supplied IDE lease admission proof

OF-E6-IDE-LEASE-CONTRACT-A; 3 December 2026. Source-only preparation for the selected full browser IDE adapter. This slice does not complete E6.1/E6.2 or release installation, a workspace or an IDE runtime.

`admit_ide_lease(lease, expected=..., source_request=..., now=...)` admits exact closed frozen records against independently held caller expectations. All inputs are explicit; there is no ambient principal, tenant, filesystem root, clock, operation set, engine discovery or credential. The trusted caller must not construct its expectation from the untrusted lease.

Scope binds nonzero principal, tenant, case, workspace and dedicated staging identities, positive grant revision and authority version, and exact lease identity. Engine and extension pins bind supported names (`coder/code-server`, `ms-vscode.mock-debug`), explicit bounded semantic versions and SHA-256 identities. A separate debug-configuration digest and original snapshot UUID/digest/tree digest must match independent expected values. Digests match supplied declarations only: this contract does not acquire or inspect an engine, VSIX or debugger configuration. The caller must independently approve the bytes/configuration behind those pins.

The only operations are the canonical ordered subset of open, edit, debug_fixture, restart, export_candidate and stop; stop is mandatory. The requested subset must exactly equal the independently expected subset. Terminal, arbitrary command/environment/URL, attach and other operations are refused. There are no such fields in the closed request records. This does not grant a real process capability or parse arbitrary launch configuration. Unknown dictionaries, record subclasses and incomplete forged records are refused. Frozen records and exact scalar-type checks reject bool-as-integer revisions, sizes or timestamps.

Both caller expectation and lease specify the same issue/expiry interval, at most 900 seconds, with nonnegative signed-63-bit timestamps. Explicit `now` must fall within the interval, including issue time and excluding expiry. This comparison is not a trusted clock, revocation lookup, one-use registry or replay prevention. A later caller must obtain current authority/time independently and repeat admission; cleanup must not depend on an unexpired user lease.

Source admission uses the existing public `SourceTreeRequest` and `build_source_snapshot`, preserving its regular-file, portable relative-path/collision, byte/hash, provenance and size validators. Source input records reject extra unrequested fields. A nonempty source tree is required, bounded by the shipped 64-member, 1 MiB/member and 8 MiB aggregate ceilings. The declared member manifest must exactly match the rebuilt sorted snapshot, including path, hash, size and executable metadata; duplicate/unsafe/case-colliding paths or inconsistent bytes refuse. No original bytes are changed or retained in the result. No filesystem paths are resolved and actual inode/symlink/hardlink/mount isolation remains a materialization gate.

Admission returns newly detached frozen lease metadata and a deterministic domain-separated SHA-256 over that metadata and supplied checked time, bounded to 64 KiB of canonical metadata. Identity objects are copied so later input-object mutation cannot alter the result. The result is explicitly `supplied_expectation_match_only`: it is forgeable metadata, not a signed/issued/authenticated capability. It does not attest engine compatibility, stage existence, provenance, independent authority, configuration safety, tenant isolation or runtime enforcement.

Errors use a fixed code/message vocabulary and are raised after dependency exception handlers, without raw source, paths, callback diagnostics, context or cause in the public traceback. The implementation adds no shared API or validator changes.

## Executed evidence

The existing installed scheduler Python environment ran the new module once, with rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/ide -p test_lease.py -v
Ran 8 tests in 0.074s
OK
```

Eight focused tests cover detached immutable positive output and original preservation; independently expected principal/tenant/case/workspace/stage/authority mismatches; engine/extension/debug/source pins; fixed requested-operation subsets and unsupported open inputs; finite time boundaries; public source path/collision/kind/hash/content validation; forged/subclass/incomplete/member records and fixed exception redaction; and exact 64-member/reordered-source determinism with manifest-order refusal. Positive admission runs with file-open, network-socket and subprocess creation patched to fail. The actual shared source builder is exercised rather than mocked for normal admission. A separate injected source failure verifies diagnostic suppression. There were no failed attempts or reruns.

Only the three assigned new source/test/proof paths were written. No product wiring, dependencies, generated contracts, capability advertisement, canonical state/checklist or archived worker source was changed. No artifact acquisition, download, GUI, IDE, debugger, session/authentication, container, database, WSL, network, credential or Git operation occurred. No owned runtime process was started or remains. Exact hashes are reported to Main separately to avoid a self-referential proof digest.

## Remaining gates

Main owns independent review and delivery. Trusted issuance/registry/replay and fresh authority binding, durable artifact custody and config review, actual staged materialization with read-only originals, process/IPC/terminal restrictions, web origin/auth/port policy, extension/ABI admission, no-egress measurement, real edit/extension/debugger/restart recovery, supervised settlement/update/removal and full E6 acceptance remain separate and unexecuted. Matching synthetic pins is not permission to start code-server or approve an extension.

## Independent-review P2 correction — 5 December 2026

The original eight-test evidence above remains historical evidence for its exact source. Independent review found that the public non-slotted source records could carry forged instance dictionaries: `set(vars(record))` enumerated unbounded metadata and could invoke dict-subclass hooks before rejecting it. The earlier run did not establish safety for that case.

The corrected source guard obtains the instance dictionary only after confirming the exact source-record type. For both `SourceTreeRequest` and `SourceFileInput`, it first requires `type(mapping) is dict`, then the exact fixed expected field count, before any enumeration, set construction or copying. It then inspects only that bounded number of keys, requiring exact built-in strings before membership comparisons against fixed field-name tuples. The dict-subclass check short-circuits before even its length can be consulted. The shared source validator and all public interfaces remain unchanged.

Two small regression tests exercise both request and member records: hostile dictionary subclasses whose length/iteration/index/key/item/copy hooks must never run; bounded extra metadata; and same-cardinality forged string-subclass keys whose comparison hooks must never run. All refuse with the fixed `invalid_source` outcome before calling the public source builder. The eight original tests remain unchanged.

One corrected offline invocation used the same installed environment, explicit rebuild PYTHONPATH and bytecode suppression:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/ide -p test_lease.py -v
Ran 10 tests in 0.056s
OK
```

There were no failed attempts or reruns in this correction. Only these same three owned files changed. No dependency, shared validator, product, runtime/GUI, credential, network or Git action occurred; no app or IDE was mounted. All authority and runtime limitations above remain unchanged. Main owns independent delta review and delivery/CI.

Prior exact SHA-256 identities, preserved for the original eight-test evidence:

- `packages/contracts/ide/lease.py`: `0df6ba183c088648c60490b2e144884e9af619ac14db84e977bd954c04c83daa`
- `tests/contracts/ide/test_lease.py`: `3e0f89fef61386da35af5e2180aead65e4d4f9ed1121fc91a18ce29da618aa1e`
- This proof before the correction addendum: `d3e62e1ce9295e8616a8fd70ece408a5110fb6c0f06e37b516e01a3f90e68049`

Corrected exact hashes are reported separately to Main to avoid a self-referential proof hash.
