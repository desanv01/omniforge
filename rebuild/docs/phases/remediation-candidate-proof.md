# P07 / E6 detached remediation candidate

`infra.source.remediation_candidate.materialize_candidate` consumes a supplied
immutable source snapshot and the original `ByteEdit` tuple. The caller supplies
the expected original snapshot digest and exact source revision from the review
context, plus the candidate snapshot digest from the reviewed preview. Keep these
pins with the review so a later handoff can detect a changed original or changed
candidate. This handoff requires a declared original revision.

The shipped preview contract rebuilds and validates the original from its supplied
metadata and bytes before projecting the candidate. It enforces exact portable
member paths, original member hashes, nonoverlapping byte ranges and fixed edit,
member and total byte limits. The handoff checks the revision and reviewed
candidate digest before returning any materialized result. Replacement bytes are
spliced at recorded offsets. Untouched bytes retain their original encoding,
line endings and BOM, while explicitly edited ranges use the supplied bytes.

The result carries the complete candidate snapshot for the supplied member set
and immutable canonical JSON for display and export. The version 1 manifest
includes the original digest and revision, candidate file-to-blob mapping,
original-to-candidate change metadata and content-addressed blob references.
Consumers can pair it with the exact immutable `snapshot.blobs` payloads. The
manifest contains metadata only and its SHA-256 binds the candidate to the
original, including when different originals project the same candidate bytes.

## Verification

Run from the rebuild root using the installed Python environment.

```powershell
python -B -m unittest discover -s tests/contracts/source -p 'test_remediation_*.py' -v
```

Seven candidate checks and nine existing preview checks passed on Windows with
Python 3.11.15 and Pydantic 2.13.4. The synthetic workflow built an immutable
snapshot, recorded preview pins and rematerialized the reviewed bytes. It checked
mixed CRLF/LF, a UTF-8 BOM, untouched shared binary content, original immutability,
deterministic manifest identity and rejection of stale pins, overlap, forged bytes,
unsafe or unlisted paths and over-limit inputs. The candidate test blocked file
opens, network sockets and subprocess launches during the handoff.

Independent review and delivery CI with locked dependencies are pending. IDE or
workspace integration, durable candidate storage, application and regression or
retest evidence require their own proof.
