# Portable investigation report proof

Assignment: OF-P04-PORTABLE-INVESTIGATION-REPORT-A. Date: 2 December 2026.

`compose_portable_report(windows, evidence=())` composes explicitly supplied run journal windows with evidence-location metadata. Input uses exact immutable RunReportWindow and EvidenceInput wrappers. It reuses the shipped public `project_timeline` and shipped Location/Artifact DTO validators; no dependency or contract mismatch blocked this slice. Existing dependencies remain unchanged.

Admission permits at most eight independent windows with one per run, 1000 aggregate RunEvents, and 32 distinct evidence locations across supplied and missing references. Each window explicitly supplies run ID, exact event tuple, cursor, has_more and up to 32 location UUID references. Window fields are captured once and the same event tuple supplies budget accounting and detachment. All event metadata is detached before projection can invoke timestamp code; UUID values are copied. Exact plain metadata dictionaries must have bounded actual DTO keys, all exact strings before any lookup, and original payload attributes/values are never accessed. Detached events receive fixed empty payloads. Invalid windows refuse the entire composition.

The report retains the shipped timeline's original/UTC timestamp metadata, event labels, attempt/run identities, terminal-looking and cleanup-label observation flags, supplied cursor and has_more claims. These are portable supplied observations, not a current journal read. `partial_windows` is true when any supplied timeline starts after zero or declares more events. Even when false, journal completeness remains explicitly not_attested_caller_boundaries_only. Terminal state and cleanup are explicitly not inferred from labels or absence. Each window's location relationship is caller_supplied_not_attested; the composer does not infer relationships from raw event payloads.

An evidence input supplies an exact Location DTO, optionally an exact Artifact DTO and exact immutable original bytes. Required DTO metadata is copied and revalidated strictly, including nonzero identities, digest formats and shipped location conventions. Byte locations are half-open with no encoding; line locations are one-based inclusive with explicit UTF-8. Supplied coordinates are capped at signed 63-bit end values. Artifact digest must match the location digest and byte extents must fit its declared length. Inconsistent identities, lengths, hashes or extents are fixed refusals, rather than silently downgraded results.

Each supplied evidence body is bounded to 1 MiB, with 4 MiB aggregate. With an artifact and full bytes, exact length and SHA-256 are checked; byte extents use that length, and line extents additionally require whole strict UTF-8 and LF/CRLF line counting with no display normalization. Successful checks produce verified_supplied_bytes. A valid location without original bytes remains supplied_unverified, regardless of an optional artifact declaration. A referenced location absent from the supplied set is emitted as missing with no fabricated association, digest or coordinates. `unresolved_evidence` distinguishes those unresolved entries. No inaccessible bytes are acquired or guessed.

Verification covers supplied content identity and location extent only. It does not attest to association-to-artifact provenance, authority/access, original acquisition, relationship to the run, completeness or an investigative/generated claim. Those association relationships remain not_attested and claim_verification remains not_performed even when all supplied bytes verify. No claim text is accepted or generated. Reports contain no evidence bodies, excerpts or raw journal payloads.

Frozen results contain immutable portable windows and locations, sorted by canonical run/location IDs with sorted reference lists. Reordering independent supplied inputs does not alter canonical ASCII JSON or its domain-separated SHA-256 identity. Every result is serialized before return to enforce a 256 KiB ceiling; overflow refuses without a partial report. Only fixed public error taxonomy/messages leave the public wrapper, raised after dependency handlers with absent context/cause. Report identity attests only to deterministic report bytes, not to their truth or external verification.

## Executed focused evidence

The existing installed scheduler Python environment ran one synthetic module with rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/investigation -p test_portable_report.py -v
Ran 8 tests in 0.198s
OK
```

Eight passing tests cover verified/unverified/missing reference distinctions and partial windows; deterministic window/evidence/reference ordering; empty windows and terminal/cleanup observation limits; strict UTF-8 line and exact byte extents with invalid-body/digest/length refusals; duplicate/invalid windows, references and uninitialized records; original payload access guards and a colliding metadata key with no equality callbacks; exact eight-window, 1000-event, 32-location and serialized-report bounds; and exact 1 MiB/4 MiB evidence byte budgets with invalid DTOs. The real shipped projector and evidence validators were exercised with newly supplied inert synthetics. There were no failed attempts, corrections or reruns.

Only the three assigned new files were written: the portable report contract, focused test and this proof. No user data or unowned source was changed. No file acquisition, live journal/DB/API, provider, scheduler, service/runtime, network, command/subprocess, installation, Git or hosting operation occurred. No temporary resources remain. Exact hashes are reported separately to Main to avoid a self-referential proof hash. Main owns independent review, integration and required CI; those gates are not claimed complete here.
