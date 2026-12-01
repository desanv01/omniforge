# Supplied integrity evaluator proof

Assignment: OF-P05-SUPPLIED-INTEGRITY-EVALUATOR-A. Date: 1 December 2026.

The direct `services.worker.integrity_fixture.evaluate_integrity(manifest, supplied_bytes)` callable accepts the exact shipped CapabilityManifest type and exact immutable bytes. It reconstructs the three exact nested records and the manifest through existing validation before use, including forged frozen records. Manifest identity comes from the existing identity implementation. Existing manifest sources remain unchanged.

The calculation enforces the admitted actual input byte ceiling before hashing, compares both SHA-256 and declared length independently, and returns canonical ASCII JSON bytes. The closed receipt records schema version, manifest ID/hash, actual length/hash, both comparison flags, the combined match/mismatch verdict, and resource evaluation status. It never includes original content. The encoded receipt must fit the admitted output ceiling; a manifest with a smaller ceiling receives a fixed output-limit refusal. Refusals use fixed codes/messages, omit caller data and suppress underlying validation exception display.

CPU, wall time and memory declarations remain **not_evaluated**. Input/output enforcement is a reference calculation, not an isolated execution controller or resource guarantee. The digest is derived metadata of explicitly supplied bytes, not evidence of artifact acquisition, provenance, authenticity or live state. A mismatch is a comparison outcome rather than a refusal. This callable acquires no files or live artifacts and offers no caller-selected tool, command, scheduler, child process, network, hardware, DB or provider operation.

## Executed synthetic evidence

One focused suite executed using the existing scheduler Python environment, with the sibling rebuild on PYTHONPATH and `-B` to suppress bytecode writes:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/capabilities -p test_integrity_fixture.py -v
Ran 8 tests in 0.013s
OK
```

The eight passing tests cover deterministic closed canonical receipts and existing manifest identity; empty, binary and exact 1 MiB input; independent SHA/length mismatches; mutable/subclass/wrong input types and oversize input; exact serialized output ceiling and one-byte-below rejection; missing/top-level/subclass/nested invalid records; forged nested parameters, limits, privilege and manifest scalars; and explicitly unevaluated resource declarations. All inputs were synthetic in-memory values. No configuration, artifact, credential, DB or network read, installation, service/runtime start, Git or hosted operation was performed. There were no failed suite attempts or corrections during this assignment.

Owned delivery consists only of the new evaluator, focused test and this proof. Independent review and integration remain Main-owned; this evidence does not claim their completion.
