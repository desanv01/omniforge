# Offline Workbench update and return

Keep the working installation and its launcher. Rehearse an update in a separately restored Workbench profile with its own stores and executable. The readiness helper never downloads a release, installs code, moves data, migrates a store or selects a launcher. The caller runs a separate authorized health check.

This path supports two distinct builds of the **same Workbench edition and supported schema**. It refuses unknown schema versions, downgrade attempts and earlier product editions. A future schema transition needs a separately qualified migration and backup reader. Do not use this procedure for personal data migration.

## Accept a candidate

1. Obtain the two release sequences and executable SHA-256 values from independently verified release manifests. Pin the supporting runtime, dependencies, license inventory and database image in the release process. The helper checks the installed executable bytes against those pins. It cannot establish publisher identity from a hash supplied by an untrusted caller.
2. Cleanly stop the original. Make a protected Workbench backup outside both profile roots. Restore it into a **new** profile with the original passed as `source_root` so both protected proofs identify the same independent recovery. Leave the original stopped. Keep the archive in its private directory on the machine and account that can unprotect it.
3. Place the separately verified candidate executable only in the restored profile. Treat any failed or interrupted preparation as incomplete. Leave the original intact. A pending restore has no authority to launch.
4. Call `workbench_update.accept`. Its trusted probe opens the candidate, verifies authenticated health, reopens the disposable case, checks the expected citation and stops cleanly. Only an `accepted` result authorizes the caller to offer the candidate for a separate, explicit launch. The private acceptance receipt lives in the candidate root. No launcher pointer changes.

If a check fails, keep both profiles and all backup files. The previous build remains available in its original location. Never point it at the candidate's stores. If the original was opened again before acceptance, make a fresh backup and restore to another empty destination. An interrupted receipt write can leave an unreferenced private staging file. A completed receipt is never overwritten by a retry.

## Return to the previous build

1. Stop the accepted candidate. Create a **new** compatible protected backup of its current work after acceptance. Independently restore this backup into another unused profile, passing the candidate as `source_root`. Keep that archive and the candidate installation. If the candidate runs again, repeat the backup and verification.
2. Call `workbench_update.rollback` with both original build pins, the original archive and the newer verified archive. The probe now checks the **previous binary against its own original profile**. Newer work stays in the candidate profile and its independently verified archive. It is never imported into the previous installation.
3. Only after `rollback_ready` may the caller offer an explicit return to the previous launcher. Neither readiness result switches anything automatically. Preserve the newer executable, runtime and backup reader with the newer work.

## Launcher contract

The helper is in `infra.core.workbench_update`. Use absolute canonical local paths and the existing Windows profile adapter. Keep the two roots disjoint. The trusted launcher supplies the callback directly. Do not expose user-supplied booleans, evidence objects or executable paths as a substitute for the probe.

```python
from infra.core import workbench_update as update

previous = update.Build(previous_sequence, previous_exe_sha256)
proposed = update.Build(candidate_sequence, candidate_exe_sha256)
backup = update.Archive(original_archive_path, original_archive_sha256)

def check(root, build, archive):
    # Launcher-owned synthetic probe. Return only after both stores stop.
    result = probe_and_stop(root, build)
    return update.evidence(
        root, ports, build, archive,
        authenticated=result.authenticated,
        case_reopened=result.case_reopened,
        citation_verified=result.citation_verified,
    )

options = dict(previous=previous, proposed=proposed, backup=backup, check=check)
decision = update.accept(original, candidate, ports, **options)

# Later, following a separate decision and verified backup of newer work.
newer = update.Archive(newer_archive_path, newer_archive_sha256)
return_decision = update.rollback(original, candidate, ports, newer=newer, **options)
```

`probe_and_stop` represents the launcher's own authorized check. Both callbacks receive the **original archive** for the cited case. The helper releases profile locks during the callback. It then repeats the executable, store, proof, archive and artifact checks under both locks. Probe evidence binds the target profile, release, archive and exact stopped container observations. The probe's clean stops must be later than the most recent required independent verification. Evidence captured earlier can be reused only if those identities and stop times still match.

Keep the Windows, Docker and archive filesystem clocks synchronized. The current backup's source stores must have stopped during backup creation, before final archive write and independent verification. A clock disagreement, a later startup, an unreadable archive or an uncertain stop blocks readiness. Resolve the underlying issue and repeat backup and verification. Keep the original and restored copies under exclusive local custody throughout the rehearsal. Protected receipts use the current Windows account. They are local evidence and confer no remote authority.

## Evidence limits

The synthetic contracts use fake profile locks, stop observations, database contents and protection. They exercise real backup framing, interrupted publication, malformed and mismatched proofs, changed binaries and artifacts, later activity, downgrade refusal and return with newer work preserved. Actual Windows protection, authenticated launches, interrupted migration rehearsal, device-specific runtime compatibility and a fresh-machine installation require separate release evidence.
