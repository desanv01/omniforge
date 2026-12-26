# Workbench recovery on Windows

Use this rehearsal only with an isolated, synthetic Workbench installation. A v5 case file covers a single case and omits drafts. This separate backup covers both installation databases, committed artifact bytes, database-resident Review drafts, the case owner ID and the fixed initialization settings needed on first launch.

## Before starting

- Close the application normally. Both owned databases must have exited cleanly. A busy operation lock, unknown shutdown, active task, pending publication or uncertain store identity blocks backup. Settle it in the original application before retrying.
- Confirm that the installation has exactly one enabled workspace for its paired owner. A reviewed or pending case restore blocks backup and recovery. Never carry a preview approval to a different installation. Reconcile the original operation before retrying.
- Finish or cancel unexpired Review plans. A running action, cancellation request or pending cleanup blocks the transfer even after its deadline. Wait for confirmed settlement in Review. Expired plans are interrupted on restore.
- Use the same Windows account and machine, the same compatible Workbench release and an approved private local drive. The source profile and archive directory need the launcher's owner-only protected ACL. Choose an unused archive filename outside all profiles. Keep a previous verified file independently.
- Use the release Python environment with the locked e5-oidc cryptography extra and the pinned local Docker Desktop PostgreSQL image. The container must provide pg_dump and pg_restore. No image or dependency is fetched by the backup command.
- Allow room for the archive, two new volumes and a full second copy of the artifacts. This version caps a backup at 16 GiB and each database transfer at five minutes. It does not estimate available Docker volume capacity.
- Use only an archive created by this launcher for a trusted local profile. A database restore can recreate stored functions and triggers. Never supply a downloaded dump, an untrusted receipt or an archive whose provenance is uncertain.

## Create and rehearse

Run these commands from the release's rebuild directory in PowerShell. Supply absolute paths in the variables. The launcher prepares a private empty archive directory before this procedure. Use a new destination path with an existing parent. A previously prepared or partially restored profile is occupied.

~~~powershell
$saved = & $python -B -m infra.core.workbench_backup create $source $archive | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $saved.status -ne 'created') { throw 'Backup incomplete' }
$saved
~~~

Keep the returned SHA-256 separately in the approved private recovery record. The initial result has verified set to false. The launcher acquires the application lock and starts each database separately for private maintenance. It streams a logical dump, verifies shutdown, compares artifact sizes and hashes, then reads back the complete protected file. Staged duplicates of committed originals are omitted.

~~~powershell
$test = & $python -B -m infra.core.workbench_backup restore $archive $newRoot $saved.sha256 --source-root $source | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $test.verified -ne $true) { throw 'Recovery unconfirmed' }
& $python -B -m infra.core.workbench_backup status $source
~~~

The complete authenticated stream is checked against the supplied digest before provisioning. The independent installation has two new container and volume IDs, database passwords, pairing tokens and setup material. It starts with only a `restore.pending` marker. Restore compares the ordered row hashes of each retained table against the source, verifies the initialization markers, checks each restored blob on disk against its database commitment and confirms clean shutdown. It rebinds the core owner to the new pairing, rotates grant generations and invalidates old approvals. Exactly one enabled workspace must receive a fresh generation, which is checked again under the retained owner ID.

The transfer excludes database ownership and access lists. The source must have owner-only access to the OIDC binding tables and functions. Restore reapplies the fixed migration restrictions on those objects, including the privileged history recorder, and checks for additional grants. Unexpected privileges on either side stop verification. The launcher publishes `personal.json` only after verifying the destination and its protected receipt.

Only successful independent recovery produces the protected verification receipt. With the source argument, the source must match the archive and be stopped. Without that argument, recovery can proceed after loss of the original profile and only the fresh destination receives proof. Status reports the digest and UTC time of the last successful rehearsal. It does not establish that the file is still available, covers subsequent changes or has passed an application walkthrough.

Install the matching verified Workbench executable independently at the restored destination. Start the separate recovery profile on its assigned port, set up the owner using the new code and enroll new recovery material. Reopen the synthetic evidence and compare citations and drafts. Do not resume optional connections.

## Protection, exclusions and interruption

Each backup uses a fresh AES-256-GCM key protected with current-user Windows DPAPI. Authenticated chunks bind their position to the file header. Losing the Windows account or its DPAPI keys may make the archive permanently unreadable. The SHA-256 receipt cannot replace those keys. Keep the original installation until an independent rehearsal succeeds. No cross-machine recovery, remote vault or cold archive is qualified here.

The archive omits executables, raw database passwords, setup codes, pairing tokens, JWT keys, session folders, local authentication and recovery settings, private launcher configuration and scratch files. Only fixed seed markers are reconstructed from Go settings. The database contains private records and inert historical digests. Keep the file and verification receipt private. This offline profile refuses enrolled providers, connected source configurations and active or uncertain work that cannot safely be resumed.

On interruption, leave both the original and any partial output in place. Never install an executable in a destination with restore.pending, reuse a failed path, or promote a partial archive. Confirm that owned resources stopped cleanly, investigate the reported code and retry with a new path. Preserve the last verified archive and the previous binary. For an upgrade trial, change only a restored copy. If migration fails, keep newer work with that copy and reopen the untouched original with its matching binary. A rollback never copies newer database files into an older installation.
