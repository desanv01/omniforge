# Windows local core profile

OF-P11-WINDOWS-LOCAL-CORE-INSTALL-A prepares one explicit Windows local core
profile. Status: **implemented with synthetic ports; actual clean installation
and lifecycle verification remain Main-owned and unexecuted by this worker**.
Only the new entry point, its synthetic test file and this proof are delivered.
Existing bootstrap, setup, dependencies and historical resources are unchanged.

## Supported boundary

Run from the delivered rebuild root with the already locked Python 3.11 runtime
and Docker Desktop Linux engine available. This entry point does not install
dependencies, start Docker Desktop, pull images, migrate a database or detach an
API process. It explicitly targets the local named pipe
`npipe:////./pipe/dockerDesktopLinuxEngine`; another engine/context is not an
automatic fallback.

The approved locally present image is the same bare immutable ID used by the
existing bootstrap:
`sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197`.
Preparation requires `image inspect` to return this exact `Id`, Linux and AMD64.
Creation uses this ID with `--pull never` and `--platform linux/amd64`; a missing
or different image fails. Repo-digest aliases are not required or substituted.

The explicit private root must be genuinely absent, canonical and absolute, with
an existing parent, outside and not enclosing source. Reparse/symlink ancestors,
commas and control characters are refused. No parent hierarchy is created. New
random UUIDv4 installation identity derives all resource names:

| Resource | Name |
| --- | --- |
| Container | `omniforge-core-<installation UUID hex>` |
| Persistent volume | `omniforge-core-<installation UUID hex>-data` |
| Database | `omniforge_rebuild_<installation UUID hex>` |
| Database role | `omniforge_rebuild` |

An exact named container/volume absence probe precedes creation. Only recognized
Docker not-found diagnostics count as absence; inaccessible engine, ambiguous
output or existing resource fails. There are no global container/volume lists,
resource deletion, prune, removal or silent reuse. Unique names avoid historical
bootstrap resources; they do not authorize a second live installation during
Main's single-profile acceptance window.

Before any credential bytes exist, Windows security APIs set root owner to the
current Windows SID and replace its DACL with one protected inheritable full
control allow ACE for that SID. The descriptor is read back, including owner,
protected-DACL control, exact ACE count/type/mask/SID and allowed inheritance
flags. Root protection must succeed before any file creation. Children inherit
that ACL and each known directory/file is checked again. Unrecognized or broader
ACLs fail closed. Native calls are not exercised by the synthetic tests, so actual
ACL correctness and Docker Desktop's ability to consume the secret bind must
still pass Main's Windows proof.

The root contains `postgres-password`, `auth-token`, `config.json`,
`resource-receipt.json`, persistent `operation.lock` and private
`artifacts/staging` plus `artifacts/blobs`. Password and token are independently
generated 64-character URL-safe random values. Neither value is printed or put
in Docker command arguments. PostgreSQL receives only the fixed
`POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password` environment value and a
read-only file bind. The JSON config contains the database URL and artifact root,
is ACL-private, and is admitted through baseline `Settings(database_url,
artifact_root)` without importing optional unmerged validators. Managed imports
are outside this profile's two-field config.

## Lifecycle commands and ownership

```text
python -B -m infra.core.install_profile prepare ABSOLUTE_NEW_PRIVATE_ROOT
python -B -m infra.core.install_profile start ABSOLUTE_PRIVATE_ROOT
python -B -m infra.core.install_profile status ABSOLUTE_PRIVATE_ROOT
python -B -m infra.core.install_profile stop ABSOLUTE_PRIVATE_ROOT
```

`prepare` creates the files, labeled volume and **stopped** container. The receipt
first records `preparing`, pins the root device/inode and local image ID, then
pins the volume declaration and exact newly returned container ID. It advances
to `ready` only after owned-resource inspection positively verifies exact
`created` status with `Running=False`. Even a correctly owned but unexpectedly
running or exited initial container is refused, without start/stop or deletion.
Interrupted/truncated or
partial state is preserved and refused by normal lifecycle commands; it is never
silently repaired or reported ready. The fixed port is chosen by a short local
reservation and is host-published only as `127.0.0.1:<port>:5432`. Docker start is
the final port-availability authority; reservation races fail without choosing a
replacement. PostgreSQL uses Docker bridge networking and the host publish is
loopback-only; this is not an outbound network isolation/sandbox claim.

Every start/stop/status first checks root identity/ACL, the strict closed receipt,
the exact config digest and regenerated expected two-field config, credential
format, artifact directories and lock ACL. A nonblocking Windows byte-range lock
on the permanent `operation.lock` serializes this profile's commands. It does
not globally lock Docker or other profiles. The operation revalidates state after
acquiring the lock, then checks:

- Volume name, exact ownership/installation labels, local driver/scope, absent
  options, and the pinned declaration including creation timestamp.
- Exact container ID/name, both image ID and configured image, exact labels,
  bridge network mode, no privileged/automatic removal/publish-all/binds/added
  capabilities/devices, and restart policy `no`.
- Exactly the named volume mounted read-write at the expected PG data path and
  exactly the supplied root password file bound read-only at the fixed secret
  path. Additional mounts fail.
- Exact host loopback port bindings, and actual network port bindings while
  running. Fixed PostgreSQL user/database/password-file environment values are
  required; inline `POSTGRES_PASSWORD=` is forbidden.
- Coherent created/exited/running status with no paused, restarting or dead state.

The persisted Docker ID is used for controls, never an unqualified name. Commands
do not open a SQL connection. `start` is idempotent for a positively owned running
healthy container and waits for the fixed TCP health check
`pg_isready -h 127.0.0.1 -p 5432 -U <role> -d <database>`. Explicit TCP prevents
the entrypoint's temporary socket-only initialization server from passing.
Readiness has a 90-second monotonic deadline and a maximum 60 probes; each CLI
invocation has a separate 35-second bound, and a final in-flight inspection pair
can run beyond the readiness deadline before it is rejected. Each child pipe is
capped at 1 MiB; readers are joined with fixed bounds and raw output is withheld.
Timeout/cancellation kills and waits for the owned CLI child; it does not claim
to cancel a Docker daemon operation that already happened. The receipt/resources
are preserved for a subsequent explicit status/stop.

`stop` requests Docker's 20-second graceful stop and requires observed stopped
state and container exit code zero before claiming `clean_exit`. Docker's own
timeout kill or an earlier unclean exit is `stop_unconfirmed`; it is not relabeled
clean. A never-started created container is reported separately. Neither normal
nor failed stop deletes the container, volume, artifact bytes or credentials.
Health means server readiness only, not authenticated SQL/schema/API readiness.

Successful receipts expose only installation UUID, observed database state,
health/shutdown metadata and `application: not_supervised`. Failures emit one
fixed `status: unconfirmed` and code, without root path, database URL, passwords,
raw Docker output or exception traceback. Ctrl-C returns fixed `cancelled` with
exit 130 after CLI-child settlement where applicable. An outer controller must
still distinguish an unconfirmed daemon result and inspect the exact resources.

## Explicit application setup and foreground serving

Main performs the actual clean locked installation separately. After independently
accepting prepare/start, an operator may use the existing shipped commands from
the rebuild directory. The following are **instructions, not executed evidence**:

```powershell
# $Python names the already verified locked Python executable.
# $Root names this exact new absolute private profile root.
& $Python -B -m infra.core.install_profile prepare $Root
if ($LASTEXITCODE -ne 0) { throw 'Preparation unconfirmed' }
& $Python -B -m infra.core.install_profile start $Root
if ($LASTEXITCODE -ne 0) { throw 'Database start unconfirmed' }
$PreviousConfig = $env:OMNIFORGE_CONFIG
try {
    $env:OMNIFORGE_CONFIG = Join-Path $Root 'config.json'
    & $Python -B -m infra.core.migrate
    if ($LASTEXITCODE -ne 0) { throw 'Migration unconfirmed' }
    & $Python -B -m infra.core.bootstrap seed $Root
    if ($LASTEXITCODE -ne 0) { throw 'Principal setup unconfirmed' }
    & $Python -B -m infra.core.doctor
    if ($LASTEXITCODE -ne 0) { throw 'Core doctor unconfirmed' }
    # After accepting doctor, run foreground; Ctrl-C settles this API process.
    & $Python -B -m infra.core.serve --port 18080
} finally {
    $env:OMNIFORGE_CONFIG = $PreviousConfig
}
# After the foreground API has stopped:
& $Python -B -m infra.core.install_profile stop $Root
& $Python -B -m infra.core.install_profile status $Root
```

Do not print the config/token files or put token values into shell arguments.
Use the existing application's explicit connection flow for the ACL-held token.
Check every setup/doctor result before continuing. This lifecycle supervises PG
only; it makes no API-process, schema migration, managed-import storage,
backup/restore, encryption or production readiness claim. No enrollment, provider
credential, legacy data or existing live configuration is involved in this proof.

## Executed synthetic verification

Existing Python 3.11.15, sibling on PYTHONPATH, bytecode disabled. One focused suite:

```text
python -B -m unittest discover -s tests/contracts/operations -p test_install_profile.py -v
Ran 8 tests in 0.883s
OK
```

All external ports were injected. Only disposable synthetic temporary roots and
locally generated synthetic credentials were used. Tests exercise prepare/start/
status/stop with byte-for-byte resource preservation; existing root/alias refusal;
partial provisioning preservation; duplicate config, changed root/config/ACL;
foreign container/image/label/mount/port/volume; readiness timeout; busy lock;
unclean exit; pre-existing foreign volume preservation; and fixed hostile-error/
cancellation CLI receipts. No Docker, native ACL, real credentials/config/data,
SQL connection, installation, service or network call was made.

Narrow source settlement review then found that the adapter's broad wait-error
handler would turn Ctrl-C into an ordinary failure after settling its child.
It now preserves KeyboardInterrupt after kill/wait, allowing the fixed exit-130
CLI boundary. One added changed-only regression used a wholly mocked Popen child:

```text
python -B -m unittest test_install_profile.InstallProfileTests.test_cli_child_cancellation_and_timeout_settle_before_diagnostic -v
Ran 1 test in 0.019s
OK
```

It proves timeout and Ctrl-C both kill/wait before diagnostic selection without
spawning a process. These observed results support source preparation only.
Main's actual locked clean install, Windows ACL readback, exact local Docker
ownership/mount rendering, migration/principal setup, authenticated API use,
stop/start persistence and final graceful settlement remain separate gates.

## V2 review corrections and final synthetic result

The independent v1 HOLD requested explicit TCP health arguments and positively
verified initial created/stopped state before a ready receipt. Both corrections
are limited to preparation. New tests assert the exact health command argument
sequence and use the real ownership validator over synthetic running/exited
states, proving that verified but unexpected initial states preserve resources
and the preparatory receipt without any lifecycle control. The revised suite
passed 11 tests in 1.033s.

A further Main review follow-up arrived after that run and requested receipt
replacement safety, an exact integer version guard and fixed malformed-argument
diagnostics. For each update of an existing receipt, the implementation now
exclusively creates a UUID-named temporary file in the same ACL-private root,
verifies its inherited ACL **before writing**, writes/flushes/fsyncs it, verifies
its ACL again and atomically replaces the prior receipt using `os.replace`.
The initial preparatory pointer precedes external resource creation. Failure
before replacement retains the prior pointer and any private staging file; no
global or automatic staging cleanup was added. An initial root-only failure can
still leave an incomplete initial file before any external resources exist.
This is process-level replacement behavior, not a power-loss/filesystem durability
guarantee; directory persistence and actual Windows replacement semantics still
need runtime acceptance.

Receipt version must have exact type `int` and value 1; JSON `true` is refused.
Malformed CLI arguments now emit only fixed `invalid_arguments`, with no reflected
argument content. Explicit benign `--help` retains standard argparse help under
the constant program name `omniforge-local-core`.

Small regressions inject staging fsync and atomic replacement failures and prove
the old pointer remains byte-for-byte intact, retained temporary files remain
private/caller-owned, and a later successful explicit replacement works. Hostile
unknown action/extra argument/missing argument inputs produce only the fixed
receipt without touching external ports. Version boolean refusal is included in
the existing closed-receipt test. One final revised synthetic suite was run:

```text
python -B -m unittest discover -s tests/contracts/operations -p test_install_profile.py -v
Ran 13 tests in 1.296s
OK
```

The earlier 8-test and changed-only cancellation results above remain the actual
v1 chronology; the 11-test result is preserved as the intermediate v2 result.
All thirteen final tests use injected/in-memory ports or disposable synthetic
temporary files. No native ACL, Docker, actual profile/data/config/credential,
SQL, install, service, network or Git operation occurred. Main still separately
owns Docker Desktop path normalization and all actual clean-install acceptance.

## V3 exact Docker Desktop bind representation

Main reported that its actual v2 Windows candidate passed native ACL setup and
resource creation, then correctly refused ownership because Docker Desktop
rendered the read-only secret bind Source differently. The returned value used
`/run/desktop/mnt/host/<lowercase-drive>/<unchanged Windows components>`.
Other checked labels, image, mounts, loopback/bridge settings and initial
created/stopped state matched. This is Main-reported runtime evidence; this
worker did not inspect or operate that candidate. Main retains the original
attempt and synthetic resource and owns a fresh-root native rerun.

V3 adds only that deterministic exact string alternative for an already
canonical, positively checked local drive secret path. For example, the
synthetic `C:\Synthetic\CaseSensitive\Profile\postgres-password` admits either
that exact original spelling or exactly
`/run/desktop/mnt/host/c/Synthetic/CaseSensitive/Profile/postgres-password`.
Only the drive letter is lowercased in the Desktop representation; component
case is preserved. There is no case-insensitive comparison, broad mapping,
normalization, path traversal resolution or filesystem open in the spelling
helper. UNC, drive-relative, slash-form Windows and traversal-bearing strings
receive no alternate representation. Original path compatibility remains exact;
the helper does not independently admit any new filesystem root. All existing
root, ACL, receipt, image, volume/container, readonly/destination, loopback and
created-state checks remain in force.

One focused regression used synthetic ports and the real ownership validator:

```text
python -B -m unittest test_install_profile.InstallProfileTests.test_exact_windows_and_desktop_secret_bind_representations -v
Ran 1 test in 0.066s
OK
```

It verifies both exact Windows and observed Desktop spellings and rejects changed
Windows/component/drive case, wrong drive/prefix, `/host_mnt`, forward-slash
Windows, duplicate separators, traversal/dot components, trailing slash and
nearby filenames. It also verifies that unsupported root spellings gain no
Desktop alias. Only disposable synthetic temporary resources were used; the
Windows drive root in this test is an inert PureWindowsPath and is never opened.
The v2 thirteen-test run above is preserved; no full fourteen-test run is claimed.
No actual Docker, native ACL, prior synthetic runtime resource, live root,
configuration, credential, database, service, network, install or Git operation
occurred here. Actual Desktop normalization and the fresh-root lifecycle proof
remain Main-owned acceptance gates.

## V4 owned lock-handle validation

Main reported that actual v3 preparation passed on a fresh ACL-private root and
left the owned PostgreSQL container created/stopped. Its subsequent status was
unconfirmed: the post-lock validation reopened `operation.lock` through a second
handle and Windows refused reading the byte covered by `msvcrt.locking`.
This is Main-reported evidence; the worker did not access or mutate that native
instance. Main retains the original failure and owns exact-instance positive
revalidation and subsequent lifecycle execution.

The native lock context now yields its already owned file handle. It validates
the named nonsymlink/non-reparse regular file and ACL, compares its device/inode
to `fstat` of the opened regular file, and checks exact content `b'0'` through
that handle before locking and again after successful acquisition. The offset
returns to zero for the one-byte lock/unlock. Lifecycle still performs its full
initial validation; after locking, it repeats root, receipt, config, credential,
artifact-directory and ownership validation, passing the held handle only for
the lock-byte read. It requires a non-null owned handle from the adapter.

Within the held context, lock metadata and ACL checks remain, but no second
handle opens or reads the locked bytes. The named file must still match the
held handle. Changed identity/content or ACL remains a fixed refusal. This does
not add lock-file removal, a lock bypass or a skip of post-lock config/resource
checks. Native instance files, credentials and resources are unchanged here.

One targeted synthetic invocation ran two regressions:

```text
python -B -m unittest test_install_profile.InstallProfileTests.test_held_lock_uses_owned_handle_without_second_named_byte_read test_install_profile.InstallProfileTests.test_lock_content_identity_and_post_lock_config_remain_checked -v
Ran 2 tests in 0.363s
OK
```

The locking port explicitly raises PermissionError for any second named lock
read while held. The real lifecycle completes status/start/status/stop/status
against synthetic Docker ports using its existing handle, without changing lock
bytes. The second regression proves malformed content and a mismatched handle
identity are refused and that a config changed after lock acquisition fails
before any Docker command. Tests use disposable synthetic temporary files only;
they do not call native msvcrt locking, ACL APIs, Docker or a live instance.
The fake lock adapter now yields its file handle to honor the same contract.
Earlier v1/v2/v3 chronology remains above; no complete sixteen-test rerun is
claimed. Main still owns all actual ACL/locking/Docker and full lifecycle proof.


## Native Windows lifecycle proof

Main reproduced the locked installation in a fresh Python 3.11.15 environment and ran the locked web dependency install and production build from the same source base. The first offline dependency sync stopped at a missing cached PostgreSQL wheel. A fresh sync using the locked registry dependencies succeeded, and both lockfiles retained their hashes.

The v2 native prepare attempt created a stopped synthetic database container but refused the Docker Desktop bind-source spelling. The v3 correction admitted the exact observed spelling and prepared a fresh protected installation. The v3 status failure was then reproduced and traced to reopening the locked byte. The v4 same-handle correction resumed that already-prepared synthetic installation and verified its initial state as stopped and never started.

The profile completed two PostgreSQL starts with TCP health checks. The shipped migration, local principal seed and install doctor ran successfully. A foreground loopback API refused an unauthenticated request, accepted an authenticated case and binary artifact import, and returned the exact original bytes with their SHA-256. After stopping the API and PostgreSQL and starting both again, the same case revision and exact binary evidence remained readable. Both API listener instances were settled. Both PostgreSQL stops reported clean exit; a fresh final status confirmed the database stopped. The synthetic volume and installation were retained.

This proof covers a clean local Windows core installation and restart. Upgrade, production backup consistency, credential recovery and optional components require separate evidence.
