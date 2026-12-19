# OmniForge rebuild

For the integrated Windows application, use the [Personal Cases guide](../docs/personal-cases.md). The instructions below describe the separate rebuild environment.

OmniForge is being rebuilt as a personal evidence and investigation workspace.
This Phase 1 foundation provides a local Python API, PostgreSQL case records,
explicit case grants, bounded artifact uploads, exact byte-range access and
recoverable artifact publication. A separate Windows credential adapter is ready
for provider integration. The React interface is under development.

The browser journey, model investigation, scheduler recovery and complete product
installation are still being implemented. An available API endpoint does not mean
those capabilities have passed their acceptance checks. Health reports process
liveness separately from dependency and capability readiness.

## Run the offline contract check

Use CPython 3.11 and uv. From this directory:

```powershell
uv sync --locked --python <python-3.11-executable>
uv run --locked --no-sync python -m services.api.smoke
```

The check uses an in-process client without a server listener, database or model
call. Dependency installation itself requires the package registry or a cache.

## Install and run the Windows local core

Run from the rebuild directory after the locked Python 3.11 setup above. Start
Docker Desktop with its Linux engine. The
[Windows local profile](docs/phases/windows-local-install-proof.md#supported-boundary)
requires the documented immutable PostgreSQL image to be present locally.

For a first install, set an absolute path that does not exist and whose parent
already exists. Choose a location outside the source tree and away from legacy
data. Keep the same path for every later operation on this installation.

```powershell
$ProfileRoot = Join-Path $env:LOCALAPPDATA 'OmniForgeCore'
uv run --locked --no-sync python -B -m infra.core.install_profile prepare $ProfileRoot
if ($LASTEXITCODE -ne 0) { throw 'Profile preparation unconfirmed' }

uv run --locked --no-sync python -B -m infra.core.install_profile start $ProfileRoot
if ($LASTEXITCODE -ne 0) { throw 'Database start unconfirmed' }

$PreviousConfig = $env:OMNIFORGE_CONFIG
try {
    $env:OMNIFORGE_CONFIG = Join-Path $ProfileRoot 'config.json'
    uv run --locked --no-sync python -B -m infra.core.migrate
    if ($LASTEXITCODE -ne 0) { throw 'Migration unconfirmed' }
    uv run --locked --no-sync python -B -m infra.core.bootstrap seed $ProfileRoot
    if ($LASTEXITCODE -ne 0) { throw 'Principal setup unconfirmed' }
    uv run --locked --no-sync python -B -m infra.core.doctor
    if ($LASTEXITCODE -ne 0) { throw 'Core health unconfirmed' }
    uv run --locked --no-sync python -B -m infra.core.serve --port 18080
} finally {
    $env:OMNIFORGE_CONFIG = $PreviousConfig
}
```

On an ordinary restart of the same installed version, reuse the existing private
root. Run the profile's `start` command, set the same config path, run the doctor,
and serve in the foreground on an available loopback port. Preparation and
principal seeding are first-install steps.

Stop the foreground API with Ctrl-C before stopping the database. Both commands
below operate on the same verified profile root. Check for a stopped database
and a clean exit after it has run.

```powershell
uv run --locked --no-sync python -B -m infra.core.install_profile stop $ProfileRoot
if ($LASTEXITCODE -ne 0) { throw 'Database stop unconfirmed' }
uv run --locked --no-sync python -B -m infra.core.install_profile status $ProfileRoot
```

The profile controls the PostgreSQL container. The API runs in your foreground
shell, binds to loopback, and disables access logs. Use the private `auth-token`
file through the application's connection flow or an Authorization Bearer
header. Keep it out of URLs, source, and diagnostic output. The local API token
and provider credentials serve separate purposes.

The [native Windows proof](docs/phases/windows-local-install-proof.md#native-windows-lifecycle-proof)
covers exact evidence readback after stopping and restarting the API and database.
The [backup and restore fixture](docs/phases/backup-restore-fixture-proof.md)
describes a separate quiescent synthetic drill. Upgrade, production snapshot
consistency, and credential/key recovery remain open.

## Evidence and verification

- [Core proof](docs/phases/core-proof.md): observed PostgreSQL/auth/artifact tests,
  isolation, exact versions and limits.
- [Credential-store proof](docs/phases/secret-store-proof.md): synthetic Windows
  lifecycle tests, identity scope and manual re-entry limitations.
- [Phase 1 plan](docs/phases/phase1.md): remaining browser/provider/scheduler proofs.
- [API and evidence contracts](packages/contracts/SPEC.md): lifecycle, origin,
  grants and error semantics. [OpenAPI](packages/contracts/openapi.json) and its
  generated client describe implemented endpoints.
- [Architecture decisions](docs/adr): selected boundaries and unverified candidates.

Artifact stages, including failed and replayed uploads, are retained. Quotas and
safe garbage collection are required before sustained ingestion. Publication
reconciliation has controlled fault-injection evidence. Full power-loss recovery,
live provider readiness, and scheduler recovery remain open.

Legacy source and history remain separate. Runtime data, credentials, imported
samples and private coordination evidence must stay outside tracked source. The
bundled generated client retains its upstream license notice in
`packages/contracts/generated/THIRD_PARTY_NOTICES.txt`.
