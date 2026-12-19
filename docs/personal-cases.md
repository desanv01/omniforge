# Personal Cases on Windows

Use one browser session for the existing OmniForge interface and the new evidence workspace. This opt-in profile starts a Go application, a private Python case service and two separate local PostgreSQL databases. It never attaches an earlier installation automatically. The historical tab reads the Go database **in this profile**. It starts empty on a clean install.

## First installation

Use a trusted Windows account and a private local drive. Run PowerShell 7 at the repository root with Go 1.27.5, Node 24 and npm, uv, Python 3.11 and Docker Desktop's Linux engine available. The [Windows profile](../rebuild/docs/phases/windows-local-install-proof.md) requires a locally verified linux/amd64 PostgreSQL image with this exact image ID. Check it before building.

```powershell
docker --host npipe:////./pipe/dockerDesktopLinuxEngine image inspect --format '{{.Id}}' sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197
$root = Join-Path $env:LOCALAPPDATA 'OmniForgePersonal'
./scripts/personal.ps1 -Action Prepare -ProfileRoot $root
```

Prepare requires an absent root with an existing parent. Avoid links, synchronized folders and shared drives. Use a dedicated checkout. Preparation installs locked dependencies, builds the static Next.js interface into Go, and creates two stopped database containers, their volumes, private storage and setup material. Leave the checkout available for the Python service. If preparation reports an incomplete installation, preserve its files and inspect the profile before taking further action. Never rerun Prepare against an existing root.

## Start and stop

For a prepared installation, open PowerShell 7 at the repository root and run the following.

```powershell
$root = Join-Path $env:LOCALAPPDATA 'OmniForgePersonal'
./scripts/personal.ps1 -Action Run -ProfileRoot $root
```

Wait for the ready message and open [the local sign-in page](http://127.0.0.1:8787/login/). If that port is occupied, use `-Port 8788` and the printed URL. Stay on that exact loopback origin. Do not forward or expose the port. On first use, open `setup-code.txt` privately inside the profile, enter the setup code and choose the owner password. Keep all profile files private. Never paste their contents into a ticket, log or chat.

After setup, use the password only. Logging out or changing the password retires the session. Sign in again after restart. The same-origin browser session expires after eight hours. The service token stays behind the Go interface. The browser connects over local HTTP, and Go verifies the private service's temporary TLS certificate. This assumes a trusted local workstation.

Save your work and press Ctrl+C once in the launch terminal. Wait for the launcher to return. It stops the services it started and retains the data. Never use global container shutdown or cleanup commands for this profile.

## Walk through a case

1. Open **Cases → New workspace → New case**. Enter a title and objective. **Historical** displays independent and finding-linked records from the profile's Go database, with original export and read-only detail in this screen.
2. Upload a UTF-8 text or JSONL file. A committed attachment has its own origin. Intentionally uploading identical bytes again produces another origin. If a write is unconfirmed, use the provided retry action to preserve its operation key.
3. Select the files and search for literal, case-sensitive text. Open a specific occurrence. Inspect its highlighted source, original hash and byte interval. The end offset is excluded.
4. Save an observation, reload and choose **Reopen citation**. An owner note stays unverified. A quote alone cannot establish its interpretation.
5. Download the Markdown report and the portable JSON package. The package contains the originals. Protect it like the source evidence. Keep an independent copy and digest for recovery. A package checksum detects a mismatch and does not authenticate an unknown author.
6. To recover, stop the source profile. Prepare and run a **different empty profile** with the same instructions and a new root. Set up its owner. Choose **Restore package**, preview the package, verify the destination, confirm, then reopen the saved note and compare its origin and byte interval. Identical replay must not duplicate records. Retain the source and package until the result has been checked.

### Current limits

Each upload is limited to 25 MiB. Search accepts at most 32 selected files, 128 KiB each and 1 MiB combined. Packages support one case, 64 distinct files, 128 origins, 128 notes and 64 MiB of originals, subject to a 96 MiB encoded package limit. Keep these limits in mind before relying on portable export. Restore supports an empty destination or an exact replay. Live grants, login details and installation configuration stay outside the portable case. Full installation backup and historical migration are separate operations.

## Recovery and rollback

Normal startup tries to finish up to 20 eligible pending uploads, oldest first. If an upload still shows as pending, refresh the case and check available disk space. Save the original file and operation details. A pending attachment cannot be used as committed evidence. If it stays pending after a clean restart, preserve the database and staging files for reconciliation. Avoid manual renames, editing database rows or starting a second unrelated upload to repair the first.

If the core becomes unavailable, existing historical records remain accessible. Pause new writes. After a clean stop, use the following to start the Go side and its database alone.

```powershell
./scripts/personal.ps1 -Action HistoryOnly -ProfileRoot $root
```

Use **Historical**. Return to normal mode with Ctrl+C followed by **Run** when the issue is resolved. For an unexpected shutdown, inspect both local profiles before starting again.

```powershell
Push-Location rebuild
try {
    ./.venv/Scripts/python.exe -B -m infra.core.install_profile status (Join-Path $root 'history')
    ./.venv/Scripts/python.exe -B -m infra.core.install_profile status (Join-Path $root 'core')
} finally { Pop-Location }
```

If a service remains running or its identity or shutdown is unconfirmed, preserve the state for reconciliation. The launcher refuses to adopt an independently running database. Keep both database volumes, profile files and artifact storage together. To return to an earlier standalone installation, stop the personal launcher, keep the new profile intact and use the earlier application with its own original configuration and storage. Never point the older application at the new core database or attempt a schema downgrade.
