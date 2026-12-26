# Workbench on Windows

Workbench is a separate local edition for the case library, offline detection comparison and supplied Review evidence. Use the browser on IPv4 loopback. Leave earlier installations and their profiles intact. No external model, source or account is needed. This initial build requires an existing Windows development host with the locked web and Python dependencies, local Go toolchain, Docker Desktop and the pinned PostgreSQL image.

## First session

1. Build from this checkout using `scripts/personal.ps1 -Action PrepareWorkbench -ProfileRoot <fresh-directory>`. Preparation requires an absent profile. Use a private, local path. Keep the individual setup code private.
2. Use `-Action RunWorkbench` with the same profile. The browser port defaults to 8827. Use another fresh directory and explicit `-Port 8828` on both commands for a recovery rehearsal. A busy port or an earlier edition's profile prevents launch.
3. Visit `http://127.0.0.1:8827/login/`, set the local password once, then review Home. Check again after correcting a blocked dependency. History is a separate database. Its probe never opens a case. Storage reports the local free space and requires a 256 MiB write reserve. Preserve both stores on an uncertain stop.
4. Open Cases and create a case with an objective. Attach a small UTF-8 file, search a phrase, inspect the precise original range, select text and save a cited note. Return to the same passage and verify the citation after closing and restarting the application.
5. Sign out and stop the launcher with Ctrl+C. Wait for the databases to stop. To return to Review, start that separate installation with its own profile. Never point Review at Workbench data or make an in-place database downgrade.

## Boundaries

The entry point, edition marker, pairing and per-installation cookie must match. The private core requires the exact Workbench migration. The entry point exposes explicitly registered methods only. Status requires an active paired generation, carries no case data, and is capped at 64 KiB. A successful health check proves neither recovery nor connected readiness. Optional services remain off until separately configured and tested.

The test suite uses disposable profiles. Browser-only injected failure states exercise the display. The core integration fixture independently checks owner expiry during the probe, low-space refusal, actual case grants, citations, replay and restart. A portable case file contains unencrypted evidence and excludes drafts. Keep it private. It cannot replace a full installation backup.
