# Personal 6 on Windows

## Single entry point

Run **OmniForge.cmd** from the separately trusted controller folder. It starts the pinned interpreter and controller without an action. Select a numbered action or press Enter to leave. Verify checks the complete package. Diagnose checks the locked local engine, space and port without opening the stores. A missing optional viewer can still allow browser use. Both update and return guides are read-only. Neither changes the active installation.

Backup requires at least 21.875 GiB free on the local volume. Restoring an existing archive requires at least 60.625 GiB there and 40 GiB in the engine. Allow 76.625 GiB before creating a maximum-size archive and recovering it on the same volume. Every backup requires typing `BACKUP` because the backing volume for a future recovery is unconfirmed. An archive remains unverified until reopened independently.

For restore, press Enter for the current profile volume or supply one different fixed local drive letter. Confirm the Windows drive that actually backs Docker data using the operator's installation record. If unknown, stop. A separate backing volume also needs 40 GiB free. The controller creates a new protected recovery directory on the target, accepts no web path and rechecks the selected volumes before the first write. Keep the complete recovery handle including any drive prefix. Use that handle for subsequent opening and backup. Keep separately held key material away from the archive and recovery destination. Never clear a pending marker by hand.

**Training browser disabled.** Review can open saved recordings. New fixed browser observations remain unavailable because cancellation and timing did not qualify under contention. Keep this optional exercise deferred. A future independently verified build is required to enable it.

Use this guide with an isolated **synthetic** installation and a local account. Keep earlier launchers, stores and recovery readers intact. This package provides no authorization to inspect a personal installation, enroll a live identity, enable providers, change a default launcher or transfer ownership. Clean-host and device-loss recovery require their own evidence. A rehearsal cannot establish personal readiness or acceptance.

If the controller reports `destination_published_source_proof_unconfirmed`, the recovered copy already has a launch pointer. Keep both copies and the recovery handle. Keep the source stopped. Reconcile its verification record with the new copy before relying on Home. Never reuse the destination or remove a pending marker.

## Before starting

1. Use a dedicated Windows x64 test account on an authorized disposable machine or VM. Confirm that its Personal 6 profile is empty or belongs to this exercise. **Start offline reuses an existing primary profile.** If the account or data is unfamiliar, stop before launching.
2. Stage trusted offline installers and the approved package from independently verified media. Provide Windows Python 3.11 x64 with the Python launcher, a local browser, virtualization and Docker Desktop with its Linux engine and trusted `docker.exe` available to this account. Match the packaged Python environment's base interpreter. Keep the locked runtime and offline dependency cache together. A checkout, development tools and online package resolution should be unnecessary. WebView2 is optional for the supervised desktop viewer.
3. Confirm the local engine uses `dockerDesktopLinuxEngine` and has the **linux/amd64** PostgreSQL image with local image ID `sha256:32ebb7185baf2c9d38f91684417d140c0745aeff5082dfbb62edb330c2af6197`. Use the approved offline image archive and verify the imported ID. A tag alone cannot identify it. Keep the machine offline. Never substitute a remote engine, pull a replacement or direct the app to an existing database.
4. Reserve loopback port **8827**. Workbench and Personal 6 share that port. Stop any prior owned session normally and confirm shutdown of both history and core. Use one launcher at a time. Leave unidentified processes alone.
5. Budget each physical volume separately, including Windows, Docker data and archive storage. Require free space of at least **125% of all simultaneous new allocations**, rounded up. Include prerequisites, candidate, staging, indexes, logs, retained failed attempts, independent restore and a later backup. Never count source space as reclaimable. The controller's 1 GiB minimum on the release volume for actions other than verify is only a floor. A single encoded archive cannot exceed 16 GiB. Stop if capacity or archive fit is unknown.

## Establish trust before opening a profile

Put the matching `personal-<10hex>` and `trusted-<10hex>` directories side by side on a fixed local volume. The suffix is the first ten hexadecimal characters of the pinned source commit. Preserve names, ordinary files and directory structure. Avoid shares, linked files, junctions, synchronization and folders writable by other users. Keep notes and downloads outside both directories.

Independently authenticate the **trusted** folder, including `controller.py`, `trusted.json` and every shortcut, against your separately held distribution record. Compare the full source commit, tree, sequence **6**, edition `personal-workbench-v1`, schema `0019_workbench_sessions`, image and file digests with the approved release. Keep the trusted originals protected apart from the installed pair. The adjacent copy and local hashes alone cannot establish publisher identity or exclude an older build with the same sequence.

Run **OmniForge.cmd** and select **Verify release** in the trusted folder. The equivalent command from that folder is

```text
py -3.11 -I -S -B controller.py verify
```

Expect `Verified Personal 6` and the correct commit prefix, then a successful exit. This checks the package inventory before loading candidate code and opens no profile. It does not test host readiness, database contents or recovery. Each other action repeats the integrity gate. Never launch the application executable, bundled interpreter or `launch.py` directly.

| Menu option | Single controller mode | Scope |
| --- | --- | --- |
| Verify release | `verify` | Complete package |
| Start offline | `browser` | Primary, browser first |
| Desktop viewer | `desktop` | Primary, optional viewer |
| Open recovered copy | `recovery` | Existing verified recovery ID |
| Back up stopped copy / Restore into new copy | `backup` / `restore` | Same Windows protection context |
| Protect with separate key / Restore with separate key | `offline-save` / `offline-open` | Separate recovery material |
| Synthetic rehearsal | `rehearse` | Fresh complete synthetic sample |
| Pause sample / Resume sample | `pause-sample` / `resume-sample` | Deliberate interruption and explicit continuation |
| Diagnose prerequisites | `diagnose` | Local engine, capacity and loopback |
| Update rehearsal guide / Return guide | `update-help` / `return-help` | Read-only guidance |

## Start, check and stop

Choose **Start offline**. Wait for **Ready** before opening [local sign-in](http://127.0.0.1:8827/login/). Read the private setup file identified by the launcher for first sign-in only. Create a local test login. Keep codes and passwords off the command line and out of support reports.

Check **System health** and **Release summary** on Home. Confirm Personal 6, Personal workspace, available storage, previous clean stop and last independently verified backup. Open **Release and recovery** for the current stage, checkpoint, blockers, next action and return route. Unknown means no confirmed value. A prior verification time says nothing about subsequent changes or whether the archive is still available. Refresh reads status only. Inspect the redacted preview locally before considering any separate disclosure.

Save the fixture and settle active tasks and editors. Close the browser tab and press **Ctrl+C once** in the launcher. Wait for the launcher to finish and confirm both owned stores stopped cleanly. Closing the tab alone leaves the host running. For desktop, close the supervised viewer and confirm host exit. Check the previous stop on the next start. Keep optional integrations, external identities and AI disabled.

## Protect and reopen a stopped pair

1. With the owner session and writers stopped, choose **Back up stopped copy**. Acknowledge with `BACKUP`, then enter `primary` or the full recovery handle of the source. Keep the returned archive filename and SHA-256 in a separate private record. The local backup folder is separate from both profiles under Local AppData. A new archive is **unverified**.
2. Leave the source stopped. Choose **Restore into new copy**. Choose the destination and confirm the Docker data drive first. Enter the filename including `.ofbackup` and its recorded 64-hex digest. Press Enter at the availability question, then identify the same source. Use `LOST` only for an actually unavailable synthetic source. All four original engine resources must be confirmed absent. That route cannot record verification against the missing source.
3. Record the new recovery ID privately even if interrupted. Every restore needs an unused destination. Wait for **Verified independent restore**. Never start a partial copy or reuse an interrupted destination.
4. Choose **Open recovered copy**, enter that ID and complete fresh local setup. Reopen the expected case, both originals, exact citation and an eligible draft. Recheck access and verify no old task, editor lease or connector resumes. Stop cleanly. Retain the launcher and matching reader.

This protects the eligible history and core data, including database drafts and verified artifacts. Login, setup and recovery codes, provider access, runtime settings, executables, scratch space, derived indexes, local jobs and connector queues require separate treatment or remain excluded. A portable v5 case is useful for explicit preview and import into a new case. It omits drafts and cannot replace the stopped pair.

### Separate recovery material

Normal backups require the original Windows user protection keys. A login reset cannot replace those keys. For the separate-key exercise use **Protect with separate key** with the same stopped-source selection. At the prompt enter only the letter of a different protected local volume, without a colon. Use owner-controlled removable media with compatible private permissions and independent protection. The controller creates a matching 32-byte key in `OmniForge-Recovery` on that volume. It saves the **archive in the local backup folder**, not on the key volume.

Retain a separately protected copy of that archive, its original filename and the independently recorded digest away from the key. Keep the media apart and offline. **Restore with separate key** expects the archive in the private backup folder and the corresponding key on the prompted volume. Follow the same independent restore and reopen checks. If permissions, key or digest fail, preserve both and stop. Never expose key bytes, weaken permissions or fall back to plaintext. A second drive letter does not prove an independent failure domain. **Device-loss recovery remains unqualified** until a clean account without the original Windows profile can recover and reopen the sample under reviewed custody procedures.

## Rehearse without switching

Initialize the disposable primary once, sign in and stop it cleanly. Choose **one** route per fresh primary.

- **Synthetic rehearsal** stages the built-in sample in an isolated copy and compares it.
- **Pause sample** starts a fresh sample and stops after the first batch. Confirm no cases were published. Record the displayed rehearsal ID and supply that ID to **Resume sample** on the same primary. A fresh attempt gets its own ID and retains the interrupted copy. Refreshing the browser cannot resume it.

Look for the second occurrence in B.txt to be verified. The rehearsal checks bytes [28, 40) and records a protected comparison for the current owner, workspace and generation. It does not convert a personal source or switch launchers. Reopen the primary and check converted, archived, excluded, unsupported and conflicting counts separately. Review every exclusion. Unexplained differences, stale receipts or unknown ownership block progression. Preserve the original attempt and use an independent fresh fixture when a new run is needed.

## Repair, return and incident response

| Symptom | Safe action |
| --- | --- |
| Wrong build, unexpected module, changed launcher or missing file | Stop. Retain the suspect pair and obtain an intact matching pair from independent custody. Never rewrite the receipt, edit the expected hash or copy individual binaries over a profile. |
| Interpreter, engine or image unavailable | Restore the matching offline prerequisite, validate it and repeat verification. Preserve Docker volumes. |
| Viewer unavailable | Use browser mode if its integrity gate passes and the absence is understood. Full verification and desktop require the viewer executable. A missing viewer file is a package defect even when browser mode is usable. |
| Busy port, uncertain stop, interrupted restore or access refusal | Identify the owned session and reconcile locks, receipts and both store states privately. Leave incomplete profiles closed. Never remove locks, force a process exit or relax permissions to proceed. |
| Space, integrity, comparison or recovery failure | Preserve both timelines and all partial copies. Recalculate capacity, confirm artifact custody and arrange a fresh isolated attempt only after diagnosing the failure. |

For a compatible update, retain the pinned working build. Verify a separate candidate pair and use a freshly restored **recovery ID** with the matching reader. Two Personal 6 folders under one account share the primary location. A new folder alone provides no isolation. Require a controlled same-schema comparison and an independent health probe. Do not downgrade or open a working store with a different binary. A new schema needs its own qualified migration and recovery procedure.

Before any simulated return, stop the candidate, preserve a separate export of later work and independently restore a fresh full candidate backup. Reopen new files, edits, retests and drafts. If the candidate runs again, repeat capture and verification. Confirm the earlier launcher against its own unchanged synthetic stores. Keep the newer reader and state separately recoverable. No merge or automatic fallback occurs. If either timeline is uncertain, pause writes to both.

Record time, stage, build, last durable checkpoint and failure class. Distinguish a known refusal from an unknown outcome. Preserve evidence privately, reconcile actual state, make one meaningful correction and verify the affected boundary before retry. Share only reviewed redacted summaries. Never publish paths, IDs, raw logs, credentials, keys, archives or case content.

## Owner maintenance

- Retain the paired distribution, independent trust record, matching source revision, inventory, dependency register, notices, offline prerequisites and all required recovery readers. At each update reconcile shipped files with `dependencies.json`, lockfiles and notices. Record component, origin, version, digest, shipped or build-only role, license, modifications, removal impact and replacement procedure. Review transitive packages, Python metadata, image and external runtime terms separately. Escalate unexplained gaps before redistribution.
- Keep a private record of repository owner, branch, administrator and recovery responsibilities, issue triage and optional backup contact. Confirm the owner can recover account access, obtain source and artifacts, inspect required checks and arrange a pinned rebuild or replacement. Grant no automatic access. Keep recovery material outside the repository.
- Leave ownership and public visibility unchanged. Before any separate visibility decision assess forks, existing copies, inbound links, package consumers, automation permissions, required checks, release access and recovery of collaborators' access. Record the decision and exceptions privately. Prior public copies cannot be recalled. Signing, binary publication and ownership transfer each require separate decisions.
- Use the support matrix in `docs/personal-support.md` and the blank qualification form in `docs/personal-clean-host.md` from the matching source. Keep failed attempts and unsupported profiles visible. Prepared-host evidence alone leaves clean-host qualification open.
