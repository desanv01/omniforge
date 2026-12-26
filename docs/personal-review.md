# Offline Review on Windows

Review uses its own profile, owner sign-in and two local databases. Keep earlier editions installed separately. Use only evidence you have permission to retain. The handbook exercise needs no external site, repository connection or model. Review treats supplied HTML, recordings and Python members as data.

## Start Review

For the packaged edition, start Docker Desktop in Linux container mode and run **Start Review.cmd** in the release directory. Wait for Ready, then open the printed loopback address. The packaged profile lives in `%LOCALAPPDATA%\OmniForge-Review-4`. Keep the launcher open. Press Ctrl+C once to stop and wait for clean shutdown before switching versions or copying a profile.

For a **source build**, follow the Windows and locked build prerequisites in the [Cases guide](personal-cases.md). From the repository root in PowerShell 7, choose a private path that does not exist yet.

```powershell
$root = Join-Path $env:LOCALAPPDATA 'OmniForge-Review-Training'
./scripts/personal.ps1 -Action PrepareReview -ProfileRoot $root
./scripts/personal.ps1 -Action RunReview -ProfileRoot $root
```

Use the local address printed by the runner. Review defaults to port 8817. Complete first setup with the code in the new profile's `setup-code.txt`. Never reuse a previous edition's profile or executable. For later starts use only `RunReview` with the same path.

## Check an exact match

1. Create a case, open **Review** and choose **Attach training files**. The preview treats the supplied HTML and Python as text. It selects the second occurrence of "Review ready" in each file.
2. Enter a reason and choose **Save link**. If refreshing the list fails after a successful save, use **Retry**. The original save is already recorded.
3. Choose **Open link**. Verify both passages, the reason and the half-open UTF-8 byte ranges `[48, 60)` and `[85, 97)`. Escape returns focus to the link.
4. Stop the runner with Ctrl+C, wait for shutdown and start the same profile again. Reopen the case and the saved link. The server checks current access and the original bytes on each open.

## Supplied recordings and an isolated observation

Select **Browser** and choose **Load training HAR** or a sanitized UTF-8 input. Check the preview, retained fields and omissions before choosing **Admit recording**. Declining saves no recording. Supplied times, HTTP statuses and redirect labels are assertions in the input. Open a saved recording to compare attempts, download the body-free HAR, archive or remove it. Private Review history requires a v4 package.

**Preview example** offers one fixed handbook document, only when the local Linux Docker engine and the exact pinned browser image are available. Review never downloads an image or falls back to an installed personal browser. Approval expires after 60 seconds. Each run uses a new non-root sandbox with network disabled, no host mounts and a read-only filesystem. Only the fixed GET can receive the bundled bytes. Check the receipt and **Activity** for settlement before starting another example. Cancellation prevents publication while the worker is still running. A cleanup warning requires resolution before reuse.

## Trace a finding and a reversible change

1. In **Source**, select the committed Python member. Give the repository a label and inspect **Preview snapshot** before **Commit snapshot**. This records the supplied set only. A label or supplied revision does not establish a connection to a repository.
2. **Open member** and search for the second occurrence of `Review ready`. Expect line 4 and bytes [85, 97). **Back to members** returns to the list. **Scan Python** checks syntax and wildcard imports within the displayed coverage. Read skipped reasons before drawing conclusions.
3. In **Findings**, open the note, mark it unresolved and save a reason. A review records an owner's interpretation. Retain contradictory evidence.
4. Open the member again. Choose **Prepare copy**, replace `from math import *` with `from math import sqrt`, add a reason and save the draft. Resume and inspect **Preview copy**. Only **Publish copy** creates a committed revision. A stale preview needs a fresh review. This exercise never runs the code.
5. Prepare another copy, enter a rollback reason, preview and confirm the rollback. The original and both revisions remain. No file is written to an external working tree.
6. In **Relationships**, add an asset with a reason, pin visible evidence and save a selection. Choose a citation, give a reason and save the relationship. Follow it with **Show relationships** and **Inspect relationship**. Use the table with the keyboard or open **Diagram**. Check scope, limitations and current access on each view. Matching labels alone do not identify the same item.

## Reports, recovery and rollback

- In **Report & recovery**, preview a Markdown or JSON report. Only the displayed aggregate summary is exported. Review even a redacted file before sharing. A report or a redacted HAR cannot restore a case.
- Preview the separate **unencrypted** recovery package. Review the counts, excluded drafts and SHA-256. Protect the package like the originals. It includes committed evidence, admitted content, decisions, copy history, links, relationships and safe terminal activity. It excludes private drafts, local grants, pending approvals and jobs. Publish any draft you intend to retain first. Changes to the case or access can require a new preview.
- Confirm private handling to download v4. Keep its SHA-256 separately. Before restoring, compare the trusted value with `Get-FileHash -Algorithm SHA256` and the preview. A checksum from an untrusted file alone cannot establish its origin.
- Use **Restore package** in a fresh empty Review installation or separate source-built profile. Preview before confirming. Verified v1, v2 and v3 inputs use their historical readers. Investigation history stays inert. Use v4 only in Review. Restore one case per empty destination and reopen the citations and revision history under the fresh local grant.
- If publication was interrupted, keep the destination and retry with the identical file. Never overwrite an occupied profile. Keep the original profile until recovery has been independently checked. If space is low, preserve existing evidence and free unrelated space or use a new case.
- Archive hides a recording from the active list. Removal may be refused while it is referenced. Neither operation retracts previously downloaded copies. Preserve records with outstanding dependencies.
- To switch back, stop Review completely and run the earlier edition from its own release directory with its original profile. Restart Review with its own launcher to return. Never feed v4 to an earlier binary or point one edition at another edition's files.
