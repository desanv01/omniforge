# Windows investigation profile

This edition adds case investigations and standalone chat to the personal browser application. Start with a fresh profile and a separate release directory. Existing case-only installations retain their own executable, environment, database and port. Never run both versions against one data directory.

## Install on Windows

Use PowerShell 7, a clean checkout at the intended release commit, and the toolchain, Windows Docker and local PostgreSQL image prerequisites for the [personal edition](../../../docs/personal-cases.md). The build uses the locked core and static frontend. Keep the checkout with the associated profile so that its Python application and executable stay paired.

```powershell
$profileRoot = Join-Path $env:LOCALAPPDATA 'OmniForgeInvestigations'
./scripts/personal.ps1 -Action PrepareInvestigations -ProfileRoot $profileRoot
./scripts/personal.ps1 -Action Run -ProfileRoot $profileRoot -Port 8797
```

Choose a new private path if that name is already taken. Keep the console open. Use the printed loopback address and the one-time setup instructions. Use the code from the new profile's setup-code.txt in the local browser only. Choose your own owner password. Never send the setup code, password, API key, private package or credential reference in a support message. Stop the application with Ctrl+C and wait for shutdown before replacing or backing up files.

## Flash setup

The key belongs to the signed-in Windows user. From the same checkout, in a second interactive PowerShell console, choose the matching profile. Use the hidden prompt only. A new profile has no key. Do not use terminal transcript recording.

```powershell
$profileRoot = Join-Path $env:LOCALAPPDATA 'OmniForgeInvestigations'
Push-Location rebuild
try {
    ./.venv/Scripts/python.exe -B -m infra.core.flash_key --profile $profileRoot enroll
} finally { Pop-Location }
```

- Substitute **status** for a local availability check. Ready indicates that the bound credential can be read. Only an approved external diagnostic can establish service availability.
- **rotate** prompts for the replacement. Reopen settings and prepare new previews after changing the generation.
- **remove** removes the local entry. Revoke a lost or compromised key at the provider as well.
- **recover** discards interrupted staging or completes outstanding retirement. Inspect status first and stop sends. If the owner account or vault is lost, retain the old profile, reestablish control of the provider account, and enroll separately on a clean installation. Packages contain no transferable authority.

## Try an investigation

1. Open Cases and create a new case. Import invented UTF-8 text such as the following. For a second origin, attach the same bytes a second time.
   ```text
   checkpoint reached
   retry requested
   checkpoint reached
   ```
2. Find the second occurrence. In Investigate choose the exact origin and half-open byte interval. A saved selection retains references. An optional case reminder is used only when selected. Review original and outbound text side by side. Local redaction can miss personally identifying details.
3. Ask whether the retry succeeded. Decline the first preview. Nothing should leave the application. Prepare a new preview and inspect the exact outbound body including the question, context, instructions and cost estimate. Authorize only the specific request you intend. The only supported remote target is the [DeepSeek API](https://api-docs.deepseek.com/quick_start/pricing/). Do not include secrets or data you cannot disclose.
4. Inspect the references and missing coverage. A repeated line does not prove completion. Open the original at the exact location, record an owner decision and check opposing evidence. A verifier is another use of Flash. Agreement alone is weak evidence. A report is an interpretation.
5. Use a follow-up or side question to pursue missing information. Select any additional material locally and preview again. Changing passages prevents silent reassignment of previous evidence aliases. Promotion is explicit. Standalone chat has no case access.
6. Reopen the thread. Filter its turns by date, state, role or review. A supersession annotation keeps the earlier assessment visible. Recovered drafts require a new preview. Export the Markdown interpretation separately from the portable evidence package.

## Interruption, privacy and spending

Only the owner can authorize a dispatch. Approval expires after ten minutes. Closing a tab can leave an approved operation running. Use pause or cancel and check final state. Logout invalidates authority. A send that may have reached the service can still be billed. Do not blindly resubmit. Uncertain operations remain visible under spending holds. After checking the account, explicit reconciliation books the reserved ceiling, without sending the request again.

The worker uses the peak price estimate for its pinned pricing revision. Treat estimates as local controls. Check the provider for actual billing. The current application limits are four calls, 48,000 input and 6,000 output tokens and USD 0.05 per investigation, plus USD 0.50 per owner per UTC day including outstanding holds. Follow-up investigations can have separate run identities. There is no automatic provider fallback.

History, selections, memory and exported files may contain sensitive material. Protect this Windows account, data directory and backups. Expired memories are retired and older settled event detail is compacted during journal activity. Saved conclusions, unresolved holds and accounting have distinct lifetimes. Logical deletion does not erase independent backups or guarantee physical erasure. Timers do not run when the application is stopped.

## Portable recovery and rollback

1. Resolve outstanding sends and export a v2 investigation package for each case. Preserve the original v1 export separately when you need compatibility. Store both privately and record their SHA-256 values outside the package.
2. Restore into a **new, empty** investigation profile before starting a chat or diagnostic. Preview the exact file, confirm the fingerprint, restore it and reopen evidence. If publication was interrupted, preserve the files and resume with the identical package only. Conflicting data requires a separate empty destination.
3. Confirm that restored answers are historical and inert. No calls, credentials, grants or spending authority transfer. Standalone chat, saved selections, personal memory and the live account ledger are outside the case package. Keep the original installation for those records. A case package alone is insufficient for machine-level disaster recovery.
4. For rollback stop this release, retain its matching directory and profile and start the prior case-only installation with its original command and original profile. Never downgrade a database or restore over the previous installation. Keep new work separately exported until revalidated.

See the [wire contract](investigation-wire.md) and [offline quality checks](flash-quality.md). A successful offline test does not establish provider availability or answer correctness.
