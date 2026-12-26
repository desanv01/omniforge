# Linked evidence preview on Windows

Use a new disposable Review profile and the supplied training files. Saving a link disables v1 case packages and v3 recovery for that case because those formats cannot retain the link. Keep the profile intact. Portable recovery and a release for personal cases are still pending.

## Start the preview

Follow the Windows and locked build prerequisites in the [Cases guide](personal-cases.md). From the repository root in PowerShell 7, choose a private path that does not exist yet.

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

This first preview covers one local case. It does not open a live browser target, connect a repository, execute a supplied file or call a model. The other Windows editions retain their existing entry points.
