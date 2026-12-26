# Workbench local owner recovery

This procedure changes the local password on one active Workbench installation. It leaves the owner, cases, grants and other installations in place. It requires the Windows account that enrolled recovery, access to its protected user profile, and the single-use factor. It runs independently of SSO. A restore into a new installation requires fresh owner setup and fresh recovery enrollment.

## Enroll or replace a factor

1. Open Workbench in the intended Windows account. Sign in with the local password and open **Settings → Access**.
2. Review the recovery status. Enter your current local password and choose enrollment or replacement. Replacing a factor retires the previous one immediately.
3. Save the 43-character factor separately from the computer and its backups. The app displays it once. Keep it out of URLs, command lines, screenshots, support requests and shared notes.
4. Verify that the status says **Enrolled**. If the page closed before you saved the factor, sign in again, check the status and replace the factor. A password change also requires a new enrollment.

## Recover a local password

1. Keep the intended installation running. Use the recovery option at sign-in. Have the saved factor available.
2. From that release directory, run `Recovery-Proof.cmd` under the Windows account used at enrollment. Use an interactive console. The helper displays a 16-character code for this running installation. It expires after two minutes. Generating another code replaces the previous one. Closing and restarting Workbench invalidates the proof.
3. Enter the factor, the console proof and a new local password of 12–72 UTF-8 bytes in the Workbench window. Close the proof console. Avoid recording the proof or sharing your screen.
4. Submit once. A successful reset consumes the factor and terminates the current Go owner session. Sign in with the new password and enroll a fresh factor. The reset itself does not sign you in.

## If recovery stops

- **Missing proof or wrong account.** Use the original Windows account and check that the intended Workbench installation is still open. A code from another session cannot authorize recovery.
- **Locked.** Five failed recovery checks lock that enrollment for 15 minutes. Wait for the lock to expire and generate a fresh console proof. Restarting does not clear the counter. A working local sign-in can still replace the factor.
- **Stale or consumed.** Sign in with your current password and enroll again. A changed password invalidates previous recovery material.
- **Interrupted or uncertain.** Stop submitting requests. Restart Workbench and check whether the new local password works. If the old password still works, use it to review status and replace any factor you cannot account for. An ambiguous commit blocks further recovery operations in that process. Check the outcome before deciding on another attempt.
- **Lost factor and password, lost Windows access, or damaged verifier.** Preserve the installation and any protected backups. Do not edit the database, delete the profile, replace the installation key or run setup over it. Recovery cannot bypass missing proof. A separately verified backup may permit restoration into an empty compatible installation.

## Operator boundaries

Go owns the local password and recovery transition in the history database. The installation key and paired principal bind the recovery record to this installation. Windows user-scope DPAPI and the current process token SID protect the factor verifier and the temporary proof digest. An HTTP request cannot supply its own Windows account or request a console proof. The helper writes the proof through the Windows console API and never places the code in a URL or an argument.

Under `/api/auth/recovery/`, only `GET status`, `POST enroll` and `POST reset` are admitted. Status and enrollment require a current owner cookie and session generation. Enrollment verifies the password and the displayed revision. Both writes require a fresh UUID idempotency key, an exact same-origin JSON request and no query string. Duplicate operations cannot disclose a factor again. A reset can start without an owner cookie and requires both proofs.

The password update, consumption and audit entry commit together. The protected settings row `auth.workbench_recovery_v1` retains up to 64 recent enrollment, denial and consumption events with UTC time, revision and an opaque operation reference. Do not include this row or any `auth.*` setting, installation keys, setup code, session directories, proof files or pairing material in portable exports or backup restores. Do not copy the settings row into diagnostics.

The local threat boundary assumes an intact Windows account and a private launcher directory. A process controlling that account or the operating system is outside this protection. Synthetic Go route tests use a substitute for Windows protection. They do not establish that a particular Windows account, user profile, console or fresh machine supports recovery.

## Source checkout

In the isolated rebuild directory, use the prepared environment while the Workbench application is open. Run `.venv\Scripts\python.exe -B -m infra.core.workbench_proof <profile-root>` in a private Windows console. The packaged shortcut is `Recovery-Proof.cmd`. A stopped installation has no active proof session.

To retire outstanding approvals, stop Workbench and run `.venv\Scripts\python.exe -B -m infra.core.personal rotate-workbench <profile-root>` with the installation owner account. Reopen and check grants. This changes the workspace and case generations. It does not reset the password. Local owner access is the only active role. Reader, reviewer and leased receipt permissions do not enable shared login.

Use a fresh profile. An earlier development profile with an empty workspace table must remain closed until it is upgraded on a copy. The application never repairs a missing membership by guessing an owner.
