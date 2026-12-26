# Local Keycloak exercise for Workbench

This optional profile is for an isolated, disposable Windows exercise with invented accounts. Keep it off for ordinary local use. It requires a working local password, enrolled Windows recovery and a verified backup. Workbench keeps one owner and one workspace. Signing in never creates another owner, imports grants or matches a user by email.

## Link and sign in

1. Start the approved local fixture and the matching Workbench profile. Sign in with the local password. Open **Settings → Access** and check recovery status before starting the link.
2. Choose the local Keycloak link. Confirm that the browser navigates to the intended fixture on 127.0.0.1, port 8837, realm `omniforge-workbench`. Use the invented account for this workspace.
3. After returning to Workbench, check the issuer and exact subject in Access. A callback alone does not link the account. Confirm the link with the current local password within two minutes. If the subject is unexpected, leave it unconfirmed and sign out.
4. Sign out and choose local Keycloak at sign-in. Workbench requests a new Keycloak login. The resulting Workbench session lasts at most five minutes and cannot refresh itself. Signing out retires the Workbench session and pending approvals. End the separate Keycloak browser session from the fixture when finished.

To revoke the link, sign in with the local password and unlink in Access. This works during an issuer outage while the launcher profile remains configured. If the profile has been disabled, Workbench cannot use the link. A password change, new recovery enrollment or issuer signing-key replacement requires unlinking and explicitly linking again. Keep the local password and recovery procedure available throughout.

## If the exercise stops

Use local password sign-in when the issuer is down, the backup prerequisite is missing or an identity check fails. A failed callback requires a fresh start. Never copy callback URLs into a support report. Do not reuse an authorization code or pending approval. If the password is lost, follow [local recovery](workbench-recovery.md). Preserve the installation if either recovery proof is unavailable.

An expired token, disabled account, different workspace, changed signed identity, invalid profile or unavailable UserInfo endpoint denies federated access. Re-enabling an account requires a new sign-in. A revoked workspace or case grant still denies that resource after a new sign-in.

## Launcher and provider contract

Only the trusted launcher enables this mode. It sets `OMNIFORGE_WORKBENCH_OIDC=1` and provisions a private `oidc.json` next to the active session pairing. The launcher verifies the backup independently before setting `backup_verified`. This file is trusted launcher input and must never be created from a browser request. Go pins its complete contents at startup. Remove the session file when stopping the fixture.

| Field | Required value |
| --- | --- |
| `issuer` | `http://127.0.0.1:8837/realms/omniforge-workbench` |
| `client_id` | Public client `omniforge-workbench`, authorization code only, S256 PKCE required |
| `callback` | Exact Workbench loopback origin followed by `/api/auth/oidc/callback`. Register the actual port with no wildcard |
| `principal_id` | Current paired owner UUID |
| `workspace_id` | Distinct workspace UUID, also supplied as `workbench_workspace` in both ID token and UserInfo |
| `backup_verified` | Boolean true after a successful verification for this installation |
| `kid`, `n`, `e` | Pinned RS256 public signing key ID, unpadded base64url modulus and exponent `AQAB` |

Only the fixed Keycloak authorization, token and UserInfo paths are used. The RP requests the `openid` scope, a fresh login and an exact response issuer. Use a canonical UUID subject. Pin a maximum token lifetime of 300 seconds. Do not configure external identity providers, discovery, redirects for back-channel responses, automatic account creation or production identities. Loopback HTTP assumes exclusive control of the ports in the isolated exercise. It is unsuitable for a shared or real identity deployment.

The browser gets the authorization URL and a short-lived callback cookie. The PKCE verifier and tokens stay inside Go. The persistent `auth.workbench_oidc_v1` setting contains an installation-bound identity reference and the most recent link revision, time and operation reference. Exclude it with all other `auth.*` settings from restore. Do not retain tokens, link approvals, callback queries or raw account data in diagnostics.

## Qualification boundaries

Go route tests substitute an offline transport and synthetic signing key. They exercise required fields, signature and time checks, two subjects sharing an email, state replay, logout, disabled-account refusal and local fallback. A separate run with the selected Keycloak image, registered browser callback, two isolated workspaces, backup evidence and a disabled test account is required to qualify that local combination. These checks cannot establish support for an external organization or live directory.

## Launcher configuration

The separate exercise uses Keycloak 26.8.4 on IPv4 loopback. Only enable it in a disposable profile. Obtain the public RSA signing key directly from the local fixture when provisioning. Save the three public strings `kid`, `n`, and `e` in the private profile file `workbench-issuer.json`. Verify them against your fixture. No discovery or network request occurs in the launcher.

In the prepared rebuild environment run `.venv\Scripts\python.exe -B -m infra.core.personal run-workbench-oidc <profile-root>`. Only 8827 and 8828 are eligible. The ordinary `run-workbench` command leaves this feature off. Preserve the verified backup before linking. Never use a personal identity or forward this port.

The realm is `omniforge-workbench`. Configure the public `omniforge-workbench` client for authorization code with S256, exact local callbacks, RS256, and a five-minute token lifetime. Disable direct grants and self-registration. Map a dedicated workspace UUID attribute to `workbench_workspace` on ID tokens and user information. Only the operator may set that attribute. Use an internal network and a private, ephemeral realm. This profile does not support a production identity provider.
