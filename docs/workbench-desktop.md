# Optional Windows Workbench viewer

The browser remains independently available. Choose the browser for file downloads, exports, support bundles, recovery documents or the separately configured local identity exercise. The desktop viewer blocks downloads, secondary windows, frames and navigation away from the single managed origin. It does not open a browser automatically.

The viewer requires a one-use marker over a private pipe held by the managed launcher. The marker is bound to the selected port. Closing the launcher ends the viewer. Launching the executable with a URL alone fails. This protects the managed workflow against accidental invocation and lost supervision. It assumes a trusted local Windows account.

## Launcher contract

The release launcher installs both pinned executables directly in the protected Workbench profile. Use the trusted release manifest for the lowercase hexadecimal SHA-256 of the viewer. Calculating a replacement pin from the installed file would defeat this check. The release launcher verifies the Go executable separately.

The trusted Python launcher calls this helper with an absolute `pathlib.Path` for `root` and the existing `WindowsPorts` adapter.

```python
from infra.core import workbench_desktop

result = workbench_desktop.launch(
    root, ports, root / workbench_desktop.VIEWER, trusted_viewer_sha256, port=8827
)
```

This call blocks until supervised shutdown and returns 0. A second invocation returns 5 when it signals the existing window. Treat both outcomes as successful. Failures raise `install_profile.ProfileError`. Display a fixed remedy for its code and avoid printing exception details, environment variables, paths or command lines.

The helper checks the fixed local drive, directory chain, protected profile, installation identity and absence of a pending restore. It rejects shared or redirected viewer files and holds the verified executable open without write or delete sharing. The primary launcher enters `personal.application(..., workbench_mode=True)` for the profile lock, port preflight, database lifecycle and Workbench readiness marker. A loopback URL alone does not authenticate a service. Never open a viewer against an arbitrary running server or a port obtained from a collision.

The helper starts `omniforge-workbench-desktop.exe` from the protected profile with the sole argument `http://127.0.0.1:<port>/`. The port is a canonical decimal number from 1024 through 65535, excluding earlier editions' reserved ports. No shell, extra argument, user information, path suffix, query or fragment is accepted. The child gets only the allowlisted Windows system, user directory and temporary directory environment variables. Service handles and credentials stay with the managed launcher. The viewer refuses WebView2 or Tauri environment overrides.

The owner signs in inside the private WebView. The launcher never transfers cookies, setup codes, session keys or credentials through arguments, files or URLs to this executable. Browser login state is separate. In a single Windows session a second invocation on the same port signals the existing window to show, restore and request focus. Foreground activation remains subject to Windows policy. A different port cannot redirect the active window. The launcher must reuse the existing managed instance for focus and keep its owner lock intact.

The launcher holds a Windows session mutex for its lifetime and a second marker bound to the profile identity, directory identity, port and viewer digest during the supervised session. Repeat launches require this matching marker, the viewer's owner mutex and the exact focus event. They send only a focus signal. They never probe a port or start another server. During startup or shutdown the complete set of handles may be absent. If `desktop_busy` appears, wait for the original window to open or the launcher to finish shutdown and retry the same managed launch.

Closing the window normally releases the managed application context. If the Go process or core listener stops, the helper stops only the child viewer it started and unwinds the application context. For `desktop_service_lost` or `desktop_unconfirmed`, verify the original launcher has stopped before retrying. A new child unexpectedly returning 5 is treated as a collision. Only a successful direct event signal from a repeat launcher returns 5 to the caller.

### Viewer process codes

| Exit code | Meaning and response |
| --- | --- |
| 0 | Window closed. Complete owned service shutdown. |
| 2 | Unsupported host, invalid origin or environment override. Check the managed launcher. |
| 3 | Viewer startup or policy failed. Check the installed WebView2 runtime and local folder, or choose the browser separately. |
| 4 | Another viewer is active on a different or unverified port. Check its launcher before retrying. |
| 5 | A matching focus event was signaled. Leave the original launcher and service running. |

Treat other exits as unconfirmed. Do not terminate unrelated instances, silently install dependencies or retry a port with a different service.

## Isolation and evidence

The viewer starts blank. It checks the effective WebView2 private profile and dedicated local data directory in `Workbench-WebView2` beside the supervised executable in the protected profile before navigating. An earlier user-wide viewer cache is left untouched. It disables saved passwords, autofill, developer tools, host objects and web messaging. There are no native commands, remote capabilities, updater or application telemetry. Windows permission requests and external URI launches are denied. Navigation and WebView2 resource requests are filtered to the exact managed HTTP origin, including port. These are application controls. They do not control Windows or runtime maintenance traffic, provide a network sandbox or guarantee erasure of runtime metadata.

Build from `rebuild/apps/desktop` with the locked offline dependencies and the repository favicon available at `../../../web/src/app/favicon.ico`. The executable requires an installed compatible WebView2 runtime with private profile support and the all-source resource filter. There is no installer or automatic repair. The included Rust tests cover argument parsing and origin policy. Verify actual Windows startup, private login isolation, blocked navigation and downloads, second-launch focus, conflicting ports, orderly shutdown and independent browser fallback on a disposable installation before claiming runtime support.

From `rebuild`, `python -B -m unittest tests.contracts.workbench.test_desktop` exercises synthetic installation metadata, kernel handles and child processes. These tests do not open an actual profile, window, port or database.
