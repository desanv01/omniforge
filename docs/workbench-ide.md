# Detached training workspace

The Review source reader remains available independently. The optional editor is for one offline exercise. An editor window alone does not establish that editing and cleanup work. Keep launch disabled on unqualified installations.

## Exercise and consent

Select one committed, non-executable Review member named `training.txt`. Its entire UTF-8 content must match the bundled example. Both lines end in LF and there is no BOM.

    Workbench training
    Review ready

Use the reader for all other sources. The guest receives only built-in bytes. It never receives the original path, project, case data, browser session, or a mounted directory. The project check binds the snapshot, member, parent, Review version and case generation. Consent expires after three minutes. The maximum lifetime is 15 minutes from preview, including startup time.

Open the trusted workspace. In Explorer, double-click `training.txt` under the virtual exercise folder. The editor area can be blank until you open the member. Change the second line to `Review complete` and save. Use at most 120 printable ASCII characters starting with a letter or digit. Spaces, commas, periods, parentheses and hyphens are allowed. Leave the first line and final newline intact.

Request a fresh changes preview after each save. Compare the before and after text before approving publication. Approval closes the editor, verifies the saved bytes and publishes one new detached Review copy with a receipt. Roll back through the existing Review copy history. The original remains unchanged.

Closing or reconciling a lease discards unpublished work. Changing the case or Review version, rotating a grant, losing the session, a failed guest check or expiry prevents publication. If cleanup is pending, reconcile the exact lease before trying another. A recovered owner may settle an abandoned lease but cannot resume or publish its edits. The portable receipt holds the copy reference and hashes without runtime authority. Backups must omit the local lease table.

## Runtime boundary

The local dependency is the preinstalled Linux amd64 image `gitpod/openvscode-server:1.105.1` pinned at manifest SHA-256 `5e7b8750749f282940a799ed59ccd02fac698ef6744f9113ac01c0ef8e76485e`. It is neither pulled by the application nor included in the release. The host uses an empty Docker configuration, the local daemon, a non-root user, no network interfaces except guest loopback, no published ports, no host mounts or guest Docker socket, a read-only root, a bounded temporary filesystem, one CPU, 768 MiB memory and 96 processes. Use the installation's existing trusted local Docker daemon only.

The supervisor runs the bundled Node 22.19.0 server with restricted filesystem permissions and no subprocess or native add-on permission. A synchronous loader guard verifies the server module digest and both channel registry definitions before applying the in-memory channel allowlist. A changed module or unknown registration layout fails admission. Only essential remote environment calls and the training file protocol are allowed. Background workers, extension installation, terminals, tasks and debugging are outside this profile. Generic editor controls may still appear. A disabled action may produce a warning in the editor.

The guest returns a fixed virtual directory listing. It reconstructs the exact file URI for file operations, ignoring incoming cached paths. Before issuing a launch ticket the host verifies the complete guest file set, file type and initial bytes. A save may be accepted by the editor and subsequently rejected by Review if the contents exceed the exercise rules. The isolated origin disables automatic saving, hot exit and local history. The browser may retain its own UI state.

The short-lived listener binds IPv4 loopback only. A single-use launch ticket travels in a form POST from the exact trusted Go frontend origin. The ticket, guest token and lease cookie never belong in URLs, logs, stored operations or exported records. The listener relays bytes only to the fixed guest loopback service. The guest checks Host, Origin, the isolated session cookie, static resource paths and WebSocket handshake parameters. Content security policy blocks remote resources, child frames and workers. The guest shuts down on parent pipe loss or timeout. The service must also call the shutdown hook before stopping.

## Integration and proof

The server supplies an authenticated transaction factory that rechecks session, workspace and case access every time it opens, including on the watchdog thread. It supplies the exact trusted loopback frontend origin on start. Never derive this value from the JSON body. Launch credentials are issued once. If a launch response is lost, close or reconcile and start a new preview. Runtime I/O stays outside database transactions. Reopening the saved file, rechecking the Review proposal, appending the copy, and committing the matching receipt must all succeed before the service reports publication.

The synthetic contracts use mocked storage and runtime adapters with the existing Review materializer. They exercise replay, stale bytes, altered inputs, revoked grants, expiry, uncertain cleanup, candidate rejection, publication, rollback and portable receipt validation. They do not qualify a Docker host or browser. A release needs separate isolated proof of the exact image, browser connection, exercise open and save, denied commands and other paths, change preview, publication, rollback, expiry and verified removal. If any boundary or image provenance is unresolved, keep launch disabled and use the reader.
