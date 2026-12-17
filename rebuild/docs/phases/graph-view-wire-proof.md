# Authorized graph traversal to relations view

The Python fixture generator calls `traverse_authorized_graph` with synthetic authority and a real, owned temporary SQLite graph catalog. It reuses the catalog test's evidence declarations and fixes the namespace, principal and clock for deterministic output. The committed fixture carries the exact ASCII traversal JSON as a string, the authorized envelope digest and the separately computed digest of the traversal bytes. Replaying the Python generator must reproduce the fixture.

The TypeScript spec feeds those strings into the existing relations view client. The complete case preserves declared and inferred edges, citation metadata, visible case identity and unknown truth. The capped case preserves its partial status and radius reason. The hidden case is empty under the synthetic location grant. Altered bytes and a substituted envelope digest produce stale outcomes. Case, selection, visibility and access-revision mismatches produce invalid outcomes.

## Handoff constraints

The view context's `reportSha256` must pin the exact traversal bytes. The service's `report_sha256` binds the authorization envelope and includes a digest of those bytes. A future mounted adapter needs to carry the payload and envelope digests as distinct values.

The Python service can emit declaration revisions above JavaScript's safe integer limit. The fixture demonstrates a real authorized report with a revision of 2^53. The current view refuses it even with a valid payload digest. A mounted wire boundary can reject values above 2^53−1 before serialization. Supporting the full backend range would require a versioned representation that preserves integer precision.

## Verification

From the rebuild root, the Python fixture check passed in 0.523 seconds.

```text
python -B -m unittest tests.contracts.investigation.test_graph_view_wire -v
```

From `apps/web`, all three Playwright checks passed in 3.0 seconds. The spec runs in the test worker with a unique temporary output directory.

```powershell
$output = Join-Path ([IO.Path]::GetTempPath()) ("graph-view-wire-" + [guid]::NewGuid())
node node_modules/playwright/cli.js test graph_view_wire.spec.ts --output $output
```

To regenerate, run `python -B -m tests.contracts.investigation.test_graph_view_wire --output <new-temporary-path>` from the rebuild root. The command requires a fresh file path. Inspect the produced bytes before updating the committed fixture.
