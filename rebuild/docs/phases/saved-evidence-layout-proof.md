# Saved evidence layout

OF-P10-SAVED-EVIDENCE-LAYOUT-A completes a saved split/stacked preference for the existing case evidence panes. The native Evidence layout selector appears with authorized case content. Split panes shows source artifacts beside the Inspector when space allows; Stacked panes places the Inspector below the source list. The existing narrow-screen fallback stacks either choice automatically, preserving the saved preference for wider screens.

The selector uses native keyboard operation and a visible focus ring. Changing layout updates grid presentation without remounting search or Inspector state, issuing requests or moving focus. Existing command palette, request cancellation and access/cache retirement logic remains intact. Retiring case access also hides the layout control with the other case actions.

## Storage boundary

Only `split` or `stacked` is written under `omniforge.evidence-layout.v1` in same-origin localStorage. The dedicated helper validates this closed enum on read and write. It does not serialize a token, case, artifact, query, result, selection, range or preview. Missing, malformed, unknown or unavailable storage defaults to split; responsive stacking still applies.

Storage exceptions do not block the workspace. If a preference write fails, the chosen layout remains active for the current session and a status message explains that browser storage is unavailable. A later reload defaults safely when storage remains unavailable. The preference does not preserve API access: reconnect is still required after reload. Cross-tab synchronization and device synchronization are outside this slice.

## Executed focused evidence — 2 December 2026

The private candidate started with the latest delivered Main frontend and generated SDK, preserving the merged IME-corrected command palette. Unowned frontend source, generated SDK, frontend manifests/configuration and unchanged regression specs were verified byte-for-byte against the delivered Main source (31 files). Only the five assigned worker paths are submitted for integration; installed dependencies and generated files were unchanged.

- Strict TypeScript (`tsc --noEmit`): passed.
- Production Vite build: passed, 34 modules; CSS 16.18 kB / JavaScript 277.29 kB (gzip 4.10 / 85.55 kB).
- Installed Edge, one worker: **5 tests passed in 19.3 seconds**.
- New saved-layout tests verify real side-by-side and vertically stacked pane geometry at 1600 pixels, native keyboard selection and retained focus, unchanged selected artifacts/query/search results/loaded Inspector bytes, and no additional search or range request when layout changes.
- Reload restores the stored enum while clearing session access and requiring reconnect. Narrowing to 320 pixels stacks a saved split choice without overwriting it; widening restores split geometry. Document and selector bounds stay within 320 pixels.
- Invalid plain strings, a JSON-shaped value and incorrect enum casing all default to split. A synthetic localStorage getter exception proves safe defaults, a usable session-only choice, explicit failed-save feedback, retained choice across case navigation and safe reload.
- The existing command palette spec and both selected-evidence specs passed unchanged, including IME keys, focus handling and retired metadata protection through parent navigation and late reads.

All API requests were fulfilled by synthetic test routes. No live API, database, credential, provider, package installation or public network was used. The owned private loopback Vite process was stopped and listener absence verified after testing. Earlier task evidence remains preserved.

## Handoff limits

This proves frontend behavior with synthetic responses and installed Edge. It is not a real backend authority proof or assistive-technology certification. Main owns independent review, exact-head CI, integration and delivery. The five source/proof hashes and exact delivered dependencies are frozen in the private worker handoff manifest.
