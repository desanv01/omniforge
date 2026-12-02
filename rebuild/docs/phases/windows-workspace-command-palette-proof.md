# Workspace keyboard commands

OF-P10-KEYBOARD-COMMAND-PALETTE-A adds a Commands button to the existing workspace top bar. Ctrl+K or Command+K opens the same native modal dialog. The connection screen has no palette.

The palette searches available action labels. Arrow keys select an action, Enter invokes it, Tab and Shift+Tab stay inside the dialog, and Escape or Close dismisses it. Dismissal restores the invoking control when it still exists, with the Commands button as fallback. A disappearing action moves focus to the new view heading only while focus remains unclaimed; later user focus is preserved.

Commands invoke currently rendered, enabled buttons. The supported actions are Open cases, Open run timeline, Create a new case, Refresh case library, Refresh case access, Reconnect to workspace and Disconnect workspace. Availability follows the current view and access state. Creating a case opens the existing form; it does not submit it. No import, search, range, provider or run operation is dispatched by the palette. No case titles, objectives, tokens or search history are retained in it.

Action availability updates while open and is rechecked at dispatch. A pending refresh's disabled control is omitted. On access retirement, removed actions cannot revive cached case content. Existing API, cache retirement and request cancellation behavior is preserved.

## Executed checks — 2 December 2026

An isolated frontend candidate used the delivered Main generated SDK and existing installed frontend dependencies. The sibling's older generated files were preserved. All unowned frontend source files matched Main's delivered source.

- Strict TypeScript check (`tsc --noEmit`): passed.
- Production Vite build: passed, 33 modules; CSS 15.64 kB and JavaScript 275.97 kB (gzip 4.01 / 85.15 kB).
- Installed Edge Playwright: **3 passed in 20.8 seconds**, one worker.
- New `command_palette.spec.ts`: synthetic authenticated requests only; view-dependent actions, keyboard search and selection, unmatched query, native dialog dismissal, both Tab directions, Ctrl/Command shortcut, focus restoration and subsequent focus, case-form navigation, pending refresh and 401 retirement while open, reconnect, and no palette outside the session. API requests remain GET; opening a form does not create a case.
- Existing `selected_evidence_search.spec.ts` (both tests unchanged): selected evidence paging and explicit range reads; retired metadata stays hidden through parent navigation and late responses.
- At 320 × 700, the dialog stays within the viewport and document width does not exceed 320 pixels. Commands sits in the wrapping top bar and does not float over content.

The initial browser run exposed native Tab wrapping behavior; explicit two-control wrapping corrected it before the passing final suite. All API responses were fulfilled by synthetic test routes. No live backend, database, provider, credential, package installation or public network was used. The owned private loopback Vite process was stopped and its listener absence verified after testing.

## Limits and integration

This is focused frontend evidence, not real API authority proof or a screen-reader certification. Main owns exact-head CI, independent review, integration and delivery. Five assigned source/proof paths are frozen together in the private handoff manifest; generated SDK and installed dependency files are excluded from the worker changes.

## Composition correction — 2 December 2026

Independent review identified that composing Enter could execute an action. The input and dialog keyboard handlers now defer to the input method while `isComposing` is true or the legacy composition key code is 229. The document shortcut also recognizes 229. Composing keys are neither consumed nor used for command selection or execution.

The revised focused synthetic Edge spec passed: **1 test in 7.6 seconds**. It dispatches a composing Enter against the Disconnect match and verifies the dialog remains open, the input retains focus and the session remains connected. It also covers the 229 fallback, composing Up/Down leaving selection unchanged and default behavior unprevented, and ordinary Enter navigating as before. Existing focus, navigation, pending-401 and reconnect assertions remain. At 320 pixels, bounds pass for the unfiltered palette as well as the retired-access state.

Strict TypeScript and production build passed again: 33 modules, CSS 15.64 kB / JavaScript 276.10 kB (gzip 4.01 / 85.18 kB). Only the corrected palette spec was rerun; the earlier combined three-test evidence is preserved. The owned private listener was stopped and its absence verified. These synthetic composition events verify handler behavior; they do not constitute an operating-system IME certification. Earlier frozen source and evidence are retained separately from the revised handoff.
