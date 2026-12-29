# OmniForge personal workspace design

## Appearance settings

The labeled gear opens a scrollable panel. Keep the tab sequence in reading order and leave the focus outline visible. Escape returns to the trigger. Each choice group has a visible name. Underline the selected option as well as changing its background. A preset swatch always has a text label.

| Setting | Default | Other choices |
| --- | --- | --- |
| Theme mode | Light | Dark, System |
| Theme preset | Default | Brutalist, Soft Pop, Tangerine |
| Density | Comfortable | Compact |
| Font | Geist | 17 alternatives below |
| Page layout | Full Width | Centered |
| Header | Sticky | Scroll |
| Sidebar style | Floating | Inset, Sidebar |
| Sidebar collapse | Icon | Offcanvas |

System follows the current browser color scheme and listens for changes until a fixed mode is chosen. Light and Dark are independent of that signal. Keep the requested mode visible even when its resolved color scheme changes.

Use a 1rem base, 0.875rem for workspace controls and at least 0.75rem for hints. Let labels wrap, preserve zoom, and keep code and byte ranges in a monospace face. Geist, Geist Mono and Geist Pixel Square ship with the app. The other choices use a local font if available.

| Requested local font | Bundled fallback |
| --- | --- |
| Inter, Noto Sans, Nunito Sans, Figtree, Roboto, Raleway, DM Sans, Public Sans, Outfit | Geist |
| Noto Serif, Roboto Slab, Merriweather, Lora, Playfair Display | Geist |
| JetBrains Mono | Geist Mono |

Keep the requested choice selected when a font is missing. The status below **Font** identifies a loaded face or explains a fallback. If the browser cannot verify the face, say so. Probe only the chosen face and its fallback. No enrollment, remote font lookup or installed-font inventory is needed.

Use a 0.25rem spacing unit. Comfortable preserves the workspace's usual gutters and section gaps. Compact uses a 0.5–1rem outer gutter, 0.75rem spacing in large groups and 0.25rem vertical table cell padding. Keep type, button hit areas and print dimensions unchanged. Reduce animation when the device requests it.

### Persistence and reset

Each of the eight values is allowlisted and saved in a separate seven-day browser cookie. These settings can be shared across cases and ports on the same host. Keep case identifiers, credentials, source text and workspace paths out of them. A blocked write in Appearance settings leaves that change on the current page and displays a warning. A malformed saved choice falls back independently at startup.

**Restore Defaults** applies all eight defaults and attempts to save them immediately. Announce success only when every value can be read back. Reset leaves case data, drafts, credentials and the current open or closed state of the sidebar alone.

## Surfaces and feedback

Use the active preset's foreground and background tokens for main text and surfaces. Keep card and popover text paired with their matching surface tokens. Reserve primary emphasis for the next action and destructive emphasis for irreversible changes. Default uses neutral surfaces, Brutalist uses sharp corners and offset shadows, Soft Pop uses rounded surfaces, and Tangerine uses warm accents. Use borders within a pane and the preset's medium shadow for a floating menu. Avoid nested shadows.

| State | Visible cue and action |
| --- | --- |
| Loading | A progress indicator and a named operation. Announce the change politely. |
| Complete | A check mark and a result count or saved time. Offer a direct way to open the result. |
| Empty | Show a confirmed zero and its scope. Offer a relevant first action or a way to clear filters. |
| Unknown or interrupted | A question or warning symbol and a status check. Verify the original operation before offering retry. |
| Unavailable | A text reason with the next safe step, even for a disabled control. |
| Error | A warning symbol and a short, actionable message. Keep safe input and announce blocking errors. |

Never encode status by color alone. For destructive actions, name the receiving workspace and target, summarize the consequence and any recovery option, and give the final action a specific verb. Keep Cancel available and initially focus a safe control. Recheck the session and target before committing.

## Verification

The focused Node suite in `web/src/lib/preferences/appearance.test.mjs` exercises the startup script with synthetic cookies, every option, defaults, blocked storage, changing system color preference and simulated browser font results. It checks that local font styles contain no network sources.

Packaged verification requires a separate synthetic browser profile. Check all four presets in both schemes, follow a system change, inspect the rendered face and fallback message for all 18 choices, switch densities and compare spacing, and try every width, header, sidebar and collapse option. Restart the browser with the same profile before and after Restore Defaults. Verify the first paint and check for hydration errors. At narrow widths and high zoom, test Tab, arrow keys, Escape, visible focus, spoken feedback, reduced motion and contrast. These browser and assistive-technology results require separate evidence.
