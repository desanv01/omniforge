# Supplied run diagnostics proof

Assignment: OF-P11-SUPPLIED-RUN-DIAGNOSTICS-A. Date: 1 December 2026.

`summarize_run_windows(windows)` accepts an exact tuple of at most 32 exact frozen RunWindow records. Each contains a trusted supplied nonzero run UUID, an exact tuple of RunEvent metadata, an after_sequence cursor and has_more claim. Before any projection, admission enforces the per-window shipped projector ceiling and a total budget of 1000 supplied events. At most one window per run is admitted. All windows must validate; no partial report is returned for invalid metadata, unknown labels, malformed timestamps, cursor errors or wrong-run events.

The implementation calls the real shipped public `project_timeline` for every admitted window and preserves its validation/completeness meanings. Before projection can invoke timestamp/tzinfo code it detaches all required event metadata and clones UUID values, constructing exact RunEvent copies with fixed empty payloads. It never accesses original payload attributes or inspects their values. Existing projector and RunEvent sources are unchanged.

The frozen report contains a version and fixed interpretation strings, supplied window count, total observed event count, sorted counts for observed event labels, and sorted counts for all eight combinations of empty/nonempty, from-zero/after-cursor, and supplied has-more false/true. Counts aggregate repeated labels as events, not as distinct runs. Window counts refer to one explicitly supplied window per distinct run; they do not enumerate all project runs or assert current statuses. Reordering the independent supplied windows yields identical canonical bytes. The canonical report is ASCII JSON with a fixed closed field set and a 4096-byte ceiling enforced before returning. Empty input yields zero counts, not inferred operational health.

The report includes no run/attempt identifiers, timestamps, individual event records, payloads, credentials or detailed diagnostics. Shape categories describe caller-supplied cursor boundaries and has_more claims only; false has_more is not authoritative whole-journal completeness. Observed terminal or cleanup labels remain ordinary label counts. Terminal state, cleanup and resource/token/cost measurements are explicitly not_assessed. No unobserved status, cleanup success, authoritative completeness or cost/resource fact is inferred from absent events, empty windows or terminal-looking labels. Errors expose only fixed public codes/messages, without supplied IDs, values or underlying projector diagnostics.

## Executed synthetic evidence

One focused module ran with the already installed scheduler Python environment, rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/operations -p test_run_diagnostics.py -v
Ran 6 tests in 0.052s
OK
```

The six passing tests cover repeated labels and redacted closed immutable output; all eight caller window shapes including partial windows and deterministic ordering; empty input and exact 32-window/1000-event boundaries with over-budget refusal before projection; duplicate runs and closed input types; validation of every window including unknown labels, sequences, schemas, wrong runs, timestamps, missing metadata and cursor/has_more types; and an original payload whose attribute access, iteration, items or repr raises if touched. The real shipped projector ran in the successful cases. All data was synthetic in memory. There were no failed attempts or corrections.

Only the new diagnostics contract, focused test and this proof were written. No provider, file acquisition, DB, network, service/runtime, command/subprocess, Git, installed package, route or shared-source operation occurred. No real run/journal was read. Main owns independent review and integration; this source-only proof does not claim their completion or authoritative operations visibility.

## Independent review correction v2

The initial six-test evidence and freeze above remain historical. Review held admission and exact accounting: fully or partly uninitialized frozen windows could fail outside fixed admission, rereading event tuples could separate budget accounting from detachment, and a dict subclass could execute contains/getitem callbacks while metadata was read. Dependency exceptions also required normalization outside handlers so their context could not expose supplied metadata.

V2 captures every exact RunWindow's four fields once through its slot access, under fixed-error admission. The same captured exact event tuple is used for length accounting and metadata detachment; the original window is not read again. Event metadata must be an exact plain dict, admitted before contains/getitem operations. Callback-bearing mappings are refused without invoking them. Metadata detachment and real projector reuse otherwise retain their prior meanings. Observed event count is the sum of emitted label counts and must also equal the captured input event budget, or the request is refused. The public wrapper raises a fresh fixed error outside dependency handlers, leaving dependency exception context and cause absent.

One changed focused module used the same command/environment: **10 tests in 0.099s, OK**. The original six remain passing. Four added tests cover fully/partially uninitialized windows rejected before projection; an injecting dict subclass attempting to replace a later window's tuple with 1001 events (rejected without any contains/getitem callback); a later-window tuple replacement during projection (report retains its original captured two-event budget and matching label sum); and a dependency exception containing a private sentinel with no public context/cause. All refusal assertions additionally check absent context/cause. No failed v2 attempt or retry occurred. The exact three-file scope, 32-window/1000-event/4096-byte limits and no-payload/no-authority claims are unchanged. No external or other project operation occurred. The v2 freeze supersedes v1 for delta review; acceptance remains Main-owned.

## Colliding-key correction v3

Delta review accepted the prior snapshot corrections and identified a forged exact dict whose non-string key collides with run_id. Ordinary string lookup could invoke that key's equality callback before the existing validation, allowing mutation or an altered error code. V3 bounds metadata dict length to the seven actual RunEvent DTO keys, iterates only that bounded key set without touching values, requires each key to be an exact str, then admits only the actual DTO key names before required-field lookups. Non-string keys are refused before any hashing/equality callback. Public error construction additionally accepts only an exact string in the fixed internal error taxonomy; altered/unknown error codes normalize to invalid_events outside handlers.

One changed focused module ran with the same command/environment: **13 tests in 0.107s, OK**. The ten prior tests remain passing. New regressions use an actual colliding-key object whose equality would replace a later window with 1001 events and throw a modified diagnostics error; callbacks are reset after dict construction and remain exactly empty during admission, with no projection or later-window mutation. Additional tests cover unknown/excessive metadata keys before projection and modified dependency error codes (private string, None and dict) returning only the fixed invalid_events refusal with no context/cause. No failed v3 attempt or retry occurred. Scope and limits are unchanged, no external operations occurred, and the v3 three-file freeze is the current delta-review candidate. Prior evidence remains preserved above.
