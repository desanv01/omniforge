# Caller-bound run timeline capability

`bind_run_timeline` binds one nonzero exact run UUID and two trusted synchronous,
read-only caller callbacks. The returned callable accepts only a bounded sequence
window, never a model-supplied run/principal/token/authority override. It snapshots
the UUID value and passes that fixed scope to the page reader.

Current authority must return exactly `True` before the read and immediately before
returning the projection. Denied, indeterminate, exception or revoked authority
refuses without exposing a result. Callback exceptions have fixed diagnostics and
no retained vendor cause/context. Control cancellation remains cancellation.

The original exact `RunEventPage` is checked without DTO serialization or payload
access: schema/run identity, list/type/limit (1–100), sequence bound (0..2^63-1),
next cursor, exact boolean has_more, and a full nonempty page when has_more is true.
The shipped `project_timeline` validates exact event metadata/run/contiguous order
and produces its existing frozen portable payload-free projection. Empty windows
must preserve the requested cursor. Wrong DTOs and malformed constructed/copy-updated
models are refused. No new payload interpreter or projection implementation exists.

Partial windows remain partial; terminal-looking and cleanup labels carry no
authority to declare run success, cleanup completion or durable journal completeness.
The result retains `supplied_metadata_only`; even a supplied first/last window is
not proof that storage or the reader has a complete history.

Caller must bind authentication/run grants, provide a stable page and settle its
bounded read/resources before returning. The adapter owns no transaction, DB,
connection or wall-clock execution deadline. Callback truthfulness and blocking
behavior are trusted application integration responsibilities, not measured here.
Existing routes, repositories and scheduler code are unchanged; no HTTP/provider
wiring or live read is introduced.

Focused synthetic suite exercises valid windows, limits/ordering/cursors, foreign
and malformed metadata, both authority checks/revocation, fixed safe failures,
payload omission, UUID capture and cancellation. Initial invocation reported
8 passes/1 failure in 0.016s: one malformed-items fixture passed a tuple through
normal Pydantic construction, which correctly normalized it into a valid empty
list page. A bounded diagnostic identified that fixture, then it was changed to
an explicitly copy-updated malformed DTO. The focused suite passed all 9 tests
in 0.008s, exit 0, on 1 December 2026. No production fix was needed for that failure.
Command from rebuild root: `python -B -m unittest discover -s tests/contracts/investigation -p test_run_timeline_capability.py -v`.
No database, scheduler, credentials, network, service, install, deployment or Git.

## Snapshot correction

Review held v1 because a shared list could grow between length validation and its
unbounded tuple copy, and original mutable row metadata could change during a
timezone callback. V1 evidence above is preserved; it did not cover these races.

The adapter now snapshots the page mapping, captures at most `limit + 1` items
through `islice`, and checks captured length/partiality. Before projecting any
timestamp, it checks every required metadata key and constructs exact detached
`RunEvent` metadata records with cloned UUID values and a fixed empty payload.
Original payload values are neither inspected nor copied. Projection uses those
detached records; missing metadata cannot be filled by construction defaults.

One changed focused suite passed all 12 tests in 0.016s, exit 0, with no failures
or skips. Added deterministic cases cover shared-list growth at the snapshot
boundary (only `limit + 1` items consumed), timezone-triggered original page/list/
row/UUID mutations, and every missing metadata key. Existing payload omission and
authority checks remain covered. This is a bounded metadata snapshot, not an atomic
multi-row database snapshot; the trusted reader still owns consistent acquisition.
Same three files only; no live reads, runtime, shared source or Git operation.
