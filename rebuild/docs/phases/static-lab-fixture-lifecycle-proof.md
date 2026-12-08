# Benign static fixture lab lifecycle and resource profile

8 December 2026. E8.2/E8.3 additive source fixture; E8 remains incomplete.

This slice reuses `packages.contracts.native.pe_sections.inventory`, the same
passive parser used by the shipped PE inventory CLI. It accepts only one invented
1,024-byte PE header/zero-data fixture, SHA256
`6a0bfcd236691bc5137d5a619aace7a9827856d73f9a408de6d36e60058ebb36`.
Its entry point and data directories are zero. The structural executable flag is
required by the existing parser; it does not make these bytes an execution test.
No fixture bytes are written as an executable, loaded or run. There is no child
process, shell, executable input path, network API, malware, dynamic tool, VM
build, model, credential or dependency operation.

## Resource and input boundary

`FixtureManifest` is a frozen fixed fixture/parser/profile/size/digest declaration.
Exact primitive types, complete byte length and the independent fixed SHA256 are
checked before a lab object can be prepared, and again at each lease/run/reset.
Inputs are immutable supplied `bytes`, never input files. Foreign, changed or
truncated input and altered manifests refuse. There is no general file intake,
artifact discovery, evidence grant or authenticity/safety verdict.

The resource profile declares a 1,024-byte input, 16-KiB JSON output cap, one output
file at a time, four leases per session and a five-second absolute monotonic
acceptance deadline per lease. The parser also has its shipped structural
bounds; the fixed fixture has one section. Short writes are handled with bounded
remaining-byte writes and control checks. Readback is bounded and requires exact
EOF/bytes. These are finite data/operation and cooperative time bounds, not an
RSS/CPU quota or an independently enforced hard native-I/O deadline.

## Local owner and lifecycle

The caller first registers a `StaticFixtureLab` object, then invokes `prepare()`.
The latter exclusively creates a fresh `tempfile.mkdtemp` session directory and
retains its native device/inode identity. Existing roots are never accepted.
Canonical resolution, directory type and no-reparse checks precede operations;
POSIX additionally checks current UID and private mode. On Windows this source
does not prove private ACL enforcement. It requires the caller to maintain an
exclusive stable temporary namespace. Path observations are separate checks,
not an atomic defense against a hostile concurrent directory writer.

`begin()` issues one frozen lease with a new nonce/generation/deadline. All public
lease operations require that exact retained object. A reconstructed equal
dataclass, another session, old generation or reset lease is rejected. Analysis
is one-shot per lease, and no new lease begins until a positive reset/recovery.
Outputs are unique nonce-named metadata JSON; the same output name is never
reused. Previously returned immutable receipts are historical observations,
not revocable memory or authority for a later lease. `result()` never returns
them through a stale lease, an expired lease, or a changed output identity.

The output descriptor's persistent record exists before allocation. This records
the ownership slot, not an atomic native-acquisition guarantee. An arbitrary
asynchronous interruption between `os.open` returning and assignment of the FD
into that slot can leave a descriptor without a recorded identity. Settlement
of that interval is outside this class's guarantee; the retained file/path must
not be adopted or reset as if the descriptor were positively settled. A separate
native acquisition/outer execution owner is required to cover that case.
Exclusive
create/no-follow where supported, held/named identity, bounded writes, fsync,
same-descriptor byte readback, post-observation and positive close precede any
receipt. Input/parser hashes, session/generation/nonce, inventory geometry,
output hash/length and fixed unverified/execution fields are retained. No raw
fixture body, section name, caller path, credential or exception is serialized.
Stamping and close are independent settlement attempts; stamp failure does not
skip close. An uncertain close is consumed before the native call, remains
recorded, blocks reset/success and is never retried as if it were a fresh FD.

Cancellation is cooperative before/after parse and at output/control boundaries.
Exact boolean control responses are required; `cancel(lease)` can request
cancellation during a trusted control callback. Reentrant analysis/start/reset
refuses. A close requested while analysis is busy only requests cancellation;
file cleanup waits for the analysis to unwind. Tested cooperative/injected control
interruptions after ownership is recorded propagate after independent settlement
attempts for the recorded descriptor. This does not qualify arbitrary asynchronous
interruption at every Python/native boundary, including the return/assignment
interval above. No result is released from a
cancelled/failed operation, even if a partial metadata file exists.

`reset()` handles an unused/completed current lease; `recover()` handles the
retained object's failed/cancelled lease. Both invalidate the token before
cleanup, require the root roster to consist only of the exact known output,
check the unchanged closed output stamp and unlink that single owned file.
They positively require an empty directory and unchanged input before reopening
the session for a new generation. Foreign entries, changed/missing files,
unobserved stamps or unknown close outcomes remain held. No recursive deletion,
foreign cleanup, crash-receipt adoption, rename-over, fallback root or unchanged
automatic retry exists. `close()` removes only a positively identified empty
session root after the same cleanup; an unsuccessful close stays visibly held.
If temporary creation fails without returning an identity, the retained object
cannot claim resource absence or discover/adopt an unknown root.

Reset/cleanup means removal of these owned logical metadata files only. It is
not secure erasure, durable crash recovery, disk reclamation evidence, process
tree settlement or reset of a VM/container/host. No input resource is modified.

## Verification evidence

One focused invocation under the existing installed Python, sibling source on
PYTHONPATH and bytecode disabled:

```text
python -B -m unittest tests.contracts.lab.test_static_fixture_lab -v
Ran 13 tests in 0.361s
OK
```

Exit 0, zero failures/errors/skips. No failed or repeated invocation or broader
suite was run. No dependency installation or shared environment mutation was
needed. The fixed input digest was also independently calculated from its
declared header geometry using standard host byte/hash operations before the
test invocation.

This run actually parsed the invented bytes and created, exclusively opened,
wrote, fsynced, read back, closed and reset its new metadata files. Positive cases
removed their own identified empty temporary roots. It exercised fresh session
IDs, one-shot identity-bound leases, copied/foreign/stale rejection, unchanged
input, result hash/length, four-generation cap and empty reset before reuse.

Cancellation, absolute expiry, strict control booleans, parser/partial-write
failure, post-write interruption, stamp failure independent of close, reentry,
busy close requesting cancellation and unknown/foreign cleanup refusal were
tested with injected controls/faults around those local file operations. The
uncertain-close case used a fake FD and mocked close only; it is not an observed
native close failure or a claim that an uncertain descriptor was reconciled.
Foreign/changed/stamp-failed artifacts remained refused by the lab. The separate
test owner removed only its own deliberately injected files and empty roots;
product state was not repaired or adopted to obtain a pass.

No input executable file, child process, native analyzer, network, VM/container,
payload execution, credential, existing data or external target was involved.
These tests establish this cooperative fixed-fixture file lifecycle, not real
hostile-input containment, native process cancellation, crash-restart recovery,
Windows ACL isolation or a hardware-enforced resource profile.

## Integration and isolation gaps

The E8 checklist requires independently identified lab/network/reset and actual
reset/cleanup/integrity before dynamic scope. This source supplies a fixed benign
static local lifecycle and declares its resource limits. It does not provision
or qualify a malware laboratory, operating-system network isolation, private
Windows ACLs, a separate user/process, hard time/memory/CPU limits, syscall or
filesystem confinement, VM snapshot/reset, analysis-engine provenance, or a
dynamic artifact executor. No ordinary container is promoted to a malware host.

Main owns independent source review, registration, delivery and CI wiring.
The existing native contract discovery does not automatically discover this new
`tests/contracts/lab` directory; a separate integration decision must add its
focused Windows/Linux discovery. No workflow or shared source is changed here.
Any future external analyzer/process profile needs its own admitted exact tool,
read-only input custody, separate session storage, network/resource enclosure,
native cancellation/termination/wait/descendant/output ownership and observed
reset/recovery proof. The in-process static fixture cannot confer that release.

## Hosted Windows preparation correction

PR 183 run 48034816417, Windows job 147368777764 discovered the original 13
static-lab tests. Eleven errored through the fixed redacted `prepare()` refusal
at line 178; the two cases without preparation passed. Main reported the Linux
equivalent passed. The fetched Windows trace supplies no original exception,
temporary-root spelling or failed inner predicate, so the exact first hosted
failure is unobserved and no remote-success claim follows from this correction.

Source inspection identified a concrete portability defect: `mkdtemp`'s absolute
path spelling was retained unchanged, while `_root_current` required it already
equal strict resolved spelling. Windows temporary parents can use a short-name
spelling. A newly created directory can therefore fail despite unchanged native
identity. Preparation now checks the original new directory with the existing
type/no-reparse/inode admission, resolves its spelling, checks the resolved
directory and original name again, and requires all three device/inode identities
to agree before retaining the canonical spelling. Current-root canonicality and
identity checks remain mandatory afterward. A different directory, original-name
replacement, reparse root or file root is not adopted. The caller's exclusive
stable namespace premise and asynchronous acquisition limits remain unchanged.
No workflow temporary-root override or custody-check relaxation was introduced.

One changed focused local invocation of the same static-lab module passed
**14 tests in 0.295s, exit 0, zero failures/errors/skips**. The added regression
uses synthetic short/long path objects with independent native identity
observations and exercises changed resolved/original identities plus actual
no-reparse/type refusal. Other tests again used their own benign temporary
metadata files. It is not a hosted short-name reproduction or hosted Windows
qualification. No workflow change, remote rerun, new native child, broader suite,
payload execution or dependency operation occurred. Main owns independent delta
review and any changed-head CI release; the original hosted failure is preserved.
