# Install-profile partial preparation observation gate

3 December 2026. **Initial gap evidence preserved; prospective correction prepared
later under Main's explicit extension.** Main received the initial gap before
source changes. The appended section records subsequent source/fake proof; no
actual status/recovery runtime was released.

Sibling and delivered `infra/core/install_profile.py` both match SHA256
`a5eb395a24e90a4873bed22266a2720be07d0a73335720fb1ce922174b8827b9`.
At that initial checkpoint no source or contract test was edited; only this proof
was new. Subsequent explicitly released changes are recorded below.

## Missing protected provenance

The current version1 initial receipt binds a UUID, canonical private root's
device/inode, expected names, image, port, role and database. It records
`stage=preparing`, with container ID, volume pin and configuration hash unknown.
It does **not** record successful prior absence of either resource.

The source order is:

1. Line414 writes the initial protected receipt, line415 the operation lock.
2. Lines417–418 observe container and volume absence under that lock.
3. Credentials/directories/configuration are initialized; line431 creates the
   volume. Line433 first replaces the receipt with a volume pin/config hash.
4. Line434 creates the container; line449 finally writes ready after identity
   and never-started observations.

There is no receipt replacement between both absence checks and the volume
create. A refusal at an absence check and a lost create result can therefore
leave the same initial preparing receipt. That receipt alone cannot attest
which absence checks passed before mutation. Exact UUID-derived names and labels
do not retrospectively supply the missing prior-absence provenance.

Later partial receipt forms may carry additional pins, but they do not close
this earliest window. No blanket claim that every preparing receipt is equally
uninformative is made. Existing `checked` requires ready and full pins before
configuration/credential validation; lifecycle calls it before owned-resource
observation. Removing that ready gate or treating matching labels as ownership
would broaden policy and is not implemented.

## Required owner decision

The requested complete partial-observation protocol cannot safely classify
historical initial receipts as newly created owned resources under the stated
prior-absence requirement. It can only refuse them or report unknown provenance;
it cannot hand off readiness, stop a running resource, or adopt a matching name.

The smallest prospective correction requires a separately reviewed durable
pre-create provenance checkpoint/schema (or protected companion journal) binding
both successful absence observations to the exact root/installation/name/image
and held operation lock before any create. Existing incomplete version1 receipts
must remain refused rather than upgraded by assumption. Review must specify
interruption windows, compatible handling of existing ready receipts, exact
read-only absence/inspect behavior and fixed metadata output. No credential read,
new create/start/stop/remove permission or process-tree/destruction promise is
implied by that design proposal.

This proof does not authorize that extra receipt delta or implement a private
competing lifecycle. Main owns the next explicit finite release and independent
review. The selected E3 retained-resource contract remains blocked on this
specific prerequisite, not on deletion or temporary-file erasure requirements.

## Executed evidence and limits

One existing-CPython3.11.15 standard-library AST/source inspection passed without
importing the install-profile module. It enumerated the receipt/absence/create
call order above, asserted no prior/absence fields in the initial receipt, and
confirmed the ready prerequisite and lifecycle call. No contract suite ran;
unchanged code does not need a duplicate runtime test for this gate report.

The existing focused test source is
`tests/contracts/operations/test_install_profile.py`; it already exercises
preserved partial failure and refusal to control incomplete state. Reading it
is not executing those tests. An initial lookup used the incorrect core test
directory, then the file inventory identified the operations path; no test or
source was changed to address that lookup.

No protected installation receipt/configuration, credential file, existing
resource contents, Docker/DB/runtime/install/WSL/Git operation or Windows tool
was accessed or executed. Baseline source and existing ready lifecycle behavior
remain unchanged. This document supplies a gap disposition, not fresh runtime
readiness or actual resource-settlement evidence.

## Prospective correction released after the initial finding

Main accepted the gap and explicitly released the prospective companion-record
delta within the same three files. The observations above describe the baseline
and are retained as chronology, not the final source state.

New prepares write protected `prepare-provenance.json` only after both absence
checks succeed and before creating any resource. It binds canonical root path/
device/inode, installation UUID, exact names/image/labels/port/database/role.
Separate fields record create intent before each attempt, then independently
observed volume pin and container ID. Initial writes are exclusive/fsynced;
replacements use protected fsynced staging and atomic replacement. Failed stages
are retained, with no sweep/removal. This follows existing receipt durability
patterns, not a new power-loss/filesystem guarantee.

Ready version1 lifecycle remains supported without the companion. Historical
incomplete v1 state missing it refuses `partial_provenance_missing`; prior absence,
identity, readiness or authority is never inferred retroactively.

```text
observe_partial(root, ports, *, exclusive_custody=False)
CLI: partial-status PRIVATE_ROOT --exclusive-operation-custody
```

Literal True is required. The caller asserts exclusive external namespace/resource
custody continuously from original prepare absence checks through observation,
excluding other create/replacement/start operations. The local operation lock
alone cannot exclude unrelated Docker clients. Do not pass the flag without that
actual interval custody; no generic Docker lock/process-tree guarantee is claimed.

Read-only observation validates canonical private root, exact v1 preparing receipt,
same held lock inode, protected companion plan/absence/attempt sequencing and
recorded pins. It independently inspects the admitted image and exact resource
names via `ports.inspect_optional(kind, name)`. The Windows adapter accepts absence
only via existing exact Docker absence diagnostics. Unknown/malformed results
remain refusals. Matching resources reuse exact label/image/network/port/mount/
environment checks. Credential/config file contents are never read by observation.

Output distinguishes volume absent/present, container absent/created/stopped, and
identity absent/recorded/intent_matched. Lost-result intent matching requires the
explicit custody above and is never called recorded identity. Running/foreign/
changed recorded pins and uncertain inspection refuse without mutation. Created
or stopped containers require PID0; exited code0/OOMKilled false reports clean_exit,
otherwise unconfirmed. Created state requires code0/no OOM and reports never_started.
Every result has ready=false and application=not_supervised. Receipt/companion/
lock pointers are checked again before return. No observation writes, promotes
readiness, grants lifecycle authority, starts/stops/removes resources or inspects
unrelated names. Absent now does not prove an attempted create never occurred.

## Executed focused fake-port verification

```text
python -B -m unittest tests.contracts.operations.test_install_profile -v
```

Existing pinned environment:25 tests PASS,5.933 seconds, exit0. Nine added tests
cover before/lost volume/container results, read-only metadata/file/resource
preservation, custody, historical state, both preexisting resource types, foreign/
running/changed-volume/unknown inspect refusal, PID/exit/OOM states, failed first
checkpoint before create, changed plans/root pins, fixed CLI and ready-v1 behavior
without companion. Existing16 tests pass, including lifecycle/ACL/config/lock and
bounded readiness/cancellation/atomic receipt behavior. No failed test run or
unchanged retry occurred. A documentation patch context mismatch was corrected
without changing tested behavior; the final source docstring clarifies custody.

Tests use synthetic temporary files and fake ports; the real Windows/Docker
adapter is never initialized. Synthetic prepare-generated test strings are not
real profile credentials. No existing profile/config/store, Docker/PostgreSQL,
WSL/service or Git operation occurred. Source/fake evidence awaits independent
review and Main's separately released actual controller/runtime proof.
