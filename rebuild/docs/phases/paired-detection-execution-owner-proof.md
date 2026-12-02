# Prepared systemd execution ownership seam

OF-P12-J5-SYSTEMD-EXECUTION-OWNER-A, 2 December 2026. Exactly three new files;
existing five-file paired controller and all shared source remain unchanged.
This delivery is source plus mock evidence. It provides a trusted-port protocol
and validates actual-observation-shaped records; it does **not** implement D-Bus,
systemd-run, cgroup filesystem reads, a gate executable or a WSL launcher. No
runtime capability is inferred from a dataclass, unit request or receipt flag.

## Observed versus still required

Main reported an existing Ubuntu WSL user manager running, no Go on its PATH or
in the exact local Docker cache, and an official Go1.27.4 archive/checksum available
for a separately authorized provisioning step. This owner performed no WSL or
system command and has not independently measured those facts.

During preparation Main additionally reported its actual no-op capability smoke:
exact disposable `omniforge-j5-owner-preflight-20261202d.service` was not-found
before and after; `systemd-run --user --wait --pipe --collect` accepted
PrivateNetwork=yes, RuntimeMaxSec=10s, TimeoutStopSec=3s, KillMode=control-group and
NoNewPrivileges=yes with /usr/bin/true; exit0 in48ms. This is useful observed
acceptance of those launch properties for a no-op. It did **not** independently
measure network namespace identity, actual effective policy, recursive cgroup
population, output overflow, descendant retention or the stricter properties
below. It therefore cannot qualify this execution owner or a compiler run yet.
The --collect smoke also does not establish that a retained cgroup inode remains
observable after terminal exit, as this seam conservatively requires.

| Gate | Existing observation | Required later admission |
|---|---|---|
| User manager | Main running-manager/no-op receipt | Exact selected UID and manager transport, permission for only a fresh owned unit |
| Unit identity | Prior unrelated no-op unit disappeared | Own unique unit+nonce, nonzero invocation ID, exact selected cgroup path/inode before target release and unchanged through settlement |
| Network | Main property request accepted on no-op | Effective PrivateNetwork=True, AF_UNIX-only address families, positive distinct gate/host network namespace inodes before target starts; native adapter must verify effective enforcement rather than echo request |
| Runtime/kill | Main10s/3s/group/no-new-privileges request accepted | All requested properties below actually effective, finite D-Bus/control/read deadlines and one exact invocation cleanup |
| Resource/output limits | Not measured | Effective memory/tasks/file-size limits plus while-running combined byte cap, bounded stdin, EOF/closure receipts |
| Descendants | Not measured | Exact retained cgroup.events populated0, complete recursive PID/group observations empty, service terminal, both output streams physically closed |
| Go | No installed runtime reported | Separately provisioned/verified exact1.27.4 with downloads disabled; no Go needed for the next boundary smoke |

If installed user-manager/kernel delegation cannot expose or enforce any required
property, refuse before target dispatch and report that exact incompatibility.
Never weaken a requirement to make the earlier /usr/bin/true result look sufficient.

## Exact ABI and scope

`SystemdExecutionOwner.run(argv, cwd, environment, stdin, timeout_seconds,
output_limit)` is compatible with the accepted controller's keyword ABI and returns
its exact ExecutionReceipt type only after observations pass. Construction takes
one explicit trusted SystemdPort, selected UID, packet path and Go executable path.
There are no environment/config/default resource lookups or command-line entry.
No unit, subprocess, cgroup, file or network is touched by constructor/mock tests.

Normal run admits only the controller's three ordered commands: exact Go executable
`version`; exact local module build with trimpath and fixed packet output; then
that exact output executable with no arguments and the exact canonical six-case
stdin. The environment must exactly match the controller's no-download local-tool
settings and packet cache/temp/module paths. Extra variables, alternative commands,
shells, changed cwd/stdin, wrong phase, timeout or output bounds refuse before park.
Each successful phase uses a new unit. After the three phases the owner cannot
be reused. The separate `capability_smoke()` admits only /usr/bin/true with empty
environment/stdin on a fresh owner and permanently consumes that owner.

Unit names are generated only as `omniforge-j5-<32hex>.service`; the exact cgroup
candidate is `/user.slice/user-UID.slice/user@UID.service/app.slice/UNIT`. No
listing, broad prefix cleanup, arbitrary service control or fallback cgroup path
is authorized. A real manager using a different cgroup location requires recorded
preflight evidence and a separately reviewed correction, not silent adoption.
Path checks in this pure seam are lexical; the accepted outer controller and
future native adapter must validate actual filesystem/tool identity and ownership.

## Parked gate and enforced properties

StartTransientUnit can execute before a later property query. Therefore the
SystemdPort must first create **only** a narrowly trusted blocking gate in the
new owned unit. It must not execute argv during `park`. The operation record is
retained before park starts, so lost startup acknowledgment remains represented.
The gate must communicate its nonce/network namespace observation over bounded
owned local IPC. No target release occurs until this owner positively admits the
actual manager UID, unit, invocation, cgroup path/inode/version, effective property
set and gate network namespace. A source-only adapter that just echoes requested
properties is not an implementation of this contract.

Required typed effective properties: Type=exec, ExitType=cgroup,
KillMode=control-group, PrivateNetwork=True, RestrictAddressFamilies=(AF_UNIX,),
NoNewPrivileges=True, ProtectControlGroups=True, Delegate=False,
RuntimeMaxUSec=60000000, TimeoutStopUSec=3000000, MemoryMax=536870912, TasksMax=64,
LimitFSIZE=67108864. Exact types are checked so booleans cannot satisfy numeric
limits. These values are proposed finite policy, not proof of sufficient compiler
capacity. The runtime cap includes time while the gate is parked, rather than a
fresh unrestricted interval after release. No cgroup delegation to the target is
allowed, and the adapter must prevent escape from the selected enforcement scope.

The native port must derive observations from actual manager/kernel data, perform
complete bounded recursive cgroup traversal without alias/symlink races and never
present a truncated PID/group list as empty. This record validates at most64 PIDs
and64 descendant-group entries; an exceeding observation refuses. Descendant path
entries must lie strictly under the exact group. The adapter must establish no
unobserved group migration or escaped descendants; process-group-only or leader
exit evidence cannot satisfy that requirement.

## Physical settlement, output and failure

After target release, the port's bounded settle observes completion. Success
requires the original invocation/cgroup inode, terminal gate/service state,
populated0, no recursive PIDs and no populated descendant groups. Both stdout and
stderr must be exact bounded byte results with combined size <=131072, no overflow,
and physically closed streams. Descendant settlement and stream settlement are
tracked separately; an exited empty group with an open stream remains unresolved.
Exit code must be observed exited/0. Only then is descendants_settled=True and
boundary=enforced_job emitted in the controller ABI receipt.

The native port must enforce byte caps **while collecting**, finite stdin/output
and control calls, not merely allocate an unlimited stream and report a length.
The source checks returned bounds again. A 60s target deadline and3s stop request
are finite requests to the trusted adapter; it still must implement physical
timeouts and retained-handle settlement. No global hard wall-clock guarantee is
claimed by this synchronous protocol.

On ordinary failure the owner returns only a fixed OwnerError raised outside the
original handler. Controls remain controls after one bounded owned-cleanup
attempt. If the exact unit identity was admitted but descendants remain, stop is
requested once with its exact invocation ID; the port must recheck that binding
atomically before acting. No foreign/replaced invocation may be stopped. After
stop, terminal cgroup and stream closure are observed again. Repeated run does not
repeat the stop or replay a command. Unknown startup/foreign identity remains
strongly recorded without a guessed kill. Failed stop, drifting invocation,
resistant descendant, missing group/inode or unclosed streams stay in
`unresolved_units`; a missing cgroup alone is not physical completion evidence.
The port must retain exact native handles even when a method raises; no automatic
unit reset/collection, artifact deletion or broad cleanup is implemented here.

## Narrow next actual proof

Main may next release a **single /usr/bin/true capability boundary smoke**, not
Go download/build or the paired evaluator. Before that, a finite native adapter
must implement and independently review the parked gate/D-Bus/local IPC/kernel
observation protocol above. This source-only seam is not runnable by systemd-run
alone. Pin selected UID, exact transient name and cgroup, gate binary/script hash,
preflight read paths, cleanup actions and retained receipt locations in that release.

That smoke must capture parked effective properties and distinct namespace
inodes, positively admit invocation/cgroup identity, then release true and capture
exited0, recursive populated0/no PIDs, finite output+closed streams and final exact
unit settlement. If retained terminal cgroup evidence is unavailable under the
installed manager, record that and stop; Main may scope a new supported mechanism
with independent review. A successful true smoke would qualify only this no-op
boundary, not a hanging/escaping descendant adversarial case, Go compilation,
paired result semantics or whole P12.06. Those require their own released proof.

## Actual mock evidence and handoff

Existing pinned phase1 Python, sibling PYTHONPATH, bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/migration -p test_paired_detection_systemd_owner.py -v
Ran 10 tests in 0.016s
OK
```

Chronology: first8 mock checks passed in0.240s. Added exact three-command sequence
and failed-stop/invocation-drift cases plus POSIX path-constructor mock; focused
new2 passed in0.006s. Because shared mock setup changed, final focused10 aggregate
passed in0.016s. No test failure or unchanged retry. Tests cover parked-before-release,
unit/UID/cgroup/invocation refusal, isolation-property and same-netns refusal,
populated descendants despite leader completion, unknown startup retention,
controlled interruption cleanup, open streams/overflow/nonzero exit, exact ABI
phase/environment admission, failed stop and invocation replacement. Native path
checks are deliberately mocked for Windows-host inert tests; these tests do not
claim POSIX filesystem or any installed systemd capability.

Only the three assigned new files were written. No existing five-file prep,
workflow, shared source, dependency, legacy/user data, credential/config, Git or
canonical state was changed. This worker ran no WSL/systemd/cgroup command,
service, Go/compiler, network operation or external resource. Main's separate
reported no-op observation remains distinct from these mocks. Source ready for
independent review; native port/capability and paired execution remain open.
