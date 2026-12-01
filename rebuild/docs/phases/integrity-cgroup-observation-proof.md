# Linux cgroup2 observation proof

Assignment: OF-P05-LINUX-CGROUP-OBSERVATION-A. Date: 1 December 2026.

The new `observe_cgroup(directory_fd, expected_identity, *, reader=None)` reads the existing fixed integrity lane's host telemetry. The outer trusted adapter supplies an already-owned directory descriptor and expected exact device/inode/cgroup2 filesystem identity. No path, command, runtime identity discovery, privilege operation or write interface is provided. The adapter must retain and use the descriptor nonconcurrently. Production uses the concrete kernel reader; the explicit reader seam is only for synthetic tests and must not be populated from caller artifact input.

Production first requires Linux, verifies the descriptor is a directory with fstat, and obtains its positive cgroup2 filesystem type via libc fstatfs on that same descriptor. A native-long aligned oversized struct buffer is used only to consume Linux f_type; no pathname is resolved. The expected identity must specify the cgroup2 superblock magic 0x63677270. Every kernel file is opened relative to that descriptor with read-only, close-on-exec, no-follow and nonblocking flags. Only the six fixed filenames are admitted. Each opened child must be a regular kernel file on the directory's device, and its device/inode/type must remain unchanged across the read. Child descriptors close in finally. Parent identity and filesystem are reconfirmed before and after each file and before returning.

The fixed reads are `cpu.stat`, `memory.peak`, `cpu.max`, `memory.max`, `pids.max` and `cgroup.events`. Each read captures at most 4097 bytes (a 4096-byte ceiling plus one overflow sentinel); oversized, empty, non-bytes and malformed values are refused. ASCII unsigned integer fields are bounded to uint64. cpu.stat requires usage_usec, user_usec and system_usec; duplicate/malformed fields are refused, while additional numeric kernel fields remain compatible. Aggregate CPU is exactly usage_usec multiplied by 1000, without rounding or float conversion. memory.peak is actual bytes. Current CPU quota/period, memory maximum and PID maximum must be finite positive values; unlimited `max` controls are refused. No requested/configured value substitutes for an unavailable measurement.

The frozen observation contains the verified identity, aggregate CPU nanoseconds, peak memory bytes, current quota/period, memory/PID maxima and exact populated boolean. cgroup.events must provide populated 0 or 1; frozen, if present, must also be binary. A genuine kernel-reported zero counter is retained as zero. `populated=False` is only a current population observation and never proves stopped/removed runtime identity or cleanup. Multiple kernel reads are not an atomic snapshot of counters or control changes; the trusted adapter must independently preserve runtime ownership and compare configured/observed limits and before/after counter monotonicity. CPU quota limits rate rather than aggregate usage. This reader does not enforce CPU, memory, PID, timing or lifecycle limits and does not alter the fixture manifest/evaluator meanings.

Fixed CgroupObservationError codes distinguish invalid trusted identity, refused observed identity, invalid/unbounded data and unavailable telemetry. They do not echo caller values, file content or OS exception diagnostics. Missing/unsupported files remain refusals; there is no fallback to placeholders or a different path. The actual adapter's identity custody and genuine measurement provenance remain Main's separate acceptance gate.

## Executed evidence

One focused suite ran using the already installed scheduler Python environment, rebuild PYTHONPATH and bytecode suppression:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/capabilities -p test_integrity_cgroup.py -v
Ran 7 tests in 0.011s
OK
```

Seven passing tests cover exact scalar observations and immutable results; uint64 microsecond-to-nanosecond conversion; unpopulated distinction and genuine zero; wrong filesystem/identity and changes before/after reads; missing, duplicate, malformed, unlimited, oversize and wrong-type data; safe missing/non-ASCII refusals; descriptor-relative read-only/no-follow flags and close behavior; and bounded oversized reads with changed child identity. Kernel operations and filesystem type were mocked in reader tests. No live cgroup or host descriptor was sampled and fstatfs was not exercised on a real Linux kernel. No failed suite attempt or correction occurred.

Exactly the new reader, focused test and this proof are frozen for independent review. No writes to cgroups, commands/subprocesses, runtime/service startup, Docker/daemon access, installs, network, DB, Git, shared source or external operations occurred. Main owns actual adapter integration, Linux ABI/platform verification and positively owned runtime proof. Source/fake evidence alone establishes none of those real-world properties.

## Native x86-64 Linux qualification

The reviewed reader ran against real libc and cgroup v2 files in a fresh
transient user service under WSL. It bound the same positively identified
directory descriptor before and after a bounded synthetic hash exercise. The
observed aggregate CPU counter grew and peak memory was positive and
nondecreasing. Both observations matched the configured 100,000 microsecond
quota and period, 64 MiB memory ceiling and 16-task limit. The transient unit
was collected after exit.

This proof verifies the reader and finite kernel controls on this ABI. The
service was sampled while populated. Runtime-to-descriptor binding, completed
container measurements before deletion, isolation and the strict one-second
OCI fixture result remain separate acceptance work.
