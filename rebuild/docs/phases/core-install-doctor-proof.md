# Explicit isolated core installation doctor

OF-P11-CORE-INSTALL-DOCTOR-A, 1 December 2026.

The command diagnoses one explicitly configured local core and emits a fixed JSON summary. It reuses `Settings`, `engine_for`, `migration_at`, the current `MIGRATION` constant and the core health check's staging/blobs readiness semantics.

```text
python -B infra/core/doctor.py
```

## Configuration boundary

Only `OMNIFORGE_CONFIG` selects a configuration file. There is no default-path, legacy or credential discovery in the command. Redirecting database environment values, including all `PG*` variables and recognized database URL/host settings, refuse before opening configuration. The environment is checked again immediately before constructing a connection engine.

The selected config must be an explicit absolute canonical path. A descriptor read uses no-follow/nonblocking flags where supported, rejects nonregular or empty files, bounds content to 64 KiB and checks file identity/length/time across the read. POSIX config files must be owned by the operator and private. Config parsing rejects duplicate fields, nonfinite JSON constants and unsupported fields. Accepted keys are `database_url`, `artifact_root` and optional existing `imports` configuration.

The database URL must use `postgresql+psycopg`, exact host `127.0.0.1`, an explicit valid port, username and password, an isolated `omniforge_rebuild` database name with lowercase/digit/underscore suffix, and no query parameters. Alternate hosts, hostaddr/service/options URL overrides, alternate drivers, ambient-password dependency and missing ports refuse. Artifact settings and optional managed-import path validation reuse current `Settings` behavior. Optional import metadata does not open or activate an import manifest.

## Read-only checks and summary

One fresh engine uses the existing three-second connection timeout and five-second statement/lock timeout configuration. Its connection opens a transaction, sets `SET TRANSACTION READ ONLY`, calls the shipped schema query and rolls back the transaction in `finally`. The connection context closes and the engine is disposed after success or failure. Disposal failure prevents ready status. No migration or provisioning function is called. Those driver/server timeouts are not a hard wall-clock guarantee against arbitrary operating-system or server stalls.

Schema equality compares against the tracked migration constant. Unexpected revision values never enter the summary. Empty/ambiguous schema results and missing migration table/column errors produce schema mismatch. Other query or connection failures report database unavailable. The filesystem check uses the same directory existence and `R_OK | W_OK` access checks as core health for `staging` and `blobs`. It performs no write probe or member enumeration and establishes no durable-storage or application-import qualification.

Output is bounded to 4096 encoded bytes and uses fixed keys, status/action vocabulary and optional component states. It contains no configured path, URL, password, underlying exception text or live database data. Overall states are `missing_config`, `invalid_config`, `db_unavailable`, `schema_mismatch`, `artifact_unavailable` and `ready`, with fixed actionable codes. Component fields retain separate schema, artifact and cleanup observations even when another failure takes overall priority.

Provider and scheduler stay `unverified`, executor stays `unsupported`, and managed import is `not_configured` or `configured_unverified`. Ready status covers this core schema and artifact metadata check only. It grants no authentication, import, scheduler, provider, backup or restore authority.

Exit 0 means ready, exit 1 means a complete diagnostic summary needs operator action, exit 2 is fixed usage refusal, and exit 74 represents output-stream failure. Usage errors emit only `core_doctor_usage` and newline. A writable stderr receives only `core_doctor_io_failure` and newline for output failure. Direct descriptor output avoids a buffered reflush on interpreter shutdown after a broken pipe. Failed transports can expose partial bytes; a complete JSON result and its exit status are required together.

## Executed synthetic proof

One focused suite ran in the existing Python 3.11.15 environment from the sibling root, with bytecode writes disabled.

```text
python -B -m unittest discover -s tests/contracts/operations -p test_core_doctor.py -v
Ran 9 tests in 3.196s
OK
exit 0
```

The suite creates only synthetic private configs and artifact directories in temporary test allocations. It verifies ready status, exact read-only transaction ordering, rollback, close and disposal, and redaction of synthetic password/path/exception sentinels. It distinguishes missing/invalid config, unavailable DB, schema mismatch, artifact failure and cleanup failure. It checks duplicate/malformed/oversized config, URL and environment redirect refusals before connector creation, and configured-but-unverified import metadata without opening a manifest. The actual command's `__main__` route runs in a subprocess with a synthetic config and only the database connector/schema seam mocked. Another actual subprocess proves exact exit 74 and fixed stderr with the stdout reader closed before launch.

All connector calls in the proof were mocked. No real configuration, data, credentials or service was inspected, no database query reached a server, and no provisioning, migration, install or route change was performed. Main owns independent review and any later explicitly authorized installation diagnosis.

## Owned SQLAlchemy lifecycle log correction

1 December 2026. Independent source review found that the installed pool implementation can log raw DBAPI connection representations and exception traces, then swallow reset or close errors. The original outer exception handler could therefore both leak diagnostics and report cleanup complete. Main preserves the initial three-file evidence separately.

The doctor now installs a private sink on only its freshly created engine and original pool before checkout. The sink never formats, stores or forwards messages, arguments or exception objects. Warning/error/exception/critical lifecycle calls latch failure independently of global logging levels. Informational and debug messages are discarded for that owned operation. This per-instance sink changes no global logger level, handler, propagation or disable setting. The standalone driver wrapper below has a separate scoped boundary.

The sink remains installed through transaction cleanup and engine disposal. Original instance logger references, or inherited-attribute shape, are restored in `finally` after success or failure. A swallowed pool failure, a disposal exception, a protection failure or a restoration failure yields database unavailable and `database_cleanup=failed`. A failed protection installation occurs before any connection checkout and refuses the lazy unconnected engine. A new empty pool created by normal SQLAlchemy engine disposal owns no checked-out resources; interception of the original pool covers the actual close/reset lifecycle.

The changed focused suite ran once with the same command and installed Python 3.11.15 environment. All ten tests passed in 2.801 seconds, exit 0. The new regression uses a real installed SQLAlchemy `QueuePool` with an inert supplied DBAPI object, exercising actual `_finalize_fairy` reset and `_close_connection` error logging paths. One mode raises during reset and another during close, with synthetic private text in both exception and connection representation. Both operations are swallowed by SQLAlchemy and still produce fixed cleanup failure and non-ready status in the doctor. Captured logger/stdio output excludes the sentinel, and original engine and pool logger references are restored. This regression creates no database connection or network resource.

## Standalone driver notice and cancellation boundary

1 December 2026. A further review identified psycopg cancellation/rollback logging and PostgreSQL dialect notice logging outside the owned engine/pool logger references. The standalone `__main__` path now wraps the complete command in a targeted guard for the installed module logger names `psycopg` and `sqlalchemy.dialects.postgresql`. It saves each logger's existing disabled flag, disables emission only for this standalone operation, and restores each original flag in `finally`, including cancellation and error paths. Other global logger settings remain untouched. Importing this module or calling the reusable `diagnose`/`main` library functions does not activate this process-global driver guard. The standalone command should run in its own operator process.

The owned pool sink continues to latch swallowed lifecycle failures independently of those named driver/dialect logger flags. The direct command catches `KeyboardInterrupt` after the database cleanup `finally` paths, attempts only `core_doctor_cancelled` plus newline on stderr, and exits 130 without a raw interruption traceback. Cancellation preserves exit 130 even if stderr is unavailable. As with other interrupted transports, an output interrupted after publication begins is not a successful complete summary.

The corrected focused suite ran once using the same installed Python 3.11.15 environment and command. All eleven tests passed in 3.593 seconds, exit 0. New synthetic cases call the installed module-named driver/dialect loggers with hostile notice/cancellation message arguments, then exercise success, `KeyboardInterrupt` and ordinary query failure. They verify no sentinel reaches logs or CLI streams, cancellation returns exactly exit 130 and the fixed diagnostic, rollback/close/dispose complete, and both initially enabled and pre-disabled logger flags are restored. The earlier real-pool inert-DBAPI regressions and actual CLI/pipe subprocesses also passed. All database activity remains mocked or inert, with no server or network contact.
