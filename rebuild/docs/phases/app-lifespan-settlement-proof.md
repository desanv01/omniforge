# Application lifespan settlement correction

8 December2026. Source/offline immediate-coroutine evidence only. No listener,
HTTP/ASGI server, database, Docker, network, environment/config, credential,
provider, Git or prior controller/receipt change occurred in this task.

The sibling app matched the reviewed PR187 baseline SHA256
b6e8987ee98d975482bcafaa69f1fdb0f8328773f4e582eedf2e705416742d87.
Exclusive delta: services/api/app.py lifespan, the existing focused
tests/contracts/identity/test_owner_binding_install_health.py, and this new proof.
Earlier private HTTP plan, source pins and actual evidence remain immutable;
their old source behavior is historical and must not be silently extended to
these changed app bytes. Main owns review/delivery and any later HTTP activation.

Previously an exception or control interruption at lifespan startup/body could
skip cleanup because activation/yield were outside its closing region. Startup,
yield and their error capture now share one unconditional cleanup boundary.
Both existing ports support close after partial activation. Imports close is
attempted first, then stream aclose independently, even if the first raises.

Positive settlement follows the exact existing port contracts: import close
returns None only after its tracked tasks/slots settle, and stream aclose must
return exactly True. Unexpected or false-like values refuse with a fixed failure.
Any failed/interrupted/unconfirmed close prevents disposal of an owned core
engine that may still be referenced by retained work. An owned engine is disposed
only after both closes positively return, including after startup/body failure
if safe settlement was achieved. A borrowed runtime/investigator engine is never
disposed by the app; its explicit external owner retains that responsibility.

The original startup/body exception object (including cancellation/control)
takes precedence over all cleanup/disposal failures. With no original error,
the first cleanup failure wins; a second close is still attempted. Disposal
failure propagates only after both positive closes and cannot replace an original
startup/body error. Unsettled paths raise rather than report a normal lifespan
exit. No underlying exception text or parameter values are captured in this proof.
Repeated interruption can still prevent physical settlement; this change makes
no thread/process-kill or forced-success promise.

Successful activation/body/import-close/stream-close/owned-dispose ordering,
default0009, explicit0010 core health, investigator-disabled policy, route/schema,
app resource boundaries and all config/authorization semantics remain unchanged.
This fixes the specific exceptional-cleanup prerequisite identified in the private
HTTP/lifespan plan; it does not implement that plan or establish real HTTP,
Windows event-loop/listener, ASGI shutdown or service settlement evidence.

## Offline verification

One bounded focused offline run, retained patched CPython3.11.15 with -B and a
30-second diagnostic cap: **41 tests passed in6.456s, exit0**. No retry was needed.
The aggregate includes16 focused install/health tests (five new lifespan methods
with owned/borrowed/control/failure subcases),10 explicit migration/graph tests,
6 historical staged-migration tests,1 legacy migration-engine settlement test
and8 unchanged investigator mount/ownership tests.

Immediate mocked coroutines verify successful ordering, RuntimeError/cancellation/
KeyboardInterrupt/SystemExit body precedence, partial activate cleanup, independent
close attempts even on control failure, first-cleanup precedence, unexpected close
return refusal, no unsafe owned disposal, borrowed non-disposal and post-settlement
disposal failure precedence. Existing fake close mocks now return the actual port
contract values None/True. No event loop or socket is created for these lifecycle
checks. Remaining tests retain their reviewed source/fake/lazy-engine boundaries;
no actual DBAPI, HTTP/listener, service or config/credential access occurred.

Future private controller/source closure pins must be reconciled to the reviewed
new app/test bytes before activation; old HTTP plan and normal-host proof pins
were intentionally not edited. Actual normal ASGI/server shutdown remains a
separate Main-owned controlled proof after independent source acceptance.
