# Explicit Windows investigator operator launcher

Prepared source and fake-factory evidence only. No real app server, database, provider, Windows credential read/write, WSL, external network, install or Git operation occurred. Main owns exact independent review, delivery, actual guarded runtime and any live-provider release. This does not claim a successful provider response, current credentials, supported deployment, case cutover or cost measurement.

## Compatibility gate and approved app delta

The existing `infra/core/serve.py` reads Settings.from_env and uses `uvicorn.run("services.api.app:app", host="127.0.0.1", ..., access_log=False)`. Its exact source remains unchanged: SHA256 `bae4551f068849561e1f3d33b1a81a4e51cdf7ced10d476451eb24ac02690f3c`. Before this approved extension, sibling and delivered app.py both matched PR157 SHA256 `8b859edea9c637a884a2102edd6e7fef32ff085624341a325e3a86d8b0969e20`.

The original module-level `app=create_app(Settings.from_env())` would construct an unintended configured engine even for a factory-only import. Work first stopped and reported that exact gate. Main then explicitly authorized this smallest existing-file delta: a synchronized module `__getattr__('app')` creates/caches the legacy app only on explicit legacy application access. Settings acquisition still occurs for that access. Normal factory/contract named imports (`create_app`, ErrorEnvelope, Health) perform no Settings.from_env lookup or engine creation. Explicit `from services.api.app import app` and the unchanged Uvicorn string target resolve the same cached app. Unknown attributes raise AttributeError. The legacy app still has the investigator mount disabled. No environment variable, global settings method or default policy is mutated in production.

Only app.py and the three named new launcher/test/proof files are changed in this package. No shared discovery framework, default launcher, route, resolver, lock, SDK, workflow or migration change is required. The extra app lazy-export delta needs independent exact-source review; a fake import check is not evidence that every deployment's import convention is qualified.

## Operator invocation and fixed policy

The new entry point is `python -B -m infra.core.serve_investigator` with **every** selection flag explicit:

```text
--case-id <canonical-positive-case-uuid>
--profile-id <canonical-positive-profile-uuid>
--profile-revision <current-positive-revision>
--port <unprivileged-loopback-port>
--calls <bounded-calls>
--input-tokens <bounded-input-tokens>
--output-tokens <bounded-output-tokens>
--wall-seconds <bounded-wall-seconds>
--tool-bytes <bounded-tool-bytes>
```

These are existing trusted case/profile selections, not case/profile creation. No raw bearer, provider key, URL, model, store target, alternate transport or credential can be supplied as a CLI option. The existing explicitly selected private OMNIFORGE_CONFIG is read only when the operator invokes main, after complete argument validation. Importing the launcher reads no configuration. The launcher requires Windows, canonical nonzero UUIDs, positive int32 revision, port 1024–65535 and the shipped strict Budget bounds for all five budget dimensions. Actual current persisted caps can further narrow/refuse this requested budget; CLI bounds never grant authority.

`launch(settings, selection, ...)` detaches the selection and creates exactly one lazy engine through the shipped engine_for. It builds the existing enabled InvestigatorResolver with that exact engine, explicit Settings artifact root, fixed case/profile/revision/budget and deferred ports. It verifies resolver application_sources identity and app.state.engine/settings identity. The accepted app factory borrows this same matching engine, so no second engine/default legacy app is created. It does not enroll, enable, modify or locate a profile or credential. The current principal/token, write grant, enabled profile, own attached enrollment, exact revision/selection and request cleanup remain the existing resolver/adapter authorities.

`DeferredWindowsStore` exposes only get and constructs the shipped WindowsSecretStore(mode='desktop') only at a requested read. It neither enumerates nor writes/deletes credentials and adds no environment/file/key fallback. `DeferredDeepSeekTransport` constructs the shipped DeepSeekHTTPS only at complete. Existing endpoint/model/reference validation, direct fixed HTTPS target, timeout handling and no redirect/proxy fallback remain unchanged. The existing answer boundary authorizes before calling these ports. A missing/denied/unsupported credential or stale profile remains a refusal; the launcher does not repair or retry it. Source preparation invoked only fake replacements for those classes, never the native backend or remote transport.

## Serving and settlement

The server receives the already constructed app object, never an import target that could access legacy app state. Serving is fixed to 127.0.0.1, one worker, no reload, access logging off, proxy headers off and server header off. Uvicorn log configuration is not installed; standalone execution suppresses the owned driver/dialect/server diagnostic channels and restores their prior disabled flags before any fixed launcher diagnostic. The graceful-shutdown setting is ten seconds. An operator must still qualify physical request/worker settlement on the actual platform; these options do not promise forced cleanup of arbitrary blocked work.

The launcher owns the engine; the mounted app borrows it. A finally block checks original-pool checkouts, disposes once after factory failure or server exit, rechecks settlement, and restores the original engine/pool logger bindings. It reuses the shipped doctor's per-owned-engine/original-pool sink to latch swallowed cleanup warnings/errors without formatting driver arguments. Outstanding checkouts or cleanup/restoration uncertainty cannot be called success. No force-termination, role/session manipulation, database drop or artifact cleanup is attempted. A cancellation that escapes work/cleanup retains cancellation precedence, attempts owned cleanup and returns fixed exit 130. Failures produce only `investigator_operator_refused`; cancellation only `investigator_operator_cancelled`. Rejected arguments are not echoed. Success returns without printing selected IDs, paths, URLs, credentials or provider content. Normal help is static argparse help.

Injected factories are trusted in-process test seams, not CLI-selectable policy. The external operator's unchanged engine configuration, physical server identity, statement/connect/privacy policies and native backend must be independently qualified. The launcher itself makes no acquisition or credential/provider check before serving; a configured lazy engine is not a database-readiness claim. No requests were served in this task.

## Actual focused evidence

On 2 December 2026 the pinned installed interpreter ran `-B -m unittest -f tests.contracts.providers.test_serve_investigator -v` once: **eight tests passed in 1.143 seconds**, exit 0, no retry.

Tests use normal isolated module imports with fake settings/factory ports, not AST extraction or production global settings suppression. They verify factory-only named imports create no config/engine, explicit legacy imports and Uvicorn's real import-string resolver share one cached disabled app, the original default launcher source is unchanged, explicit launch forwards exact case/profile/revision/budget and owns one engine, factory and server failures dispose once, owned-pool warning latching cannot report success, cancellation remains fixed after cleanup/logger restoration, server arguments are fixed loopback/no-access-log/one-worker settings, deferred ports call only the shipped Windows and DeepSeek classes when explicitly exercised through mocks, and missing/extra/over-budget CLI inputs refuse before configuration access. No fake launch invokes engine.begin/connect, credential get or provider complete unless that port is separately replaced by its explicit test mock.

Actual Windows app serving, native credential access, current persisted authorization, database connection limits, shutdown under real blocked requests, provider network behavior and paid usage remain unexecuted. Main must independently accept the app import compatibility delta and the launcher before releasing any of those operations. The existing default launcher and disabled-mount behavior remain available unchanged.

## Bounded independent-review startup-exit correction

C identified that Uvicorn bind/lifespan startup failure can raise SystemExit, bypassing the generic Exception refusal while diagnostics are suppressed. Only the actual `serve(app, port)` call now catches SystemExit and marks fixed launch failure. It does not inspect or format the exit code, alter argparse behavior, swallow cancellation or skip owned-engine cleanup. All server SystemExit values fail closed, including zero; only a normal server return is success. Argparse help remains outside that catch and preserves its normal SystemExit(0). A cancellation during subsequent cleanup retains priority and exits 130 after restoration.

Original source/evidence remains in the freeze chronology: launcher SHA256 `ba85e55c6b6bdff81ef1cbab196284ae896f3b16d49dc5e09ab2e123e4f55fbf`, test `c2618416ea20c41817f7ce77d31b9b5d5d4038b14f5aebd1b26195cc6680d4a2`, proof `c0eee388e0eb9bcf53d0932a3b040e175459f257cd73f6a05ae15d4e77d30e0c`. The original eight-test/1.143-second receipt above is retained; the full suite was not rerun for this narrow correction.

The installed pinned interpreter ran only the new server-SystemExit regression and existing pool/cancellation regression: **two tests passed in 0.022 seconds**, exit 0, once. Fake server exits 1, 0 and a private string all produce only fixed refusal/exit 1, empty stderr, one engine disposal and restored engine/pool/global logger bindings. A server exit followed by cleanup KeyboardInterrupt produces fixed cancellation/130. Help still exits zero, prints static options and performs no configuration acquisition. No real startup, socket, network, database, provider, native store, credentials or Git activity occurred. The lazy app export file is unchanged at SHA256 `bc7a1f8407cb4f145c1fc9c07f993e944a8af747026713405bbc7819b7ca7131`.
