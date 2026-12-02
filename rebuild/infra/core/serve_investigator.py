"""Explicit Windows operator entry point; importing it opens no resource."""
import argparse
from dataclasses import dataclass
import logging
import sys
from uuid import UUID

from adapters.models.contracts import Budget
from infra.core.doctor import _OwnedLifecycleLog
from services.api.db import engine_for
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.settings import Settings


class LaunchError(RuntimeError):
    def __init__(self):
        super().__init__("Investigator operator launch refused")


def require(value):
    if not value:
        raise LaunchError()


@dataclass(frozen=True, repr=False)
class OperatorSelection:
    case_id: UUID
    profile_id: UUID
    profile_revision: int
    budget: Budget
    port: int

    def detached(self):
        require(type(self) is OperatorSelection
            and all(type(value) is UUID and type(value.int) is int and value.int > 0 for value in (self.case_id, self.profile_id))
            and type(self.profile_revision) is int and 1 <= self.profile_revision <= 2147483647
            and type(self.port) is int and 1024 <= self.port <= 65535 and type(self.budget) is Budget)
        return OperatorSelection(UUID(int=self.case_id.int), UUID(int=self.profile_id.int), self.profile_revision,
                                 Budget.model_validate(self.budget.model_dump()), self.port)


class DeferredWindowsStore:
    """Only get is exposed; no enrollment, enumeration or key fallback."""
    def get(self, reference):
        from adapters.secrets.windows import WindowsSecretStore
        return WindowsSecretStore(mode="desktop").get(reference)


class DeferredDeepSeekTransport:
    def complete(self, profile, secret, payload, timeout):
        from adapters.models.deepseek import DeepSeekHTTPS
        return DeepSeekHTTPS().complete(profile, secret, payload, timeout)


def application_factory(settings, *, investigator_resolver):
    # Factory-only import depends on the separately reviewed lazy legacy export.
    from services.api.app import create_app
    return create_app(settings, investigator_resolver=investigator_resolver)


def loopback_server(app, port):
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=port, access_log=False, proxy_headers=False,
                server_header=False, log_config=None, log_level="critical", workers=1,
                reload=False, lifespan="on", timeout_graceful_shutdown=10)


def launch(settings, selection, *, app_factory=application_factory, engine_factory=engine_for,
           resolver_factory=InvestigatorResolver, store_factory=DeferredWindowsStore,
           transport_factory=DeferredDeepSeekTransport, serve=loopback_server):
    """Trusted injected factories are test seams, never command-line choices.

    Own one lazy engine; the app borrows it and external finally disposes once.
    Factories/store construction do not read credentials or invoke a provider.
    """
    require(sys.platform == "win32" and type(settings) is Settings and type(selection) is OperatorSelection)
    selected = selection.detached()
    engine = pool = sink = None
    failed = cancelled = False
    try:
        engine = engine_factory(settings)
        pool = engine.pool
        sink = _OwnedLifecycleLog()
        sink.install(engine)
        require(sink.active and not sink.failed and engine.logger is sink and pool.logger is sink)
        require(pool.checkedout() == 0)
        resolver = resolver_factory(enabled=True, engine=engine, evidence_root=settings.artifact_root,
            profile_pin=InvestigatorProfilePin(selected.case_id, selected.profile_id, selected.profile_revision, selected.budget),
            store=store_factory(), transport=transport_factory())
        sources = resolver.application_sources()
        require(sources is not None and sources.engine is engine and sources.evidence_root == settings.artifact_root)
        app = app_factory(settings, investigator_resolver=resolver)
        require(app.state.engine is engine and app.state.settings is settings and pool.checkedout() == 0)
        try:
            serve(app, selected.port)
        except SystemExit:
            # Uvicorn startup bind/lifespan failures may exit instead of raising
            # Exception. Only this server boundary maps that to fixed refusal;
            # argparse help and other SystemExit paths remain outside it.
            failed = True
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        if engine is not None:
            try:
                require(pool is not None and pool.checkedout() == 0)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
            try:
                require(sink is not None and sink.active and engine.logger is sink and pool.logger is sink)
                engine.dispose()
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
            try:
                require(pool is not None and pool.checkedout() == 0)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
        if sink is not None:
            try:
                sink.restore()
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
            for owner, had_local, previous in reversed(sink.originals):
                try:
                    require(('logger' in vars(owner)) == had_local and owner.logger is previous)
                except KeyboardInterrupt:
                    cancelled = True
                except Exception:
                    failed = True
            failed = failed or sink.failed or sink.active
    if cancelled:
        raise KeyboardInterrupt()
    if failed:
        raise LaunchError()


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise LaunchError()  # Never echo rejected operator input.


def parse_selection(argv):
    parser = _Parser(description="Explicit case/profile investigator on Windows loopback; no credential enrollment.")
    for name in ("case-id", "profile-id"):
        parser.add_argument("--" + name, required=True)
    for name in ("port", "profile-revision", "calls", "input-tokens", "output-tokens", "wall-seconds", "tool-bytes"):
        parser.add_argument("--" + name, required=True, type=int)
    args = parser.parse_args(argv)
    try:
        case, profile = UUID(args.case_id), UUID(args.profile_id)
        require(str(case) == args.case_id and str(profile) == args.profile_id)
        budget = Budget(calls=args.calls, input_tokens=args.input_tokens, output_tokens=args.output_tokens,
                        wall_seconds=args.wall_seconds, tool_bytes=args.tool_bytes)
        selection = OperatorSelection(case, profile, args.profile_revision, budget, args.port).detached()
    except Exception:
        selection = None
    if selection is None:
        raise LaunchError()
    return selection


def main(argv=None):
    selected = parse_selection(argv)
    settings = Settings.from_env()  # Explicit operator invocation only.
    require(settings is not None)
    launch(settings, selected)
    return 0


def _standalone(argv=None):
    originals = []
    code, cancelled, failed = 1, False, False
    try:
        # Scoped driver/server diagnostics cannot print bound values/tracebacks.
        for name in ("psycopg", "sqlalchemy.dialects.postgresql", "uvicorn.error", "uvicorn.access", "uvicorn.asgi"):
            logger = logging.getLogger(name)
            originals.append((logger, logger.disabled))
            logger.disabled = True
        code = main(argv)
    except KeyboardInterrupt:
        cancelled = True
    except Exception:
        failed = True
    finally:
        for logger, disabled in reversed(originals):
            try:
                logger.disabled = disabled
                require(logger.disabled is disabled)
            except KeyboardInterrupt:
                cancelled = True
            except Exception:
                failed = True
    if cancelled:
        print("investigator_operator_cancelled")
        return 130
    if failed:
        print("investigator_operator_refused")
        return 1
    return code


if __name__ == "__main__":
    raise SystemExit(_standalone())
