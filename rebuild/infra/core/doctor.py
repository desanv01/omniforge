"""Read-only, redacted diagnosis of an explicitly configured isolated core."""
import json
import logging
import os
from pathlib import Path
import re
import stat
import sys


_ROOT = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, _ROOT)
try:
    from sqlalchemy import text
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import MultipleResultsFound, NoResultFound, ProgrammingError
    from services.api.db import MIGRATION, engine_for, migration_at
    from services.api.settings import Settings, import_config, unique_config
finally:
    sys.path.pop(0)


MAX_CONFIG_BYTES = 65536
MAX_OUTPUT_BYTES = 4096
IO_FAILURE = b'core_doctor_io_failure\n'
USAGE_ERROR = b'core_doctor_usage\n'
CANCELLED = b'core_doctor_cancelled\n'
ACTIONS = {
    'ready': 'none',
    'missing_config': 'set_explicit_omniforge_config',
    'invalid_config': 'validate_private_config_and_remove_database_overrides',
    'db_unavailable': 'check_owned_loopback_database_and_read_permissions',
    'schema_mismatch': 'review_required_core_schema_migration',
    'artifact_unavailable': 'check_staging_and_blobs_directory_permissions',
}


def _environment_allowed():
    names = {'DATABASE_URL', 'DB_URL', 'DB_HOST', 'DB_PORT', 'DB_NAME', 'DB_DATABASE',
             'DB_USER', 'DB_PASSWORD', 'SQLALCHEMY_DATABASE_URI', 'SQLALCHEMY_DATABASE_URL'}
    return not any(name.upper() in names or name.upper().startswith(
        ('PG', 'OMNIFORGE_DATABASE_', 'OMNIFORGE_DB_')) for name in os.environ)


def _read_config(value):
    if type(value) is not str or not 1 <= len(value) <= 4096 or '\x00' in value:
        raise ValueError()
    path = Path(value)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError()
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                         | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0))
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_CONFIG_BYTES
                or (os.name == 'posix' and (before.st_uid != os.geteuid() or before.st_mode & 0o077))):
            raise ValueError()
        pieces, total = [], 0
        while total <= MAX_CONFIG_BYTES:
            piece = os.read(descriptor, min(65536, MAX_CONFIG_BYTES + 1 - total))
            if not piece:
                break
            pieces.append(piece)
            total += len(piece)
        after = os.fstat(descriptor)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns')
        if total != before.st_size or any(getattr(before, name) != getattr(after, name) for name in fields):
            raise ValueError()
        return b''.join(pieces).decode('utf-8')
    finally:
        os.close(descriptor)


def _invalid_constant(_value):
    raise ValueError()


def _settings(raw):
    data = json.loads(raw, object_pairs_hook=unique_config, parse_constant=_invalid_constant)
    required = {'database_url', 'artifact_root'}
    if type(data) is not dict or set(data) not in (required, required | {'imports'}):
        raise ValueError()
    if type(data['database_url']) is not str or not 1 <= len(data['database_url']) <= 4096:
        raise ValueError()
    if type(data['artifact_root']) is not str or not 1 <= len(data['artifact_root']) <= 4096:
        raise ValueError()
    url = make_url(data['database_url'])
    if (url.drivername != 'postgresql+psycopg' or url.host != '127.0.0.1' or url.query
            or url.port is None or not 1 <= url.port <= 65535 or not url.username or not url.password
            or not re.fullmatch(r'omniforge_rebuild[a-z0-9_]*', url.database or '', re.ASCII)
            or len(url.database) > 63 or '\x00' in data['database_url']):
        raise ValueError()
    root = Path(data['artifact_root'])
    if not root.is_absolute() or '\x00' in data['artifact_root']:
        raise ValueError()
    imports = None
    if 'imports' in data:
        imports = import_config(data['imports'], data['artifact_root'], data['database_url'])
    return Settings(data['database_url'], root, imports=imports)


class _OwnedLifecycleLog:
    """Per-owned-engine/pool sink. Never format or forward driver arguments.

    SQLAlchemy may swallow pool reset/close errors after calling this interface.
    Latching here therefore happens independently of global logging levels.
    """
    def __init__(self):
        self.failed = False
        self.originals = []
        self.active = False

    def install(self, engine):
        try:
            for owner in (engine, getattr(engine, 'pool', None)):
                if owner is None:
                    continue
                had_local = 'logger' in vars(owner)
                previous = getattr(owner, 'logger', None)
                self.originals.append((owner, had_local, previous))
                owner.logger = self
            self.active = True
        except Exception:
            self.failed = True

    def restore(self):
        for owner, had_local, previous in reversed(self.originals):
            try:
                if had_local:
                    owner.logger = previous
                else:
                    del owner.logger
            except Exception:
                self.failed = True
        self.active = False

    def isEnabledFor(self, level):
        return level >= logging.WARNING

    def getEffectiveLevel(self):
        return logging.WARNING

    def debug(self, *_args, **_kwargs):
        pass

    info = debug

    def warning(self, *_args, **_kwargs):
        self.failed = True

    warn = warning
    error = warning
    exception = warning
    critical = warning

    def log(self, level, *_args, **_kwargs):
        if level >= logging.WARNING:
            self.failed = True


def _database(settings):
    engine = None
    lifecycle = None
    state, cleanup = 'unavailable', 'not_needed'
    try:
        if not _environment_allowed():
            return 'invalid_config', cleanup
        engine = engine_for(settings)
        lifecycle = _OwnedLifecycleLog()
        lifecycle.install(engine)
        if not lifecycle.active:
            raise ValueError()
        cleanup = 'pending'
        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                connection.execute(text('SET TRANSACTION READ ONLY'))
                state = 'ready' if migration_at(connection) == MIGRATION else 'schema_mismatch'
            finally:
                transaction.rollback()
    except (NoResultFound, MultipleResultsFound):
        state = 'schema_mismatch'
    except ProgrammingError as error:
        code = getattr(error.orig, 'sqlstate', None)
        state = 'schema_mismatch' if code in ('42P01', '42703') else 'unavailable'
    except Exception:
        state = 'unavailable'
    finally:
        if engine is not None:
            try:
                # No checkout occurs before logger protection. An installation
                # failure therefore leaves the lazy engine unconnected.
                if lifecycle is not None and lifecycle.active:
                    engine.dispose()
                    cleanup = 'complete'
                else:
                    state, cleanup = 'unavailable', 'failed'
            except Exception:
                state, cleanup = 'unavailable', 'failed'
            finally:
                if lifecycle is not None:
                    lifecycle.restore()
                    if lifecycle.failed:
                        state, cleanup = 'unavailable', 'failed'
    return state, cleanup


def diagnose():
    result = {'schema_version': 1, 'kind': 'core_install_doctor', 'status': 'missing_config',
              'ready': False, 'config': 'missing', 'database': 'not_checked',
              'schema': 'not_checked', 'artifacts': 'not_checked', 'database_cleanup': 'not_needed',
              'expected_schema': MIGRATION,
              'optional': {'provider': 'unverified', 'scheduler': 'unverified',
                           'executor': 'unsupported', 'managed_import': 'not_configured'}}
    value = os.environ.get('OMNIFORGE_CONFIG')
    if not _environment_allowed():
        result.update(status='invalid_config', config='invalid')
    elif value:
        try:
            settings = _settings(_read_config(value))
        except FileNotFoundError:
            result.update(status='missing_config', config='missing')
        except Exception:
            result.update(status='invalid_config', config='invalid')
        else:
            result['config'] = 'valid'
            result['optional']['managed_import'] = 'configured_unverified' if settings.imports else 'not_configured'
            state, cleanup = _database(settings)
            result['database_cleanup'] = cleanup
            result['database'] = 'ready' if state in ('ready', 'schema_mismatch') else 'unavailable'
            result['schema'] = 'ready' if state == 'ready' else 'mismatch' if state == 'schema_mismatch' else 'not_checked'
            try:
                available = all((settings.artifact_root / name).is_dir()
                                and os.access(settings.artifact_root / name, os.R_OK | os.W_OK)
                                for name in ('staging', 'blobs'))
            except Exception:
                available = False
            result['artifacts'] = 'ready' if available else 'unavailable'
            if state == 'invalid_config':
                result.update(status='invalid_config', config='invalid')
            elif state == 'schema_mismatch':
                result['status'] = 'schema_mismatch'
            elif state != 'ready':
                result['status'] = 'db_unavailable'
            elif not available:
                result['status'] = 'artifact_unavailable'
            else:
                result.update(status='ready', ready=True)
    result['action'] = ACTIONS[result['status']]
    return result


def _diagnostic(stderr, message, code):
    try:
        stderr.write(message)
        stderr.flush()
    except (OSError, ValueError):
        return 74
    return code


def main(argv=None, *, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    if argv:
        return _diagnostic(stderr, USAGE_ERROR, 2)
    result = diagnose()
    raw = (json.dumps(result, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    if len(raw) > MAX_OUTPUT_BYTES:
        return _diagnostic(stderr, IO_FAILURE, 74)
    try:
        if stdout.write(raw) != len(raw):
            raise OSError()
        stdout.flush()
    except (OSError, ValueError):
        return _diagnostic(stderr, IO_FAILURE, 74)
    return 0 if result['ready'] else 1


class _ExecutableOutput:
    def __init__(self, descriptor):
        self.descriptor = descriptor

    def write(self, raw):
        remaining = memoryview(raw)
        while remaining:
            count = os.write(self.descriptor, remaining)
            if count == 0:
                raise OSError()
            remaining = remaining[count:]
        return len(raw)

    def flush(self):
        pass


def _standalone(argv=None, *, stdout=None, stderr=None):
    """Scope shared driver/dialect log suppression to the standalone command.

    psycopg cancellation and dialect notice loggers cannot be bound to one pool.
    Library diagnose/main calls and module import leave these globals untouched.
    Pool failure latching remains per-owned-instance and independent of logging.
    """
    stderr = sys.stderr.buffer if stderr is None else stderr
    original = []
    try:
        for name in ('psycopg', 'sqlalchemy.dialects.postgresql'):
            logger = logging.getLogger(name)
            original.append((logger, logger.disabled))
            logger.disabled = True
        return main(argv, stdout=stdout, stderr=stderr)
    except KeyboardInterrupt:
        _diagnostic(stderr, CANCELLED, 130)
        return 130
    finally:
        for logger, disabled in reversed(original):
            logger.disabled = disabled


if __name__ == '__main__':
    raise SystemExit(_standalone(stdout=_ExecutableOutput(sys.stdout.fileno()),
                                stderr=_ExecutableOutput(sys.stderr.fileno())))
