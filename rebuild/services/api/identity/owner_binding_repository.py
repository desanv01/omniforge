"""Fresh owner-state reads and trusted-assembly-only writes; unmounted.

Possession of a snapshot/UUID/Boolean is NOT operator authorization. No existing
operator-owner authorization writer is supplied by this repository. A future
reviewed assembly must authorize every administrative action before calling it.
"""
from uuid import UUID

import psycopg
from sqlalchemy import text
from sqlalchemy.dialects.postgresql.psycopg import PGDialect_psycopg
from sqlalchemy.engine import RowMapping

from .contracts import (
    OwnerIdentityPolicy, OwnerBindingSnapshot, _Redacted, _owner, _issuer, _subject,
    _policy_key, _binding_key,
)

_FIELDS = "owner_principal_id,issuer,subject,revision,epoch,state,enabled"
_SELECT = """SELECT s.owner_principal_id,s.issuer,s.subject,s.revision,s.epoch,s.state,s.enabled
FROM public.owner_oidc_state s JOIN public.principals p ON p.id=s.owner_principal_id
WHERE s.singleton=1"""
_INSERT = """INSERT INTO public.owner_oidc_state
(singleton,owner_principal_id,issuer,subject,revision,epoch,state,enabled)
VALUES(1,:owner,:issuer,:subject,1,0,'active',false) RETURNING """ + _FIELDS
_UPDATE = """UPDATE public.owner_oidc_state SET issuer=:issuer,subject=:subject,
revision=revision+1,epoch=epoch+1,state=:state,enabled=:enabled
WHERE singleton=1 AND owner_principal_id=:owner AND revision=:old_revision AND epoch=:old_epoch
AND issuer=:old_issuer AND subject=:old_subject AND state='active' RETURNING """ + _FIELDS
_LOCK = "SELECT pg_catalog.pg_advisory_xact_lock(:key)"
_PRINCIPAL = "SELECT id FROM public.principals WHERE id=:owner"
_LOCK_KEY = 3946245973010


class OwnerBindingRepositoryError(ValueError):
    def __init__(self, code="state_unavailable"):
        allowed = {"invalid_context", "invalid_snapshot", "state_unavailable", "state_rejected",
                   "stale_write", "revision_exhausted", "write_unconfirmed"}
        self.code = code if type(code) is str and code in allowed else "state_unavailable"
        super().__init__("Owner binding repository refused: " + self.code)


def _live(connection):
    if connection.closed is not False or connection.invalidated is not False:
        raise OwnerBindingRepositoryError()


def _native(connection, engine):
    """Admit the synchronous psycopg port without reconnecting an invalid handle."""
    _live(connection)
    if (connection.engine is not engine or connection.dialect is not engine.dialect
            or type(engine.dialect) is not PGDialect_psycopg
            or engine.dialect.dbapi is not psycopg):
        raise OwnerBindingRepositoryError()
    for source in (engine, connection):
        options = source.get_execution_options()
        if 'isolation_level' in options:
            level = options['isolation_level']
            if type(level) is not str or level != 'READ COMMITTED':
                raise OwnerBindingRepositoryError()
    proxy = connection.connection
    native = proxy.driver_connection
    if (proxy.dbapi_connection is not native or type(native) is not psycopg.Connection
            or native.closed is not False or native.broken is not False
            or native.autocommit is not False):
        raise OwnerBindingRepositoryError()
    _live(connection)
    return proxy, native, engine, engine.dialect


def _same_native(connection, engine, admitted):
    if engine is not admitted[2] or engine.dialect is not admitted[3]:
        raise OwnerBindingRepositoryError()
    current = _native(connection, engine)
    if current[0] is not admitted[0] or current[1] is not admitted[1]:
        raise OwnerBindingRepositoryError()


def _execute(connection, sql, params, *, transactional, admitted):
    _same_native(connection, connection.engine, admitted)
    _live(connection)
    if connection.get_isolation_level() != "READ COMMITTED":
        raise OwnerBindingRepositoryError()
    _same_native(connection, connection.engine, admitted)
    if connection.in_transaction() is not transactional:
        raise OwnerBindingRepositoryError()
    return connection.execute(text(sql), params)


def _one(connection, sql, params, *, transactional, admitted):
    result = _execute(connection, sql, params, transactional=transactional, admitted=admitted)
    try:
        row = result.mappings().one_or_none()
        _same_native(connection, connection.engine, admitted)
        return row
    finally:
        result.close()


def _row(row, owner):
    if type(row) not in (dict, RowMapping) or len(row) != 7 or set(row) != set(_FIELDS.split(',')):
        raise OwnerBindingRepositoryError("state_rejected")
    principal, issuer, subject = row['owner_principal_id'], row['issuer'], row['subject']
    revision, epoch, state, enabled = row['revision'], row['epoch'], row['state'], row['enabled']
    if type(enabled) is not bool or _owner(principal) != owner:
        raise OwnerBindingRepositoryError("state_rejected")
    binding = OwnerBindingSnapshot(UUID(int=owner), _issuer(issuer), _subject(subject), revision, epoch, state)
    policy = OwnerIdentityPolicy(UUID(int=owner), issuer, revision, epoch, enabled)
    _binding_key(binding)
    _policy_key(policy)
    if state == 'revoked' and enabled:
        raise OwnerBindingRepositoryError("state_rejected")
    return policy, binding


class _Source(_Redacted):
    def __init__(self, engine, *, expected_owner_principal_id):
        try:
            self._owner = _owner(expected_owner_principal_id)
            if (not callable(engine.connect) or not callable(engine.begin)
                    or engine.hide_parameters is not True or engine.echo is not False and engine.echo is not None):
                raise ValueError()
        except Exception:
            raise OwnerBindingRepositoryError("invalid_context") from None
        self._engine = engine

    def _load(self):
        try:
            with self._engine.connect() as connection:
                admitted = _native(connection, self._engine)
                row = _one(connection, _SELECT, {}, transactional=False, admitted=admitted)
                result = _row(row, self._owner)
            return result  # Checkout/rollback must have settled before disclosure.
        except Exception:
            raise OwnerBindingRepositoryError() from None


class CurrentOwnerPolicyReader(_Source):
    def load_current(self):
        return self._load()[0]


class PersistedOwnerBindingReader(_Source):
    def load_current(self, *, owner_principal_id):
        try:
            if _owner(owner_principal_id) != self._owner:
                raise ValueError()
        except Exception:
            raise OwnerBindingRepositoryError("state_rejected") from None
        return self._load()[1]


def bind_owner_reads(engine, *, expected_owner_principal_id):
    """Explicit owner-supplied engine and expected existing principal, no discovery."""
    return (CurrentOwnerPolicyReader(engine, expected_owner_principal_id=expected_owner_principal_id),
            PersistedOwnerBindingReader(engine, expected_owner_principal_id=expected_owner_principal_id))


class TrustedOwnerBindingWriter(_Source):
    """Administrative repository, NOT a capability or authentication mechanism.

    Do not expose this object or its constructors to a request/model/DTO. Trusted
    assembly owns authorization; an expected snapshot is only a CAS precondition.
    Uncertain writes latch this instance; reconciliation is a separate owner gate.
    """
    def __init__(self, engine, *, expected_owner_principal_id):
        super().__init__(engine, expected_owner_principal_id=expected_owner_principal_id)
        self._uncertain = False

    def initialize(self, *, issuer, subject):
        return self._write(None, issuer, subject, False, 'active')

    def compare_update(self, expected, *, issuer, subject, enabled):
        if expected is None:
            raise OwnerBindingRepositoryError("invalid_snapshot")
        return self._write(expected, issuer, subject, enabled, 'active')

    def revoke(self, expected):
        try:
            key = _binding_key(expected)
        except Exception:
            raise OwnerBindingRepositoryError("invalid_snapshot") from None
        return self._write(expected, key[1], key[2], False, 'revoked')

    def _write(self, expected, issuer, subject, enabled, state):
        if self._uncertain:
            raise OwnerBindingRepositoryError("write_unconfirmed")
        try:
            issuer, subject = _issuer(issuer), _subject(subject)
            if type(enabled) is not bool:
                raise ValueError()
            old = None if expected is None else _binding_key(expected)
            if old is not None and (old[0] != self._owner or old[-1] != 'active'):
                raise ValueError()
        except Exception:
            raise OwnerBindingRepositoryError("invalid_snapshot") from None
        mutated = False
        try:
            with self._engine.begin() as connection:
                admitted = _native(connection, self._engine)
                result = _execute(connection, _LOCK, {'key': _LOCK_KEY}, transactional=True, admitted=admitted)
                result.close()
                result = _execute(connection, _PRINCIPAL, {'owner': UUID(int=self._owner)}, transactional=True, admitted=admitted)
                try:
                    principal = result.scalar_one_or_none()
                    if type(principal) is not UUID or _owner(principal) != self._owner:
                        raise OwnerBindingRepositoryError("state_rejected")
                finally:
                    result.close()
                row = _one(connection, _SELECT + " FOR UPDATE OF s", {}, transactional=True, admitted=admitted)
                params = {'owner': UUID(int=self._owner), 'issuer': issuer, 'subject': subject}
                if old is None:
                    if row is not None:
                        raise OwnerBindingRepositoryError("stale_write")
                    expected_key = (self._owner, issuer, subject, 1, 0, 'active')
                    sql = _INSERT
                else:
                    current = _row(row, self._owner)[1]
                    if _binding_key(current) != old:
                        raise OwnerBindingRepositoryError("stale_write")
                    if old[3] == 2147483647 or old[4] == 9223372036854775807:
                        raise OwnerBindingRepositoryError("revision_exhausted")
                    params.update(old_revision=old[3], old_epoch=old[4], old_issuer=old[1], old_subject=old[2],
                                  state=state, enabled=enabled)
                    expected_key = (self._owner, issuer, subject, old[3] + 1, old[4] + 1, state)
                    sql = _UPDATE
                mutated = True
                found_policy, found_binding = _row(_one(connection, sql, params, transactional=True,
                                                       admitted=admitted), self._owner)
                if _binding_key(found_binding) != expected_key or found_policy.enabled is not enabled:
                    raise OwnerBindingRepositoryError("write_unconfirmed")
                _same_native(connection, self._engine, admitted)
            return found_binding  # No result before commit and checkout settlement.
        except BaseException as error:
            if mutated:
                self._uncertain = True
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise
            if mutated:
                raise OwnerBindingRepositoryError("write_unconfirmed") from None
            if type(error) is OwnerBindingRepositoryError:
                raise
            raise OwnerBindingRepositoryError() from None
