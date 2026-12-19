"""Single-owner Flash credentials. Only opaque references enter the profile.

The owner ACL, local filesystem and existing personal installation are trusted.
Changes and sends share one nonblocking cross-process lock. A crashed change
leaves either the prior generation, a recoverable marker, or the new generation.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import os
from pathlib import Path
from uuid import UUID, uuid4

from .store import CredentialRef, SecretStoreError, SecretValue
from .windows import WindowsSecretStore


@dataclass(frozen=True)
class KeyStatus:
    state: str
    generation: int


class CredentialUnavailable(Exception):
    """Fixed refusal. Never carry native errors or supplied input to the caller."""


def _require(condition):
    if not condition:
        raise CredentialUnavailable()


def _valid(raw):
    return type(raw) is bytes and 1 <= len(raw) <= 2048 and all(32 < byte < 127 for byte in raw)


def _present(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


class FlashKeys:
    """Trusted connector and console only. Importing never opens a vault."""

    def __init__(self, profile: Path, *, ports=None, store=None):
        self._root = profile
        self._directory = profile / "flash"
        self._ports = ports
        self._store = store

    @property
    def _vault(self):
        if self._store is None:
            self._store = WindowsSecretStore()
        return self._store

    def _file(self, root, name):
        from infra.core import install_profile as profile
        node = profile.node(root / name)
        _require(node.st_nlink == 1 and node.st_size <= 4096)
        return profile.decode(profile.read(root, name, self._ports))

    def _owner(self):
        from infra.core import install_profile as profile
        profile.canonical(self._root)
        if self._ports is None:
            self._ports = profile.WindowsPorts()
        self._ports.private(self._root, protected=True)
        ids = self._file(self._root, "personal.json")
        _require(type(ids) is dict and ids.pop("edition", None) == "personal-ai-v1"
                 and set(ids) == {"history", "core", "principal_id"})
        for value in ids.values():
            identifier = UUID(value)
            _require(identifier.version == 4 and str(identifier) == value)
        _require(len(set(ids.values())) == 3)
        return profile.digest(ids)

    def _state(self, owner):
        from infra.core import install_profile as profile
        profile.node(self._directory, directory=True)
        self._ports.private(self._directory, protected=True)
        _require(profile.node(self._directory / "operation.lock").st_nlink == 1)
        self._ports.private(self._directory / "operation.lock")
        state = self._file(self._directory, "binding.json")
        _require(type(state) is dict and set(state) == {
            "version", "owner", "generation", "active", "pending", "retiring"})
        generation = state["generation"]
        _require(type(state["version"]) is int and state["version"] == 1
                 and state["owner"] == owner and type(generation) is int
                 and 0 <= generation < 2**53 - 1)
        handles = [state[field] for field in ("active", "pending", "retiring")
                   if state[field] is not None]
        for handle in handles:
            _require(CredentialRef(handle).value.startswith("wincred:omniforge:v1:"))
        _require(len(handles) == len(set(handles))
                 and not (state["pending"] and state["retiring"])
                 and (not state["active"] or generation > 0)
                 and (not state["retiring"] or generation > 1))
        return state

    def _initialize(self, owner):
        from infra.core import install_profile as profile
        # Publish only a complete directory. A failed staging directory has no
        # credential references and is never adopted or searched on a retry.
        stage = self._root / (".flash-" + uuid4().hex)
        stage.mkdir()
        self._ports.protect(stage)
        profile.write(stage, "operation.lock", b"0", self._ports, fresh=True)
        state = dict(version=1, owner=owner, generation=0, active=None, pending=None, retiring=None)
        profile.write(stage, "binding.json", profile.encoded(state), self._ports, fresh=True)
        stage.rename(self._directory)

    def _replace(self, previous, **changes):
        from infra.core import install_profile as profile
        current = {**previous, **changes}
        name = ".binding-" + uuid4().hex
        profile.write(self._directory, name, profile.encoded(current), self._ports, fresh=True)
        owner = self._owner()
        _require(self._state(owner) == previous)
        os.replace(self._directory / name, self._directory / "binding.json")
        _require(self._state(owner) == current)
        return current

    @staticmethod
    def _prefix(owner, generation, handle):
        identity = f"omniforge.flash.v1/{owner}/{generation}/{handle}".encode("ascii")
        return b"OF-FLASH-1:" + sha256(identity).digest()

    def _read(self, owner, generation, handle):
        value = self._vault.get(CredentialRef(handle))
        _require(type(value) is SecretValue)
        try:
            raw = value.reveal()
            prefix = self._prefix(owner, generation, handle)
            _require(raw.startswith(prefix) and _valid(raw[len(prefix):]))
            return SecretValue(raw[len(prefix):])
        finally:
            value.clear()

    def status(self) -> KeyStatus:
        """Local availability only. No provider request or account assertion."""
        generation = 0
        try:
            owner = self._owner()
            if not _present(self._directory):
                return KeyStatus("unconfigured", 0)
            state = self._state(owner)
            generation = state["generation"]
            if state["pending"] or state["retiring"]:
                return KeyStatus("needs_reconciliation", generation)
            if not state["active"]:
                return KeyStatus("unconfigured", generation)
            try:
                self._read(owner, generation, state["active"]).clear()
            except SecretStoreError as error:
                if error.code == "missing":
                    return KeyStatus("missing", generation)
                raise
            _require(self._state(owner) == state)
            return KeyStatus("ready", generation)
        except Exception:
            return KeyStatus("unavailable", generation)

    @contextmanager
    def lease(self, expected_generation: int):
        """Hold through physical settlement so a live reference cannot retire."""
        _require(type(expected_generation) is int and expected_generation > 0)
        owner = self._owner()
        self._state(owner)
        with self._ports.lock(self._directory):
            state = self._state(owner)
            _require(state["generation"] == expected_generation and state["active"]
                     and not state["pending"] and not state["retiring"])
            key = self._read(owner, expected_generation, state["active"])
            try:
                _require(self._state(owner) == state)
                yield key
                _require(self._owner() == owner and self._state(owner) == state)
            finally:
                key.clear()

    def _retire(self, state):
        # Interrupted staging is explicitly discarded, never silently activated.
        field = "pending" if state["pending"] else "retiring"
        handle = state[field]
        _require(handle is not None)
        generation = state["generation"] + (1 if field == "pending" else -1)
        try:
            self._read(state["owner"], generation, handle).clear()
        except SecretStoreError as error:
            _require(error.code == "missing")
        else:
            _require(self._vault.delete(CredentialRef(handle)) is True)
        return self._replace(state, **{field: None})

    def change(self, action, *, hidden_input=None):
        """Local terminal only. The callback supplies a new owned SecretValue."""
        try:
            _require(action in ("enroll", "rotate", "remove", "recover"))
            owner = self._owner()
            if action == "enroll" and not _present(self._directory):
                self._initialize(owner)
            self._state(owner)
            with self._ports.lock(self._directory):
                state = self._state(owner)
                if action == "recover":
                    self._retire(state)
                else:
                    _require(not state["pending"] and not state["retiring"])
                    _require((state["active"] is None) == (action == "enroll"))
                    generation = state["generation"] + 1
                    _require(generation < 2**53 - 1)
                    handle = None
                    if action != "remove":
                        handle = CredentialRef.new().value
                        _require(handle != state["active"])
                        key = hidden_input()
                        _require(type(key) is SecretValue)
                        try:
                            _require(_valid(key.reveal()))
                            state = self._replace(state, pending=handle)
                            self._stage(owner, generation, handle, key)
                        finally:
                            key.clear()
                    state = self._replace(state, generation=generation, active=handle,
                                          retiring=state["active"], pending=None)
                    if state["retiring"]:
                        self._retire(state)
                return self.status()
        except Exception:
            pass
        raise CredentialUnavailable()

    def _stage(self, owner, generation, handle, key):
        # Reject even an improbable UUID collision. WinCred's put can replace.
        try:
            existing = self._vault.get(CredentialRef(handle))
        except SecretStoreError as error:
            _require(error.code == "missing")
        else:
            existing.clear()
            raise CredentialUnavailable()
        blob = SecretValue(self._prefix(owner, generation, handle) + key.reveal())
        try:
            self._vault.put(CredentialRef(handle), blob)
        finally:
            blob.clear()
        observed = self._read(owner, generation, handle)
        try:
            _require(compare_digest(observed.reveal(), key.reveal()))
        finally:
            observed.clear()
