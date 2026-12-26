"""Private desktop setup only. No public credential or setup endpoint.

Reuse the installed owner-only lock, pending/retiring records, generation
lease and explicit recovery. The binding directory, WinCred target and blob
domain are independent of the AI profile. Never fall back to another store.
"""
from hashlib import sha256
from pathlib import Path
import re
from uuid import UUID, uuid4

from adapters.secrets.flash import CredentialUnavailable, FlashKeys
from adapters.secrets.store import CredentialRef, SecretStoreError
from adapters.secrets.windows import WindowsSecretStore


class SplunkStore(WindowsSecretStore):
    @staticmethod
    def _target(ref: CredentialRef) -> str:
        if type(ref) is not CredentialRef or type(ref.value) is not str:
            raise SecretStoreError("invalid_reference")
        handle = CredentialRef(ref.value).value
        if not handle.startswith("wincred:omniforge:v1:"):
            raise SecretStoreError("invalid_reference")
        return "OmniForge/Defense/Splunk/v1/" + handle.rsplit(":", 1)[1]


class SplunkKeys(FlashKeys):
    """Construct only from the verified installation and approved source profile.

    The trusted local terminal owns approval before change(). The hidden input
    callback supplies a new SecretValue. The inherited lease holds the operation
    lock until transport settlement. A profile change requires re-enrollment.
    """

    def __init__(self, profile: Path, source_pin: str, *, ports=None, store=None):
        if type(source_pin) is not str or not re.fullmatch("[0-9a-f]{64}", source_pin):
            raise CredentialUnavailable()
        super().__init__(profile, ports=ports, store=store)
        self._source_pin = source_pin
        self._directory = profile / ("splunk-" + source_pin)

    @property
    def source_pin(self):
        return self._source_pin

    @property
    def _vault(self):
        if self._store is None:
            self._store = SplunkStore()
        return self._store

    def _owner(self):
        from infra.core import install_profile as profile
        profile.canonical(self._root)
        if self._ports is None:
            self._ports = profile.WindowsPorts()
        self._ports.private(self._root, protected=True)
        ids = self._file(self._root, "personal.json")
        if (type(ids) is not dict or set(ids) != {"history", "core", "principal_id", "edition"}
                or ids["edition"] != "personal-defense-v1"):
            raise CredentialUnavailable()
        keys = [ids[field] for field in ("history", "core", "principal_id")]
        if (len(set(keys)) != 3 or
                any(type(k) is not str or UUID(k).version != 4 or str(UUID(k)) != k for k in keys)):
            raise CredentialUnavailable()
        return profile.digest({"installation": ids, "splunk": self.source_pin})

    def _initialize(self, owner):
        from infra.core import install_profile as profile
        stage = self._root / (".splunk-" + uuid4().hex)
        stage.mkdir()
        self._ports.protect(stage)
        profile.write(stage, "operation.lock", b"0", self._ports, fresh=True)
        state = dict(version=1, owner=owner, generation=0, active=None, pending=None, retiring=None)
        profile.write(stage, "binding.json", profile.encoded(state), self._ports, fresh=True)
        stage.rename(self._directory)

    @staticmethod
    def _prefix(owner, generation, handle):
        identity = f"omniforge.defense.splunk.v1/{owner}/{generation}/{handle}".encode("ascii")
        return b"OF-SPLUNK-1:" + sha256(identity).digest()
