"""Explicit private configuration; no automatic environment/legacy discovery."""
import json
import os
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.engine import make_url


def unique_config(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate configuration field")
        result[key] = value
    return result


def import_config(value, raw_root, database_url):
    """Opt-in validation precedes path normalization and database construction."""
    if type(value) is not dict or set(value) != {"profile", "manifest"} or value["profile"] != "local-managed-v1":
        raise ValueError("Unsupported import configuration")
    if type(value["manifest"]) is not str:
        raise ValueError("Invalid import manifest")
    root, manifest = Path(raw_root), Path(value["manifest"])
    if ((type(raw_root) is str and str(root) != raw_root) or str(manifest) != value["manifest"]
            or not root.is_absolute() or root.resolve() != root or not manifest.is_absolute()
            or manifest.resolve() != manifest or manifest.parent != root or manifest.name != "import-application.json"):
        raise ValueError("Canonical application paths required")
    url = make_url(database_url)
    if (url.query or url.host != "127.0.0.1" or url.port is None or not 1 <= url.port <= 65535
            or not url.username or not url.password or url.database == "omniforge_rebuild_import_ci"
            or any(name.upper().startswith("PG") for name in os.environ)):
        raise ValueError("Explicit loopback import configuration required")
    return manifest


@dataclass(frozen=True)
class Settings:
    database_url: str
    artifact_root: Path
    upload_limit: int = 25 * 1024 * 1024
    imports: Path | None = None

    def __post_init__(self):
        if self.imports is not None:
            import_config({"profile": "local-managed-v1", "manifest": str(self.imports)}, self.artifact_root, self.database_url)
        url = make_url(self.database_url)
        if (url.drivername != "postgresql+psycopg" or url.host != "127.0.0.1"
                or not (url.database or "").startswith("omniforge_rebuild")):
            raise ValueError("Requires an isolated loopback rebuild database")
        source = Path(__file__).resolve().parents[2]
        root = self.artifact_root.resolve()
        if root == source or source in root.parents:
            raise ValueError("Artifact root must be outside source")
        if not root.is_absolute() or not 1 <= self.upload_limit <= 25 * 1024 * 1024:
            raise ValueError("Invalid artifact settings")
        object.__setattr__(self, "artifact_root", root)

    @classmethod
    def from_env(cls):
        path = os.environ.get("OMNIFORGE_CONFIG")
        if not path:
            return None
        raw = Path(path).read_text(encoding="utf-8")
        data = json.loads(raw)
        manifest = None
        if "imports" in data:
            data = json.loads(raw, object_pairs_hook=unique_config)
            manifest = import_config(data["imports"], data["artifact_root"], data["database_url"])
        return cls(database_url=data["database_url"], artifact_root=Path(data["artifact_root"]), imports=manifest)
