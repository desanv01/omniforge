"""Compose the opt-in source preview read path from application-owned inputs."""
from pathlib import Path
import stat

from services.api.source.preview_boundary import PreviewBindings
from services.api.source.preview_catalog import CatalogError, PreviewCatalog, _regular
from services.api.source.preview_selection import PreviewSelectionResolver


def compose_preview_bindings(*, enabled: bool = False, engine=None,
                             evidence_root: Path | None = None,
                             catalog_root: Path | None = None) -> PreviewBindings | None:
    """Build read-only bindings. The calling route supplies its authenticated principal."""
    if enabled is False:
        return None
    if enabled is not True:
        raise ValueError("Explicit source preview opt-in required")
    try:
        if (not callable(getattr(engine, "connect", None)) or not isinstance(evidence_root, Path)
                or not evidence_root.is_absolute() or evidence_root.resolve(strict=True) != evidence_root
                or not _regular(evidence_root.lstat(), stat.S_ISDIR)):
            raise ValueError()
        catalog = PreviewCatalog(catalog_root)
    except (CatalogError, OSError, ValueError, RuntimeError):
        raise ValueError("Source preview requires an application engine and canonical private roots") from None
    resolver = PreviewSelectionResolver(engine, catalog.load_binding, catalog.load_snapshot)
    return PreviewBindings(engine, evidence_root, resolver)
