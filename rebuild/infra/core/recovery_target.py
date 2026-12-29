"""Controller-only recovery choices. No paths or labels from the web client."""
from pathlib import Path
import re
import shutil

from infra.core import install_profile as profile, personal_rehearsal as controls, workbench_backup as backup
from infra.core.install_profile import need

PREFIX = "OmniForge-Personal-6-Recovery-"


def drive_root(value):
    need(re.fullmatch("[A-Za-z]", value), "local_drive_letter_required")
    root = Path(value.upper() + ":/")
    backup._local(root)
    profile.node(root, directory=True)
    return root


def alternate(home, letter):
    root = drive_root(letter)
    need(controls._volume(root) != controls._volume(home), "different_volume_required")
    return root


def select(home, value, *, primary=False):
    """Allow a recovery handle, optionally prefixed by one local volume letter."""
    if primary and value.lower() == "primary":
        return home / "OmniForge-Personal-6"
    match = re.fullmatch(r"(?:([A-Za-z]):)?([a-fA-F0-9]{32})", value)
    need(match, "invalid_selection")
    root = alternate(home, match[1]) if match[1] else home
    path = root / (PREFIX + match[2].lower())
    backup._local(path)
    return path


def restoration(home, destination, backing, ports, mode):
    """Bind both operator-selected volumes and repeat the same checks at the write boundary."""
    need(mode in ("restore", "offline-open"), "invalid_selection")
    target = destination.parent
    binding = (controls._volume(home), controls._volume(target), controls._volume(backing))

    def bound():
        backup._local(destination)
        backup._local(backing)
        profile.canonical(destination, new=True)
        need(binding == (controls._volume(home), controls._volume(target), controls._volume(backing)),
             "volume_changed")

    def verify(preview=False):
        bound()
        controls.reserve(target, ports, mode=mode, preview=preview)
        # The Windows floor already includes the complete database allocation.
        # Charge it on a second physical volume as well when Docker data lives there.
        if binding[1] != binding[2]:
            free = shutil.disk_usage(backing).free
            required = controls.requirements(mode)["Engine"]
            if preview:
                print(f"Engine backing volume {backing.drive} requires {required / (1 << 30):g} GiB, "
                      f"{free / (1 << 30):.3f} GiB free, {max(0, required-free):,} bytes short.")
            need(free >= required, "backing_volume_short")
        bound()
    verify(preview=True)
    return verify
