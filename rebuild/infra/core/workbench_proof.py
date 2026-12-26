"""Print an ephemeral Windows proof in the signed-in user's console only."""
import argparse
import os
from pathlib import Path
import subprocess

from infra.core import install_profile as profile


def active_pair(root, ports):
    profile.canonical(root)
    ports.private(root, protected=True)
    ids = profile.decode(profile.read(root, "personal.json", ports))
    profile.need(ids.get("edition") == "personal-workbench-v1", "wrong_profile")
    matches = []
    for child in root.glob("tmp*"):
        profile.node(child, directory=True)
        ports.private(child, protected=True)
        if (child / "pair.json").is_file():
            state = profile.decode(profile.read(child, "pair.json", ports))
            profile.need(state.get("edition") == "workbench" and state.get("principal_id") == ids["principal_id"])
            matches.append(child / "pair.json")
    profile.need(len(matches) == 1, "no_unique_session")
    return matches[0]


def show(root, ports):
    pair = active_pair(root, ports)
    binary = root / "omniforge.exe"
    profile.node(binary)
    ports.private(binary)
    env = {k: v for k, v in os.environ.items() if k.upper() in
           {"SYSTEMROOT", "WINDIR", "USERPROFILE", "SYSTEMDRIVE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"}}
    env.update(OMNIFORGE_WORKBENCH="1", OMNIFORGE_CORE_PAIRING_FILE=str(pair))
    subprocess.run([str(binary), "-workbench-recovery-proof"], cwd=root, env=env,
                   check=True, timeout=15, stdin=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    try:
        show(args.root, profile.WindowsPorts())
    except Exception:
        raise SystemExit("No proof available. Start your Workbench and use a private Windows console.") from None
