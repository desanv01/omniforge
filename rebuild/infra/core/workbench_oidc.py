"""Opt-in local issuer. Pin offline public material, never discover an issuer from a URL."""
import re

from infra.core import install_profile as profile
from services.api.workbench import access

ISSUER = "http://127.0.0.1:8837/realms/omniforge-workbench"


def activate(root, session, ports, engine, principal, port, backup_status):
    profile.need(port in (8827, 8828), "issuer_callback_unavailable")
    profile.need(backup_status().get("verified") is True, "verified_restore_required")
    pin = profile.decode(profile.read(root, "workbench-issuer.json", ports))
    profile.need(type(pin) is dict and pin.keys() == {"kid", "n", "e"} and pin["e"] == "AQAB"
                 and type(pin["kid"]) is str and re.fullmatch("[a-zA-Z0-9_-]{1,128}", pin["kid"])
                 and type(pin["n"]) is str and re.fullmatch("[a-zA-Z0-9_-]{342,683}", pin["n"]),
                 "invalid_issuer")
    with engine.connect() as conn:
        space = access.current(conn, principal)
    config = dict(pin, issuer=ISSUER, client_id="omniforge-workbench",
                  callback=f"http://127.0.0.1:{port}/api/auth/oidc/callback",
                  principal_id=str(principal), workspace_id=str(space.id), backup_verified=True)
    profile.write(session, "oidc.json", profile.encoded(config), ports, fresh=True)
