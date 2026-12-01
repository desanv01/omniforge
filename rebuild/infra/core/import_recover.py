"""Current-writer exact managed import recovery; credentials arrive via stdin."""
import argparse
import hashlib
import json
import re
import sys
from uuid import UUID

from sqlalchemy import text

from services.api.db import engine_for
from services.api.evidence_import import authorize, complete_import
from services.api.import_activation import ApplicationActivation
from services.api.settings import Settings, unique_config
from services.api.streams import PrincipalContext
from services.api.errors import Problem
from starlette.exceptions import HTTPException


class RecoveryParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid managed import recovery arguments\n")


def parse_input(raw):
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= 2048:
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=unique_config)
        if (type(value) is not dict or set(value) != {"token", "key"}
                or type(value["token"]) is not str or re.fullmatch(r"[!-~]{1,256}", value["token"]) is None
                or type(value["key"]) is not str or re.fullmatch(r"[!-~]{1,128}", value["key"]) is None):
            raise ValueError()
        return value["token"], value["key"]
    except (ValueError, TypeError, UnicodeError):
        raise ValueError("Invalid recovery input") from None


def recover(settings, engine, case_id, raw):
    active = ApplicationActivation.load(settings)
    token, key = parse_input(raw)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    with engine.begin() as conn:
        active.check_connection(conn)
        principal = conn.execute(text("SELECT id FROM principals WHERE token_hash=:token"), {"token": token_hash}).scalar_one_or_none()
        if principal is None:
            raise Problem(401, "authentication_required", "unauthenticated", "Bearer authentication required")
        context = PrincipalContext(principal, token_hash)
        authorize(conn, context, case_id, locked=True)
        active.slots(conn)
    receipt = complete_import(engine, active, context.principal_id, case_id, key, context=context)
    if receipt is None:
        return {"status": "missing"}
    return {"status": receipt.status, "original_id": str(receipt.original.id),
            "extracted_id": str(receipt.extracted.id) if receipt.extracted else None}


def main(argv=None):
    parser = RecoveryParser(description=__doc__)
    parser.add_argument("--case", type=UUID, required=True)
    parser.add_argument("--input-stdin", action="store_true", required=True)
    args = parser.parse_args(argv)
    engine = None
    try:
        settings = Settings.from_env()
        if settings is None or settings.imports is None:
            raise ValueError()
        # Structural activation refusal occurs before engine selection.
        ApplicationActivation.load(settings)
        raw = sys.stdin.buffer.read(2049)
        parse_input(raw)
        engine = engine_for(settings)
        outcome = recover(settings, engine, args.case, raw)
        print(json.dumps(outcome))
        return int(outcome["status"] == "pending")
    except (Problem, HTTPException) as error:
        code = error.code if isinstance(error, Problem) else ("authentication_required" if error.status_code == 401 else "grant_required")
        print(json.dumps({"status": "unavailable", "code": code}))
        return 1
    except Exception:
        print(json.dumps({"status": "unavailable", "code": "import_application_recovery_unconfirmed"}))
        return 1
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                raise SystemExit("Managed import engine settlement is unconfirmed") from None


if __name__ == "__main__":
    raise SystemExit(main())
