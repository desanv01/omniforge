"""Explicit bounded, non-deleting publication recovery."""
import argparse
import json
import sys
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from services.api.db import engine_for
from services.api.evidence import reconcile
from services.api.evidence_import import Activation, complete_import, valid_key
from services.api.errors import Problem
from services.api.settings import Settings


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int)
    parser.add_argument("--import-principal", type=UUID)
    parser.add_argument("--import-case", type=UUID)
    parser.add_argument("--import-key-stdin", action="store_true")
    parser.add_argument("--import-fixture-manifest")
    args = parser.parse_args(argv)
    import_fields = (args.import_principal, args.import_case, args.import_key_stdin, args.import_fixture_manifest)
    targeted = any(import_fields)
    if targeted and (not all(import_fields) or args.limit is not None):
        print(json.dumps({"status": "unavailable", "code": "import_fixture_unavailable"}))
        return 1
    engine = None
    try:
        settings = Settings.from_env()
        if settings is None:
            raise ValueError("OMNIFORGE_CONFIG required")
        activation = Activation.load(args.import_fixture_manifest, settings) if targeted else None
        engine = engine_for(settings)
        if activation is not None:
            activation.check_database(engine)
            raw = sys.stdin.buffer.read(131)
            key = raw.removesuffix(b"\n").removesuffix(b"\r").decode("ascii")
            if not valid_key(key) or len(raw) > 130:
                raise ValueError("Invalid recovery key")
            receipt = complete_import(engine, activation, args.import_principal, args.import_case, key)
            if receipt is None:
                print(json.dumps({"status": "missing"}))
                return 0
            result = {"status": receipt.status, "original_id": str(receipt.original.id),
                      "extracted_id": str(receipt.extracted.id) if receipt.extracted else None}
            print(json.dumps(result))
            return int(receipt.status != "committed")
        result = reconcile(engine, settings.artifact_root, 20 if args.limit is None else args.limit)
        print(json.dumps(result))
        return int(bool(result["unconfirmed"]))
    except Problem as error:
        pending = targeted and error.code in ("import_integrity_unavailable", "import_publication_budget_exhausted")
        print(json.dumps({"status": "pending" if pending else "unavailable", "code": error.code}))
        return 1
    except (OSError, SQLAlchemyError, ValueError):
        print(json.dumps({"status": "unconfirmed", "code": "recovery_unavailable"}))
        return 1
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
