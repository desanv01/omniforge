"""Explicit managed-import init/append only; no credential or data output."""
import argparse
import json

from services.api.db import engine_for
from services.api.import_activation import setup
from services.api.settings import Settings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("init", "extend"))
    args = parser.parse_args(argv)
    engine = None
    try:
        settings = Settings.from_env()
        if settings is None or settings.imports is None:
            raise ValueError()
        engine = engine_for(settings)
        outcome = setup(settings, engine, extend=args.action == "extend")
        print(json.dumps(outcome))
        return 0
    except Exception:
        print(json.dumps({"status": "unavailable", "code": "import_application_setup_unconfirmed"}))
        return 1
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                raise SystemExit("Managed import engine settlement is unconfirmed") from None


if __name__ == "__main__":
    raise SystemExit(main())
