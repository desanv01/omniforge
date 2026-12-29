"""Generate the opt-in, case-only core contract without entering the lifespan."""
import json
from pathlib import Path
import subprocess
from uuid import UUID

from sqlalchemy import create_engine

from services.api import db
from services.api.app import create_app
from services.api.settings import Settings


def _no_io(*args, **kwargs):
    raise AssertionError("No database or active session is required for contract generation")


def build(*, review=False, workbench=False):
    review = review or workbench
    root = Path(__file__).resolve().parents[3]
    settings = Settings("postgresql+psycopg://127.0.0.1:1/omniforge_rebuild_schema", root)
    database = create_engine(settings.database_url, creator=_no_io, hide_parameters=True)
    try:
        mounted = create_app(settings, runtime_engine=database, expected_migration=(
            db.GROUP5_MIGRATION if workbench else db.GROUP4_MIGRATION if review else db.GROUP3_MIGRATION),
                             group1_principal_id=UUID(int=1), defense_owner=_no_io)
        schema = mounted.openapi()
    finally:
        database.dispose()
    if not any("/defense/" in path for path in schema["paths"]):
        raise ValueError("Missing defense mount")
    if any("/review/" in path for path in schema["paths"]) != review:
        raise ValueError("Unexpected Review capability")
    if any("/workbench/" in path for path in schema["paths"]) != workbench:
        raise ValueError("Unexpected Workbench capability")
    for path, operations in schema["paths"].items():
        if not path.startswith(("/api/v1/system/health", "/api/v1/capabilities", "/api/v1/cases",
                                "/api/v1/artifacts", "/api/v1/workbench/")) or any(part in path for part in ("/runs", "/imports")):
            raise ValueError("Unexpected private route")
        for operation in operations.values():
            if path != "/api/v1/system/health" and not operation.get("security"):
                raise ValueError("Missing authenticated core route")
            if ("/defense/" in path or "/review/" in path or "/workbench/" in path
                    or path.endswith(("/note-receipt", "/cases/switch"))):
                operation["x-owner-session"] = "current-paired-generation"
                for result in operation["responses"].values():
                    headers = result.setdefault("headers", {})
                    headers["Cache-Control"] = {"schema": {"type": "string", "const": "private, no-store"}}
                    headers["X-Content-Type-Options"] = {"schema": {"type": "string", "const": "nosniff"}}
    return schema


def generate(*, review=False, workbench=False):
    edition = "workbench" if workbench else "review" if review else "defense"
    root = Path(__file__).resolve().parents[2]
    schema = root / f"packages/contracts/openapi-{edition}.json"
    schema.write_text(json.dumps(build(review=review, workbench=workbench), sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
    subprocess.run(["node", "infra/core/client-tooling/node_modules/@hey-api/openapi-ts/bin/run.js",
                    "-i", str(schema.relative_to(root).as_posix()), "-o", f"packages/contracts/generated-{edition}",
                    "-p", "@hey-api/typescript", "--no-log-file"], check=True, cwd=root)


if __name__ == "__main__":
    generate()
