"""Generate the default or explicit investigator API from pinned local tooling."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from services.api.app import create_app


def generate(root, tool, *, investigator=False):
    contracts = root / "packages/contracts"
    if investigator:
        from infra.core.investigator_openapi import build_investigator_openapi, canonical_json

        schema = contracts / "openapi-investigator.json"
        client = contracts / "generated-investigator"
        schema_text = canonical_json(build_investigator_openapi())
        label = "Investigator OpenAPI"
    else:
        schema = contracts / "openapi.json"
        client = contracts / "generated"
        schema_text = json.dumps(create_app().openapi(), indent=2, sort_keys=True) + "\n"
        label = "OpenAPI"

    schema.write_text(schema_text, encoding="utf-8", newline="\n")
    subprocess.run(
        [
            "node", str(tool / "bin/run.js"), "-i", schema.relative_to(root).as_posix(),
            "-o", client.relative_to(root).as_posix(), "-c", "@hey-api/client-fetch",
        ],
        cwd=root,
        check=True,
    )
    notice = (tool / "LICENSE.md").read_text(encoding="utf-8")
    (client / "THIRD_PARTY_NOTICES.txt").write_text(
        "Bundled Hey API fetch/core runtime from @hey-api/openapi-ts 0.99.0\n" + notice,
        encoding="utf-8",
        newline="\n",
    )
    print(label + " SHA256 " + hashlib.sha256(schema.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--investigator", action="store_true",
                        help="Generate only the opt-in investigator schema and client")
    root = Path(__file__).resolve().parents[2]
    tool = root / "infra/core/client-tooling/node_modules/@hey-api/openapi-ts"
    generate(root, tool, investigator=parser.parse_args().investigator)
