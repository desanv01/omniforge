"""Generate the isolated Workbench contract."""
from infra.core.defense_openapi import generate


if __name__ == "__main__":
    generate(workbench=True)
