"""Generate the isolated Review contract from the composed application."""
from infra.core.defense_openapi import generate


if __name__ == "__main__":
    generate(review=True)
