"""One metadata boundary for new defense records and whole appendices."""
from packages.contracts.export.models import safe_metadata
from services.api.ai_disclosure import SECRET
from .structure_budget import MAX_DEPTH


def validate(value, *, depth=0):
    _text(value, depth)
    safe_metadata(value)


def _text(value, depth):
    # Inspect keys as well as values. Original evidence bytes stay separate.
    if type(value) in (dict, list) and depth >= MAX_DEPTH:
        raise ValueError("Defense metadata is too deeply nested")
    if type(value) is str:
        if "\0" in value or SECRET.search(value):
            raise ValueError("Invalid defense metadata")
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or key in {"credential_generation", "authority_pin", "approval_digest"}:
                raise ValueError("Invalid defense metadata")
            _text(key, depth + 1)
            _text(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _text(item, depth + 1)
    elif value is not None and type(value) not in (int, float, bool):
        raise ValueError("Invalid defense metadata")
