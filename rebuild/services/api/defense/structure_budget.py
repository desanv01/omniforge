"""Shared limits for defense JSON before parsing and before case writes."""
MAX_DEPTH = 48
MAX_CONTAINERS = 300_000
MAX_SEPARATORS = 2_000_000


def _require(ok):
    if not ok:
        raise ValueError("Defense history exceeds the portable structure limits")


def check(raw):
    # A 24 MiB blob of short empty containers can consume far more memory
    # than valid records. Bound JSON structure before constructing Python objects.
    depth = containers = separators = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            containers += 1
            _require(depth <= MAX_DEPTH and containers <= MAX_CONTAINERS)
        elif byte in (93, 125):
            depth -= 1
            _require(depth >= 0)
        elif byte in (44, 58):
            separators += 1
            _require(separators <= MAX_SEPARATORS)
    _require(not depth and not quoted)
    return containers, separators


def reserve(entries, operations, exposures=128):
    # One root and three arrays, then a flat envelope per record. Include
    # one array separator per item. Keep the full space even when channels
    # are empty so adding an operation or exposure cannot break recovery.
    containers = 4 + entries + operations + exposures
    separators = 13 + 20 * entries + 16 * operations + 6 * exposures
    return MAX_CONTAINERS - containers, MAX_SEPARATORS - separators


def admit(bodies, budget):
    """Count canonical JSON bodies from the current write transaction."""
    bodies = tuple(bodies)
    containers, separators = budget
    for raw in bodies:
        # Counting quoted punctuation overestimates size. Exclude it
        # precisely if it could change a decision. Raw bodies are already
        # depth-checked and admitted when inserted or restored.
        n = raw.count(b"[") + raw.count(b"{")
        m = raw.count(b":") + raw.count(b",")
        containers -= n
        separators -= m
    if containers < 0 or separators < 0:
        # A previous string might have consumed punctuation in the cheap
        # estimate. Fall back to exact totals over the entire bounded list.
        exact = [check(raw) for raw in bodies]
        _require(sum(n for n, _ in exact) <= budget[0] and sum(m for _, m in exact) <= budget[1])
