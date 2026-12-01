"""Initial passive Python 3.11 declarations over one supplied snapshot member."""
import ast
from dataclasses import asdict, dataclass
import io
import json
import sys
import tokenize

from packages.contracts.source import snapshot as source


GRAMMAR = "python-3.11"
MAX_MEMBER_BYTES = 64 * 1024
MAX_AST_NODES = 4096
MAX_AST_DEPTH = 64
MAX_LOCATIONS = 256
MAX_LABEL_CHARS = 200
MAX_METADATA_BYTES = 128 * 1024
MESSAGES = {
    "unsupported_runtime": "Use Python 3.11 for the initial source structure contract.",
    "invalid_snapshot": "Supply a valid bounded source snapshot input.",
    "invalid_context": "Supply the exact snapshot and existing member identity and size.",
    "unsupported_encoding": "Supply strict UTF-8 Python bytes with LF or CRLF and no byte-order mark.",
    "invalid_syntax": "Supply syntax accepted by the initial Python 3.11 AST grammar.",
    "structure_limit": "The supplied Python structure exceeds the fixed parser or result limits.",
}


class PythonStructureError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


@dataclass(frozen=True, slots=True)
class StructureLocation:
    kind: str
    label: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class PythonStructure:
    snapshot_sha256: str
    path: str
    member_sha256: str
    member_bytes: int
    parser_version: str
    ast_nodes: int
    locations: tuple[StructureLocation, ...]

    def metadata(self):
        return {"schema_version": 1, "kind": "python_structure_locations", "grammar": GRAMMAR,
                "parser_version": self.parser_version, "snapshot_sha256": self.snapshot_sha256,
                "path": self.path, "member_sha256": self.member_sha256, "member_bytes": self.member_bytes,
                "ast_nodes": self.ast_nodes, "locations": [asdict(item) for item in self.locations],
                "positions": "original_utf8_half_open_bytes", "scope": "initial_python_structural_slice",
                "module_resolution": "not_performed", "execution": "not_performed",
                "semantic_validity": "unverified", "analysis_completeness": "unverified"}


def _fail(code):
    raise PythonStructureError(code) from None


def _label(value):
    if type(value) is not str or not 1 <= len(value) <= MAX_LABEL_CHARS:
        _fail("structure_limit")
    return value


def _span(node, lines, starts):
    start_line, end_line = node.lineno, node.end_lineno
    start_col, end_col = node.col_offset, node.end_col_offset
    if (any(type(value) is not int for value in (start_line, end_line, start_col, end_col))
            or not 1 <= start_line <= end_line <= len(lines)
            or not 0 <= start_col <= len(lines[start_line - 1])
            or not 0 <= end_col <= len(lines[end_line - 1])):
        _fail("invalid_syntax")
    start, end = starts[start_line - 1] + start_col, starts[end_line - 1] + end_col
    if start >= end:
        _fail("invalid_syntax")
    return start, end


def locate_python_structure(snapshot_input, *, expected_snapshot_sha256, path, member_sha256, member_bytes):
    """Admit supplied snapshot input, then parse only the selected member.

    snapshot_input is the shipped SourceTreeRequest reconstructed from captured
    immutable bytes/provenance. Expected identities bind it to the caller's
    already captured snapshot. No supplied filename is opened or imported.
    """
    if sys.version_info[:2] != (3, 11):
        _fail("unsupported_runtime")
    error_code = None
    try:
        admitted = source.build_source_snapshot(snapshot_input)
    except Exception:
        error_code = "invalid_snapshot"
    if error_code is not None:
        _fail(error_code)
    if (type(expected_snapshot_sha256) is not str or len(expected_snapshot_sha256) != 64
            or expected_snapshot_sha256 != admitted.snapshot_sha256
            or type(path) is not str or not 1 <= len(path) <= 240
            or type(member_sha256) is not str or len(member_sha256) != 64
            or type(member_bytes) is not int or not 0 <= member_bytes <= source.MAX_FILE_BYTES):
        _fail("invalid_context")
    member = next((member for member in admitted.files if member.path == path), None)
    if member is None or member.sha256 != member_sha256 or member.bytes != member_bytes:
        _fail("invalid_context")
    if member_bytes > MAX_MEMBER_BYTES:
        _fail("structure_limit")
    data = admitted.content_for(path)
    error_code = None
    try:
        if data.startswith(b"\xef\xbb\xbf") or b"\r" in data.replace(b"\r\n", b""):
            raise ValueError()
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        if encoding != "utf-8":
            raise ValueError()
        text = data.decode("utf-8", errors="strict")
    except (UnicodeError, SyntaxError, ValueError):
        error_code = "unsupported_encoding"
    except (RecursionError, MemoryError):
        error_code = "structure_limit"
    if error_code is not None:
        _fail(error_code)
    error_code = None
    try:
        tree = ast.parse(text, filename="<supplied-python-member>", mode="exec", feature_version=(3, 11))
    except (SyntaxError, ValueError, TypeError):
        error_code = "invalid_syntax"
    except (RecursionError, MemoryError):
        error_code = "structure_limit"
    if error_code is not None:
        _fail(error_code)
    lines = data.split(b"\n")
    starts, offset = [], 0
    for line in lines:
        starts.append(offset)
        offset += len(line) + 1
    locations, stack, nodes = [], [(tree, 0)], 1
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            start, end = _span(node, lines, starts)
            if isinstance(node, ast.Import):
                labels = (("import", alias.name) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level > MAX_LABEL_CHARS:
                    _fail("structure_limit")
                labels = (("import_from", "." * node.level + (node.module or "")),)
            else:
                kind = "class" if isinstance(node, ast.ClassDef) else (
                    "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function")
                labels = ((kind, node.name),)
            for kind, label in labels:
                if len(locations) >= MAX_LOCATIONS:
                    _fail("structure_limit")
                locations.append(StructureLocation(kind, _label(label), start, end))
        for child in ast.iter_child_nodes(node):
            nodes += 1
            if nodes > MAX_AST_NODES or depth + 1 > MAX_AST_DEPTH:
                _fail("structure_limit")
            stack.append((child, depth + 1))
    result = PythonStructure(admitted.snapshot_sha256, path, member.sha256, member.bytes,
        ".".join(map(str, sys.version_info[:3])), nodes,
        tuple(sorted(locations, key=lambda item: (item.start, item.end, item.kind, item.label))))
    if len(json.dumps(result.metadata(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")) > MAX_METADATA_BYTES:
        _fail("structure_limit")
    return result
