"""Bounded passive observations over a verified supplied tree. No imports of user code."""
from hashlib import sha256
import re
from uuid import UUID, uuid5

from packages.contracts.source import python_structure as structure
from packages.contracts.source import python_wildcard_import_scan as wildcard
from packages.contracts.source import snapshot as source

BINARY = re.compile(br"[\x00-\x08\x0b\x0e-\x1f\x7f]")
_COOKIE = re.compile(br"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _skip(member, content):
    if not member.path.endswith(".py"):
        return "unsupported_member"
    if not content:
        return "empty_member"
    if len(content) > structure.MAX_MEMBER_BYTES:
        return "structure_limit"
    if (content.startswith(b"\xef\xbb\xbf") or BINARY.search(content)
            or b"\r" in content.replace(b"\r\n", b"")
            or b"\r\n" in content and b"\n" in content.replace(b"\r\n", b"")):
        return "unsupported_encoding"
    # Do not let a supplied coding cookie choose a codec on this machine.
    for line in content.split(b"\n", 2)[:2]:
        cookie = _COOKIE.match(line)
        if cookie and cookie[1].lower() not in (b"utf-8", b"utf_8"):
            return "unsupported_encoding"
    return None


def report(case_id: UUID, snapshot_id: str, request: source.SourceTreeRequest) -> dict:
    """Regenerate a stable set of byte-cited observations, with no source excerpts."""
    tree = source.build_source_snapshot(request)
    members, findings = [], []
    counts = dict(planned=tree.file_count, eligible=0, reviewed=0, skipped=0, malformed=0, truncated=0)
    for member in tree.files:
        raw = tree.content_for(member.path)
        reason = _skip(member, raw)
        row = dict(member_id=str(member.id), locations=[], outcome="skipped", reason=reason)
        if reason is None:
            params = dict(path=member.path, member_sha256=member.sha256, member_bytes=member.bytes,
                          expected_snapshot_sha256=tree.snapshot_sha256)
            result = wildcard.scan_python_wildcard_imports(
                request, **params, ruleset_version=wildcard.RULESET_VERSION,
                expected_ruleset_sha256=wildcard.RULESET_SHA256, case_id=str(case_id), scope_id=snapshot_id)
            row["reason"] = result.reason
            if result.outcome in ("findings", "no_match"):
                parsed = structure.locate_python_structure(request, **params)
                row.update(outcome=result.outcome, locations=[
                    dict(kind=loc.kind, label=loc.label, start_byte=loc.start, end_byte=loc.end)
                    for loc in parsed.locations])
                for observation in result.observations:
                    ref = observation.evidence[0]
                    findings.append(dict(
                        id=str(uuid5(UUID(snapshot_id), observation.finding.identity)), member_id=str(member.id),
                        start_byte=ref.start, end_byte=ref.end, passage_sha256=sha256(raw[ref.start:ref.end]).hexdigest(),
                        message=wildcard.MESSAGE, severity="low", confidence="syntax_and_star_token",
                        status="suspected", revision=1))
        if row["reason"] in ("structure_limit", "finding_limit"):
            row["outcome"] = "truncated"
        elif row["reason"] == "invalid_syntax":
            row["outcome"] = "malformed"
        bucket = "reviewed" if row["outcome"] in ("findings", "no_match") else row["outcome"]
        counts[bucket] += 1
        if bucket != "skipped":
            counts["eligible"] += 1
        members.append(row)
    return dict(snapshot_id=snapshot_id, method=wildcard.RULE_ID, version=wildcard.RULESET_VERSION,
                ruleset_sha256=wildcard.RULESET_SHA256, grammar=structure.GRAMMAR,
                coverage=counts, members=members, findings=findings)
