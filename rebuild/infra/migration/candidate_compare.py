"""Read back the actual private store. No importer, writer or success receipt calls."""
from collections import Counter
import json

from .candidate_plan import FILES, digest, encode, key, permit, require, target


def inspect(db, plan, count, check):
    items = plan.manifest["items"]
    installation = plan.manifest["source_id"]
    positions = {key(item["scope"], item): n for n, item in enumerate(items, 1)}
    expected_counts, actual_counts = Counter(), Counter()
    committed = set(plan.order[:count])
    require(db.execute("SELECT count(*) FROM records").fetchone()[0] == count, "record_count")
    require(db.execute("SELECT count(*) FROM units").fetchone()[0] == count, "journal_count")
    units = list(db.execute("SELECT step,position,bytes,sha256 FROM units ORDER BY step"))
    expected_links, expected_files = 0, 0
    for step, n in enumerate(plan.order[:count], 1):
        item = items[n-1]
        scope, kind, data = item["scope"], item["kind"], item["data"]
        permit(check, scope, n)
        found = db.execute("""SELECT scope,kind,source_key,revision,ordinal,at,target_id,disposition,
                             source,converted FROM records WHERE position=?""", (n,)).fetchone()
        require(found is not None, "missing_record", n)
        require(found[0] == scope, "wrong_workspace", n)
        require(found[1:3] == (kind, item["key"]), "identity", n)
        require(found[3] == item["revision"], "changed_revision", n)
        require(found[4] == item["ordinal"], "reordered_association" if kind == "association" else "order", n)
        require(found[5] == item["at"], "timestamp", n)
        require(found[6] == target(installation, scope, item), "target_identity", n)
        disposition = ("excluded" if kind == "excluded" else
                       "archived" if kind in ("archive", "provider", "investigation", "detection") else "converted")
        require(found[7] == disposition, "disposition", n)
        expected_counts[scope, kind, disposition] += 1
        actual_counts[found[0], found[1], found[7]] += 1
        raw = encode(item)
        require(found[8] == raw, "source_bytes", n)
        require(units[step-1] == (step, n, len(raw), digest(raw)), "unit_evidence", n)
        if kind == "case":
            case = json.loads(data["payload"])
            projection = dict(id=int(item["key"]), created_at=item["at"], title=case["title"],
                              objective=case["question"])
        elif kind in ("archive", "excluded"):
            projection = {}
        else:
            projection = data
        require(found[9] == encode(projection), "projection", n)
        refs = item["refs"]
        actual = list(db.execute("SELECT slot,endpoint FROM links WHERE position=? ORDER BY slot", (n,)))
        require(actual == [(slot, target(installation, scope, ref)) for slot, ref in enumerate(refs, 1)]
                and all(positions[key(scope, r)] in committed for r in refs),
                "report_order" if kind == "report" else "graph_endpoints" if kind == "edge" else "broken_link", n)
        expected_links += len(refs)
        if kind in FILES:
            expected_files += 1
            artifact = db.execute("SELECT content FROM artifacts WHERE position=?", (n,)).fetchone()
            require(artifact is not None, "missing_attachment", n)
            require(type(artifact[0]) is bytes and len(artifact[0]) == data["bytes"]
                    and digest(artifact[0]) == data["sha256"] and artifact[0] == plan.blobs[data["sha256"]],
                    "mismatched_digest", n)
        if kind == "note":
            # Follow actual association edges. Equal A/B bytes do not identify the right origin.
            result = db.execute("""SELECT r.source_key,r.revision,a.content FROM links l
                JOIN records b ON b.target_id=l.endpoint AND b.kind='association'
                JOIN links x ON x.position=b.position AND x.slot=2
                JOIN records r ON r.target_id=x.endpoint AND r.kind='original'
                JOIN artifacts a ON a.position=r.position WHERE l.position=? AND l.slot=1""", (n,)).fetchone()
            origin = items[positions[key(scope, refs[0])]-1]["refs"][1]
            require(result and result[:2] == (origin["key"], origin["revision"]) and
                    digest(result[2][data["start_byte"]:data["end_byte"]]) == data["passage_sha256"],
                    "citation_mismatch", n)
        permit(check, scope, n)
    require(actual_counts == expected_counts, "scope_counts")
    require(db.execute("SELECT count(*) FROM links").fetchone()[0] == expected_links, "extra_link")
    require(db.execute("SELECT count(*) FROM artifacts").fetchone()[0] == expected_files, "extra_attachment")
    require(db.execute("PRAGMA quick_check(1)").fetchone() == ("ok",), "storage_integrity")
    for scope in sorted({r["scope"] for r in items}):
        permit(check, scope)
