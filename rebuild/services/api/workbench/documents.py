"""Case-scoped derived passages. The caller owns the transaction and live authorization."""
from hashlib import sha256
from itertools import groupby
import json
from uuid import UUID, uuid4, uuid5

from sqlalchemy import text

from packages.contracts.investigation.exact_search import MAX_MATCHES, MAX_QUERY_BYTES
from services.api import db
from services.api.defense.engine_inputs import digest
from .documents_extract import (DocumentError, MAX_BYTES, MAX_DOCUMENTS, MAX_PASSAGES,
                                current, extract, require, selection)

DDL = """
CREATE TABLE workbench_document_generations (
    generation uuid PRIMARY KEY, workspace_id uuid NOT NULL REFERENCES workbench_spaces(id) ON DELETE CASCADE,
    case_id uuid NOT NULL, owner_id uuid NOT NULL, epoch uuid NOT NULL, grant_epoch uuid NOT NULL,
    case_revision integer NOT NULL, active boolean NOT NULL DEFAULT false,
    coverage jsonb NOT NULL, checksum char(64) NOT NULL,
    FOREIGN KEY (owner_id,case_id) REFERENCES case_grants(principal_id,case_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX workbench_document_current ON workbench_document_generations
    (workspace_id,case_id,owner_id) WHERE active;
CREATE TABLE workbench_document_passages (
    generation uuid NOT NULL REFERENCES workbench_document_generations(generation) ON DELETE CASCADE,
    ordinal integer NOT NULL CHECK(ordinal BETWEEN 0 AND 16383),
    association_id uuid NOT NULL, page integer, row_number integer,
    start_text integer NOT NULL CHECK(start_text >= 0), start_byte integer,
    body text NOT NULL CHECK(octet_length(body) BETWEEN 1 AND 1536),
    terms tsvector GENERATED ALWAYS AS (to_tsvector('pg_catalog.simple'::regconfig,body)) STORED,
    PRIMARY KEY(generation, ordinal)
);
CREATE INDEX workbench_document_terms ON workbench_document_passages USING gin (terms);
"""

_SCOPE = """SELECT c.revision, g.review_epoch, g.can_write
    FROM workbench_spaces w JOIN case_grants g ON g.principal_id=w.owner_id
    JOIN cases c ON c.id=g.case_id WHERE w.enabled AND w.id=:workspace_id AND w.owner_id=:owner_id
    AND w.generation=:epoch AND c.id=:case_id
    AND NOT EXISTS(SELECT FROM workbench_spaces other WHERE other.id<>w.id)"""
_ORIGINS = """SELECT a.id AS association_id, a.source_id, a.revision AS association_revision,
    a.original_name AS name, b.sha256, b.bytes FROM artifact_associations a
    JOIN artifacts b ON b.id=a.artifact_id WHERE a.case_id=:case_id
    AND a.id=ANY(CAST(:selected AS uuid[])) AND a.publication_status='committed'
    ORDER BY a.id FOR SHARE OF a,b"""
_KEY = "workspace_id=:workspace_id AND owner_id=:owner_id AND case_id=:case_id"
_HEAD = f"""SELECT generation,coverage,checksum FROM workbench_document_generations
    WHERE {_KEY} AND active AND case_revision=:revision AND epoch=:epoch AND grant_epoch=:grant_epoch"""
_ROWS = """SELECT ordinal,association_id,page,row_number,start_text,start_byte,body
    FROM workbench_document_passages WHERE generation=:generation ORDER BY ordinal LIMIT 16385"""
_INSERT = """INSERT INTO workbench_document_passages
    (generation,ordinal,association_id,page,row_number,start_text,start_byte,body)
    VALUES (:generation,:ordinal,:association_id,:page,:row_number,:start_text,:start_byte,:body)"""
_RANK = """WITH q AS (SELECT plainto_tsquery('pg_catalog.simple'::regconfig, :query) AS terms),
    eligible AS MATERIALIZED (
        SELECT p.ordinal,p.terms FROM workbench_document_passages p
        JOIN workbench_document_generations h ON h.generation=p.generation CROSS JOIN q
        WHERE h.generation=:generation AND h.active AND h.workspace_id=:workspace_id
        AND h.owner_id=:owner_id AND h.case_id=:case_id AND h.epoch=:epoch
        AND h.grant_epoch=:grant_epoch AND h.case_revision=:revision
        AND numnode(q.terms)>0 AND p.terms @@ q.terms
    ), ranked AS (
        SELECT ordinal,round(ts_rank_cd(e.terms,q.terms,32)::numeric * 1000000)::integer AS score
        FROM eligible e CROSS JOIN q
    )
    SELECT ordinal,score,count(*) OVER () AS total FROM ranked
    ORDER BY score DESC,ordinal LIMIT :limit OFFSET :offset"""


def _scope(conn, workspace_id, case_id, owner_id, epoch, check, *, write=False, lock=False):
    current(check)
    require(all(type(v) is UUID and v.int for v in (workspace_id, case_id, owner_id, epoch)), "invalid_scope")
    params = dict(workspace_id=workspace_id, case_id=case_id, owner_id=owner_id, epoch=epoch)
    guard = " FOR SHARE OF w,c,g" if lock else ""
    row = conn.execute(text(_SCOPE + guard), params).one_or_none()
    require(row is not None and (not write or row.can_write is True), "revoked")
    return dict(params, revision=row.revision, grant_epoch=row.review_epoch)


def _origins(conn, scope, docs):
    require(1 <= len(docs) <= MAX_DOCUMENTS)
    selected = [UUID(d["association_id"]) for d in docs]
    rows = conn.execute(text(_ORIGINS), dict(scope, selected=selected)).mappings().all()
    require(len(rows) == len(docs), "selection_unavailable")
    for doc, row in zip(docs, rows):
        require(all(doc[key] == (str(v) if type(v) is UUID else v) for key, v in row.items()),
                "selection_unavailable")


def _checksum(scope, coverage, rows):
    return digest(["document-index-v1", {k: str(v) for k, v in scope.items()}, coverage,
                   [dict(row, association_id=str(row["association_id"])) for row in rows]])


def _read(conn, scope, generation, coverage, checksum, docs=None):
    rows = [dict(row) for row in conn.execute(text(_ROWS), {"generation": generation}).mappings()]
    require(len(rows) == sum(d["passages"] for d in coverage) <= MAX_PASSAGES
            and sum(len(row["body"].encode()) for row in rows) <= MAX_BYTES
            and _checksum(scope, coverage, rows) == checksum, "index_changed")
    if docs is not None:
        originals = {UUID(doc["association_id"]): raw for doc, raw in docs}
        for row in rows:
            if row["start_byte"] is not None:
                body = row["body"].encode()
                at = row["start_byte"]
                require(originals[row["association_id"]][at:at + len(body)] == body, "index_changed")
    return rows


def build(conn, workspace_id, case_id, owner_id, epoch, selected, check):
    """Build beside the authorized generation. A canceled attempt rolls back to its savepoint."""
    params = (conn, workspace_id, case_id, owner_id, epoch, check)
    scope = _scope(*params, write=True)
    docs = selection(case_id, selected)
    _origins(conn, scope, [doc for doc, _ in docs])
    coverage, rows = extract(docs, check)
    generation = uuid4()
    checksum = _checksum(scope, coverage, rows)
    with conn.begin_nested():
        db.lock(conn, f"workbench-index:{workspace_id}:{case_id}:{owner_id}")
        current(check)
        conn.execute(text("""INSERT INTO workbench_document_generations
            (generation,workspace_id,case_id,owner_id,epoch,grant_epoch,case_revision,coverage,checksum)
            VALUES (:generation,:workspace_id,:case_id,:owner_id,:epoch,:grant_epoch,:revision,
                    CAST(:coverage AS jsonb),:checksum)"""),
            dict(scope, generation=generation, coverage=json.dumps(coverage), checksum=checksum))
        for at in range(0, len(rows), 256):
            current(check)
            conn.execute(text(_INSERT), [dict(row, generation=generation) for row in rows[at:at + 256]])
        _read(conn, scope, generation, coverage, checksum, docs)
        require(_scope(*params, write=True, lock=True) == scope, "revoked")
        conn.execute(text(f"DELETE FROM workbench_document_generations WHERE {_KEY} AND active"), scope)
        conn.execute(text("UPDATE workbench_document_generations SET active=true WHERE generation=:generation"),
                     {"generation": generation})
        saved = conn.execute(text(_HEAD), scope).one()
        require(saved.generation == generation and saved.coverage == coverage and saved.checksum == checksum,
                "index_changed")
        current(check)
    return dict(generation=str(generation), documents=len(docs), passages=len(rows),
                bytes=sum(len(raw) for _, raw in docs), coverage=coverage)


def _hit(doc, row=None, *, start=0, value="", byte_offset=0, score=None):
    point = row["start_text"] + start if row else None
    byte = row["start_byte"] + byte_offset if row and row["start_byte"] is not None else None
    raw = value.encode()
    fields = ("association_id", "association_revision", "source_id", "sha256", "name", "extractor")
    return dict({k: doc[k] for k in fields}, page=row["page"] if row else None,
                row=row["row_number"] if row else None, text=value, score=score, start_text=point,
                end_text=point + len(value) if point is not None else None, start_byte=byte,
                end_byte=byte + len(raw) if byte is not None else None, citable=byte is not None,
                passage_sha256=sha256(raw).hexdigest() if row else None)


def _literal(docs, rows, query, offset, limit, check):
    hits, total = [], 0
    groups = groupby(rows, key=lambda r: (r["association_id"], r["page"], r["row_number"]))
    for index, ((association, _, _), items) in enumerate(groups):
        if index % 256 == 0:
            current(check)
        first = next(items)
        body = first["body"] + "".join(row["body"] for row in items)
        start, prior, byte = body.find(query), 0, 0
        while start >= 0:
            require(total < MAX_MATCHES, "match_limit")
            if total >= offset and len(hits) < limit:
                byte += len(body[prior:start].encode())
                prior = start
                hits.append(_hit(docs[str(association)], first, start=start, value=query, byte_offset=byte))
            total += 1
            start = body.find(query, start + 1)
    return total, hits


def _search(conn, scope, key, mode, rows, coverage, query, offset, limit, check):
    docs = {doc["association_id"]: doc for doc in coverage}
    if mode == "id":
        found = [_hit(doc) for doc in coverage if query in (doc["association_id"], doc["source_id"])]
        return len(found), found[offset:offset + limit]
    if mode == "exact":
        return _literal(docs, rows, query, offset, limit, check)
    result = conn.execute(text(_RANK), dict(scope, generation=key, query=query, offset=offset, limit=limit)).all()
    hits = []
    for match in result:
        row = rows[match.ordinal]
        hits.append(_hit(docs[str(row["association_id"])], row, value=row["body"], score=match.score))
    return result[0].total if result else 0, hits


def search(conn, workspace_id, case_id, owner_id, epoch, query, *, mode, offset=0, limit=25,
           check, selected=None, generation=None):
    """Optional selected bytes supply a fresh authorized exact fallback, never a stale generation."""
    require(type(query) is str and 0 < len(query) <= MAX_QUERY_BYTES and query.strip() and "\0" not in query
            and not any(0xd800 <= ord(c) <= 0xdfff for c in query) and len(query.encode()) <= MAX_QUERY_BYTES
            and mode in ("id", "exact", "full_text") and type(limit) is int and 1 <= limit <= 50
            and type(offset) is int and 0 <= offset <= MAX_BYTES and (not offset or generation),
            "invalid_query")
    params = (conn, workspace_id, case_id, owner_id, epoch, check)
    scope = _scope(*params)
    docs = selection(case_id, selected) if selected is not None else None
    head = conn.execute(text(_HEAD + " FOR SHARE"), scope).one_or_none()
    if head and docs is not None:
        if (len(head.coverage) != len(docs) or any(
                any(saved.get(k) != v for k, v in doc.items())
                for saved, (doc, _) in zip(head.coverage, docs))):
            head = None
    if head:
        key, coverage = head.generation, head.coverage
        _origins(conn, scope, coverage)
        rows = _read(conn, scope, key, coverage, head.checksum, docs)
    else:
        require(docs is not None, "rebuild_required")
        _origins(conn, scope, [doc for doc, _ in docs])
        coverage, rows = extract(docs, check)
        key = uuid5(workspace_id, "exact:" + _checksum(scope, coverage, rows))
        if mode == "full_text":
            mode = "exact"
    require(generation is None or str(generation) == str(key), "generation_changed")
    require(_scope(*params, lock=True) == scope, "revoked")
    total, hits = _search(conn, scope, key, mode, rows, coverage, query, offset, limit, check)
    require(not offset or offset < total, "invalid_page")
    current(check)
    return dict(generation=str(key), mode=mode, fallback=head is None, offset=offset, total=total,
                next_offset=offset + limit if total > offset + limit else None, hits=hits, coverage=coverage)
