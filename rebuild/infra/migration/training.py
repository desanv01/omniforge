"""Fixed invented history for offline release rehearsals."""
from hashlib import sha256

from . import candidate, source6

TEXT = "Café 東京\r\nReview ready\r\nReview ready\r\n".encode()
AT = "2026-12-27T01:02:03.123456+05:00"


def sha(raw):
    return sha256(raw).hexdigest()


def training():
    """One source, two independent scopes, duplicate bytes with distinct original IDs."""
    rows, blobs = [], {}

    def add(kind, data, *refs, ordinal=1, key="1", revision=1):
        rows.append(dict(scope="North", kind=kind, key=key, revision=revision,
                         ordinal=ordinal, at=AT, refs=list(refs), data=data))
        return dict(kind=kind, key=key, revision=revision)

    def artifact(name, raw):
        blobs[sha(raw)] = raw
        return dict(name=name, bytes=len(raw), sha256=sha(raw))

    rows.append(source6.case_item(source6.synthetic_case_row(1), scope="North", ordinal=1))
    case = dict(kind="case", key="1", revision=1)
    a = add("original", artifact("A.txt", TEXT))
    b = add("original", artifact("B.txt", TEXT), key="2", ordinal=2)
    add("association", {}, case, a)
    linked = add("association", {}, case, b, ordinal=2, key="2")
    note = add("note", dict(text="Second review belongs to B", start_byte=28, end_byte=40,
                            passage_sha256=sha(TEXT[28:40])), linked)
    provider = add("provider", dict(label="Inactive training provider"))
    investigation = add("investigation", dict(text="Review the original citation."), case, note)
    finding = add("finding", dict(text="Contrary observation on the second reading."), linked)
    retest = add("retest", dict(text="Retested, still unresolved."), finding)
    detection = add("detection", dict(text="One conflicting observation before and after."), finding, retest)
    add("edge", dict(predicate="contradicts"), finding, investigation)
    add("report", artifact("summary.txt", b"Note, contrary finding, retest, comparison.\r\n"),
        note, finding, retest, detection)
    add("archive", dict(artifact("setup.txt", b"Historical preference only.\r\n"), reason="inert_history"),
        provider)
    add("excluded", dict(reason="credential"))
    rows.append(source6.case_item(source6.synthetic_case_row(1, title="Separate case"), scope="South", ordinal=1))
    return (dict(version=1, source_id="offline-training", inventory_sha256=sha(candidate.encode(rows)),
                 mapping_sha256=sha(b"synthetic-map-v1"), items=rows), blobs)
