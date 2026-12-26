"""Case-owned research notes with immutable citations and terminal revisions."""
from hashlib import sha256

from services.api.defense.engine_inputs import encoded
from . import portable


def require(value):
    if not value:
        raise ValueError("Invalid evidence selection")


def live(record, at):
    limit = record["data"].get("expires_at")
    return not limit or portable._instant(limit) > at


def clean(data, at):
    require(type(data["text"]) is str and data["text"].strip() and len(data["text"]) <= 4000)
    if data.get("expires_at") is not None:
        require(portable._instant(data["expires_at"]) > at)


def previous(prior, identity, at):
    entry = prior[identity]
    require(entry["kind"] in ("research_note", "research_correction") and live(entry, at))
    require(not any(row["kind"].startswith("research_") and identity in row["references"] for row in prior.values()))
    return entry


def propose(kind, payload, prior, at):
    if kind == "research_note":
        clean(payload, at)
        return kind, payload, []
    identity = payload["previous_id"]
    parent = previous(prior, identity, at)
    if kind == "research_correction":
        require(set(payload) == {"previous_id", "text", "expires_at"})
        data = dict(parent["data"], text=payload["text"], expires_at=payload["expires_at"])
        clean(data, at)
    else:
        require(kind in ("research_delete", "research_expire") and set(payload) == {"previous_id", "reason"})
        reason = payload["reason"]
        require(type(reason) is str and reason.strip() and len(reason) <= 500)
        data = {"reason": reason}
    return kind, data, [identity]


def validate(record, prior, package, defense, review):
    require(len(record["references"]) == 1)
    identity, = record["references"]
    data = record["data"]
    if record["kind"] == "research_correction":
        payload = dict(previous_id=identity, text=data["text"], expires_at=data["expires_at"])
    else:
        payload = dict(previous_id=identity, reason=data["reason"])
    _, expected, _ = propose(record["kind"], payload, prior, portable._instant(record["created_at"]))
    require(encoded(expected) == encoded(data))


def targets(links, origin, start, end):
    from services.api.review import journal, relations

    current = journal.Journal(links)
    relations._safe([links.revision, current.version, origin.revision])
    graph = relations._Graph(current)
    result = []
    for key, row in graph.rows.items():
        if row["kind"] != "selection":
            continue
        members = graph.visible(row)
        if not members:
            continue
        for root, node in members.items():
            if node["kind"] == "asset":
                continue
            proof = graph.rows[root]["data"]["proof"]
            pin = node["pin"]
            if (proof["association"] == str(origin.id) and proof["artifact"] == origin.sha256
                    and pin["start_byte"] <= start < end <= pin["end_byte"]):
                result.append(dict(selection=key, root=root, label=row["data"]["request"]["label"]))
    graph.check()
    return result


def passage(links, package, payload):
    require(set(payload) == {"association_id", "start_byte", "end_byte"})
    origin = next(item for item in package.snapshot.origins if str(item.id) == payload["association_id"])
    start, end = payload["start_byte"], payload["end_byte"]
    require(type(start) is int and type(end) is int and 0 <= start < end <= origin.bytes and end - start <= 1 << 20)
    data = package.blobs[origin.sha256][start:end]
    return {"text": data.decode("utf-8"), "passage_sha256": sha256(data).hexdigest(),
            "targets": targets(links, origin, start, end)}


VALIDATORS = {kind: validate for kind in ("research_correction", "research_delete", "research_expire")}
