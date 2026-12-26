"""Verify derived data, exact graph membership and authorization on a disposable database."""
from hashlib import sha256
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from services.api.workbench.documents import DocumentError
from tests.integration.core.group5_workbench import Witness, cases, client, post, review


def journey(profile):
    _, engine, owner, _ = profile
    check = cases.require
    with client(profile, Witness()) as http:
        case = post(http, cases.CASES, {"title": "Research link exercise"}, status=201)
        path = cases.CASES + "/" + case["id"]
        raw = b"Review ready\nReview ready"
        page = review.attach(http, path, 1, "handbook.txt", raw)
        other = review.attach(http, path, 2, "another.txt", raw)
        source = review.attach(http, path, 3, "chapter.py", b"# Review ready")
        access = http.get(path + "/review/links").json()["access_revision"]
        pair = post(http, path + "/review/links", dict(expected_revision=4, access_revision=access,
                    reason="Keep these exact labels together.", page=page, member=source), status=201)

        def graph(version, action, payload):
            return review.workspace(http, path, access, 4, version, action, payload)["result"]

        anchor = graph(0, "relation_anchor", dict(id=pair["id"], kind="link", side="page"))["id"]
        selection = graph(1, "relation_select", dict(label="Handbook", node_ids=[anchor]))["id"]
        url = path + "/workbench/work"
        state = post(http, url, dict(expected_revision=4, generation=0, access_revision=None, action="state", payload={}))

        def work(action, payload, **kw):
            return post(http, url, dict(expected_revision=4, access_revision=state["access_revision"],
                                        generation=0, action=action, payload=payload), **kw).get("result")

        docs = dict(association_ids=[page["association_id"], other["association_id"]])
        key = str(uuid4())
        index = work("index", docs, key=key)
        check(index == work("index", docs, key=key), "index retry")
        with patch("services.api.workbench.documents._read", side_effect=DocumentError("index_changed")):
            work("index", docs, status=409)
        ranked = work("search", dict(docs, mode="full_text", query="Review ready", limit=10, offset=0,
                                     generation=index["generation"]))
        check(len(ranked["hits"]) == 2 and not ranked["fallback"], "old index still active")
        exact = work("search", dict(docs, mode="exact", query="Review ready", limit=10, offset=0, generation=None))
        check(len(exact["hits"]) == 4, "both occurrences of both origins")
        for hit in exact["hits"]:
            pin = {key: hit[key] for key in ("association_id", "start_byte", "end_byte")}
            found = work("passage", pin)["targets"]
            match = all(page[key] == value for key, value in pin.items())
            check(found == ([dict(selection=selection, root=anchor, label="Handbook")] if match else []),
                  "only the pinned occurrence on its own origin")
        query = dict(selection_id=selection, root=anchor, radius=1, predicate=None, status=None)
        view = graph(2, "relation_view", query)
        check(sha256(view["payload"].encode()).hexdigest() == view["reportSha256"], "graph payload")
        verified = dict(query, reportSha256=view["reportSha256"], report_sha256=view["report_sha256"])
        check(graph(2, "relation_verify", verified) == view, "both graph digests")
        review.workspace(http, path, access, 4, 2, "relation_verify", dict(verified, report_sha256="0"*64), status=409)
        with engine.begin() as conn:
            conn.execute(text("""UPDATE case_grants SET review_epoch=gen_random_uuid()
                WHERE case_id=:case AND principal_id=:owner"""), dict(case=case["id"], owner=owner))
        work("passage", pin, status=409)
