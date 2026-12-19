"""Personal profile contract tests. No application lifespan, database or provider."""
from hashlib import sha256
import json
import unittest
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request

from services.api import ai_disclosure as wire
from services.api import ai_routes as routes
from services.api import case_workspace
from services.api.errors import Problem


CASE = str(UUID(int=1))
PARENT = str(UUID(int=2))
MEMORY = str(UUID(int=3))
RANGE = {
    "association_id": str(UUID(int=4)), "revision": 2, "sha256": "a" * 64,
    "start": 65, "end": 83,
}
PLAN = {
    "case_id": CASE, "case_revision": 7, "role": "investigator",
    "question": "Was the retry successful?", "passages": [RANGE],
    "parent_id": None, "branch": False, "memory_ids": [MEMORY],
}
ROOT = "/api/v1/ai/"
PACKAGE = "/api/v1/cases/{case_id}/investigation-package"
# Concrete actions at the browser and Go boundary. The service exposes one
# Literal parameter for pause/cancel, which is expanded in the comparison.
READS = {
    "status", "operations/{op_id}", "operations/{op_id}/events",
    "operations/{op_id}/report.md", "threads", "threads/{thread_id}", "sets", "memory",
}
WRITES = {
    "previews", "previews/{preview_id}/approve", "threads/{thread_id}/edit",
    "sets", "sets/{item}/remove", "memory", "memory/{item}/remove",
} | {"operations/{op_id}/" + action for action in ("pause", "cancel", "promote", "review", "reconcile")}


def unavailable():
    raise AssertionError("No resource may be acquired while inspecting the contract")


async def deny():
    raise HTTPException(401)


def mounted(personal):
    app = FastAPI()
    session = routes.mount(app, unavailable, None, deny, None) if personal else None
    case_workspace.mount(app, unavailable, None, deny, unavailable, unavailable, ai_journal=session)
    return app


class PersonalRoutes(unittest.TestCase):
    def test_personal_openapi_matches_bounded_body_contract(self):
        paths = mounted(True).openapi()["paths"]
        for name, operations in paths.items():
            if name.startswith(ROOT) and "post" in operations:
                body = operations["post"]["requestBody"]
                self.assertTrue(body["required"])
                shape = body["content"]["application/json"]["schema"]
                self.assertIs(shape["additionalProperties"], False)
                self.assertNotIn("$ref", json.dumps(shape))
        preview = paths[ROOT + "previews"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(set(preview["properties"]), set(wire.RequestPlan.model_fields))
        self.assertEqual(preview["properties"]["passages"]["maxItems"], 8)
        self.assertEqual(preview["properties"]["passages"]["items"]["properties"]["association_id"]["format"], "uuid")

    def test_only_personal_mount_adds_ai_and_history_export(self):
        ordinary = mounted(False).openapi()["paths"]
        paths = mounted(True).openapi()["paths"]
        self.assertFalse(any(path.startswith(ROOT) for path in ordinary))
        self.assertNotIn(PACKAGE, ordinary)
        self.assertEqual({p for p in paths if not p.startswith(ROOT)}, set(ordinary) | {PACKAGE})
        self.assertEqual(set(paths[PACKAGE]), {"get"})
        export = paths[PACKAGE]["get"]
        version = next(p for p in export["parameters"] if p["name"] == "expected_revision")
        self.assertTrue(version["required"])
        self.assertEqual((version["in"], version["schema"]["minimum"]), ("query", 1))
        self.assertIn("application/json", export["responses"]["200"]["content"])

        observed = {"get": set(), "post": set()}
        params = {}
        for path, methods in paths.items():
            if not path.startswith(ROOT):
                continue
            suffix = path.removeprefix(ROOT)
            for method, operation in methods.items():
                self.assertIn(method, observed)
                fields = {p["name"]: p for p in operation.get("parameters", [])}
                params[method, suffix] = fields
                for name, field in fields.items():
                    if field["in"] == "path" and name != "action":
                        self.assertEqual(field["schema"]["format"], "uuid")
                if "{action}" in suffix:
                    actions = fields["action"]["schema"]["enum"]
                    self.assertEqual(set(actions), {"pause", "cancel"})
                    observed[method].update(suffix.replace("{action}", a) for a in actions)
                else:
                    observed[method].add(suffix)
        self.assertEqual(observed, {"get": READS, "post": WRITES})
        self.assertEqual(
            {(method, suffix, name, p["required"]) for (method, suffix), fields in params.items()
             for name, p in fields.items() if p["in"] == "query"},
            {("get", "threads", "case_id", False), ("get", "operations/{op_id}/events", "after", False),
             ("get", "sets", "case_id", True), ("get", "memory", "case_id", True)},
        )
        self.assertEqual(
            {(method, suffix, name, p["required"]) for (method, suffix), fields in params.items()
             for name, p in fields.items() if p["in"] == "header"},
            {("post", suffix, "Idempotency-Key", True)
             for suffix in ("previews/{preview_id}/approve", "sets", "memory")},
        )
        for name in ("sets", "memory"):
            self.assertEqual(params["post", name]["Idempotency-Key"]["schema"]["format"], "uuid")


class PersonalBody(unittest.IsolatedAsyncioTestCase):
    async def test_all_ai_operations_require_principal_before_reading_body(self):
        app = mounted(True)

        async def no_body():
            self.fail("unauthenticated request body was read")

        for method, paths in (("GET", READS), ("POST", WRITES)):
            for suffix in paths:
                with self.subTest(method=method, suffix=suffix):
                    path = ROOT + suffix.format(op_id=PARENT, preview_id=PARENT, thread_id=PARENT, item=PARENT)
                    query = ("case_id=" + CASE).encode() if method == "GET" and suffix in ("sets", "memory") else b""
                    sent = []

                    async def capture(message):
                        sent.append(message)

                    await app({"type": "http", "http_version": "1.1", "method": method, "scheme": "http",
                               "path": path, "query_string": query,
                               "headers": [(b"content-type", b"application/json"), (b"idempotency-key", MEMORY.encode())]},
                              no_body, capture)
                    self.assertEqual(sent[0]["status"], 401)

    async def test_json_limit_applies_across_chunks(self):
        def request(last, media=b"application/json"):
            parts = iter((b" " * 32767, last))

            async def receive():
                body = next(parts)
                return {"type": "http.request", "body": body, "more_body": len(body) == 32767}

            return Request({"type": "http", "headers": [(b"content-type", media)]}, receive)

        self.assertEqual(len(await routes.limited(request(b"0"))), 32768)
        for source, status in ((request(b"00"), 413), (request(b"0", b"text/plain"), 415)):
            with self.assertRaises(Problem) as failure:
                await routes.limited(source)
            self.assertEqual(failure.exception.status, status)


class PersonalWire(unittest.TestCase):
    def refused(self, model, data):
        with self.assertRaises(Problem) as failure:
            routes.parse(model, data if isinstance(data, bytes) else wire.compact(data).encode())
        self.assertEqual((failure.exception.status, failure.exception.code), (422, "invalid_request"))

    def test_role_context_and_selection_bounds(self):
        self.assertEqual(routes.parse(wire.RequestPlan, wire.compact(PLAN).encode()).model_dump(mode="json"), PLAN)
        for role in ("verifier", "reporter"):
            review = dict(PLAN, role=role, parent_id=PARENT, passages=[], memory_ids=[], question="")
            self.assertEqual(wire.RequestPlan.model_validate_json(wire.compact(review)).parent_id, UUID(PARENT))
            self.refused(wire.RequestPlan, dict(review, parent_id=None))
        for role in ("chat", "diagnostic"):
            data = {"role": role, "question": "Hello" if role == "chat" else ""}
            self.assertIsNone(wire.RequestPlan.model_validate_json(wire.compact(data)).case_id)
            for injected in ({"passages": [RANGE]}, {"memory_ids": [MEMORY]}, {"case_id": CASE, "case_revision": 1}):
                self.refused(wire.RequestPlan, data | injected)
        for fields in (
            {"role": "assistant"}, {"case_revision": None}, {"branch": True}, {"branch": 1}, {"question": " "},
            {"question": "x" * 2001}, {"passages": [RANGE, RANGE]}, {"memory_ids": [MEMORY, MEMORY]},
            {"memory_ids": [str(UUID(int=i)) for i in range(1, 6)]},
            {"passages": [dict(RANGE, start=0, end=4096, revision=i) for i in range(1, 4)]},
            {"passages": [dict(RANGE, revision=i) for i in range(1, 10)]},
            {"messages": []}, {"endpoint": "untrusted"}, {"model": "alternate"}, {"owner_id": CASE},
        ):
            with self.subTest(fields=tuple(fields)):
                self.refused(wire.RequestPlan, PLAN | fields)
        for change in ({"start": 83}, {"end": 4162}, {"revision": "2"}, {"association_id": str(UUID(int=0))},
                       {"sha256": "A" * 64}, {"alias": "E1"}, {"text": "injected"}):
            self.refused(wire.RequestPlan, dict(PLAN, passages=[RANGE | change]))

    def test_commands_are_closed_and_no_duplicate_keys_are_accepted(self):
        for model, data in (
            (routes.Confirm, {"sha256": "9" * 64}), (routes.Resolve, {"confirm": True}),
            (routes.Review, {"decision": "disagree", "text": "No completion record.", "prior": None}),
            (routes.Review, {"decision": "comment", "text": "More evidence arrived.",
                             "prior": {"decision": "disagree", "text": "No completion record."}}),
            (routes.Edit, {"action": "rename", "title": "Checkpoint"}),
            (routes.EvidenceSet, {"case_id": CASE, "case_revision": 7, "title": "Logs", "passages": [RANGE]}),
            (routes.Memory, {"case_id": CASE, "text": "Reviewed", "expires_days": 365, "replaces_id": MEMORY}),
            (wire.Strict, {}),
        ):
            with self.subTest(model=model.__name__):
                self.assertEqual(routes.parse(model, wire.compact(data).encode()).model_dump(mode="json"), data)
                self.refused(model, data | {"session": "injected"})
        self.refused(routes.Confirm, b'{"sha256":"a","sha256":"' + b'a' * 64 + b'"}')
        self.refused(routes.Confirm, {"sha256": "a" * 64, "body": "new content"})
        self.refused(routes.Resolve, {"confirm": False})
        self.refused(routes.Review, {"decision": "verified", "text": ""})
        self.refused(routes.Edit, {"action": "send"})
        self.refused(routes.EvidenceSet, {"case_id": CASE, "case_revision": 7, "title": "Empty", "passages": []})
        for days in (0, 366, 1.5, True):
            self.refused(routes.Memory, {"case_id": CASE, "text": "Context", "expires_days": days})

    def test_exact_local_payload_and_validated_result_references(self):
        body, estimate, limit, reserve = wire.prepare_body(
            "investigator", PLAN["question"], [{"source": "E1", "excerpt": "checkpoint reached"}], [], None,
        )
        payload = json.loads(body)
        self.assertEqual(body, wire.compact(payload).encode())
        self.assertEqual(payload["model"], "deepseek-flash")
        self.assertEqual([m["role"] for m in payload["messages"]], ["system", "user"])
        self.assertEqual(payload["max_tokens"], limit)
        self.assertTrue(estimate > len(body) and reserve > 0)
        self.assertNotIn(CASE.encode(), body)
        self.assertNotIn(RANGE["association_id"].encode(), body)
        self.assertEqual(routes.Confirm(sha256=sha256(body).hexdigest()).sha256, sha256(body).hexdigest())
        evidence = [dict(RANGE, alias="E1", passage_sha256="f" * 64)]
        claim = {"text": "A checkpoint was reached.", "supporting": ["E1"],
                 "contradicting": [], "uncertainty": "Final status unknown."}
        result = {"outcome": "answered", "summary": "No proof of success.", "claims": [claim], "gaps": []}
        self.assertEqual(wire.checked_result(wire.compact(result), evidence), result)
        for changed in (dict(claim, supporting=["E2"]), dict(claim, contradicting=["E1"])):
            with self.assertRaises(ValueError):
                wire.checked_result(wire.compact(dict(result, claims=[changed])), evidence)

    def test_public_operation_projection_for_diagnostics_and_settlement(self):
        row = dict(id=PARENT, role="diagnostic", thread_id=None, cost_micros=None, reserve_micros=17,
                   status="canceled", owner_id=CASE, session_hash="private", body=b"private",
                   pins={"generation": 8, "passages": [], "memory_snapshot": ["private"]})
        op = routes.operation(row)
        self.assertEqual(set(op), {
            "id", "case_id", "thread_id", "parent_id", "role", "question", "status", "reason", "created_at",
            "result", "usage", "review", "branch", "promoted", "settling", "passages",
            "cost_microusd", "reserved_microusd", "restored",
        })
        self.assertEqual((op["thread_id"], op["reserved_microusd"], op["cost_microusd"]), (PARENT, 17, None))
        self.assertTrue(op["settling"])
        self.assertFalse(routes.operation(dict(row, settled_at="recorded"))["settling"])
        self.assertFalse(routes.operation(dict(row, restored=True))["settling"])
        self.assertFalse(routes.operation(dict(row, status="uncertain"))["settling"])
