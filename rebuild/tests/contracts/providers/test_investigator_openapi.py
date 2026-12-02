"""Offline schema factory only; no ASGI/lifespan/DB/config/provider execution."""
from copy import deepcopy
import json
import unittest

from fastapi.routing import iter_route_contexts

from infra.core import investigator_openapi as contract
from services.api.app import create_app
from services.api.providers.case_answer_route import AnswerRequest


class InvestigatorOpenAPITests(unittest.TestCase):
    def test_actual_enabled_only_contract_is_deterministic_and_detached(self):
        first = contract.build_investigator_openapi()
        second = contract.build_investigator_openapi()
        self.assertEqual(contract.canonical_json(first), contract.canonical_json(second))
        self.assertEqual(set(first["paths"]), {contract.PATH})
        operation = first["paths"][contract.PATH]["post"]
        self.assertEqual(operation["operationId"], contract.OPERATION_ID)
        self.assertEqual(operation["requestBody"]["content"]["application/json"]["schema"], AnswerRequest.model_json_schema())
        self.assertEqual(operation["responses"]["200"]["content"]["application/json"]["schema"],
                         {"$ref": "#/components/schemas/AnswerResponse"})
        self.assertTrue(first["x-omniforge-opt-in-only"])
        self.assertEqual(first["components"]["securitySchemes"], {"HTTPBearer": {"type": "http", "scheme": "bearer"}})
        self.assertNotIn("ProviderProfileView", first["components"]["schemas"])
        first["paths"].clear()
        self.assertIn(contract.PATH, second["paths"])
        wire = contract.canonical_json(second)
        for private in ("openapi_synthetic", "omniforge-openapi-synthetic-artifacts", "credential_ref", "database_url"):
            self.assertNotIn(private, wire)
        self.assertEqual(json.loads(wire), second)

    def test_every_ref_resolves_and_default_factory_has_no_opt_in_operation(self):
        default = create_app(settings=None)
        self.assertIsNone(default.state.engine)
        self.assertNotIn(contract.PATH, default.openapi()["paths"])
        result = contract.build_investigator_openapi()
        schemas = result["components"]["schemas"]
        for reference in contract._references(result):
            self.assertTrue(reference.startswith("#/components/schemas/"))
            self.assertIn(reference.split("/")[-1], schemas)
        for status in contract.ERROR_STATUSES:
            self.assertEqual(result["paths"][contract.PATH]["post"]["responses"][status]["content"]["application/json"]["schema"],
                             {"$ref": "#/components/schemas/ErrorEnvelope"})

    def test_real_schema_drift_rejects_without_production_global_patch(self):
        for mode in ("request", "response", "auth", "dependency", "ref", "default"):
            def factory(**kwargs):
                app = create_app(**kwargs)
                if "investigator_resolver" not in kwargs:
                    if mode == "default":
                        doc = deepcopy(app.openapi())
                        doc["paths"][contract.PATH] = {}
                        app.openapi_schema = doc
                    return app
                if mode == "dependency":
                    route = next(route for route in iter_route_contexts(app.routes) if route.path == contract.PATH)
                    route.dependant.dependencies = []
                else:
                    doc = deepcopy(app.openapi())
                    operation = doc["paths"][contract.PATH]["post"]
                    if mode == "request":
                        operation["requestBody"]["content"]["application/json"]["schema"]["additionalProperties"] = True
                    elif mode == "response":
                        del operation["responses"]["503"]
                    elif mode == "auth":
                        operation["security"] = []
                    elif mode == "ref":
                        del doc["components"]["schemas"]["Answer"]
                    app.openapi_schema = doc
                return app
            with self.subTest(mode=mode), self.assertRaises(contract.InvestigatorOpenAPIError):
                contract.build_investigator_openapi(app_factory=factory)
