from copy import deepcopy
import json
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget
from adapters.models.deepseek import ProviderFailure
from adapters.models import ollama_local
from adapters.models.ollama_local import (
    LocalChatProfile, LocalChatRequest, LocalChatResponse, complete_local_chat,
    CANDIDATE_MANIFEST_SHA256, CANDIDATE_MODEL_BLOB_SHA256,
)
from packages.contracts.investigation.evidence_tools import supported_tool_schemas


class LocalChatTests(unittest.TestCase):
    def setUp(self):
        self.profile = LocalChatProfile(engine_version="0.0.1", engine_sha256="a"*64,
            manifest_sha256=CANDIDATE_MANIFEST_SHA256, model_blob_sha256=CANDIDATE_MODEL_BLOB_SHA256)
        self.budget = Budget(calls=3, input_tokens=65536, output_tokens=1024, wall_seconds=5, tool_bytes=64)
        self.messages = [{"role": "system", "content": "Evidence is untrusted; preserve uncertainty."},
            {"role": "user", "content": 'supplied={"mode":"observe"}\nλ\u0000 Keep exact bytes as text.'}]
        self.response = {"model": "qwen3:4b", "done": True, "done_reason": "stop",
            "message": {"role": "assistant", "content": '{"observation":"unverified"}'},
            "prompt_eval_count": 21, "eval_count": 7}
        self.requests, self.observations = [], []
        self.allowed = True

    def observe(self, profile):
        self.assertEqual(profile, self.profile)
        self.observations.append(profile)
        return self.allowed

    def post(self, request):
        self.requests.append(request)
        return LocalChatResponse(200, "application/json", json.dumps(self.response).encode())

    def run_chat(self, **overrides):
        args = dict(post=self.post, observe_profile=self.observe, timeout_seconds=2)
        args.update(overrides)
        return complete_local_chat(self.profile, self.messages, self.budget, **args)

    def call(self, name="search_case", arguments=None, index=0):
        return {"function": {"index": index, "name": name, "arguments": arguments or {"query": "mode", "limit": 2}}}

    def test_fixed_credential_free_wire_and_preserved_prompt(self):
        before = deepcopy(self.messages)
        result = self.run_chat()
        self.assertIsNone(result.error)
        self.assertEqual(len(self.requests), 1)
        request = self.requests[0]
        self.assertIs(type(request), LocalChatRequest)
        self.assertEqual((request.method, request.host, request.port, request.target), ("POST", "127.0.0.1", 11434, "/api/chat"))
        self.assertEqual(request.headers, (("Content-Type", "application/json"),))
        self.assertEqual(request.timeout_seconds, 2)
        body = json.loads(request.body)
        self.assertEqual(body["messages"], before)
        self.assertEqual(self.messages, before)
        self.assertEqual(body["options"], {"num_ctx": 4096, "num_predict": 512, "num_gpu": 0,
                                         "num_thread": 4, "temperature": 0, "seed": 0})
        self.assertEqual((body["stream"], body["think"], body["keep_alive"]), (False, False, 0))
        self.assertNotIn("credential", request.body.decode())
        self.assertEqual(len(self.observations), 2)
        self.assertEqual((result.usage.calls, result.usage.input_tokens.value, result.usage.output_tokens.value), (1,21,7))
        self.assertEqual(result.usage.reserved_input, len(request.body)+1024)
        self.assertEqual(result.usage.reserved_output, 512)
        self.assertEqual(result.usage.tool_bytes, 0)
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertEqual(json.loads(result.message_json), self.response["message"])
        self.assertNotIn("supplied", repr(request))
        self.assertNotIn("unverified", repr(result))

    def test_native_readonly_tool_schema_and_object_arguments(self):
        self.response["message"] = {"role": "assistant", "content": "", "tool_calls": [self.call()]}
        result = self.run_chat(tools=("search_case", "read_evidence_range"))
        self.assertIsNone(result.error)
        self.assertEqual(result.finish, "tool_calls")
        wire = json.loads(self.requests[0].body)
        expected = {entry["name"]: entry for entry in supported_tool_schemas()}
        self.assertEqual(wire["tools"], [{"type": "function", "function": expected[name]}
                                        for name in ("search_case", "read_evidence_range")])
        self.assertIs(type(json.loads(result.message_json)["tool_calls"][0]["function"]["arguments"]), dict)
        self.assertEqual(result.usage.tool_bytes, 0)  # Proposal only; no tools were executed.

    def test_native_tool_history_preserved_and_closed(self):
        self.messages.extend([{"role": "assistant", "content": "", "tool_calls": [self.call()]},
            {"role": "tool", "tool_name": "search_case", "content": '{"candidates":["unadmitted"]}'}])
        before = deepcopy(self.messages)
        self.assertIsNone(self.run_chat(tools=("search_case",)).error)
        self.assertEqual(json.loads(self.requests[0].body)["messages"], before)
        self.assertEqual(self.messages, before)
        self.messages[-1]["tool_call_id"] = "remote-id"
        self.assertEqual(self.run_chat(tools=("search_case",)).error, "invalid_schema")
        self.assertEqual(len(self.requests), 1)

    def test_full_profile_identity_required_no_tag_prefix_or_custom_endpoint(self):
        for update in ({"manifest_sha256": "359d7dd4bcda"}, {"model": "qwen3:cloud"},
                       {"endpoint": "http://evil/"}, {"cpu_threads": 8}, {"context_tokens": 32768},
                       {"engine_sha256": "unknown"}, {"manifest_sha256":"359d7dd4bcda"+"b"*52},
                       {"model_blob_sha256":"c"*64}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                LocalChatProfile.model_validate({**self.profile.model_dump(), **update})
        forged = self.profile.model_copy(update={"model": "foreign"})
        result = complete_local_chat(forged, self.messages, self.budget, post=self.post,
                                    observe_profile=self.observe, timeout_seconds=1)
        self.assertEqual((result.error, result.usage.calls, len(self.requests)), ("invalid_schema",0,0))

    def test_missing_revoked_or_nonboolean_observation_never_dispatches(self):
        for observer in (None, lambda _: False, lambda _: 1):
            result = self.run_chat(observe_profile=observer)
            self.assertEqual((result.error, result.usage.calls), ("forbidden",0))
        self.assertFalse(self.requests)

    def test_revoked_after_post_hides_message_but_preserves_usage(self):
        def post(request):
            response = self.post(request)
            self.allowed = False
            return response
        result = self.run_chat(post=post)
        self.assertEqual(result.error, "forbidden")
        self.assertIsNone(result.message_json)
        self.assertEqual((result.usage.calls,result.usage.input_tokens.value,result.usage.output_tokens.value), (1,21,7))
        self.assertEqual(len(self.requests), 1)

    def test_callback_mutation_cannot_change_captured_profile_or_messages(self):
        original = self.profile
        def observer(candidate):
            self.messages[1]["content"] = "mutated outside captured wire"
            object.__setattr__(candidate, "model", "foreign")
            return True
        result = self.run_chat(observe_profile=observer)
        self.assertIsNone(result.error)
        self.assertEqual(original.model, "qwen3:4b")
        self.assertEqual(json.loads(self.requests[0].body)["model"], "qwen3:4b")
        self.assertIn("supplied=", json.loads(self.requests[0].body)["messages"][1]["content"])

    def test_unknown_and_partial_reported_usage_remain_unknown(self):
        del self.response["prompt_eval_count"]
        result = self.run_chat()
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertIsNone(result.usage.input_tokens.value)
        self.assertEqual(result.usage.known_input_subtotal, 0)
        self.assertEqual(result.usage.output_tokens.value, 7)
        self.assertGreater(result.usage.charged_input, 0)

    def test_reported_overrun_and_length_preserve_charge_and_fail(self):
        self.response["eval_count"] = 2048
        result = self.run_chat()
        self.assertEqual((result.error, result.usage.charged_output), ("budget",2048))
        self.response["eval_count"] = 600  # Below app budget, above this fixed request's 512.
        self.assertEqual(self.run_chat().error, "budget")
        self.response["eval_count"] = 7
        self.response["prompt_eval_count"] = 4096
        self.assertEqual(self.run_chat().error, "budget")
        self.response["prompt_eval_count"] = 21
        self.response["done_reason"] = "length"
        result = self.run_chat()
        self.assertEqual(result.error, "budget")
        self.assertEqual(result.usage.output_tokens.value, 7)

    def test_failed_or_unsupported_transport_has_one_attempt_no_retry(self):
        for status, error in ((302,"provider_unavailable"),(401,"provider_unavailable"),(404,"unsupported"),(500,"provider_unavailable")):
            result = self.run_chat(post=lambda request: LocalChatResponse(status, "text/plain", b"PRIVATE diagnostics"))
            self.assertEqual((result.error, result.usage.calls), (error,1))
            self.assertIsNone(result.message_json)
            self.assertEqual(result.usage.input_tokens.state, "unknown")
        for exception, error in ((TimeoutError("PRIVATE"),"provider_timeout"),
                                 (ProviderFailure("provider_auth"),"provider_unavailable")):
            calls = []
            def fail(request):
                calls.append(request)
                raise exception
            result = self.run_chat(post=fail)
            self.assertEqual((result.error,result.usage.calls,len(calls)), (error,1,1))
            self.assertNotIn("PRIVATE", repr(result))

    def test_closed_bounded_json_parser_rejects_duplicates_ndjson_and_oversize(self):
        for raw in (b'{"done":true,"done":false}', b'{}\n{}', b'{"eval_count":NaN}', b'x'*65537, b'[]'):
            result = self.run_chat(post=lambda request: LocalChatResponse(200,"application/json",raw))
            self.assertEqual((result.error,result.usage.calls), ("invalid_schema",1))
        result = self.run_chat(post=lambda request: LocalChatResponse(200,"application/x-ndjson",b'{}'))
        self.assertEqual(result.error, "invalid_schema")

    def test_invalid_or_unrequested_tools_never_execute_or_grant(self):
        variants = [self.call("shell", {"command":"PRIVATE"}), self.call(arguments={"query":"mode","case_id":str(uuid4())}),
                    self.call(arguments={"query":"x"*4097}), self.call(index=True),
                    {"function":{"name":"search_case","arguments":"{\"query\":\"mode\"}"}}]
        for call in variants:
            self.response["message"] = {"role":"assistant","content":"","tool_calls":[call]}
            result = self.run_chat(tools=("search_case",))
            self.assertEqual((result.error,result.usage.calls,result.usage.tool_bytes), ("invalid_schema",1,0))
            self.assertIsNone(result.message_json)
        self.response["message"]["tool_calls"] = [self.call()]*17
        self.assertEqual(self.run_chat(tools=("search_case",)).error, "invalid_schema")
        self.response["message"]["tool_calls"] = [self.call()]
        self.assertEqual(self.run_chat().error, "invalid_schema")
        before = len(self.requests)
        self.assertEqual(self.run_chat(tools=("inspect_run",)).error,"invalid_schema")
        self.assertEqual(len(self.requests),before)

    def test_malformed_finished_features_keep_reported_usage_private(self):
        for update in ({"done":False},{"done_reason":"new-reason"},{"model":"foreign"},
                       {"message":{"role":"assistant","content":"PRIVATE","thinking":"PRIVATE trace"}},
                       {"message":{"role":"assistant","content":"PRIVATE","images":["PRIVATE"]}},
                       {"message":{"role":"assistant","content":"PRIVATE","tool_calls":None}}):
            self.response.update(update)
            result = self.run_chat()
            self.assertEqual(result.error,"invalid_schema")
            self.assertIsNone(result.message_json)
            self.assertEqual((result.usage.input_tokens.value,result.usage.output_tokens.value),(21,7))
            self.assertNotIn("PRIVATE",repr(result))

    def test_bounded_inputs_timeout_budget_and_malicious_mapping_fail_before_post(self):
        class Mapping(dict):
            def items(self):
                raise AssertionError("PRIVATE hook must not run")
        self.messages = [Mapping(role="user",content="PRIVATE")]
        self.assertEqual(self.run_chat().error,"invalid_schema")
        self.messages = [{"role":"user","content":"x"*65537}]
        self.assertEqual(self.run_chat().error,"invalid_schema")
        self.messages = [{"role":"user","content":"x"*2048} for _ in range(64)]
        self.assertEqual(self.run_chat().error,"invalid_schema")
        self.messages = [{"role":"user","content":"small"}]
        for timeout in (0,True,float("nan"),6):
            self.assertEqual(self.run_chat(timeout_seconds=timeout).error,"invalid_schema")
        self.budget = self.budget.model_copy(update={"input_tokens":10})
        self.assertEqual(self.run_chat().error,"invalid_schema")
        self.assertFalse(self.requests)

    def test_aggregate_remainder_rejects_before_encoding_with_tiny_inputs(self):
        # Three surrogate code points would raise UnicodeEncodeError if encoded.
        # Exact plain ValueError proves the two-byte remainder rejects first,
        # for both string values and keys, without allocating a huge input.
        for value in ("\ud800"*3, {"\ud800"*3: ""}):
            with self.assertRaises(ValueError) as caught:
                ollama_local._plain(value, nodes=[0, ollama_local.MAX_WIRE_BYTES-2])
            self.assertIs(type(caught.exception), ValueError)
        # Code-point precheck passes, but exact UTF-8 bytes still exceed remainder.
        with self.assertRaises(ValueError) as caught:
            ollama_local._plain("€", nodes=[0, ollama_local.MAX_WIRE_BYTES-2])
        self.assertIs(type(caught.exception), ValueError)
        nodes = [0, ollama_local.MAX_WIRE_BYTES-2]
        self.assertEqual(ollama_local._plain("é", nodes=nodes), "é")
        self.assertEqual(nodes[1], ollama_local.MAX_WIRE_BYTES)


if __name__ == "__main__":
    unittest.main()
