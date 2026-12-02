from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from adapters.models.contracts import Budget, Location, Measurement, Profile, ReadOnlyContext
from adapters.models.deepseek import DeepSeekHTTPS, ProviderFailure
from adapters.models.mock import ScriptedMock, final_round, tool_round
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue
from services.api.providers.answer import answer
from services.api.providers.answer import MAX_TOOL_ARGUMENT_BYTES
from services.api.providers.answer import CaseArtifactListing, LIST_ITEM_BYTES, LIST_PAGE_OVERHEAD
from services.api.providers.answer import CaseEvidenceSearch, SEARCH_PAGE_BYTES
from services.api.providers.evidence_search import (
    EvidenceSearchError, SearchCandidates, SelectedEvidence, bind_evidence_search,
)
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api.contracts import ArtifactAssociation, ArtifactPage
from services.api.providers.artifact_list import ArtifactListContext, list_case_artifacts


class SyntheticStore:
    def __init__(self, error=None):
        self.error, self.reads, self.values = error, 0, []

    def get(self, ref):
        self.reads += 1
        if self.error:
            raise SecretStoreError(self.error)
        value = SecretValue(b"synthetic-unused-key")
        self.values.append(value)
        return value


class ProviderContractTests(unittest.TestCase):
    def setUp(self):
        self.data = b"abc\x00\xff\r\n"
        self.loc = Location(id=uuid4(), association_id=uuid4(), artifact_id=uuid4(),
            sha256=hashlib.sha256(self.data).hexdigest(), start_byte=1, end_byte=5)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "configured-model", CredentialRef.new(testing=True))
        self.reads = []
        def read(*args):
            self.reads.append(args)
            return self.data[1:5]
        self.ctx = ReadOnlyContext(uuid4(), "policy-fixture-v1", "Synthetic scope only", (self.loc,), read,
            lambda p: p == self.profile, lambda: False)
        self.budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, wall_seconds=5, tool_bytes=32)

    def run_answer(self, rounds=None, *, ctx=None, profile=None, budget=None, store=None, **kwargs):
        self.store = store or SyntheticStore()
        self.transport = ScriptedMock(rounds if rounds is not None else [tool_round(self.loc), final_round(self.loc)])
        return answer(ctx or self.ctx, profile or self.profile, budget or self.budget,
                      store=self.store, transport=self.transport, **kwargs)

    def test_exact_range_and_known_usage(self):
        result = self.run_answer()
        self.assertIsNone(result.error)
        self.assertEqual(self.reads, [(self.loc.association_id, self.loc.sha256, 1, 5)])
        self.assertEqual((result.usage.calls, result.usage.tool_bytes), (2, 4))
        self.assertEqual(result.usage.input_tokens.value, 70)
        self.assertEqual(result.usage.output_tokens.value, 45)
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertIsNone(result.usage.cost.value)
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_citation_must_have_been_read(self):
        self.assertEqual(self.run_answer([final_round(self.loc)]).error, "forbidden")
        for field, replacement in (("location_id", str(uuid4())), ("expected_sha256", "0" * 64)):
            with self.subTest(field=field):
                final = final_round(self.loc)
                body = json.loads(final["choices"][0]["message"]["content"])
                body["observations"][0]["citations"][0][field] = replacement
                final["choices"][0]["message"]["content"] = json.dumps(body)
                self.assertEqual(self.run_answer([tool_round(self.loc), final]).error, "forbidden")

    def test_reference_hash_range_rejected_before_reader(self):
        for field, value in (("location_id", str(uuid4())), ("expected_sha256", "0" * 64),
                             ("start_byte", 0), ("end_byte", 6), ("start_byte", True)):
            with self.subTest(field=field, value=value):
                tool = tool_round(self.loc)
                fn = tool["choices"][0]["message"]["tool_calls"][0]["function"]
                args = json.loads(fn["arguments"])
                args[field] = value
                fn["arguments"] = json.dumps(args)
                self.reads.clear()
                self.assertEqual(self.run_answer([tool]).error, "forbidden")
                self.assertEqual(self.reads, [])

    def test_bounded_single_wire_object_and_duplicate_keys_reject_before_reader(self):
        valid = tool_round(self.loc)["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
        invalid = [None, {}, valid.encode(), "[]", "null", "true", "1", valid + " {}",
                   " " * (MAX_TOOL_ARGUMENT_BYTES + 1), '{"x":"' + "Ω" * 2100 + '"}',
                   '{"location_id":null}', '{"x":NaN}', '{"x":Infinity}',
                   '[' * 1100 + '0' + ']' * 1100,
                   valid[:-1] + ',"start_byte":1}',
                   valid[:-1] + ',"start_\\u0062yte":1}',
                   valid[:-1] + ',"case_id":"private-marker"}',
                   valid[:-1] + ',"association_id":"' + str(uuid4()) + '"}']
        for wire in invalid:
            with self.subTest(wire_type=type(wire).__name__):
                first = tool_round(self.loc)
                first["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = wire
                self.reads.clear()
                result = self.run_answer([first])
                self.assertEqual(result.error, "invalid_schema")
                self.assertIsNone(result.answer)
                self.assertEqual(self.reads, [])
                self.assertEqual((result.usage.calls, result.usage.tool_bytes), (1, 0))
                self.assertEqual(result.usage.input_tokens.value, 30)
                self.assertNotIn("private-marker", repr(result))

    def test_wire_ids_types_and_scope_stay_closed(self):
        for field, value, code in (("location_id", True, "invalid_schema"),
                                   ("location_id", "invalid", "invalid_schema"),
                                   ("location_id", str(uuid4()), "forbidden"),
                                   ("start_byte", "1", "forbidden"),
                                   ("end_byte", 5.0, "forbidden")):
            first = tool_round(self.loc)
            function = first["choices"][0]["message"]["tool_calls"][0]["function"]
            args = json.loads(function["arguments"])
            args[field] = value
            function["arguments"] = json.dumps(args)
            self.reads.clear()
            self.assertEqual(self.run_answer([first]).error, code)
            self.assertEqual(self.reads, [])

    def test_bound_profile_and_endpoint_fail_before_secret(self):
        for profile in (replace(self.profile, endpoint="https://evil.invalid/chat/completions"),
                        replace(self.profile, revision=2), replace(self.profile, credential_ref=CredentialRef.new(testing=True))):
            self.assertEqual(self.run_answer(profile=profile).error, "forbidden")
            self.assertEqual(self.store.reads, 0)

    def test_missing_and_denied_do_not_dispatch(self):
        for code in ("missing", "denied", "unavailable", "unsupported", "storage"):
            result = self.run_answer(store=SyntheticStore(code))
            self.assertEqual(result.error, "credential_" + code)
            self.assertEqual(result.usage.calls, 0)

    def test_cumulative_reservations_and_no_retry(self):
        for budget in (self.budget.model_copy(update={"calls": 1}),
                       self.budget.model_copy(update={"output_tokens": 512}),
                       self.budget.model_copy(update={"tool_bytes": 3})):
            self.assertEqual(self.run_answer(budget=budget).error, "budget")
            self.assertEqual(self.transport.calls, 1)
        result = self.run_answer(budget=self.budget.model_copy(update={"input_tokens": 1}))
        self.assertEqual(result.error, "budget")
        self.assertEqual(self.store.reads, 0)
        # Second range would exceed cumulative bytes despite each being valid alone.
        result = self.run_answer([tool_round(self.loc), tool_round(self.loc)], budget=self.budget.model_copy(update={"tool_bytes": 7}))
        self.assertEqual((result.error, result.usage.calls, result.usage.tool_bytes), ("budget", 2, 4))

    def test_reported_usage_reconciled_before_next_admission(self):
        first = tool_round(self.loc)
        first["usage"]["prompt_tokens"] = self.budget.input_tokens - 1
        result = self.run_answer([first, final_round(self.loc)])
        self.assertEqual((result.error, result.usage.calls, self.store.reads), ("budget", 1, 1))
        self.assertEqual(result.usage.input_tokens.value, 99999)
        self.assertEqual(result.usage.charged_input, 99999)
        self.assertLess(result.usage.reserved_input, result.usage.charged_input)

        # First response reports more than its512 reservation, below the total.
        # The second call gets only the actual remaining436; it cannot buy a third
        # call by reporting less than this reservation on its own response.
        first = tool_round(self.loc)
        first["usage"]["completion_tokens"] = 1100
        result = self.run_answer([first, tool_round(self.loc), final_round(self.loc)])
        self.assertEqual((result.error, result.usage.calls, self.store.reads), ("budget", 2, 2))
        self.assertEqual(result.usage.output_tokens.value, 1120)
        self.assertEqual(result.usage.charged_output, self.budget.output_tokens)
        self.assertEqual(result.usage.reserved_output, 512 + 436)

        # A missing first usage never refunds its reservation when later usage is
        # known; known subtotals remain available without turning the total known.
        first = tool_round(self.loc)
        del first["usage"]
        result = self.run_answer([first, tool_round(self.loc), final_round(self.loc)],
                                budget=self.budget.model_copy(update={"output_tokens": 1024}))
        self.assertEqual((result.error, result.usage.calls, self.store.reads), ("budget", 2, 2))
        self.assertEqual(result.usage.output_tokens.state, "unknown")
        self.assertEqual(result.usage.known_output_subtotal, 20)
        self.assertEqual(result.usage.charged_output, 1024)

    def test_provider_errors_keep_unknown_usage_no_retry(self):
        for code in ("provider_auth", "provider_rate_limit", "provider_timeout", "invalid_schema"):
            result = self.run_answer([ProviderFailure(code)])
            self.assertEqual(result.error, code)
            self.assertEqual(result.usage.calls, 1)
            self.assertEqual(result.usage.input_tokens.state, "unknown")

    def test_missing_usage_never_becomes_zero(self):
        first = tool_round(self.loc)
        del first["usage"]
        result = self.run_answer([first, final_round(self.loc)])
        self.assertIsNone(result.error)
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertIsNone(result.usage.input_tokens.value)
        self.assertEqual(result.usage.known_input_subtotal, 40)
        self.assertGreater(result.usage.reserved_input, 0)
        self.assertEqual(Measurement(value=12, state="estimated", provenance="wire reservation").state, "estimated")

    def test_tool_failure_sanitized_and_usage_preserved(self):
        def fail(*args):
            raise RuntimeError("sensitive-private-content")
        result = self.run_answer(ctx=replace(self.ctx, read_range=fail))
        self.assertEqual(result.error, "tool_failure")
        self.assertEqual(result.usage.input_tokens.value, 30)
        self.assertNotIn("sensitive-private", repr(result))
        self.assertEqual(self.run_answer(ctx=replace(self.ctx, read_range=lambda *args: b"wrong-size")).error, "tool_failure")

    def test_cancellation_before_dispatch_and_after_response(self):
        result = self.run_answer(ctx=replace(self.ctx, canceled=lambda: True))
        self.assertEqual((result.error, result.usage.calls, self.store.reads), ("canceled", 0, 0))
        checks = iter([False, False, True])
        result = self.run_answer(ctx=replace(self.ctx, canceled=lambda: next(checks)))
        self.assertEqual((result.error, result.usage.calls, len(self.reads)), ("canceled", 1, 0))
        self.assertEqual(result.usage.input_tokens.value, 30)

    def test_deadline_and_invalid_schema(self):
        ticks = iter([0, 6])
        self.assertEqual(self.run_answer(clock=lambda: next(ticks)).error, "provider_timeout")
        for response in ({}, {"choices": []}, {"choices": [{"finish_reason": "length", "message": {}}]}):
            self.assertEqual(self.run_answer([response]).error, "invalid_schema")

    def test_only_evidence_tool_and_authority_revocation(self):
        tool = tool_round(self.loc)
        tool["choices"][0]["message"]["tool_calls"][0]["function"]["name"] = "exec"
        self.assertEqual(self.run_answer([tool]).error, "unsupported")
        calls = iter([True, True, True, False])
        result = self.run_answer(ctx=replace(self.ctx, authorize_profile=lambda p: next(calls)))
        self.assertEqual((result.error, result.usage.calls), ("forbidden", 1))

    def test_reported_budget_overrun_and_schema_claim_rejection(self):
        response = tool_round(self.loc)
        response["usage"]["completion_tokens"] = 9999
        result = self.run_answer([response])
        self.assertEqual(result.error, "budget")
        self.assertEqual(result.usage.output_tokens.value, 9999)
        self.assertEqual(self.reads, [])
        final = final_round(self.loc)
        body = json.loads(final["choices"][0]["message"]["content"])
        body["claims"] = [{"text": "test", "supporting": [], "contradicting": [],
                           "verification": "verified", "uncertainty": "unknown"}]
        final["choices"][0]["message"]["content"] = json.dumps(body)
        self.assertEqual(self.run_answer([tool_round(self.loc), final]).error, "invalid_schema")

    def test_https_statuses_body_limits_and_no_redirect_retry(self):
        # No network or OS credential operation: mock the stdlib connection itself.
        for status, code in ((401, "provider_auth"), (402, "provider_balance"),
                             (429, "provider_rate_limit"), (302, "provider_unavailable"),
                             (503, "provider_unavailable"), (422, "invalid_schema")):
            with self.subTest(status=status), patch("adapters.models.deepseek.http.client.HTTPSConnection") as factory:
                connection = factory.return_value
                connection.getresponse.return_value.status = status
                with self.assertRaises(ProviderFailure) as caught:
                    DeepSeekHTTPS().complete(self.profile, SecretValue(b"synthetic"), {}, 1)
                self.assertEqual(caught.exception.code, code)
                connection.request.assert_called_once()
                connection.close.assert_called_once()
        for raw in (b"invalid json", b"x" * 1048577):
            with patch("adapters.models.deepseek.http.client.HTTPSConnection") as factory:
                response = factory.return_value.getresponse.return_value
                response.status, response.read.return_value = 200, raw
                with self.assertRaises(ProviderFailure) as caught:
                    DeepSeekHTTPS().complete(self.profile, SecretValue(b"synthetic"), {}, 1)
                self.assertEqual(caught.exception.code, "invalid_schema")

    def test_injected_raw_exception_cannot_escape(self):
        result = self.run_answer([RuntimeError("secret-private")])
        self.assertEqual(result.error, "provider_unavailable")
        self.assertNotIn("secret-private", repr(result))
        self.assertEqual(result.usage.input_tokens.state, "unknown")

    def listing_fixture(self, *, authorize=lambda: True, on_read=lambda: None, row_changes=None):
        self.list_reads = []
        row = ArtifactAssociation(id=self.loc.association_id, case_id=self.ctx.case_id,
            artifact_id=self.loc.artifact_id, source_id=uuid4(), sha256=self.loc.sha256,
            bytes=len(self.data), media_type="text/plain", original_name="private-name",
            imported_at=datetime.now(timezone.utc), publication_status="committed", revision=1,
            warnings=["private-warning"])
        if row_changes:
            row = row.model_copy(update=row_changes)
        def read(limit, cursor):
            self.list_reads.append((limit, cursor))
            on_read()
            return ArtifactPage(items=[row], next_cursor=None)
        listing_context = ArtifactListContext(self.ctx.case_id, authorize, read)
        return CaseArtifactListing(self.ctx.case_id, lambda args: list_case_artifacts(listing_context, args))

    def listing_round(self, arguments=None):
        result = tool_round(self.loc)
        function = result["choices"][0]["message"]["tool_calls"][0]["function"]
        function["name"] = "list_case_artifacts"
        function["arguments"] = json.dumps({"limit": 1} if arguments is None else arguments)
        return result

    def insufficient_round(self):
        result = final_round(self.loc)
        result["choices"][0]["message"]["content"] = json.dumps({"observations": [], "claims": [],
            "outcome": "insufficient_data", "reason": "Only metadata was listed."})
        return result

    def listing_budget(self, pages=1, range_bytes=0):
        return self.budget.model_copy(update={"tool_bytes": pages * (LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES) + range_bytes})

    def test_listing_default_disabled_and_case_mismatch_before_provider(self):
        result = self.run_answer([self.listing_round()])
        self.assertEqual(result.error, "unsupported")
        capability = self.listing_fixture()
        result = self.run_answer(artifact_listing=replace(capability, case_id=uuid4()))
        self.assertEqual((result.error, result.usage.calls, self.store.reads), ("forbidden", 0, 0))
        self.assertEqual(self.list_reads, [])

    def test_listing_explicit_metadata_projection_and_full_charge(self):
        capability = self.listing_fixture()
        payload_tools, results = [], []
        original = ScriptedMock.complete
        def capture(transport, profile, secret, payload, timeout):
            payload_tools.append([tool["function"]["name"] for tool in payload["tools"]])
            results.extend(message["content"] for message in payload["messages"] if message["role"] == "tool")
            return original(transport, profile, secret, payload, timeout)
        with patch.object(ScriptedMock, "complete", capture):
            result = self.run_answer([self.listing_round(), self.insufficient_round()],
                                     artifact_listing=capability, budget=self.listing_budget())
        self.assertIsNone(result.error)
        self.assertEqual(self.list_reads, [(1, None)])
        self.assertEqual(payload_tools[0], ["read_evidence_range", "list_case_artifacts"])
        self.assertEqual(set(json.loads(results[0])["items"][0]),
                         {"id", "artifact_id", "source_id", "sha256", "bytes", "media_type", "revision"})
        self.assertNotIn("private", results[0])
        self.assertEqual(result.usage.tool_bytes, LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES)
        self.assertEqual(self.reads, [])

    def test_listing_never_admits_citations_or_new_locations(self):
        capability = self.listing_fixture()
        result = self.run_answer([self.listing_round(), final_round(self.loc)],
                                 artifact_listing=capability, budget=self.listing_budget())
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.reads, [])
        result = self.run_answer([self.listing_round(), tool_round(self.loc), final_round(self.loc)],
                                 artifact_listing=capability, budget=self.listing_budget(range_bytes=4))
        self.assertIsNone(result.error)
        self.assertEqual(result.usage.tool_bytes, LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES + 4)
        self.assertEqual(len(self.reads), 1)
        foreign = tool_round(self.loc)
        function = foreign["choices"][0]["message"]["tool_calls"][0]["function"]
        args = json.loads(function["arguments"])
        args["location_id"] = str(uuid4())
        function["arguments"] = json.dumps(args)
        self.reads.clear()
        result = self.run_answer([self.listing_round(), foreign], artifact_listing=capability,
                                 budget=self.listing_budget(range_bytes=4))
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.reads, [])

    def test_listing_argument_and_page_failures_are_fixed_no_read_on_bad_wire(self):
        capability = self.listing_fixture()
        for bad in ('{"limit":1,"limit":1}', '{"case_id":"private-input"}',
                    '{"limit":true}', '[]', ' ' * (MAX_TOOL_ARGUMENT_BYTES + 1)):
            response = self.listing_round()
            response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = bad
            result = self.run_answer([response], artifact_listing=capability, budget=self.listing_budget())
            self.assertEqual(result.error, "invalid_schema")
            self.assertEqual(self.list_reads, [])
            self.assertNotIn("private-input", repr(result))
        for change in ({"case_id": uuid4()}, {"publication_status": "pending"}):
            result = self.run_answer([self.listing_round()], artifact_listing=self.listing_fixture(row_changes=change),
                                     budget=self.listing_budget())
            self.assertEqual(result.error, "tool_failure")
        result = self.run_answer([self.listing_round()], budget=self.listing_budget(),
            artifact_listing=CaseArtifactListing(self.ctx.case_id, lambda args: {"raw": "private-payload"}))
        self.assertEqual(result.error, "tool_failure")
        self.assertNotIn("private-payload", repr(result))

    def test_listing_authority_revocation_and_cancellation_keep_usage(self):
        decision = iter([True, False])
        result = self.run_answer([self.listing_round()], budget=self.listing_budget(),
                                 artifact_listing=self.listing_fixture(authorize=lambda: next(decision)))
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(result.usage.input_tokens.value, 30)
        canceled = [False]
        capability = self.listing_fixture(on_read=lambda: canceled.__setitem__(0, True))
        result = self.run_answer([self.listing_round()], budget=self.listing_budget(), artifact_listing=capability,
                                 ctx=replace(self.ctx, canceled=lambda: canceled[0]))
        self.assertEqual((result.error, result.usage.calls), ("canceled", 1))
        self.assertEqual(result.usage.tool_bytes, LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES)
        allowed = [True]
        capability = self.listing_fixture(on_read=lambda: allowed.__setitem__(0, False))
        result = self.run_answer([self.listing_round()], budget=self.listing_budget(), artifact_listing=capability,
                                 ctx=replace(self.ctx, authorize_profile=lambda p: allowed[0]))
        self.assertEqual(result.error, "forbidden")

    def test_listing_budget_checked_before_reader_and_shared_across_rounds(self):
        capability = self.listing_fixture()
        result = self.run_answer([self.listing_round()], artifact_listing=capability)
        self.assertEqual(result.error, "budget")
        self.assertEqual(self.list_reads, [])
        self.assertEqual(result.usage.tool_bytes, 0)
        result = self.run_answer([self.listing_round(), self.listing_round()],
                                 artifact_listing=capability, budget=self.listing_budget())
        self.assertEqual((result.error, len(self.list_reads), result.usage.calls), ("budget", 1, 2))
        self.assertEqual(result.usage.tool_bytes, LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES)


    def search_fixture(self, *, authorize=lambda: True, on_search=lambda: None):
        self.search_reads = []
        raw = b"banana banana"
        digest = hashlib.sha256(raw).hexdigest()
        self.search_snapshot = Snapshot(str(self.ctx.case_id), (SuppliedEvidence(
            str(self.ctx.case_id), str(self.loc.association_id), 1, digest, len(raw), raw),))
        page = search(self.search_snapshot, "ana", limit=1)
        self.candidate_page = SearchCandidates(**vars(page))
        match = page.matches[0]
        self.candidate_loc = self.loc.model_copy(update={"id": UUID(match.location_id),
            "sha256": match.sha256, "start_byte": match.start, "end_byte": match.end})
        def port(query, *, limit, cursor):
            self.search_reads.append((query, limit, cursor))
            on_search()
            return search(self.search_snapshot, query, limit=limit, cursor=cursor)
        execute = bind_evidence_search(self.ctx.case_id,
            (SelectedEvidence(self.loc.association_id, 1, digest, len(raw)),),
            authorize=authorize, search_selected=port)
        return CaseEvidenceSearch(self.ctx.case_id, execute)

    def search_round(self, arguments=None):
        result = tool_round(self.loc)
        function = result["choices"][0]["message"]["tool_calls"][0]["function"]
        function["name"] = "search_case"
        function["arguments"] = json.dumps({"query": "ana", "limit": 1} if arguments is None else arguments)
        return result

    def search_budget(self, pages=1, extra=0, calls=3):
        return self.budget.model_copy(update={"tool_bytes": pages * SEARCH_PAGE_BYTES + extra,
                                             "calls": calls, "output_tokens": 512 * calls})

    def test_search_opt_in_and_exact_case_capability_before_secret(self):
        capability = self.search_fixture()
        result = self.run_answer([self.search_round()])
        self.assertEqual((result.error, result.usage.tool_bytes), ("unsupported", 0))
        for invalid in (object(), replace(capability, case_id=uuid4()),
                        replace(capability, case_id=str(self.ctx.case_id)),
                        replace(capability, execute=None)):
            result = self.run_answer(evidence_search=invalid)
            self.assertEqual((result.error, result.usage.calls, self.store.reads), ("forbidden", 0, 0))
        self.assertEqual(self.search_reads, [])

    def test_search_metadata_tool_roundtrip_and_full_charge(self):
        capability = self.search_fixture()
        payloads, contents = [], []
        original = ScriptedMock.complete
        def capture(transport, profile, secret, payload, timeout):
            payloads.append([tool["function"]["name"] for tool in payload["tools"]])
            contents.extend(m["content"] for m in payload["messages"] if m["role"] == "tool")
            return original(transport, profile, secret, payload, timeout)
        with patch.object(ScriptedMock, "complete", capture):
            result = self.run_answer([self.search_round(), self.insufficient_round()],
                evidence_search=capability, budget=self.search_budget())
        self.assertIsNone(result.error)
        self.assertEqual(payloads[0], ["read_evidence_range", "search_case"])
        self.assertEqual(self.search_reads, [("ana", 1, None)])
        metadata = json.loads(contents[0])
        self.assertTrue(metadata["candidate_only"])
        self.assertEqual(metadata["coverage"], "supplied_snapshot_only")
        self.assertEqual(metadata["matches"][0]["location_id"], str(self.candidate_loc.id))
        self.assertNotIn("banana", contents[0])
        self.assertNotIn("bytes", metadata["matches"][0])
        self.assertEqual((result.usage.calls, result.usage.tool_bytes), (2, SEARCH_PAGE_BYTES))
        self.assertEqual((result.usage.input_tokens.value, result.usage.output_tokens.value), (70, 45))
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertEqual(self.reads, [])
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_search_listing_and_admitted_range_share_budget_and_preserve_citation(self):
        search_capability, listing = self.search_fixture(), self.listing_fixture()
        extra = LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES + 4
        result = self.run_answer([self.listing_round(), self.search_round(), tool_round(self.loc), final_round(self.loc)],
            artifact_listing=listing, evidence_search=search_capability,
            budget=self.search_budget(extra=extra, calls=4))
        self.assertIsNone(result.error)
        self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES + extra)
        self.assertEqual((len(self.list_reads), len(self.search_reads), len(self.reads)), (1, 1, 1))

    def test_search_candidates_never_admit_actual_result_range_or_citation(self):
        capability = self.search_fixture()
        for second in (tool_round(self.candidate_loc), final_round(self.candidate_loc), final_round(self.loc)):
            result = self.run_answer([self.search_round(), second], evidence_search=capability,
                                     budget=self.search_budget(extra=4))
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.answer)
            self.assertEqual(self.reads, [])
        result = self.run_answer([self.search_round(), tool_round(self.candidate_loc)],
            ctx=replace(self.ctx, locations=()), evidence_search=capability, budget=self.search_budget(extra=4))
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.reads, [])

    def test_search_closed_wire_rejects_before_callback_and_charge(self):
        capability = self.search_fixture()
        wires = ['{"query":"ana","query":"ana"}', '{"query":"ana","case_id":"private"}',
            '{"query":"ana","selection":[]}', '{"query":"ana","limit":true}',
            '{"query":" "}', '{"query":"ana","x":NaN}', '[]', 'null',
            ' ' * (MAX_TOOL_ARGUMENT_BYTES + 1), json.dumps({"query": "é" * 129})]
        for wire in wires:
            with self.subTest(wire=wire):
                response = self.search_round()
                response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = wire
                result = self.run_answer([response], evidence_search=capability, budget=self.search_budget())
                self.assertEqual((result.error, result.usage.tool_bytes), ("invalid_schema", 0))
                self.assertEqual(self.search_reads, [])

    def test_search_shared_budget_admits_before_callback_and_never_refunds(self):
        capability = self.search_fixture()
        result = self.run_answer([self.search_round()], evidence_search=capability,
            budget=self.search_budget().model_copy(update={"tool_bytes": SEARCH_PAGE_BYTES - 1}))
        self.assertEqual((result.error, result.usage.tool_bytes), ("budget", 0))
        self.assertEqual(self.search_reads, [])
        result = self.run_answer([self.search_round(), self.search_round()],
            evidence_search=capability, budget=self.search_budget())
        self.assertEqual((result.error, result.usage.calls, len(self.search_reads)), ("budget", 2, 1))
        self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)
        result = self.run_answer([tool_round(self.loc), self.search_round()],
            evidence_search=capability, budget=self.search_budget())
        self.assertEqual((result.error, result.usage.tool_bytes), ("budget", 4))

    def test_search_current_authority_cancel_and_deadline_after_callback(self):
        decision = iter([True, False])
        capability = self.search_fixture(authorize=lambda: next(decision))
        result = self.run_answer([self.search_round()], evidence_search=capability, budget=self.search_budget())
        self.assertEqual(result.error, "forbidden")
        self.assertEqual((result.usage.calls, result.usage.tool_bytes), (1, SEARCH_PAGE_BYTES))
        for kind, expected in (("profile", "forbidden"), ("cancel", "canceled"), ("clock", "provider_timeout")):
            changed = [False]
            capability = self.search_fixture(on_search=lambda: changed.__setitem__(0, True))
            context = replace(self.ctx, authorize_profile=lambda p: not changed[0] if kind == "profile" else True,
                              canceled=lambda: changed[0] if kind == "cancel" else False)
            result = self.run_answer([self.search_round()], evidence_search=capability, budget=self.search_budget(),
                ctx=context, clock=lambda: 6 if kind == "clock" and changed[0] else 0)
            self.assertEqual((result.error, result.usage.calls), (expected, 1))
            self.assertEqual(result.usage.input_tokens.value, 30)
            self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)

    def test_search_fixed_port_errors_and_output_revalidation(self):
        self.search_fixture()
        def fail(args):
            raise RuntimeError("private-provider-data")
        def forbidden(args):
            raise EvidenceSearchError("forbidden")
        result = self.run_answer([self.search_round()], budget=self.search_budget(),
            evidence_search=CaseEvidenceSearch(self.ctx.case_id, forbidden))
        self.assertEqual(result.error, "forbidden")
        invalids = [object(), replace(self.candidate_page, case_id=str(uuid4())),
            replace(self.candidate_page, candidate_only=False), replace(self.candidate_page, coverage="whole_case"),
            replace(self.candidate_page, total_matches=True), replace(self.candidate_page, query_fingerprint="a" * 64),
            replace(self.candidate_page, matches=(replace(self.candidate_page.matches[0], end=999),)),
            replace(self.candidate_page, next_cursor="private-cursor")]
        for execute in [fail] + [lambda args, page=page: page for page in invalids]:
            result = self.run_answer([self.search_round()], budget=self.search_budget(),
                evidence_search=CaseEvidenceSearch(self.ctx.case_id, execute))
            self.assertEqual(result.error, "tool_failure")
            self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)
            self.assertEqual(result.usage.calls, 1)
            self.assertNotIn("private-", repr(result))

    def test_search_cursor_is_passed_unchanged_to_bound_port(self):
        capability = self.search_fixture()
        cursor = self.candidate_page.next_cursor
        result = self.run_answer([self.search_round(), self.search_round({"query": "ana", "limit": 1, "cursor": cursor}),
                                 self.insufficient_round()], evidence_search=capability, budget=self.search_budget(pages=2))
        self.assertIsNone(result.error)
        self.assertEqual(self.search_reads, [("ana", 1, None), ("ana", 1, cursor)])
        self.assertEqual(result.usage.tool_bytes, 2 * SEARCH_PAGE_BYTES)


if __name__ == "__main__":
    unittest.main()
