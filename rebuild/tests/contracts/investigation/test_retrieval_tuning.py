"""New hand-authored tuning-only examples, never the representative E3 corpus."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import retrieval_tuning as t
from packages.contracts.investigation import exact_search as exact


CASE, A, B = (str(UUID(int=i)) for i in (701, 702, 703))


def sha(value): return hashlib.sha256(str(value).encode()).hexdigest()


def supplied(content, identity):
    return exact.SuppliedEvidence(CASE, identity, 1, hashlib.sha256(content).hexdigest(), len(content), content)


def receipt(first=b"needle", second=b"needle needle needle", identity=None, status="complete"):
    # Only the test producer sees bytes/literal and invokes public shipped search.
    corpus = exact.Snapshot(CASE, (supplied(first, A), supplied(second, B)))
    pages, cursor = [], None
    while True:
        page = exact.search(corpus, "needle", limit=100, cursor=cursor)
        pages.append(t.PageReceipt(cursor, page))
        if not page.has_more: break
        cursor = page.next_cursor
    query = t.QueryReceipt(identity or sha("fresh-query"), CASE, corpus.identity,
                           pages[0].page.query_fingerprint, status, tuple(pages))
    return corpus, query


def labels(query, first=False, second=True):
    documents = sorted({match.association_id for page in query.pages for match in page.page.matches})
    return tuple(t.TuningJudgment(query.receipt_sha256, identity, first if identity == A else second)
                 for identity in documents)


def propose(tuning, switch=None, expected=None):
    return t.propose_ranking(tuning, expected_tuning_sha256=expected or tuning.identity,
        frozen_incumbent=switch or t.FrozenIncumbentSwitch(t.INCUMBENT.identity, t.INCUMBENT.identity))


class RetrievalTuningProof(unittest.TestCase):
    def refuse(self, callback):
        with self.assertRaises(t.RetrievalTuningError) as caught: callback()
        self.assertEqual(caught.exception.code, "invalid_retrieval_tuning")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_actual_fixed_candidate_improves_tuning_document_order_without_search_or_body_access(self):
        corpus, query = receipt()
        tuning = t.detach_tuning_input((query,), labels(query))
        with patch.object(exact, "search", side_effect=AssertionError("No search in tuner")), \
             patch("builtins.open", side_effect=AssertionError("No file")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No runtime")):
            result = propose(tuning)
        self.assertEqual(result.decision, "proposal")
        self.assertEqual(result.proposed_variant, t.HIT_COUNT)
        self.assertEqual(result.proposed_variant_sha256, t.HIT_COUNT.identity)
        diff = result.diffs[0]
        self.assertEqual(diff.incumbent_associations, (A, B))
        self.assertEqual(diff.proposed_associations, (B, A))
        self.assertEqual(diff.incumbent_score, t.ExactScore(1, 2))
        self.assertEqual(diff.proposed_score, t.ExactScore(1, 1))
        self.assertEqual(set(diff.incumbent_associations), set(diff.proposed_associations))
        self.assertEqual(diff.preserved_matches, tuple(match for page in query.pages for match in page.page.matches))
        members = {item.association_id: item for item in corpus.items}
        for match in diff.preserved_matches:
            self.assertEqual(members[match.association_id].original_bytes[match.start:match.end], b"needle")
        self.assertEqual((diff.case_id, diff.snapshot_identity, diff.query_fingerprint),
                         (query.case_id, query.snapshot_identity, query.query_fingerprint))
        self.assertNotIn(b"needle", result.canonical_json())
        self.assertEqual(result.promotion, "not_authorized")

    def test_no_change_on_tie_regression_or_changed_unknown_labels(self):
        for first, second, reason in ((True, True, "no_strict_tuning_improvement"),
                                      (True, False, "tuning_regression"),
                                      (None, True, "uncertain_changed_query")):
            _, query = receipt()
            result = propose(t.detach_tuning_input((query,), labels(query, first, second)))
            self.assertEqual((result.decision, result.reason), ("no_change", reason))
            self.assertIsNone(result.proposed_variant)
            self.assertEqual(result.diffs[0].incumbent_associations, result.diffs[0].proposed_associations)

    def test_unsupported_unknown_and_capped_receipts_are_retained_unchanged(self):
        _, complete = receipt()
        blocked = tuple(t.QueryReceipt(sha(state), CASE, complete.snapshot_identity, sha("query-" + state), state, ())
                        for state in ("unsupported", "unknown", "capped"))
        tuning = t.detach_tuning_input((complete, *blocked), labels(complete))
        result = propose(tuning)
        self.assertEqual(result.decision, "proposal")
        self.assertEqual((result.assessed_queries, result.retained_unassessed_queries), (1, 3))
        for diff in result.diffs:
            if diff.status != "complete":
                self.assertEqual(diff.incumbent_associations, diff.proposed_associations)
                self.assertEqual(diff.preserved_matches, ())
                self.assertIsNone(diff.proposed_score)
        corpus = exact.Snapshot(CASE, (supplied(b"needle " * 129, A),))
        page = exact.search(corpus, "needle", limit=100)
        capped = t.QueryReceipt(sha("capped-prefix"), CASE, corpus.identity, page.query_fingerprint,
                               "capped", (t.PageReceipt(None, page),))
        judgment = (t.TuningJudgment(capped.receipt_sha256, A, None),)
        result = propose(t.detach_tuning_input((capped,), judgment))
        self.assertEqual(result.decision, "no_change")
        self.assertEqual((result.diffs[0].status, result.diffs[0].total_matches), ("capped", 129))
        self.assertEqual(result.diffs[0].preserved_matches, page.matches)
        self.refuse(lambda: t.detach_tuning_input((replace(capped, status="complete"),), judgment))

    def test_stable_ties_and_fixed_immutable_variant_and_incumbent_switch(self):
        _, query = receipt(second=b"needle")
        tuning = t.detach_tuning_input((query,), labels(query))
        switch = t.FrozenIncumbentSwitch(t.INCUMBENT.identity, t.INCUMBENT.identity)
        result = propose(tuning, switch)
        self.assertEqual(result.decision, "no_change")
        self.assertEqual(result.frozen_switch, switch)
        with self.assertRaises(FrozenInstanceError): result.incumbent_variant.policy = "PRIVATE_POLICY"
        self.refuse(lambda: propose(tuning, replace(switch, active_variant_sha256=t.HIT_COUNT.identity)))
        self.refuse(lambda: propose(tuning, replace(switch, rollback_variant_sha256=t.HIT_COUNT.identity)))

    def test_complete_pagination_boundary_and_scope_refusals(self):
        _, query = receipt(first=b"needle " * 64, second=b"needle " * 64)
        self.assertEqual(len(query.pages), 2)
        tuning = t.detach_tuning_input((query,), labels(query))
        self.assertEqual(len(tuning.queries[0].matches), t.MAX_MATCHES_PER_QUERY)
        self.refuse(lambda: t.detach_tuning_input((replace(query, pages=query.pages[:1]),), labels(query)))
        wrong = replace(query.pages[1], requested_cursor="PRIVATE_CURSOR")
        self.refuse(lambda: t.detach_tuning_input((replace(query, pages=(query.pages[0], wrong)),), labels(query)))
        for field, value in (("case_id", str(UUID(int=999))), ("snapshot_identity", sha("wrong")),
                             ("query_fingerprint", sha("wrong-query"))):
            page = replace(query.pages[0].page, **{field:value})
            altered = replace(query, pages=(replace(query.pages[0], page=page), query.pages[1]))
            self.refuse(lambda altered=altered: t.detach_tuning_input((altered,), labels(query)))

    def test_tuning_only_exact_judgment_coverage_and_pinned_input(self):
        _, query = receipt()
        judgments = labels(query)
        tuning = t.detach_tuning_input((query,), judgments)
        self.refuse(lambda: propose(replace(tuning, split="held_out")))
        self.refuse(lambda: propose(replace(tuning, judgments=tuple(replace(row, useful=True) for row in judgments)),
                                    expected=tuning.identity))
        self.refuse(lambda: t.detach_tuning_input((query,), judgments[:-1]))
        self.refuse(lambda: t.detach_tuning_input((query,), (judgments[0], judgments[0])))
        self.refuse(lambda: t.detach_tuning_input((query,), (replace(judgments[0], useful=1), judgments[1])))
        callbacks = []
        with self.assertRaises(TypeError):
            t.propose_ranking(tuning, expected_tuning_sha256=tuning.identity,
                frozen_incumbent=t.FrozenIncumbentSwitch(t.INCUMBENT.identity, t.INCUMBENT.identity),
                holdout=lambda: callbacks.append("forbidden"))
        self.assertEqual(callbacks, [])

    def test_deterministic_diff_receipts_and_query_match_report_budgets(self):
        _, first = receipt()
        _, second = receipt(first=b"needle needle", second=b"needle", identity=sha("other"))
        second = replace(second, query_fingerprint=sha("other-query"),
            pages=tuple(replace(page, page=replace(page.page, query_fingerprint=sha("other-query"))) for page in second.pages))
        # This is explicitly hand-authored metadata, not a claim that a new literal
        # was searched. The tuner checks metadata scope, not receipt authenticity.
        judgments = labels(first) + labels(second, first=True, second=False)
        one = t.detach_tuning_input((first, second), judgments)
        two = t.detach_tuning_input((second, first), tuple(reversed(judgments)))
        self.assertEqual(propose(one).canonical_json(), propose(two).canonical_json())
        result = propose(one)
        self.assertEqual(result.identity, hashlib.sha256(b"omniforge-ranking-proposal-v1\x00" + result.canonical_json()).hexdigest())
        with patch.object(t, "MAX_REPORT_BYTES", len(result.canonical_json())): self.assertEqual(propose(one), result)
        with patch.object(t, "MAX_REPORT_BYTES", len(result.canonical_json()) - 1): self.refuse(lambda: propose(one))
        self.refuse(lambda: t.detach_tuning_input((first,) * (t.MAX_QUERIES + 1), judgments))
        with patch.object(t, "MAX_TOTAL_MATCHES", 3): self.refuse(lambda: t.detach_tuning_input((first,), labels(first)))

    def test_forged_or_uninitialized_metadata_fails_without_collision_hooks(self):
        _, query = receipt()
        page = query.pages[0].page
        calls = []
        class Collision:
            def __hash__(self): return hash("case_id")
            def __eq__(self, other):
                calls.append(True)
                raise ValueError("PRIVATE_METADATA")
        fields = dict(page.__dict__)
        del fields["case_id"]
        fields[Collision()] = CASE
        object.__setattr__(page, "__dict__", fields)
        self.refuse(lambda: t.detach_tuning_input((query,), ()))
        self.assertEqual(calls, [])
        self.refuse(lambda: t.detach_tuning_input((object.__new__(t.QueryReceipt),), ()))

    def test_label_free_application_matches_proposal_on_public_and_detached_receipts(self):
        _, query = receipt()
        tuning = t.detach_tuning_input((query,), labels(query))
        proposed = propose(tuning)
        with patch.object(t, "_input", side_effect=AssertionError("No tuning path")), \
             patch.object(t, "_score", side_effect=AssertionError("No scorer")), \
             patch.object(exact, "search", side_effect=AssertionError("No search")):
            public = t.apply_ranking(query, proposed.proposed_variant,
                                     expected_variant_sha256=proposed.proposed_variant_sha256)
            detached = t.apply_ranking(tuning.queries[0], t.HIT_COUNT, expected_variant_sha256=t.HIT_COUNT.identity)
            incumbent = t.apply_ranking(query, t.INCUMBENT, expected_variant_sha256=t.INCUMBENT.identity)
        self.assertEqual(public, detached)
        self.assertEqual(public.ranked_associations, proposed.diffs[0].proposed_associations)
        self.assertEqual(incumbent.ranked_associations, proposed.diffs[0].incumbent_associations)
        self.assertEqual(public.query.matches, proposed.diffs[0].preserved_matches)
        self.assertEqual(public.query.status, "complete")
        self.assertEqual((public.evaluation, public.activation), ("not_performed", "not_performed"))
        with self.assertRaises(FrozenInstanceError): public.variant_sha256 = sha("changed")
        self.assertEqual(public.identity, hashlib.sha256(b"omniforge-applied-literal-ranking-v1\x00" + public.canonical_json()).hexdigest())

    def test_label_free_application_pins_variant_and_retains_incomplete_states(self):
        _, query = receipt()
        for status in ("unsupported", "unknown", "capped"):
            blocked = replace(query, status=status)
            result = t.apply_ranking(blocked, t.HIT_COUNT, expected_variant_sha256=t.HIT_COUNT.identity)
            self.assertEqual(result.query.status, status)
            self.assertEqual(result.ranked_associations, (A, B))
            self.assertEqual(result.query.matches, tuple(match for page in query.pages for match in page.page.matches))
        for variant, expected in ((t.HIT_COUNT, t.INCUMBENT.identity),
                                  (t.RankingVariant("PRIVATE_POLICY"), sha("wrong")),
                                  (t.RankingVariant(t.HIT_COUNT.policy, True), t.HIT_COUNT.identity)):
            self.refuse(lambda variant=variant, expected=expected:
                t.apply_ranking(query, variant, expected_variant_sha256=expected))
        self.refuse(lambda: t.apply_ranking(object.__new__(t.DetachedQuery), t.HIT_COUNT,
                                            expected_variant_sha256=t.HIT_COUNT.identity))
        with self.assertRaises(TypeError):
            t.apply_ranking(query, t.HIT_COUNT, expected_variant_sha256=t.HIT_COUNT.identity, labels=())


if __name__ == "__main__": unittest.main()
