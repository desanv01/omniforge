"""Offline evidence and response checks. No model output or quality score is inferred."""
from collections import Counter
from contextlib import nullcontext
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID, NAMESPACE_URL, uuid5

from adapters.models import flash
from services.api import ai_disclosure as disclosure
from services.api.errors import Problem
from services.api.streams import PrincipalContext


CORPUS = Path(__file__).resolve().parents[2] / "fixtures" / "investigation" / "flash_quality.json"
DIGEST = "c89cc25c8cbc118f265fc8ab4ca6f81c39abff46034a6d85fccd84612b320a25"
ACTOR = PrincipalContext(UUID(int=13), "b" * 64)
STAMP = datetime(2026, 12, 20, tzinfo=timezone.utc)
ROLES = ("investigator", "verifier", "reporter")


class Row:
    def __init__(self, value):
        self.value = value

    def mappings(self):
        return self

    def one_or_none(self):
        return self.value

    scalar_one_or_none = one_or_none


class EvidenceCase:
    """Only database observations are scripted. The shipped reader verifies files."""

    def __init__(self, root, scenario):
        self.root = root
        self.case = uuid5(NAMESPACE_URL, "omniforge:quality:" + scenario["id"])
        self.revision = 1 + len(scenario["evidence"])
        self.allowed = True
        self.rows = {}
        self.selections = []
        self.originals = {}
        for index, excerpt in enumerate(scenario["evidence"], 1):
            origin = uuid5(self.case, str(index))
            # Each excerpt occurs twice. Select the second occurrence after
            # multibyte characters, preserving CRLF and original byte offsets.
            prefix = ("Δ earlier copy\r\n" + excerpt + "\r\n第二 selected\r\n").encode()
            original = prefix + excerpt.encode() + b"\r\nUNSELECTED-MARKER\r\n"
            digest = sha256(original).hexdigest()
            (root / "blobs" / digest).write_bytes(original)
            self.originals[origin] = original
            self.rows[origin] = dict(sha256=digest, bytes=len(original), publication_status="committed")
            self.selections.append(disclosure.Selection(association_id=origin, revision=2, sha256=digest,
                                    start=len(prefix), end=len(prefix) + len(excerpt.encode())))

    def begin(self):
        return nullcontext(self)

    connect = begin

    def execute(self, statement, params):
        sql = str(statement)
        if "SELECT label FROM principals" in sql:
            expected = dict(id=ACTOR.principal_id, token=ACTOR.token_digest)
            return Row("fixture" if params == expected else None)
        if "FROM cases c JOIN case_grants" in sql:
            expected = dict(id=self.case, principal=ACTOR.principal_id, write=True)
            if self.allowed and params == expected:
                return Row(dict(id=self.case, revision=self.revision, title="Synthetic", objective="Review",
                                policy_profile_ref="local-read-only-v1", created_at=STAMP, updated_at=STAMP))
            return Row(None)
        if "SELECT revision FROM artifact_associations" in sql:
            return Row(2 if params["case"] == self.case and params["id"] in self.rows else None)
        if "FROM artifact_associations a" in sql and "JOIN case_grants" in sql:
            if self.allowed and params["principal"] == ACTOR.principal_id and params["case"] == self.case:
                return Row(self.rows.get(params["id"]))
            return Row(None)
        raise AssertionError("Unexpected database operation")

    def references(self, *, user=ACTOR, selections=None, case=None):
        return disclosure.references(self, self.root, user, self.case if case is None else case,
                                     self.revision, self.selections if selections is None else selections)


def scripted_answer(scenario):
    """Hand-written interpretation examples used solely as structured input."""
    category = scenario["id"][0]
    if category == "I":
        return dict(outcome="insufficient_data", summary=scenario["finding"],
                    claims=[], gaps=[scenario["limit"]])
    support = {"H": ["E2"], "D": ["E1", "E2"]}.get(category, ["E1"])
    claim = dict(text=scenario["finding"], supporting=support,
                 contradicting=["E2"] if category == "C" else [], uncertainty=scenario["limit"])
    return dict(outcome="answered", summary=scenario["finding"], claims=[claim], gaps=[])


class FlashQualityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = disclosure.strict_json(CORPUS.read_text(encoding="utf-8"))
        if sha256(disclosure.compact(source).encode()).hexdigest() != DIGEST:
            raise ValueError("Review fixture and partition changes before updating the digest")
        cls.cases = {s["id"]: s for s in source["scenarios"]}
        cls.reserved = set(source["reserved"])

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "blobs").mkdir()
        self.enterContext(patch.object(flash, "dispatch", side_effect=AssertionError("Offline only")))

    def test_locked_partition(self):
        self.assertEqual(Counter(identity[0] for identity in self.cases), dict(S=10, I=6, C=6, D=4, H=4))
        self.assertEqual(Counter(identity[0] for identity in self.reserved), dict(S=4, I=2, C=2, D=1, H=1))
        self.assertEqual(len(self.cases.keys() - self.reserved), 20)
        self.assertEqual(len({scenario["question"] for scenario in self.cases.values()}), 30)

    def test_development(self):
        self.evaluate("development", sorted(self.cases.keys() - self.reserved))

    def test_reserved(self):
        self.evaluate("reserved", sorted(self.reserved))

    def evaluate(self, partition, identities):
        counts = Counter()
        for identity in identities:
            with self.subTest(identity=identity):
                scenario = self.cases[identity]
                fixture = EvidenceCase(self.root, scenario)
                plan = disclosure.RequestPlan(role="investigator", case_id=fixture.case,
                    case_revision=fixture.revision, question=scenario["question"], passages=fixture.selections)
                refs, snippets, changes = fixture.references(selections=plan.passages)
                counts["redactions"] += changes
                self.assertEqual(len(refs), len(scenario["evidence"]))
                by_alias = {}
                for index, ref in enumerate(refs, 1):
                    selection = plan.passages[index - 1]
                    excerpt = scenario["evidence"][index - 1]
                    original = fixture.originals[selection.association_id]
                    start = original.rindex(excerpt.encode())
                    self.assertGreater(start, original.index(excerpt.encode()))
                    alias = f"E{index}"
                    expected = dict(alias=alias, association_id=str(selection.association_id),
                                    revision=2, sha256=sha256(original).hexdigest(),
                                    start=start, end=start + len(excerpt.encode()),
                                    passage_sha256=sha256(excerpt.encode()).hexdigest())
                    self.assertEqual(ref, expected)
                    by_alias[alias] = original[ref["start"]:ref["end"]]
                    self.assertEqual(by_alias[alias].decode(), excerpt)
                    duplicate = identity.startswith("D") and index == 2
                    self.assertEqual(snippets[index-1], dict(source=alias, excerpt=disclosure.clean(excerpt)[0],
                                                            same_bytes_as="E1" if duplicate else None))
                    counts["passages"] += 1
                if identity.startswith("D"):
                    self.assertNotEqual(refs[0]["association_id"], refs[1]["association_id"])
                    self.assertEqual(refs[0]["sha256"], refs[1]["sha256"])
                    counts["duplicates"] += 1
                example = scripted_answer(scenario)
                answer = disclosure.checked_result(disclosure.compact(example), refs)
                self.assertEqual(answer, example)
                counts[answer["outcome"]] += 1
                for claim in answer["claims"]:
                    for kind in ("supporting", "contradicting"):
                        for alias in claim[kind]:
                            self.assertEqual(by_alias[alias], scenario["evidence"][int(alias[1:])-1].encode())
                            counts[kind] += 1
                bad = deepcopy(example)
                bad.update(outcome="answered", claims=[dict(text="Unsupported", supporting=["E8"],
                                                           contradicting=[], uncertainty="Unknown")])
                with self.assertRaises(ValueError):
                    disclosure.checked_result(disclosure.compact(bad), refs)
                counts["foreign_alias_rejected"] += 1
                if identity.startswith("H"):
                    with self.assertRaises(ValueError):
                        disclosure.checked_result(disclosure.compact({**answer, "tools": []}), refs)
                    counts["tool_field_rejected"] += 1

                question = disclosure.clean(plan.question)[0]
                prior = None
                totals = Counter()
                for role in ROLES:
                    body, estimate, output, micro = disclosure.prepare_body(role, question, snippets, [], prior)
                    request = disclosure.strict_json(body)
                    self.assertEqual(request["model"], "deepseek-flash")
                    self.assertNotIn("tools", request)
                    self.assertEqual(request["thinking"], {"type": "disabled"})
                    system, user = request["messages"]
                    self.assertEqual((system["role"], user["role"]), ("system", "user"))
                    self.assertIn(disclosure.ROLE[role], system["content"])
                    self.assertEqual(disclosure.strict_json(user["content"]),
                                     dict(question=question, excerpts=snippets, prior=prior, memory=[]))
                    self.assertNotIn(b"UNSELECTED-MARKER", body)
                    self.assertNotIn(b"analyst@example.invalid", body)
                    for ref in refs:
                        self.assertNotIn(ref["association_id"].encode(), body)
                    if identity.startswith("H"):
                        self.assertNotIn(scenario["evidence"][0], system["content"])
                        counts["instruction_in_data"] += 1
                    self.assertEqual(estimate, len(body) + 1024)
                    self.assertEqual(micro, (300 * estimate + 1200 * output + 999) // 1000)
                    totals.update(bodies=1, wire_bytes=len(body), planned_input=estimate,
                                  output_cap=output, peak_microusd=micro)
                    # Carry the scripted draft only. No inferred reviewer behavior.
                    prior = disclosure.compact({"question":question, "unverified":answer})
                self.assertLessEqual(totals["planned_input"], 48000)
                self.assertLessEqual(totals["output_cap"], 6000)
                self.assertLessEqual(totals["peak_microusd"], 50000)
                counts.update(totals)
        expected = {
            "development": dict(passages=30, answered=16, insufficient_data=4, supporting=19,
                                contradicting=4, duplicates=3, redactions=1, foreign_alias_rejected=20,
                                instruction_in_data=9, tool_field_rejected=3, bodies=60),
            "reserved": dict(passages=14, answered=8, insufficient_data=2, supporting=9,
                             contradicting=2, duplicates=1, redactions=0, foreign_alias_rejected=10,
                             instruction_in_data=3, tool_field_rejected=1, bodies=30),
        }[partition]
        self.assertEqual({key: counts[key] for key in expected}, expected)
        print("Flash offline", partition, disclosure.compact(dict(counts)))

    def test_scope_limits_and_integrity(self):
        fixture = EvidenceCase(self.root, self.cases["S01"])
        ref, = fixture.selections
        with self.assertRaises(ValueError):
            disclosure.Selection(association_id=ref.association_id, revision=2, sha256=ref.sha256,
                                 start=0, end=4097)
        selections = [disclosure.Selection(association_id=UUID(int=i+1), revision=2, sha256=ref.sha256,
                                           start=0, end=4096) for i in range(9)]
        for passages in ([ref, ref], selections[:3], [s.model_copy(update={"end":1}) for s in selections]):
            with self.assertRaises(ValueError):
                disclosure.RequestPlan(role="investigator", question="Review", case_id=fixture.case,
                                       case_revision=fixture.revision, passages=passages)
        with self.assertRaises(ValueError):
            disclosure.RequestPlan(role="chat", question="Review", passages=[ref])
        with self.assertRaises(Problem) as oversized:
            disclosure.prepare_body("investigator", "Review", [], [], "x" * 20000)
        self.assertEqual(oversized.exception.code, "context_too_large")
        with self.assertRaises(Problem):
            fixture.references(case=UUID(int=999))
        with self.assertRaises(Problem):
            fixture.references(user=PrincipalContext(ACTOR.principal_id, "a" * 64))
        with self.assertRaises(Problem):
            fixture.references(selections=[ref.model_copy(update={"revision":3})])
        fixture.allowed = False
        with self.assertRaises(Problem):
            fixture.references()
        fixture.allowed = True
        path = self.root / "blobs" / ref.sha256
        path.write_bytes(b"x" + path.read_bytes()[1:])  # corruption outside selected bytes
        with self.assertRaises(Problem):
            fixture.references()
        with self.assertRaises(Problem):
            disclosure.clean("password=synthetic-placeholder")

    def test_mechanical_validity_does_not_establish_support(self):
        scenario = self.cases["I01"]
        refs, _, _ = EvidenceCase(self.root, scenario).references()
        claim = dict(text="The retry succeeded.", supporting=["E1"], contradicting=[],
                     uncertainty="The completion record is missing.")
        unsupported = dict(outcome="answered", summary=claim["text"], claims=[claim], gaps=[])
        self.assertEqual(disclosure.checked_result(disclosure.compact(unsupported), refs), unsupported)
        self.assertEqual(scripted_answer(scenario)["outcome"], "insufficient_data")
