"""Strict v4 appendix tests with synthetic rows only, no engine or browser."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID, uuid4

from services.api import db
from services.api.ai_disclosure import compact
from services.api.errors import Problem
from services.api.review import browser_import, contracts, edits, example, journal, portable, relations, source_links, store

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)
CASE = UUID(int=1)


class Memory:
    """Observe portable writes and feed the checked columns back to the real serializers."""
    def __init__(self):
        self.links = store.Links(None, None, CASE, uuid4(), 3, uuid4())
        self.version = 0
        self.entries, self.citations, self.actions, self.locations = [], [], [], []
        self.invisible = 0

    def records(self, *, kind=None):
        return [r for r in self.entries if kind is None or r["kind"] == kind]

    def get(self, key, kind):
        return next(r for r in self.records(kind=kind) if r["id"] == key)

    def add(self, kind, data, record_id=None):
        self.version += 1
        key = str(record_id or uuid4())
        self.entries.append(dict(seq=self.version, at=NOW.isoformat(), id=key,
                                 archived=False, kind=kind, data=data))
        return key

    def remaining(self):
        return 100000, 100

    def sql(self, statement, **args):
        if "prior" in args:
            return SimpleNamespace(scalar_one=lambda: any(
                r["data"]["request"]["previous_id"] == args["prior"] for r in self.records(kind="declaration")))
        if "selection" in args:
            return SimpleNamespace(scalar_one=lambda: len(self.records(kind="declaration")))
        if "jsonb_array_length" in statement:
            return SimpleNamespace(scalar_one=lambda: 0)
        if "kind='copy'" in statement:
            return SimpleNamespace(scalar_one_or_none=lambda: None)
        if statement.startswith("SELECT EXISTS"):
            return SimpleNamespace(scalar_one=lambda: bool(self.entries or self.citations or self.actions))
        if statement.startswith("SELECT * FROM review_links"):
            return SimpleNamespace(mappings=lambda: SimpleNamespace(all=lambda: self.citations))
        if statement.startswith("SELECT (SELECT count"):
            return SimpleNamespace(one=lambda: (len(self.entries) + self.invisible, len(self.citations)))
        if statement.startswith("SELECT id,action"):
            return SimpleNamespace(mappings=lambda: self.actions)
        if statement.startswith("INSERT INTO review_records"):
            data = json.loads(args["data"])
            assert db.digest(data) == args["digest"]
            self.entries.append(dict(seq=args["seq"], at=args["at"].isoformat(), id=str(args["id"]),
                                     archived=args["archived"], kind=args["kind"], data=data))
        elif statement.startswith("INSERT INTO review_locations"):
            self.locations.append(args["id"])
        elif statement.startswith("INSERT INTO review_links"):
            self.citations.append(dict(id=args["id"], owner_id=self.links.owner_id, case_id=CASE,
                page_id=args["page"], member_id=args["member"], request_hash=args["digest"], key_hash=args["key"],
                body=json.loads(args["body"]), created_at=args["at"], case_revision=args["revision"]))
        elif statement.startswith("INSERT INTO review_actions"):
            self.actions.append(args)
        elif not statement.startswith("INSERT INTO review_versions"):
            raise AssertionError(statement)


def page(content):
    return browser_import.parse_submission(dict(kind="text", name="handbook.txt", content=content))


def reseal(value):
    value.pop("sha256", None)
    value.update(sha256=portable._hash(value))


class PortableTests(TestCase):
    def test_selection_and_revised_declaration_proofs_pin_dependencies(self):
        src, dest = Memory(), Memory()
        original = src.add("browser", page("Example"))

        def add(action, **request):
            return relations.dispatch(src, "relation_" + action, request)["id"]

        asset = add("asset", label="Guide", aliases=[], provenance="declared", observed_at=None,
                    freshness="unknown", status="unresolved", reason="Training only.")
        anchor = add("anchor", kind="browser", id=original, sequence=0, start_byte=0, end_byte=7)
        selection = add("select", label="Selected", node_ids=[asset, anchor])
        request = dict(selection_id=selection, source=asset, target=anchor, predicate="references",
                       provenance="declared", status="unresolved", reason="The two observations disagree.",
                       citations=[dict(id=anchor, stance="support")], valid_from=None, valid_until=None)
        previous = add("declare", **request, previous_id=None)
        add("declare", **request, previous_id=previous)
        good = portable.capture(src)
        portable.install(dest, good)
        self.assertEqual(portable.capture(dest), good)
        for index, delta in ((3, {"pins": {}}), (5, {"revision": 1}), (5, {"previous": None}),
                             (5, {"selection": "0" * 64})):
            forged = deepcopy(good)
            row = forged["records"][index]
            record = row["data"]
            record["proof"].update(delta)
            del record["sha256"]
            record["sha256"] = db.digest([str(CASE), row["id"], row["kind"], record])
            reseal(row)
            reseal(forged)
            with self.assertRaises(Problem):
                portable.validate(forged, CASE, 3)

    def test_source_scan_decision_and_exact_detached_bytes_survive_recovery(self):
        src, dest = Memory(), Memory()
        content = b"from math import *\r\n"
        file = SimpleNamespace(case_id=CASE, id=uuid4(), revision=2, publication_status="committed",
            original_name="training.py", bytes=len(content), sha256=sha256(content).hexdigest(), artifact_id=uuid4())
        selection = dict(mode="files", repository="Training", revision=None, origins=[
            dict(association_id=str(file.id), association_revision=file.revision, sha256=file.sha256)])
        with patch.object(source_links.case_workspace, "_origin", return_value=file), \
                patch.object(source_links, "original_bytes", return_value=content):
            preview = source_links.dispatch(src, "source_preview", selection)
            key = source_links.dispatch(src, "source_commit", dict(selection, manifest_sha256=preview["manifest_sha256"]))
            scan = source_links.dispatch(src, "source_scan", {"snapshot_id": key["id"]})
            finding = src.get(scan["id"], "scan")["data"]["findings"][0]
            source_links.dispatch(src, "source_review", dict(scan_id=scan["id"], finding_id=finding["id"],
                revision=1, status="confirmed", severity="low", reason="Confirmed the import.", contradiction=None))
            proposal = dict(snapshot_id=key["id"], member_id=finding["member_id"], parent_id=None,
                base_sha256=file.sha256, edits=[dict(start_byte=17, end_byte=18, replacement="sqrt")],
                reason="Use an explicit import.")
            edit = edits.dispatch(src, "edit_preview", proposal)
            edits.dispatch(src, "edit_publish", dict(proposal, preview_sha256=edit["preview_sha256"]))
            package = portable.capture(src)
            portable.install(dest, package)
            self.assertEqual(dest.entries[-1]["data"]["text"], "from math import sqrt\r\n")
            self.assertEqual(portable.capture(dest), package)
            # Even recomputing the activity-independent seals cannot turn an
            # altered inner manifest into a valid candidate.
            package["records"][-1]["data"]["manifest_sha256"] = "0" * 64
            reseal(package["records"][-1])
            reseal(package)
            with self.assertRaises(Problem):
                portable.install(Memory(), package)

    def test_roundtrip_under_fresh_grants_without_drafts_or_approval_material(self):
        src, dest = Memory(), Memory()
        src.add("draft", {"text": "PRIVATE DRAFT NEVER TRANSFERRED"})
        original = src.add("browser", page("Review ready · Review ready"))
        src.actions.append(dict(id=uuid4(), action="admit", status="committed", at=NOW))
        appendix = portable.capture(src)
        self.assertEqual(appendix["excluded_drafts"], 1)
        self.assertNotIn("PRIVATE DRAFT", str(appendix))
        self.assertEqual(appendix["records"][0]["seq"], 1)
        portable.install(dest, appendix)
        self.assertEqual(dest.locations, [UUID(original)])
        self.assertEqual(dest.actions[0]["grant"], dest.links.access_revision)
        self.assertFalse({"deadline", "token", "result"} & set(dest.actions[0]))
        self.assertEqual(portable.capture(dest)["excluded_drafts"], 0)
        self.assertEqual(portable.capture(dest)["records"], appendix["records"])
        with self.assertRaises(Problem):
            portable.install(dest, appendix)
        dest.entries[0]["data"] = page("Changed after installation")
        with self.assertRaises(Problem):
            portable.verify(dest, appendix)

    def test_links_exclude_authority_and_recheck_both_passages_after_rebinding(self):
        src, dest = Memory(), Memory()
        digest = sha256(b"x").hexdigest()

        def pin():
            return dict(association_id=str(uuid4()), association_revision=2, sha256=digest, start_byte=0, end_byte=1)

        item = portable._sealed(dict(id=str(uuid4()), case_revision=3, at=NOW.isoformat(),
            page=pin(), member=pin(), page_sha256=digest, member_sha256=digest, reason="Inspect both labels"))
        portable._restore_link(src, item)

        def read(links, request):
            self.assertEqual(request.access_revision, links.access_revision)
            return tuple(contracts.Passage(**p.model_dump(), original_name=name, text="x", passage_sha256=digest)
                         for p, name in ((request.page, "sample.txt"), (request.member, "script.py")))

        with patch.object(store.Links, "resolve", autospec=True, side_effect=read) as resolve:
            appendix = portable.capture(src)
            portable.install(dest, appendix)
            self.assertEqual(resolve.call_count, 2)
            self.assertNotIn(str(src.links.access_revision), str(appendix))
            self.assertNotIn(str(src.links.owner_id), str(appendix))
            self.assertNotEqual(src.citations[0]["key_hash"], dest.citations[0]["key_hash"])
            self.assertEqual(portable.capture(dest), appendix)
            dest.citations[0]["body"]["member_sha256"] = "0" * 64
            with self.assertRaises(Problem):
                portable.capture(dest)

    def test_reject_partial_export_broken_relation_and_recomputed_hashes(self):
        src = Memory()
        parent = src.add("browser", page("Example"))
        relations.dispatch(src, "relation_anchor", dict(kind="browser", id=parent, sequence=0,
                                                        start_byte=0, end_byte=7))
        appendix = portable.capture(src)
        portable.install(Memory(), appendix)
        src.invisible = 1
        with self.assertRaises(Problem):
            portable.capture(src)
        src.invisible = 0
        src.entries[1]["data"]["proof"]["binding"] = "0" * 64
        with self.assertRaises(Problem):
            portable.capture(src)
        altered = deepcopy(appendix)
        altered["records"][0]["data"]["text"] = "A forgery"
        reseal(altered["records"][0])
        reseal(altered)
        with self.assertRaises(Problem):
            portable.validate(altered, CASE, 3)

    def test_closed_sections_and_order_even_with_new_digests(self):
        src = Memory()
        src.add("browser", page("One"))
        src.add("browser", page("Two"))
        src.actions.append(dict(id=uuid4(), action="observe", status="committed", at=NOW))
        good = portable.capture(src)
        for group, patch_value in (
                ("records", {"archived": 1}), ("records", {"kind": "draft"}), ("records", {"seq": True}),
                ("records", {"id": good["records"][1]["id"]}), ("records", {"at": "2027-01-01T00:00:00+00:00"}),
                ("activity", {"action": "edit_draft"}), ("activity", {"token": "disallowed"}),
                ("activity", {"status": "running"}), ("activity", {"action": "unrecognized"})):
            bad = deepcopy(good)
            bad[group][0].update(patch_value)
            reseal(bad[group][0])
            reseal(bad)
            with self.subTest(group=group, change=patch_value), self.assertRaises(Problem):
                portable.validate(bad, CASE, 3)
        for delta in ({"schema_version": True}, {"version": 0}, {"case_revision": 4}, {"case_id": str(uuid4())},
                      {"excluded_drafts": -1}, {"other": []}, {"activity": good["activity"] * 1503}):
            updated = {**good, **delta}
            reseal(updated)
            with self.assertRaises(Problem):
                portable.validate(updated, CASE, 3)

    def test_controlled_receipt_is_inert_and_checked(self):
        src = Memory()
        receipt = dict(version=example.VERSION, sha256=example.SHA256, started_at=NOW.isoformat(),
                       events=list(example.EVENTS), clean=True, browser_time_us=50, duration_ms=5)
        src.add("browser", journal.observation(receipt))
        with patch.object(example, "run", side_effect=AssertionError):
            valid = portable.capture(src)
            portable.install(Memory(), valid)
            src.entries[0]["data"]["receipt"]["events"] = ["unexpected"]
            with self.assertRaises(Problem):
                portable.capture(src)

    def test_canonical_budget_and_har_negative_zero(self):
        src = Memory()
        wire = dict(log=dict(version="1.2", entries=[dict(request=dict(method="GET", url="https://training.invalid/"),
                                                        response=dict(status=200), time=-0.0)]))
        src.add("browser", browser_import.parse_submission(dict(kind="har", name="a.har", content=json.dumps(wire))))
        original = portable.capture(src)
        self.assertNotIn("-0.0", compact(original))
        self.assertEqual(portable.MAX_BYTES, 16 << 20)

    def test_exact_16_mib_limit_with_full_terminal_history(self):
        src = Memory()
        src.version = portable.MAX_ACTIVITY
        src.actions = [dict(id=uuid4(), action="relation_declare", status="committed", at=NOW)
                       for _ in range(portable.MAX_ACTIVITY)]
        full = page("x" * (1 << 20))
        for _ in range(15):
            src.add("browser", full)
        src.add("browser", page("x" * 500000))
        body = portable.capture(src)
        final = body["records"][-1]
        remaining = 500000 + portable.MAX_BYTES - len(compact(body).encode())
        for extra in (0, 1):
            final["data"] = page("x" * (remaining + extra))
            reseal(final)
            reseal(body)
            self.assertEqual(len(compact(body).encode()), portable.MAX_BYTES + extra)
            if not extra:
                self.assertIs(portable.validate(body, CASE, 3), body)
        with self.assertRaises(Problem) as caught:
            portable.validate(body, CASE, 3)
        self.assertEqual(caught.exception.status, 413)
