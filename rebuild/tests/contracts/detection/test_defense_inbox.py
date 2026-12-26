"""Saved-file inbox composition with a local Log double and invented bytes."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import inbox, inbox_models as wire, intel, store
from services.api.defense.contracts import Origin
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.errors import Problem
from test_defense_intel import FIRST, SECOND, advisory, assertion, catalog, inventory


NOW = datetime(2026, 12, 26, 2, tzinfo=timezone.utc)


class LocalCase:
    owner = UUID(int=100)
    case_id = UUID(int=101)
    case_revision = 5

    def __init__(self):
        self.conn = self
        self.rows, self.operations, self.artifacts = {}, {}, {}
        self.locked = False
        self.authorizations = []

    @contextmanager
    def transaction(self, *, write=False):
        assert not self.locked
        self.authorizations.append(write)
        self.locked = True
        self.write = write
        previous = self.rows.copy(), self.operations.copy()
        try:
            yield self
        except BaseException:
            self.rows, self.operations = previous
            raise
        finally:
            self.locked = False

    def execute(self, query, values):
        assert self.locked and values == {"case": self.case_id, "owner": self.owner}
        assert "case_id=:case AND owner_id=:owner" in str(query)
        return self

    def mappings(self):
        return self

    def all(self):
        return [row for row in self.rows.values() if row["case_id"] == self.case_id
                and row["owner_id"] == self.owner and row["kind"] in inbox.KINDS]

    def pin(self, doc):
        raw = doc if type(doc) is bytes else encoded(doc)
        origin = Origin(association_id=UUID(int=len(self.artifacts) + 1), association_revision=1,
                        sha256=sha256(raw).hexdigest())
        self.artifacts[origin] = raw
        return origin

    def origin(self, pin, *, limit):
        assert self.locked and limit == intel.MAX_BYTES
        if pin not in self.artifacts:
            store.unavailable()
        raw = self.artifacts[pin]
        if sha256(raw).hexdigest() != pin.sha256:
            store.stale()
        return raw

    def append(self, kind, title, body, *, previous):
        assert self.locked and self.write
        key = UUID(int=len(self.rows) + 200)
        row = dict(case_id=self.case_id, owner_id=self.owner, id=key, kind=kind, title=title,
                   parent_id=previous["id"] if previous else None,
                   created_at=NOW + timedelta(seconds=len(self.rows)),
                   series_id=previous["series_id"] if previous else key,
                   revision=previous["revision"] + 1 if previous else 1, body=encoded(body))
        row["digest"] = store.entry_digest(row, body)
        self.rows[key] = row
        return key

    def read(self, key):
        assert self.locked
        row = self.rows[key]
        return row, store.decode(row)

    def operation(self, action, key, request):
        assert self.locked and self.write
        slot = self.case_id, self.owner, action, key
        old = self.operations.get(slot)
        if old and old["request"] != request:
            store.stale()
        return (slot, request), old

    def finish(self, args, key, scope):
        assert self.locked and self.write
        slot, request = args
        assert slot not in self.operations
        self.operations[slot] = dict(request=request, state="committed", entry_id=key, scope=encoded(scope))

    def history(self):
        return [(dict(row), store.decode(row)) for row in reversed(self.all())]


class InboxTests(TestCase):
    def setUp(self):
        self.case = LocalCase()
        clock = patch.object(inbox, "datetime")
        clock.start().now.return_value = NOW
        self.addCleanup(clock.stop)

    def save(self, doc, previous=None, kind="kev"):
        value = wire.ImportSnapshot(kind=kind, origin=self.case.pin(doc),
                                    expected_case_revision=5, previous_id=previous)
        return inbox.import_snapshot(self.case, str(value.origin.association_id), value).snapshot

    def open(self, key=FIRST, **extra):
        return inbox.read(self.case, wire.OpenItem(id=key, **extra))

    def decide(self, *, key="decision", **values):
        selected = self.open()
        fields = dict(id=FIRST, expected_case_revision=5, snapshot_id=selected.snapshot.id,
                      item_digest=selected.item.digest, previous_id=selected.item.decision_id,
                      inventory_id=selected.inventory.id if selected.inventory else None,
                      state="relevant", priority="high", reason="Needs local evidence.")
        value = wire.Review(**{**fields, **values})
        return value, inbox.review(self.case, key, value).decision

    def test_empty_inbox_and_closed_routes(self):
        self.assertEqual(inbox.listing(self.case, wire.Listing()).total, 0)
        with self.assertRaises(Problem):
            self.open()
        for unknown in ("CVE-1", "https://example.invalid", FIRST + "/record", "", "../" + FIRST):
            with self.assertRaises(ValidationError):
                wire.OpenItem(id=unknown)
        for extra in (dict(limit=True), dict(offset=-1), dict(remote=True), dict(search="x" * 129)):
            with self.assertRaises(ValidationError):
                wire.Listing(**extra)
        self.assertFalse(any(self.case.authorizations))

    def test_import_duplicate_stale_failed_and_idempotent_replay(self):
        value = wire.ImportSnapshot(kind="kev", origin=self.case.pin(catalog(advisory())),
                                    previous_id=None, expected_case_revision=5)
        result = inbox.import_snapshot(self.case, "same", value)
        self.assertFalse(result.duplicate)
        previous = result.snapshot.id
        same = value.model_copy(update=dict(previous_id=previous, origin=self.case.pin(catalog(advisory()))))
        duplicate = inbox.import_snapshot(self.case, "dupe", same)
        self.assertTrue(duplicate.duplicate)
        self.assertEqual(duplicate.snapshot, result.snapshot)
        self.assertEqual(len(self.case.rows), 1)
        self.assertNotIn("items", store.decode(self.case.rows[previous]))
        with self.assertRaises(Problem):
            inbox.import_snapshot(self.case, "same", same)
        with self.assertRaises(Problem):
            self.save(catalog(advisory(), revision=2))
        with self.assertRaises(EngineError):
            self.save(b"{", previous)
        with self.assertRaisesRegex(EngineError, "stale_intel"):
            self.save(catalog(advisory(SECOND)), previous)
        self.assertEqual(len(self.case.rows), 1)
        latest = self.save(catalog(advisory(SECOND), revision=2), previous)
        self.assertEqual(inbox.import_snapshot(self.case, "same", value), result)
        self.assertEqual(inbox.import_snapshot(self.case, "dupe", same), duplicate)
        self.assertEqual(self.open().snapshot, latest)
        self.assertEqual(len(self.case.rows), 2)

    def test_inventory_conflict_asset_revision_and_exact_decision_chain(self):
        self.save(catalog(advisory()))
        initial = self.save(inventory(assertion(), assertion(version="2", basis="inferred")), kind="inventory")
        hint = self.open().hints[0]
        self.assertEqual((hint.status, hint.applicability), ("conflict", "unknown"))
        finding = self.case.pin(b"Invented local observation")
        with self.assertRaises(Problem):
            self.decide(asset_id="foreign")
        with self.assertRaises(Problem):
            self.decide(inventory_id=UUID(int=500))
        with self.assertRaises(Problem):
            self.decide(finding=finding.model_copy(update=dict(association_revision=2)))
        request, first = self.decide(finding=finding, link_case=True, asset_id="host-1", note="Investigate.")
        self.assertEqual(first.asset_digest, hint.digest)
        self.assertEqual(first.finding, finding)
        self.assertEqual(self.open().item.state, "relevant")
        self.save(inventory(assertion(version=None), revision=2), initial.id, "inventory")
        detail = self.open()
        self.assertEqual((detail.item.state, detail.item.priority), ("new", None))
        self.assertEqual(detail.hints[0].status, "unknown")
        with self.assertRaises(Problem):
            self.decide(key="again", previous_id=None)
        _, second = self.decide(key="again", state="needs_evidence")
        self.assertEqual(second.previous_id, first.decision_id)
        self.assertEqual(inbox.review(self.case, "decision", request).decision, first)
        self.assertEqual(self.open().decisions, [first, second])
        inbox.validate_history(self.case.history(), self.case.artifacts.__getitem__)

    def test_priority_filter_and_update_withdraw_reappear(self):
        first = self.save(catalog(advisory(), advisory(SECOND, dateAdded="2025-01-01")))
        _, decision = self.decide(priority="urgent")
        self.assertEqual(inbox.listing(self.case, wire.Listing(limit=1)).items[0].id, FIRST)
        self.assertEqual(inbox.listing(self.case, wire.Listing(offset=1)).items[0].id, SECOND)
        self.assertEqual(inbox.listing(self.case, wire.Listing(recent_days=4)).total, 1)
        self.assertEqual(inbox.listing(self.case, wire.Listing(search=SECOND.lower())).total, 1)
        update = self.save(catalog(advisory(shortDescription="Corrected"), revision=2), first.id)
        self.assertEqual((update.updated, update.withdrawn, update.age_days), (1, 1, 1))
        self.assertEqual(self.open().item.state, "new")
        withdrawal = self.save(catalog(advisory(SECOND), revision=3), update.id)
        self.assertEqual(self.open().item.state, "withdrawn")
        with self.assertRaises(Problem):
            self.decide(key="not-current")
        old = self.open(snapshot_id=first.id)
        self.assertFalse(old.current)
        self.assertEqual(old.item.state, "relevant")
        self.assertEqual(old.excerpt, "Check local records.")
        latest = self.save(catalog(advisory(), revision=4), withdrawal.id)
        current = self.open()
        self.assertEqual(latest.reappeared, 1)
        self.assertEqual(current.item.revision, 4)
        self.assertEqual(current.item.state, "new")
        self.assertEqual(current.decisions, [decision])
        self.assertEqual(current.versions, [latest, withdrawal, update, first])
        inbox.validate_history(self.case.history(), self.case.artifacts.__getitem__)

    def test_immutable_package_replay_rejects_resealed_changes_and_foreign_rows(self):
        self.save(catalog(advisory()))
        self.save(inventory(assertion()), kind="inventory")
        finding = self.case.pin(b"Historical record")
        self.decide(finding=finding, asset_id="host-1")
        rows = self.case.history()
        for patch_body in (dict(item_digest="0" * 64), dict(asset_digest="1" * 64),
                           dict(previous_id=str(UUID(int=1))), dict(snapshot_id=str(UUID(int=9)))):
            changed = deepcopy(rows)
            row, body = changed[0]
            body.update(patch_body)
            row["body"] = encoded(body)
            row["digest"] = store.entry_digest(row, body)
            with self.assertRaises(Problem):
                inbox.validate_history(changed, self.case.artifacts.__getitem__)
        with self.assertRaises(Problem):
            inbox.validate_history(rows, lambda pin: b"altered" if pin == finding else self.case.artifacts[pin])
        changed = deepcopy(rows)
        row, body = changed[-1]
        body["heads"][FIRST][0] = 5
        body["digest"] = intel._cursor(body)
        row["body"] = encoded(body)
        row["digest"] = store.entry_digest(row, body)
        with self.assertRaises(Problem):
            inbox.validate_history(changed, self.case.artifacts.__getitem__)
        self.case.owner = UUID(int=555)
        with self.assertRaises(Problem):
            self.open()
        self.assertEqual(inbox.listing(self.case, wire.Listing()).total, 0)

    def test_capture_outside_lock_and_fresh_guard_before_append_or_release(self):
        snapshot = intel.snapshot

        def raced(*args, **kwargs):
            self.assertFalse(self.case.locked)
            result = snapshot(*args, **kwargs)
            self.case.case_revision += 1
            return result

        with patch.object(intel, "snapshot", side_effect=raced), self.assertRaises(Problem):
            self.save(catalog(advisory()))
        self.assertTrue(all(self.case.authorizations))
        self.assertFalse(self.case.operations or self.case.rows)
        self.case.case_revision = 5
        self.save(catalog(advisory()))
        self.case.authorizations.clear()
        with patch.object(intel, "snapshot", side_effect=raced), self.assertRaises(Problem):
            self.open()
        self.assertFalse(any(self.case.authorizations))
        self.assertFalse(self.case.locked)

    def test_bad_pin_at_final_origin_check_aborts_review(self):
        self.save(catalog(advisory()))
        selected = self.open()
        value = wire.Review(id=FIRST, snapshot_id=selected.snapshot.id, item_digest=selected.item.digest,
                            expected_case_revision=5, inventory_id=None, previous_id=None, state="dismissed",
                            priority="low", reason="Owner rationale")
        replay = intel.replay

        def changed(*args, **kwargs):
            result = replay(*args, **kwargs)
            self.case.artifacts.clear()
            return result

        with patch.object(intel, "replay", side_effect=changed), self.assertRaises(Problem):
            inbox.review(self.case, "review", value)
        self.assertEqual((len(self.case.rows), len(self.case.operations)), (1, 1))

    def test_competing_review_during_replay_cannot_claim_same_prior_decision(self):
        self.save(catalog(advisory()))
        selected = self.open()
        value = wire.Review(id=FIRST, snapshot_id=selected.snapshot.id, item_digest=selected.item.digest,
                            expected_case_revision=5, inventory_id=None, previous_id=None, state="relevant",
                            priority="normal", reason="Check this record.")
        replay = intel.replay
        winner = []

        def race(*args, **kwargs):
            self.assertFalse(self.case.locked)
            result = replay(*args, **kwargs)
            with patch.object(intel, "replay", replay):
                winner.append(inbox.review(self.case, "winner", value).decision)
            return result

        with patch.object(intel, "replay", side_effect=race), self.assertRaises(Problem) as denied:
            inbox.review(self.case, "loser", value)
        self.assertEqual(denied.exception.code, "defense_stale")
        self.assertEqual(self.open().decisions, winner)
        self.assertEqual(len(winner), 1)
        self.assertEqual(self.case.case_revision, 5)

    def test_clock_regression_does_not_poison_replay(self):
        self.save(catalog(advisory()))
        read = self.case.read

        def early(key):
            row, body = read(key)
            return {**row, "created_at": NOW - timedelta(seconds=1)}, body

        with patch.object(self.case, "read", side_effect=early), self.assertRaises(Problem) as denied:
            self.decide()
        self.assertEqual(denied.exception.code, "defense_stale")
        self.assertEqual(self.open().decisions, [])
        self.assertEqual(len(self.case.operations), 1)
