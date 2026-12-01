"""Fake authoritative DB/verified-reader ports; real shipped projection/matcher."""
from dataclasses import FrozenInstanceError
import hashlib
import inspect
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from packages.contracts.migration import legacy_case, legacy_case_archive
from services.api import migration_archive_observation as adapter
from services.api.streams import PrincipalContext


PRIVATE = "PRIVATE_LEGACY_EXPORT_SENTINEL"


class Result:
    def __init__(self, owner, rows):
        self.owner, self.rows = owner, rows

    def mappings(self):
        return self

    def fetchmany(self, count):
        self.owner.bounds.append(count)
        return self.rows[:count]

    def close(self):
        self.owner.results_closed += 1


class Connection:
    def __init__(self, owner):
        self.owner = owner
        self.closed, self.invalidated = owner.closed, owner.invalidated

    def __enter__(self):
        self.owner.checkouts += 1
        return self

    def __exit__(self, *args):
        self.owner.checkouts -= 1

    def get_isolation_level(self):
        self.owner.isolation_calls += 1
        if self.owner.invalidate_in_isolation:
            self.invalidated = True
        return self.owner.isolation

    def execute(self, sql, parameters):
        assert str(sql) == adapter.OBSERVATION_SQL
        self.owner.calls.append(dict(parameters))
        if self.owner.failure:
            raise RuntimeError(PRIVATE)
        allowed = (self.owner.authorized and parameters["token"] == self.owner.current_token
                   and parameters["principal"] == self.owner.principal_id)
        return Result(self.owner, [dict(row) for row in self.owner.rows] if allowed else [])


class Engine:
    def __init__(self, row):
        self.rows, self.calls, self.bounds = [row], [], []
        self.checkouts = self.results_closed = self.isolation_calls = 0
        self.closed = self.invalidated = self.invalidate_in_isolation = self.failure = False
        self.authorized = True
        self.current_token = "a" * 64
        self.principal_id = None
        self.isolation = "READ COMMITTED"

    def connect(self):
        return Connection(self)

    def dispose(self):
        raise AssertionError("Caller owns engine")


class PersistedLegacyArchiveObservation(unittest.TestCase):
    def setUp(self):
        self.raw = json.dumps({"id": "42", "title": PRIVATE, "question": PRIVATE + " question",
            "created_at": "2026-10-23T09:10:11+08:00", "scope": {"private": PRIVATE}}).encode()
        self.source = dict(source_system="synthetic-install", source_id="42", created_at="2026-10-23T01:10:11Z")
        self.projection = legacy_case.project_legacy_case(self.raw, **self.source)
        self.case, self.association, self.artifact = self.projection.candidate.id, uuid4(), uuid4()
        self.context = PrincipalContext(uuid4(), "a" * 64)
        candidate = self.projection.candidate
        self.row = {"case_id": self.case, "case_revision": 1, "title": candidate.title,
            "objective": candidate.objective, "created_at": candidate.created_at, "association_id": self.association,
            "association_revision": 1, "artifact_id": self.artifact, "source_id": uuid4(),
            "publication_status": "committed", "sha256": hashlib.sha256(self.raw).hexdigest(), "bytes": len(self.raw)}
        self.engine = Engine(self.row)
        self.engine.principal_id = self.context.principal_id
        self.root = Path(Path(__file__).anchor) / "private-synthetic-archives"
        self.reader = Mock(return_value=self.raw)
        self.reader_factory = self.enterContext(patch.object(adapter, "bind_read_range", return_value=self.reader))
        self.addCleanup(self.settled)

    def settled(self):
        self.assertEqual(self.engine.checkouts, 0)
        self.assertEqual(self.engine.results_closed, len(self.engine.calls) - int(bool(self.engine.failure)))

    def call(self, **changes):
        args = dict(original_bytes=self.raw, **self.source, candidate_case_id=self.case, association_id=self.association)
        args.update(changes)
        return adapter.observe_published_legacy_case_archive(self.engine, self.root, self.context, **args)

    def denied(self, callback, code):
        with self.assertRaises(adapter.MigrationArchiveObservationError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(PRIVATE, str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))
        self.assertNotIn(self.context.token_digest, str(caught.exception))

    def test_same_bytes_real_matcher_observed_relation_and_safe_immutable_metadata(self):
        with patch.object(legacy_case_archive, "observe_legacy_case_archive", wraps=legacy_case_archive.observe_legacy_case_archive) as matcher:
            result = self.call()
            matcher.assert_called_once()
            record = matcher.call_args.kwargs["archive_record"]
            self.assertEqual(record.target.target_id, self.artifact)
            self.assertNotEqual(record.target.target_id, self.association)
            self.assertEqual(record.source, self.projection.source)
        self.reader_factory.assert_called_once_with(self.engine, self.root, self.context.principal_id, self.case)
        self.reader.assert_called_once_with(self.association, self.row["sha256"], 0, len(self.raw))
        self.assertEqual(len(self.engine.calls), 3)
        self.assertEqual(self.engine.bounds, [2, 2, 2])
        self.assertTrue(all(call == {"case": self.case, "association": self.association,
                                    "principal": self.context.principal_id, "token": self.context.token_digest}
                            for call in self.engine.calls))
        metadata = result.metadata()
        self.assertEqual(metadata["artifact_id"], str(self.artifact))
        self.assertEqual(metadata["archive_match"]["archive_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(metadata["archive_match"]["durable_publication"], "unverified")
        self.assertFalse(metadata["complete"])
        wire = json.dumps(metadata)
        for value in (PRIVATE, str(self.root), self.context.token_digest, "original_bytes"):
            self.assertNotIn(value, wire)
        self.assertLess(len(wire.encode()), 4096)
        with self.assertRaises(FrozenInstanceError):
            result.association_revision = 2
        self.assertNotIn("archive_record", inspect.signature(adapter.observe_published_legacy_case_archive).parameters)

    def test_missing_foreign_pending_or_wrong_candidate_rows_never_read_bytes(self):
        for changes in ({"case_id": uuid4()}, {"association_id": uuid4()}, {"association_id": None},
                        {"publication_status": "pending"}, {"title": "foreign title"},
                        {"objective": "foreign objective"}, {"created_at": self.row["created_at"].replace(year=2025)}):
            self.engine.rows = [self.row | changes]
            self.denied(self.call, "archive_unavailable")
        self.engine.rows = []
        self.denied(self.call, "archive_unavailable")
        self.reader.assert_not_called()

    def test_wrong_hash_size_revision_and_relation_refuse_before_reader(self):
        for changes in ({"sha256": "b" * 64}, {"bytes": len(self.raw) + 1}, {"bytes": True},
                        {"association_revision": True}, {"case_revision": 0}, {"artifact_id": None}, {"source_id": None}):
            self.engine.rows = [self.row | changes]
            self.denied(self.call, "archive_unavailable")
        self.reader.assert_not_called()

    def test_invalid_source_identity_or_candidate_never_uses_db(self):
        for changes in ({"original_bytes": b"bad"}, {"source_id": "43"}, {"candidate_case_id": uuid4()},
                        {"original_bytes": b"x" * (legacy_case.MAX_EXPORT_BYTES + 1)}):
            self.denied(lambda: self.call(**changes), "invalid_source")
        self.assertEqual(self.engine.calls, [])
        self.reader.assert_not_called()

    def test_invalid_context_and_dead_wrapper_never_reacquire(self):
        self.denied(lambda: self.call(association_id="model-selected"), "invalid_context")
        for name, value in (("closed", True), ("invalidated", True), ("closed", 0), ("invalidated", None)):
            setattr(self.engine, name, value)
            self.denied(self.call, "archive_unavailable")
            setattr(self.engine, name, False)
        self.assertEqual(self.engine.isolation_calls, 0)
        self.engine.invalidate_in_isolation = True
        self.denied(self.call, "archive_unavailable")
        self.assertEqual(self.engine.calls, [])
        self.reader.assert_not_called()

    def test_initial_authority_and_private_driver_failure_are_fixed(self):
        self.engine.authorized = False
        self.denied(self.call, "archive_unavailable")
        self.reader.assert_not_called()
        self.engine.authorized, self.engine.failure = True, True
        self.denied(self.call, "archive_unavailable")

    def test_revoked_or_rotated_after_read_returns_no_observation(self):
        for action in ("revoke", "rotate"):
            self.engine.authorized = True
            self.engine.current_token = self.context.token_digest
            def mutate(*args):
                if action == "revoke":
                    self.engine.authorized = False
                else:
                    self.engine.current_token = "b" * 64
                return self.raw
            self.reader.side_effect = mutate
            before = len(self.engine.calls)
            with self.subTest(action=action):
                self.denied(self.call, "archive_unavailable")
            self.assertEqual(len(self.engine.calls) - before, 2)

    def test_changed_revision_or_artifact_relation_after_read_is_stale(self):
        for key, value in (("association_revision", 2), ("case_revision", 2), ("artifact_id", uuid4()), ("source_id", uuid4())):
            self.engine.rows = [dict(self.row)]
            def mutate(*args):
                self.engine.rows[0][key] = value
                return self.raw
            self.reader.side_effect = mutate
            self.denied(self.call, "stale_observation")

    def test_bad_verified_bytes_or_reader_failure_are_gated_and_fixed(self):
        self.reader.return_value = self.raw + b"changed"
        self.denied(self.call, "archive_unavailable")
        self.assertEqual(len(self.engine.calls), 3)
        self.reader.side_effect = RuntimeError(PRIVATE)
        self.denied(self.call, "archive_unavailable")
        self.assertEqual(len(self.engine.calls), 5)

    def test_authority_after_real_matcher_gates_success_and_safe_failure(self):
        real = legacy_case_archive.observe_legacy_case_archive
        for fail in (False, True):
            self.engine.authorized = True
            def revoke_after_match(*args, **kwargs):
                result = real(*args, **kwargs)
                self.engine.authorized = False
                if fail:
                    raise legacy_case_archive.LegacyCaseArchiveError("invalid_archive")
                return result
            with patch.object(legacy_case_archive, "observe_legacy_case_archive", side_effect=revoke_after_match):
                self.denied(self.call, "archive_unavailable")

    def test_parameterized_case_token_committed_relation_and_no_writes(self):
        for fragment in ("p.token_hash=:token", "g.case_id=c.id", "a.case_id=c.id", "a.id=:association",
                         "a.publication_status='committed'", "b.id=a.artifact_id"):
            self.assertIn(fragment, adapter.OBSERVATION_SQL)
        for statement in ("INSERT", "UPDATE", "DELETE", "FOR UPDATE"):
            self.assertNotIn(statement, adapter.OBSERVATION_SQL)
        self.assertNotIn("scope", adapter.OBSERVATION_SQL)


if __name__ == "__main__":
    unittest.main(failfast=True)
