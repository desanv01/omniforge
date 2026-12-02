"""Transactional fake SQL/storage ports, real projection and archive observation."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import FrozenInstanceError
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from services.api import migration_archive_apply as apply
from services.api import migration_archive_observation as observation
from services.api.errors import Problem
from services.api.streams import PrincipalContext

PRIVATE = "PRIVATE_EXPORT_CONTENT_SENTINEL"


class Result:
    def __init__(self, engine, rows=(), count=1):
        self.engine, self.rows, self.rowcount = engine, rows, count
        self.closed = False
        engine.results.append(self)

    def mappings(self):
        return self

    def fetchmany(self, bound):
        assert bound == 2
        return deepcopy(self.rows[:bound])

    def close(self):
        assert not self.closed
        self.closed = True


class Connection:
    closed = invalidated = False
    dialect = SimpleNamespace(name="postgresql")

    def __init__(self, engine):
        self.engine = engine

    def get_isolation_level(self):
        if self.engine.invalidate_probe:
            self.invalidated = True
        return self.engine.isolation

    def execute(self, statement, p):
        assert self.closed is False and self.invalidated is False
        e, sql = self.engine, str(statement)
        e.calls.append(sql)
        if e.sql_error:
            raise RuntimeError(PRIVATE + " parameters=" + repr(p))
        d = e.db
        def result(rows=(), count=1):
            return Result(e, rows, count)
        if sql.startswith("SELECT pg_advisory_xact_lock"):
            return result()
        if sql == apply.TOKEN_SQL:
            return result([{"id": p["principal"]}] if d["principals"].get(p["principal"]) == p["token"] else [])
        if sql == apply.GRANT_SQL:
            key = (p["principal"], p["case"])
            return result([{"can_write": d["grants"][key]}] if key in d["grants"] else [])
        if sql == apply.JOURNAL_SQL:
            return result([row for (owner, op, key), row in sorted(d["journal"].items())
                           if op == p["operation"] and key == p["key"]][:2])
        if sql == apply.CASE_SQL:
            row = d["cases"].get(p["case"])
            return result([row] if row else [])
        if sql == apply.ASSOCIATION_SQL:
            row = d["associations"].get(p["association"])
            return result([e.joined(row)] if row else [])
        if sql == observation.OBSERVATION_SQL:
            case = d["cases"].get(p["case"])
            row = d["associations"].get(p["association"])
            allowed = (d["principals"].get(p["principal"]) == p["token"]
                       and (p["principal"], p["case"]) in d["grants"])
            if not allowed or not case or not row or row["case_id"] != p["case"] or row["publication_status"] != "committed":
                return result([])
            joined = e.joined(row)
            return result([{"case_id": case["id"], "case_revision": case["revision"],
                "title": case["title"], "objective": case["objective"], "created_at": case["created_at"],
                "association_id": row["id"], "association_revision": row["revision"],
                **{key: joined[key] for key in ("artifact_id", "source_id", "publication_status", "sha256", "bytes")}}])
        if sql.startswith("INSERT INTO cases"):
            assert p["case"] not in d["cases"]
            d["cases"][p["case"]] = dict(id=p["case"], revision=1, title=p["title"], objective=p["objective"],
                                        created_at=p["created"], policy_profile_ref="local")
        elif sql.startswith("INSERT INTO case_grants"):
            assert (p["principal"], p["case"]) not in d["grants"]
            d["grants"][p["principal"], p["case"]] = True
        elif sql.startswith("INSERT INTO artifacts"):
            d["artifacts"].setdefault(p["hash"], dict(id=p["id"], bytes=p["size"], sha256=p["hash"]))
        elif sql.startswith("SELECT id,bytes FROM artifacts"):
            row = d["artifacts"].get(p["hash"])
            return result([{key: row[key] for key in ("id", "bytes")}] if row else [])
        elif sql.startswith("INSERT INTO artifact_associations"):
            assert p["association"] not in d["associations"]
            d["associations"][p["association"]] = dict(id=p["association"], case_id=p["case"], artifact_id=p["artifact"],
                source_id=p["source"], original_name=p["name"], media_type=p["mime"], publication_status="pending",
                revision=1, stage_name=p["stage"])
        elif sql.startswith("INSERT INTO idempotency"):
            key = p["principal"], p["operation"], p["key"]
            assert key not in d["journal"]
            d["journal"][key] = dict(principal_id=p["principal"], body_hash=p["hash"], response=json.loads(p["response"]), status=202)
        elif sql.startswith("UPDATE artifact_associations SET stage_name"):
            row = d["associations"][p["association"]]
            assert row["publication_status"] == "pending"
            row["stage_name"] = p["stage"]
        elif sql.startswith("UPDATE idempotency SET status=201"):
            key = p["owner"], p["operation"], p["key"]
            if key not in d["journal"]:
                return result(count=0)
            d["journal"][key]["status"] = 201
        else:
            raise AssertionError("Unexpected SQL shape")
        return result()


class Engine:
    def __init__(self, principal):
        self.db = {"principals": {principal.principal_id: principal.token_digest}, "cases": {}, "grants": {},
                   "artifacts": {}, "associations": {}, "journal": {}}
        self.calls, self.results = [], []
        self.phase = self.checkouts = 0
        self.before_begin = None
        self.commit_error_phase = None
        self.rollback_error = self.sql_error = self.invalidate_probe = False
        self.isolation = "READ COMMITTED"

    def joined(self, row):
        artifact = next(a for a in self.db["artifacts"].values() if a["id"] == row["artifact_id"])
        return {**row, "sha256": artifact["sha256"], "bytes": artifact["bytes"]}

    @contextmanager
    def begin(self):
        self.phase += 1
        phase = self.phase
        if self.before_begin:
            self.before_begin(phase)
        snapshot = deepcopy(self.db)
        self.checkouts += 1
        try:
            yield Connection(self)
        except BaseException:
            self.db = snapshot
            if self.rollback_error:
                raise OSError(PRIVATE + " rollback unknown")
            raise
        else:
            if self.commit_error_phase == phase:
                raise OSError(PRIVATE + " commit unknown")
        finally:
            self.checkouts -= 1

    @contextmanager
    def connect(self):
        self.checkouts += 1
        try:
            yield Connection(self)
        finally:
            self.checkouts -= 1

    def dispose(self):
        raise AssertionError("Caller owns engine")


class ApplyContracts(unittest.TestCase):
    def setUp(self):
        self.raw = json.dumps({"id": "42", "title": PRIVATE, "question": PRIVATE + " question",
            "created_at": "2026-10-23T09:10:11+08:00", "scope": {"private": PRIVATE}}).encode()
        self.source = dict(source_system="synthetic-install", source_id="42", created_at="2026-10-23T01:10:11Z")
        self.principal = PrincipalContext(uuid4(), "a" * 64)
        self.engine = Engine(self.principal)
        self.root = Path(Path(__file__).anchor) / "private-synthetic-apply"
        self.stages, self.blobs = {}, {}
        self.writes = self.publications = 0
        self.fail_publish = self.rename_failure = False
        self.unrelated = uuid4()
        self.engine.db["cases"][self.unrelated] = {"sentinel": PRIVATE}
        self.engine.db["grants"][uuid4(), self.unrelated] = False
        self.retained = deepcopy(self.engine.db)
        self.enterContext(patch.object(apply, "_write_stage", side_effect=self.write_stage))
        self.enterContext(patch.object(apply.evidence, "verify_file", side_effect=self.verify))
        self.enterContext(patch.object(apply.evidence, "publish", side_effect=self.publish))
        self.enterContext(patch.object(observation, "bind_read_range", side_effect=self.reader_factory))
        self.addCleanup(self.settled)

    def settled(self):
        self.assertEqual(self.engine.checkouts, 0)
        self.assertTrue(all(result.closed for result in self.engine.results))
        self.assertEqual(self.engine.db["cases"][self.unrelated], self.retained["cases"][self.unrelated])
        for key, value in self.retained["grants"].items():
            self.assertIs(self.engine.db["grants"][key], value)

    def write_stage(self, root, raw):
        self.assertEqual(root, self.root)
        self.writes += 1
        name = str(uuid4()) + ".stage"
        self.stages[name] = raw
        return name

    def verify(self, path, sha, size):
        data = (self.blobs if path.parent.name == "blobs" else self.stages).get(path.name)
        return data is not None and len(data) == size and hashlib.sha256(data).hexdigest() == sha

    def publish(self, conn, root, selected):
        self.publications += 1
        row = self.engine.db["associations"][selected]
        joined = self.engine.joined(row)
        sha, size = joined["sha256"], joined["bytes"]
        valid = self.verify(root / "blobs" / sha, sha, size)
        if sha in self.blobs and not valid:
            raise Problem(503, "publication_unavailable", "storage", "Private publication detail")
        if not valid and not self.fail_publish:
            assert self.verify(root / "staging" / row["stage_name"], sha, size)
            self.blobs[sha] = self.stages[row["stage_name"]]
        if self.fail_publish or self.rename_failure:
            raise Problem(503, "publication_unavailable", "storage", "Private publication detail")
        if row["publication_status"] == "pending":
            row["publication_status"] = "committed"
            row["revision"] += 1
        return self.engine.joined(row)

    def reader_factory(self, engine, root, principal, case):
        self.assertIs(engine, self.engine)
        def read(selected, sha, start, end):
            row = engine.db["associations"][selected]
            assert row["case_id"] == case and row["publication_status"] == "committed"
            assert (principal, case) in engine.db["grants"]
            assert self.verify(root / "blobs" / sha, sha, end)
            assert start == 0
            return self.blobs[sha]
        return read

    def call(self, **changes):
        args = dict(original_bytes=self.raw, **self.source)
        args.update(changes)
        return apply.apply_legacy_case_archive(self.engine, self.root, self.principal, **args)

    def denied(self, callback, code):
        with self.assertRaises(apply.LegacyCaseApplyError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        for value in (PRIVATE, str(self.root), self.principal.token_digest):
            self.assertNotIn(value, str(caught.exception))

    def test_fresh_real_projection_observation_and_safe_immutable_outcome(self):
        with patch.object(observation.legacy_case_archive, "observe_legacy_case_archive",
                          wraps=observation.legacy_case_archive.observe_legacy_case_archive) as matcher:
            outcome = self.call()
        matcher.assert_called_once()
        self.assertEqual(matcher.call_args.kwargs["archive_record"].target.target_id, outcome.artifact_id)
        self.assertNotEqual(outcome.artifact_id, outcome.association_id)
        self.assertEqual(outcome.status, "applied")
        self.assertFalse(outcome.replayed)
        self.assertEqual(len(self.engine.db["cases"]), 2)
        self.assertEqual(len(self.engine.db["associations"]), 1)
        self.assertEqual(len(self.engine.db["grants"]), 2)
        self.assertIs(self.engine.db["grants"][self.principal.principal_id, outcome.case_id], True)
        self.assertEqual(self.blobs[outcome.sha256], self.raw)
        metadata = outcome.metadata()
        self.assertTrue(metadata["bounded_projection_complete"])
        self.assertFalse(metadata["complete"])
        self.assertIn("scope", metadata["unmapped_fields"])
        self.assertTrue(metadata["unassessed_state"])
        wire = json.dumps(metadata)
        for value in (PRIVATE, str(self.root), self.principal.token_digest):
            self.assertNotIn(value, wire)
        self.assertLess(len(wire), 4096)
        with self.assertRaises(FrozenInstanceError):
            outcome.status = "pending"

    def test_repeat_no_duplicate_grants_rows_bytes_or_revisions(self):
        first = self.call()
        before, writes = deepcopy(self.engine.db), self.writes
        second = self.call()
        self.assertTrue(second.replayed)
        self.assertEqual(first.case_id, second.case_id)
        self.assertEqual(first.association_id, second.association_id)
        self.assertEqual(first.artifact_id, second.artifact_id)
        self.assertEqual(before, self.engine.db)
        self.assertEqual(writes, self.writes)

    def test_known_publish_rollback_pending_then_recovery(self):
        self.fail_publish = True
        pending = self.call()
        self.assertEqual(pending.status, "pending")
        self.assertFalse(pending.metadata()["bounded_projection_complete"])
        self.assertEqual(next(iter(self.engine.db["journal"].values()))["status"], 202)
        self.assertEqual(self.engine.db["associations"][pending.association_id]["publication_status"], "pending")
        self.fail_publish = False
        applied = self.call()
        self.assertEqual(applied.status, "applied")
        self.assertTrue(applied.replayed)
        self.assertEqual(pending.artifact_id, applied.artifact_id)
        self.assertEqual(len(self.engine.db["journal"]), 1)

    def test_blob_rename_survives_rollback_and_retry_uses_existing_exact_blob(self):
        self.rename_failure = True
        pending = self.call()
        self.assertEqual(pending.status, "pending")
        self.assertEqual(self.blobs[pending.sha256], self.raw)
        writes = self.writes
        self.rename_failure = False
        self.assertEqual(self.call().status, "applied")
        self.assertEqual(self.writes, writes)

    def test_changed_source_or_destination_never_overwrites(self):
        original = self.call()
        before = deepcopy(self.engine.db)
        self.denied(lambda: self.call(original_bytes=self.raw.replace(PRIVATE.encode(), b"changed")), "conflict")
        self.assertEqual(before, self.engine.db)
        self.engine.db["cases"][original.case_id]["title"] = "Independent current edit"
        edited = deepcopy(self.engine.db)
        self.denied(self.call, "conflict")
        self.assertEqual(edited, self.engine.db)

    def test_unmarked_case_and_forged_journal_or_relation_refused(self):
        outcome = self.call()
        baseline = deepcopy(self.engine.db)
        self.engine.db["journal"].clear()
        self.denied(self.call, "conflict")
        for mutate in (
            lambda: next(iter(self.engine.db["journal"].values()))["response"].update(artifact=str(uuid4())),
            lambda: self.engine.db["associations"][outcome.association_id].update(case_id=self.unrelated),
            lambda: self.engine.db["associations"][outcome.association_id].update(source_id=uuid4()),
            lambda: self.engine.db["associations"][outcome.association_id].update(stage_name="x" * 36 + ".stage"),
        ):
            self.engine.db = deepcopy(baseline)
            mutate()
            self.denied(self.call, "conflict")

    def test_token_rotation_between_seed_and_publish_requires_current_token(self):
        def rotate(phase):
            if phase == 2:
                self.engine.db["principals"][self.principal.principal_id] = "b" * 64
        self.engine.before_begin = rotate
        self.denied(self.call, "forbidden")
        self.assertEqual(self.publications, 0)
        self.assertEqual(len(self.engine.db["journal"]), 1)
        self.principal = PrincipalContext(self.principal.principal_id, "b" * 64)
        self.engine.before_begin = None
        self.assertEqual(self.call().status, "applied")

    def test_no_grant_escalation_and_existing_writer_can_recover_same_marker(self):
        outcome = self.call()
        owner = self.principal
        self.engine.db["grants"][owner.principal_id, outcome.case_id] = False
        self.denied(self.call, "forbidden")
        del self.engine.db["grants"][owner.principal_id, outcome.case_id]
        self.denied(self.call, "forbidden")
        other = PrincipalContext(uuid4(), "c" * 64)
        self.engine.db["principals"][other.principal_id] = other.token_digest
        self.engine.db["grants"][other.principal_id, outcome.case_id] = True
        before = deepcopy(self.engine.db)
        self.principal = other
        self.assertTrue(self.call().replayed)
        self.assertEqual(before, self.engine.db)
        self.assertEqual(next(iter(self.engine.db["journal"]))[0], owner.principal_id)

    def test_unknown_seed_commit_is_unconfirmed_but_repeat_recovers_actual_marker(self):
        self.engine.commit_error_phase = 1
        self.denied(self.call, "unconfirmed")
        self.assertEqual(len(self.engine.db["journal"]), 1)
        self.engine.commit_error_phase = None
        self.assertTrue(self.call().replayed)

    def test_unknown_rollback_never_returns_confirmed_pending(self):
        self.fail_publish = self.engine.rollback_error = True
        self.denied(self.call, "unconfirmed")
        self.assertEqual(len(self.engine.db["journal"]), 1)

    def test_final_authority_loss_and_corrupt_blob_return_no_applied_outcome(self):
        def revoke(phase):
            if phase == 3:
                self.engine.db["grants"].clear()
                self.engine.db["grants"].update(self.retained["grants"])
        self.engine.before_begin = revoke
        self.denied(self.call, "forbidden")
        self.engine.before_begin = None
        case = next(key for key in self.engine.db["cases"] if key != self.unrelated)
        self.engine.db["grants"][self.principal.principal_id, case] = True
        sha = next(iter(self.blobs))
        self.blobs[sha] = b"wrong bytes"
        self.denied(self.call, "unconfirmed")
        self.assertEqual(self.blobs[sha], b"wrong bytes")

    def test_write_grant_loss_during_real_matcher_gates_applied_outcome(self):
        real = observation.legacy_case_archive.observe_legacy_case_archive
        def downgrade(*args, **kwargs):
            matched = real(*args, **kwargs)
            for key in self.engine.db["grants"]:
                if key[0] == self.principal.principal_id:
                    self.engine.db["grants"][key] = False
            return matched
        with patch.object(observation.legacy_case_archive, "observe_legacy_case_archive", side_effect=downgrade):
            self.denied(self.call, "forbidden")

    def test_invalid_source_context_and_dead_connection_are_fixed_before_sql(self):
        self.denied(lambda: self.call(original_bytes=b"invalid"), "invalid_source")
        self.denied(lambda: self.call(original_bytes=self.raw.replace(PRIVATE.encode(), b"\\u0000")), "invalid_source")
        self.denied(lambda: apply.apply_legacy_case_archive(self.engine, Path("relative"), self.principal,
            original_bytes=self.raw, **self.source), "invalid_context")
        self.assertEqual(self.engine.calls, [])
        self.engine.invalidate_probe = True
        self.denied(self.call, "unconfirmed")
        self.assertEqual(self.engine.calls, [])
        self.engine.invalidate_probe = False
        self.engine.sql_error = True
        self.denied(self.call, "unconfirmed")
        self.assertEqual(self.writes, 0)


if __name__ == "__main__":
    unittest.main()
