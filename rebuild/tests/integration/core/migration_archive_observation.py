"""Prepared real-reader PostgreSQL checks; no import-time IO or standalone CLI.

Main injects engine and artifact_root (an existing private caller-owned parent).
Each test owns only its unique temporary child. Database fixture rows remain.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from packages.contracts.migration import legacy_case
from services.api.db import MIGRATION, migration_at
from services.api.evidence_access import bind_read_range as real_bind_read_range
from services.api.migration_archive_observation import (
    MigrationArchiveObservationError, observe_published_legacy_case_archive,
)
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


PRIVATE = "PRIVATE_SYNTHETIC_LEGACY_ARCHIVE"


class MigrationArchiveObservationCoreProof(unittest.TestCase):
    engine = None
    artifact_root = None

    def setUp(self):
        if self.engine is None or not isinstance(self.artifact_root, Path):
            raise RuntimeError("Main must inject a disposable engine and private artifact parent")
        parent = self.artifact_root
        info = parent.stat()
        if (not parent.is_absolute() or parent.resolve(strict=True) != parent or parent.is_symlink()
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise RuntimeError("Main must supply a canonical private owned artifact parent")
        self.baseline = self.seeded = None
        temporary = tempfile.TemporaryDirectory(prefix="omniforge-legacy-archive-proof-", dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        for name in ("staging", "blobs"):
            (self.root / name).mkdir(mode=0o700)
        self.addCleanup(self.preserve_state)
        self.source = {"source_system": "synthetic-archive-" + str(uuid4()), "source_id": "42",
                       "created_at": "2026-10-23T01:10:11Z"}
        self.raw = json.dumps({"id": "42", "title": PRIVATE + str(uuid4()), "question": PRIVATE + " question",
            "created_at": "2026-10-23T09:10:11+08:00", "scope": {"unconverted": PRIVATE}}).encode()
        self.projection = legacy_case.project_legacy_case(self.raw, **self.source)
        self.case, self.foreign_case = self.projection.candidate.id, uuid4()
        self.principal, self.foreign_principal = uuid4(), uuid4()
        self.digest = hashlib.sha256(("public-archive-proof:" + str(self.principal)).encode()).hexdigest()
        self.foreign_digest = hashlib.sha256(("public-archive-proof:" + str(self.foreign_principal)).encode()).hexdigest()
        self.artifact, self.association, self.foreign_association, self.pending_association = (uuid4() for _ in range(4))
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        descriptor = os.open(self.root / "blobs" / self.sha256, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            self.assertEqual(output.write(self.raw), len(self.raw))
        with self.engine.begin() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            for principal, digest in ((self.principal, self.digest), (self.foreign_principal, self.foreign_digest)):
                conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:id,'legacy archive fixture',:hash)"),
                             {"id": principal, "hash": digest})
            candidate = self.projection.candidate
            conn.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref,created_at)
                VALUES(:id,1,:title,:objective,'local',:created)"""), {"id": self.case, "title": candidate.title,
                    "objective": candidate.objective, "created": candidate.created_at})
            conn.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref)
                VALUES(:id,1,'foreign archive fixture','','local')"""), {"id": self.foreign_case})
            for principal, case in ((self.principal, self.case), (self.foreign_principal, self.foreign_case)):
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                             {"p": principal, "c": case})
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,:size)"),
                         {"id": self.artifact, "hash": self.sha256, "size": len(self.raw)})
            for association, case, status in ((self.association, self.case, "committed"),
                    (self.foreign_association, self.foreign_case, "committed"),
                    (self.pending_association, self.case, "pending")):
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,
                    original_name,media_type,publication_status,stage_name)
                    VALUES(:id,:case,:artifact,:source,'private-legacy-name','application/json',:status,:stage)"""),
                    {"id": association, "case": case, "artifact": self.artifact, "source": uuid4(),
                     "status": status, "stage": str(uuid4()) + ".stage"})
        self.context = PrincipalContext(self.principal, self.digest)
        self.foreign_context = PrincipalContext(self.foreign_principal, self.foreign_digest)
        with self.engine.connect() as conn:
            self.seeded = snapshot(conn)

    def preserve_state(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    current = snapshot(conn)
                    self.assertTrue(all(not (rows - current[name]) for name, rows in self.baseline.items()),
                                    "Original rows changed")
                    self.assertEqual(schema_projection(conn), self.schema, "Original schema changed")
                    if self.seeded is not None:
                        self.assertEqual(current, self.seeded, "Unexpected post-seeding mutation")
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def observe(self, *, context=None, **changes):
        arguments = {"original_bytes": self.raw, **self.source, "candidate_case_id": self.case,
                     "association_id": self.association}
        arguments.update(changes)
        return observe_published_legacy_case_archive(self.engine, self.root, context or self.context, **arguments)

    def unavailable(self, callback):
        with self.assertRaises(MigrationArchiveObservationError) as caught:
            callback()
        self.assertEqual(caught.exception.code, "archive_unavailable")
        for private in (PRIVATE, str(self.root), self.digest):
            self.assertNotIn(private, str(caught.exception))
        return str(caught.exception)

    def test_01_selected_committed_real_reader_and_exact_candidate_metadata(self):
        with self.engine.connect() as conn:
            self.assertIs(conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                       {"p": self.principal, "c": self.case}).scalar_one(), False)
        actual = real_bind_read_range(self.engine, self.root, self.principal, self.case)(
            self.association, self.sha256, 0, len(self.raw))
        self.assertEqual(actual, self.raw)
        result = self.observe()
        metadata = result.metadata()
        self.assertEqual(metadata["case_id"], str(self.projection.candidate.id))
        self.assertEqual(metadata["association_id"], str(self.association))
        self.assertEqual(metadata["artifact_id"], str(self.artifact))
        self.assertEqual(result.matched_archive.archive_record.target.target_id, self.artifact)
        self.assertEqual(metadata["archive_match"]["archive_bytes"], len(self.raw))
        self.assertEqual(metadata["archive_match"]["archive_sha256"], self.sha256)
        self.assertEqual(metadata["archive_match"]["durable_publication"], "unverified")
        self.assertEqual(metadata["converted_state"], "unverified")
        self.assertFalse(metadata["complete"])
        encoded = json.dumps(metadata)
        for private in (PRIVATE, "private-legacy-name", str(self.root), self.digest, "original_bytes"):
            self.assertNotIn(private, encoded)
        self.assertLess(len(encoded.encode()), 4096)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_02_uniform_unknown_foreign_unpublished_and_denied_refusal(self):
        messages = []
        for identifier in (uuid4(), self.foreign_association, self.pending_association):
            messages.append(self.unavailable(lambda identifier=identifier: self.observe(association_id=identifier)))
        messages.append(self.unavailable(lambda: self.observe(context=self.foreign_context)))
        unknown_source = self.source | {"source_system": "unseeded-archive-" + str(uuid4())}
        unknown = legacy_case.project_legacy_case(self.raw, **unknown_source)
        messages.append(self.unavailable(lambda: self.observe(**unknown_source, candidate_case_id=unknown.candidate.id)))
        self.assertEqual(len(set(messages)), 1)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_03_committed_revocation_or_rotation_after_real_read_blocks_disclosure(self):
        for action in ("revoke", "rotate"):
            reads = []
            rotated = hashlib.sha256(uuid4().bytes).hexdigest()
            def interleave(engine, root, principal, case):
                actual = real_bind_read_range(engine, root, principal, case)
                def read(*args):
                    value = actual(*args)
                    self.assertEqual(value, self.raw)
                    reads.append(args)
                    with self.engine.begin() as conn:
                        if action == "revoke":
                            changed = conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                                   {"p": self.principal, "c": self.case}).rowcount
                        else:
                            changed = conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                                                   {"p": self.principal, "hash": rotated}).rowcount
                        self.assertEqual(changed, 1)
                    return value  # Exact shipped-reader bytes; only authority is interleaved.
                return read
            try:
                with self.subTest(action=action), patch("services.api.migration_archive_observation.bind_read_range", side_effect=interleave):
                    self.unavailable(self.observe)
                    self.assertEqual(reads, [(self.association, self.sha256, 0, len(self.raw))])
                with self.engine.connect() as conn:
                    changed = snapshot(conn)
                    expected_table = "case_grants" if action == "revoke" else "principals"
                    self.assertTrue(all(rows == changed[name] for name, rows in self.seeded.items() if name != expected_table))
                    if action == "revoke":
                        self.assertEqual(conn.execute(text("SELECT count(*) FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                                      {"p": self.principal, "c": self.case}).scalar_one(), 0)
                    else:
                        self.assertEqual(conn.execute(text("SELECT token_hash FROM principals WHERE id=:p"),
                                                      {"p": self.principal}).scalar_one(), rotated)
            finally:
                # Only newly seeded synthetic authority is restored. Retain all
                # case/artifact rows and caller resources; no database cleanup.
                with self.engine.begin() as conn:
                    conn.execute(text("""INSERT INTO case_grants(principal_id,case_id,can_write)
                        VALUES(:p,:c,false) ON CONFLICT DO NOTHING"""), {"p": self.principal, "c": self.case})
                    conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                                 {"p": self.principal, "hash": self.digest})
            self.assertEqual(self.engine.pool.checkedout(), 0)
