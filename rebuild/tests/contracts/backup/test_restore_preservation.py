import hashlib
import io
import json
import unittest
from dataclasses import replace
from uuid import UUID

from infra.backup import restore_preservation as preservation
from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance
from tests.integration.operations import backup_restore_fixture as fixture


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _metadata_sha(value):
    return _sha(json.dumps(value, default=str, sort_keys=True, separators=(",", ":")).encode("ascii"))


class RestorePreservationTests(unittest.TestCase):
    def setUp(self):
        self.plan = fixture.make_plan(UUID(int=123))
        self.source = preservation.ResourceIdentity("123456", 100, "backup_source", 1, 10)
        self.destination = preservation.ResourceIdentity("123456", 101, "backup_target", 1, 11)
        expected = fixture._expected_rows(self.plan)
        principal = {"id": expected["principal"]["id"], "label": expected["principal"]["label"]}
        rows = (
            preservation.Row("principals", (str(self.plan.principal_id),), _metadata_sha(principal)),
            preservation.Row("cases", (str(self.plan.case_id),), _metadata_sha(expected["case"])),
            preservation.Row("case_grants", (str(self.plan.principal_id), str(self.plan.case_id)),
                             _metadata_sha(expected["grant"])),
        )
        self.before = self._observe(self.source, rows, expected["members"])
        self.after = self._observe(self.destination, tuple(reversed(rows)),
                                   tuple(reversed(expected["members"])))
        self.payloads = {"database": ("database_dump", "synthetic-db", b"inert dump placeholder")}
        for artifact_id, association_id, source_id, content in self.plan.artifacts:
            self.payloads["artifact-" + str(artifact_id)] = ("artifact", str(source_id), content)
        self.declaration, self.wire = self._bundle(self.payloads)
        self.authorization = self._authorize(self.declaration, self.wire)

    def _observe(self, identity, rows, members):
        contents = {str(association): content for _, association, _, content in self.plan.artifacts}
        return preservation.Observation(
            1, identity, "snapshot-1", fixture.COUNTS, rows,
            tuple(preservation.Artifact(str(row["artifact_id"]), row["sha256"], row["bytes"])
                  for row in members),
            tuple(preservation.Association(str(row["id"]), str(row["case_id"]),
                                           str(row["artifact_id"]), str(row["source_id"]),
                                           _metadata_sha(row))
                  for row in members),
            tuple(preservation.ArtifactRead(str(row["id"]), _sha(contents[str(row["id"])]),
                                            len(contents[str(row["id"])]))
                  for row in members),
            0,
        )

    def _bundle(self, payloads):
        members = tuple(backup.BackupMember(name, role, source, len(data), _sha(data))
                        for name, (role, source, data) in payloads.items())
        declaration = backup.build_manifest(
            backup_id="backup-1", snapshot_id="snapshot-1", members=members,
            provenance=Provenance(source_system="synthetic", source_entity="backup",
                                  source_id="fixture", migration_version="v1"),
        )
        header = {"schema_version": 1, "kind": "backup_integrity_bundle",
                  "manifest": declaration.metadata()}
        return declaration, (
            json.dumps(header, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
            + b"".join(payloads[member.member_id][2] for member in declaration.members)
        )

    def _authorize(self, declaration, wire):
        return preservation.AuthorizedBackup(
            1, self.source, self.destination, declaration.backup_id, declaration.snapshot_id,
            declaration.manifest_sha256, _sha(wire), preservation.observation_sha256(self.before),
        )

    def _validate(self, **changes):
        args = dict(authorization=self.authorization, declaration=self.declaration,
                    stream=io.BytesIO(self.wire), before=self.before, after=self.after)
        return preservation.validate_restore(**(args | changes))

    def assert_refused(self, findings, **changes):
        with self.assertRaises(preservation.PreservationError) as caught:
            self._validate(**changes)
        self.assertEqual(caught.exception.findings, findings)
        self.assertEqual(str(caught.exception), "Restore preservation refused")

    def test_independent_before_and_after_with_canonical_order(self):
        receipt = self._validate()
        self.assertEqual(receipt.source_observation_sha256, self.authorization.source_observation_sha256)
        self.assertEqual(receipt.destination_observation_sha256,
                         preservation.observation_sha256(self.after))
        self.assertNotEqual(receipt.source_observation_sha256, receipt.destination_observation_sha256)
        self.assertEqual(receipt.manifest_sha256, self.declaration.manifest_sha256)
        self.assertEqual(receipt.bundle_sha256, _sha(self.wire))
        self.assertEqual(receipt.counts, tuple(sorted(fixture.COUNTS)))
        self.assertEqual(receipt.verified_associations, 2)
        self.assertEqual(receipt, self._validate(after=replace(
            self.after, counts=tuple(reversed(self.after.counts)),
            reads=tuple(reversed(self.after.reads)))))

    def test_missing_unknown_count_and_content_conflict_are_distinct(self):
        first, second = self.after.reads
        self.assert_refused((("count", "reads"), ("missing", "reads")),
                            after=replace(self.after, reads=(second,)))
        self.assert_refused((("missing", "reads"), ("unknown", "reads")),
                            after=replace(self.after, reads=(replace(first, association_id="unknown"), second)))
        self.assert_refused((("conflict", "reads"),),
                            after=replace(self.after, reads=(replace(first, sha256="0" * 64), second)))
        counts = self.after.counts[:-1] + (("artifact_associations", 1),)
        self.assert_refused((("count", "counts"),), after=replace(self.after, counts=counts))
        incomplete = replace(self.before, counts=counts)
        with self.assertRaises(preservation.PreservationError) as caught:
            preservation.observation_sha256(incomplete)
        self.assertEqual(caught.exception.findings, (("count", "row_inventory"),))

    def test_same_count_row_metadata_and_association_swaps_fail(self):
        first, second = self.after.associations
        swapped = (replace(first, artifact_id=second.artifact_id),
                   replace(second, artifact_id=first.artifact_id))
        self.assert_refused((("conflict", "artifact_associations"),),
                            after=replace(self.after, associations=swapped))
        first_row = replace(self.after.rows[0], metadata_sha256="0" * 64)
        self.assert_refused((("conflict", "rows"),),
                            after=replace(self.after, rows=(first_row, *self.after.rows[1:])))
        self.assert_refused((("conflict", "artifact_associations"),),
                            after=replace(self.after, associations=(first, first)))

    def test_unsettled_or_unpinned_observations_do_not_pass(self):
        dead_end = replace(self.before.associations[0], case_id="absent")
        self.assert_refused((("missing", "association_endpoint"),),
                            before=replace(self.before, associations=(dead_end, *self.before.associations[1:])))
        first = replace(self.before.rows[0], metadata_sha256="0" * 64)
        changed = (first, *self.before.rows[1:])
        self.assert_refused((("conflict", "source_observation"),),
                            before=replace(self.before, rows=changed),
                            after=replace(self.after, rows=changed))
        self.assert_refused((("conflict", "observation_identity"),), after=replace(self.after, identity=self.source))
        self.assert_refused((("conflict", "observation_identity"),), before=replace(self.before, identity=self.destination))
        self.assert_refused((("conflict", "observation_identity"),), after=replace(self.after, snapshot_id="other"))
        alias = replace(self.destination, root_inode=self.source.root_inode)
        self.assert_refused((("conflict", "resource_separation"),),
                            authorization=replace(self.authorization, destination=alias))
        self.assert_refused((("conflict", "connection_settlement"),), after=replace(self.after, checked_out=1))

    def test_custody_requires_metadata_and_exact_wire(self):
        self.assert_refused((("missing", "authorization"),), authorization=None)
        self.assert_refused((("missing", "after"),), after=None)
        self.assert_refused((("missing", "bundle"),), stream=None)
        self.assert_refused((("unknown", "authorization"),), authorization=replace(self.authorization, schema_version=True))
        self.assert_refused((("unknown", "after"),), after=replace(self.after, schema_version=2))
        self.assert_refused((("conflict", "manifest"),), authorization=replace(self.authorization, backup_id="other"))
        self.assert_refused((("conflict", "bundle_bytes"),), stream=io.BytesIO(self.wire[:-1] + b"!"))
        self.assert_refused((("unknown", "bundle_bytes"),), stream=io.BytesIO(self.wire + b"!"))
        header, payload = self.wire.split(b"\n", 1)
        self.assert_refused((("conflict", "bundle_identity"),), stream=io.BytesIO(header + b" \n" + payload))

    def test_verified_bundle_must_cover_exact_observed_artifact_sources(self):
        name = next(name for name, payload in self.payloads.items() if payload[0] == "artifact")
        role, source, data = self.payloads[name]
        changes = (
            (("missing", "manifest_artifacts"), ("unknown", "manifest_artifacts")),
            (("conflict", "manifest_artifacts"),),
        )
        for findings, changed in zip(changes, ((role, "other-source", data), (role, source, b"other bytes"))):
            with self.subTest(findings=findings):
                declaration, wire = self._bundle(self.payloads | {name: changed})
                self.assert_refused(findings, declaration=declaration, stream=io.BytesIO(wire),
                                    authorization=self._authorize(declaration, wire))

    def test_graph_bounds_and_known_shapes(self):
        self.assert_refused((("count", "rows"),),
                            after=replace(self.after, rows=self.after.rows * preservation.MAX_ROWS))
        unknown = replace(self.after.rows[0], table="unrecognized")
        self.assert_refused((("unknown", "rows"),), after=replace(self.after, rows=(unknown,)))
        invalid = replace(self.after.artifacts[0], size=True)
        self.assert_refused((("unknown", "artifacts"),), after=replace(self.after, artifacts=(invalid,)))
