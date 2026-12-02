"""Supplied portable metadata only; no content acquisition or relation engine."""
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone, tzinfo
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.capture import parse_capture
from packages.contracts.evidence.models import Artifact, Association, Location, Provenance
from packages.contracts.investigation import evidence_relations as r


CASE, ARTIFACT, ASSOCIATION, LOCATION = (UUID(int=i) for i in (1, 2, 3, 4))
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def digest(value): return hashlib.sha256(str(value).encode()).hexdigest()


def metadata():
    artifact = Artifact(id=ARTIFACT, sha256=digest("body-not-supplied"), bytes=100,
                        path="blobs/" + digest("body-not-supplied"))
    association = Association(id=ASSOCIATION, case_id=CASE, artifact_id=ARTIFACT, source_id=UUID(int=5),
        original_name="sample.txt", media_type="text/plain", imported_at=NOW,
        provenance=Provenance(source_system="synthetic", source_entity="fixture", source_id="origin-1",
                              source_revision="r1", migration_version="v1"),
        **parse_capture("2026-12-02T08:00:00+08:00"))
    location = Location(id=LOCATION, association_id=ASSOCIATION, sha256=artifact.sha256,
                        kind="bytes", start=0, end=20)
    return artifact, association, location


def selection(revision=1):
    artifact, association, location = metadata()
    return r.declare_relation_selection(CASE, revision=revision, artifacts=(artifact,),
                                       associations=(association,), locations=(location,))


def declaration(number=10, **changes):
    values = dict(declaration_id=UUID(int=number), revision=1, source_receipt_sha256=digest("receipt"),
        mode="declared", predicate="references", subject=r.RelationEndpoint("artifact", ARTIFACT),
        object=r.RelationEndpoint("association", ASSOCIATION), location_ids=(LOCATION,))
    values.update(changes)
    return r.RelationDeclaration(**values)


def project(selected=None, declarations=None, expected=None):
    selected = selected or selection()
    return r.project_evidence_relations(selected, expected_case_id=CASE,
        expected_selection_sha256=expected or selected.identity,
        declarations=(declaration(),) if declarations is None else declarations)


class EvidenceRelationsProof(unittest.TestCase):
    def refuse(self, function):
        with self.assertRaises(r.EvidenceRelationsError) as caught: function()
        self.assertEqual(caught.exception.code, "invalid_evidence_relations")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_metadata_binding_preserves_exact_origin_and_capture_without_truth(self):
        result = project()
        relation = result.relations[0]
        self.assertEqual(relation.state, "metadata_linked_unverified")
        self.assertEqual(relation.truth, "unknown")
        bound = json.loads(relation.locations[0].metadata_json)
        self.assertEqual(bound["location"]["id"], str(LOCATION))
        self.assertEqual(bound["association"]["case_id"], str(CASE))
        self.assertEqual(bound["association"]["artifact_id"], str(ARTIFACT))
        self.assertEqual(bound["association"]["captured_at_original"], "2026-12-02T08:00:00+08:00")
        self.assertEqual(bound["association"]["provenance"]["source_revision"], "r1")
        self.assertEqual(result.authority, "unknown_supplied_selection_only")
        self.assertEqual(result.content_verification, "not_performed")
        self.assertEqual(result.visible_scope.location_ids, (str(LOCATION),))
        with self.assertRaises(FrozenInstanceError): result.selection_sha256 = "changed"

    def test_modes_causal_identity_and_unsupported_remain_declarations_only(self):
        rows = (declaration(10), declaration(11, mode="extracted", method_sha256=digest("extractor")),
                declaration(12, mode="inferred", predicate="causes", method_sha256=digest("inference")),
                declaration(13, mode="inferred", predicate="same_identity", method_sha256=digest("inference")),
                declaration(14, mode="unknown"), declaration(15, support_state="unsupported"))
        result = project(declarations=rows)
        self.assertEqual([row.mode for row in result.relations], [row.mode for row in rows])
        self.assertTrue(all(row.truth == "unknown" for row in result.relations))
        self.assertEqual(result.relations[-1].state, "unsupported")
        self.assertEqual(result.relations[-2].state, "unknown")
        self.assertEqual(result.relation_inference, "not_performed")
        self.refuse(lambda: project(declarations=(declaration(mode="extracted"),)))
        self.refuse(lambda: project(declarations=(declaration(support_state="verified"),)))

    def test_missing_endpoints_refs_and_no_locations_are_retained_unknown(self):
        rows = (declaration(10, location_ids=(UUID(int=99),)), declaration(11, location_ids=()),
                declaration(12, subject=r.RelationEndpoint("artifact", UUID(int=98))),
                declaration(13, object=r.RelationEndpoint("unknown", None)))
        result = project(declarations=rows)
        self.assertEqual(len(result.relations), len(rows))
        self.assertTrue(all(row.state == "unknown" for row in result.relations))
        self.assertEqual(result.relations[0].locations[0].state, "missing_from_selection")
        self.assertIsNone(result.relations[0].locations[0].metadata_json)
        self.assertEqual(result.relations[2].subject.resolution, "not_in_supplied_selection")
        self.assertEqual(result.graph_storage, "not_performed")

    def test_shipped_case_hash_and_location_bounds_refuse_inconsistent_selection(self):
        artifact, association, location = metadata()
        for changed in (association.model_copy(update={"case_id": UUID(int=99)}),
                        association.model_copy(update={"artifact_id": UUID(int=99)})):
            self.refuse(lambda changed=changed: r.declare_relation_selection(CASE, revision=1,
                artifacts=(artifact,), associations=(changed,), locations=(location,)))
        for changed in (location.model_copy(update={"sha256": "0" * 64}),
                        location.model_copy(update={"end": 101})):
            self.refuse(lambda changed=changed: r.declare_relation_selection(CASE, revision=1,
                artifacts=(artifact,), associations=(association,), locations=(changed,)))
        selected = selection()
        self.refuse(lambda: r.project_evidence_relations(selected, expected_case_id=UUID(int=99),
            expected_selection_sha256=selected.identity, declarations=()))
        self.refuse(lambda: project(selected, expected=digest("wrong-selection")))

    def test_deterministic_selection_order_reference_order_and_output_identity(self):
        artifact, association, location = metadata()
        second = location.model_copy(update={"id": UUID(int=6), "start": 20, "end": 30})
        first = r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(association,), locations=(location, second))
        reordered = r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(association,), locations=(second, location))
        self.assertEqual(first, reordered)
        rows = (declaration(10, location_ids=(LOCATION, UUID(int=6))), declaration(11))
        result = project(first, rows)
        flipped = (replace(rows[0], location_ids=tuple(reversed(rows[0].location_ids))), rows[1])
        self.assertEqual(result.canonical_json(), project(reordered, tuple(reversed(flipped))).canonical_json())
        self.assertEqual(result.identity, hashlib.sha256(b"omniforge-evidence-relations-v1\x00" + result.canonical_json()).hexdigest())

    def test_visible_selection_revision_removal_and_resync_do_not_mutate_old_result(self):
        original = selection()
        old_result = project(original)
        artifact, association, _ = metadata()
        removed = r.declare_relation_selection(CASE, revision=2, artifacts=(artifact,),
            associations=(association,), locations=())
        self.refuse(lambda: project(removed, expected=original.identity))
        new_result = project(removed)
        self.assertEqual(new_result.visible_scope.location_ids, ())
        self.assertEqual(new_result.relations[0].locations[0].state, "missing_from_selection")
        self.assertEqual(new_result.relations[0].declaration_id, old_result.relations[0].declaration_id)
        self.assertEqual(old_result.relations[0].locations[0].state, "metadata_bound_content_unverified")
        self.assertNotEqual(new_result.identity, old_result.identity)

    def test_exact_declaration_reference_selection_and_serialized_bounds(self):
        self.assertEqual(len(project(declarations=tuple(declaration(i + 10, location_ids=())
                            for i in range(r.MAX_DECLARATIONS))).relations), r.MAX_DECLARATIONS)
        self.refuse(lambda: project(declarations=tuple(declaration(i + 10) for i in range(r.MAX_DECLARATIONS + 1))))
        refs = tuple(UUID(int=i + 100) for i in range(r.MAX_REFS))
        self.assertEqual(len(project(declarations=(declaration(location_ids=refs),)).relations[0].locations), r.MAX_REFS)
        self.refuse(lambda: project(declarations=(declaration(location_ids=refs + (UUID(int=999),)),)))
        artifacts = tuple(Artifact(id=UUID(int=i + 100), sha256=digest(i), bytes=0,
                                  path="blobs/" + digest(i)) for i in range(r.MAX_ARTIFACTS))
        self.assertEqual(len(r.declare_relation_selection(CASE, revision=1, artifacts=artifacts,
                             associations=(), locations=()).manifest_json) > 0, True)
        extra = Artifact(id=UUID(int=999), sha256=digest("extra"), bytes=0, path="blobs/" + digest("extra"))
        self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=artifacts + (extra,),
                                                        associations=(), locations=()))
        result = project()
        size = len(result.canonical_json())
        with patch.object(r, "MAX_REPORT_BYTES", size): self.assertEqual(project(), result)
        with patch.object(r, "MAX_REPORT_BYTES", size - 1): self.refuse(project)
        selected = selection()
        with patch.object(r, "MAX_SELECTION_BYTES", len(selected.manifest_json)):
            self.assertEqual(project(selected), result)
        with patch.object(r, "MAX_SELECTION_BYTES", len(selected.manifest_json) - 1):
            self.refuse(lambda: project(selected))

    def test_metadata_collision_uninitialized_and_private_fields_refuse_without_hooks(self):
        artifact, association, location = metadata()
        calls = []
        class Collision:
            def __hash__(self): return hash("id")
            def __eq__(self, other):
                calls.append(True)
                raise ValueError("PRIVATE_METADATA")
        fields = dict(location.__dict__)
        del fields["id"]
        fields[Collision()] = LOCATION
        object.__setattr__(location, "__dict__", fields)
        self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(association,), locations=(location,)))
        self.assertEqual(calls, [])
        self.refuse(lambda: project(declarations=(object.__new__(r.RelationDeclaration),)))
        self.refuse(lambda: project(declarations=(declaration(), declaration())))
        artifact, association, location = metadata()
        changed = association.model_copy(update={"original_name": "PRIVATE/api_key=forbidden"})
        self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(changed,), locations=(location,)))

    def test_timestamp_callback_cannot_replace_later_captured_location(self):
        artifact, association, location = metadata()
        class MutatingTimezone(tzinfo):
            def utcoffset(self, value):
                location.__dict__["id"] = UUID(int=99)
                return timedelta(0)
            def dst(self, value): return timedelta(0)
        association = association.model_copy(update={"imported_at": NOW.replace(tzinfo=MutatingTimezone())})
        selected = r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(association,), locations=(location,))
        self.assertEqual(project(selected).visible_scope.location_ids, (str(LOCATION),))

    def test_malformed_unrelated_fields_refuse_before_any_timestamp_callback(self):
        calls = []
        class CountingTimezone(tzinfo):
            def utcoffset(self, value):
                calls.append("offset")
                return timedelta(0)
            def dst(self, value): return timedelta(0)
        for kind, changes in (
                ("location", {"start": "0"}), ("location", {"start": False}),
                ("location", {"kind": "PRIVATE_KIND"}), ("location", {"encoding": False}),
                ("location", {"association_id": str(ASSOCIATION)}),
                ("artifact", {"bytes": True}), ("artifact", {"sha256": "PRIVATE_HASH"}),
                ("provenance", {"source_revision": NOW}), ("provenance", {"source_revision": 0}),
                ("provenance", {"source_system": None}),
                ("association", {"original_name": 0}), ("association", {"media_type": False}),
                ("association", {"captured_at_provenance": True}),
                ("association", {"captured_at_original": 0}),
                ("association", {"captured_at_offset": False})):
            artifact, association, location = metadata()
            association = association.model_copy(update={"imported_at": NOW.replace(tzinfo=CountingTimezone())})
            if kind == "location": location = location.model_copy(update=changes)
            elif kind == "artifact": artifact = artifact.model_copy(update=changes)
            elif kind == "provenance":
                association = association.model_copy(update={"provenance": association.provenance.model_copy(update=changes)})
            else: association = association.model_copy(update=changes)
            calls.clear()
            self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
                associations=(association,), locations=(location,)))
            self.assertEqual(calls, [], (kind, tuple(changes)))

    def test_numeric_or_wrong_timestamp_fields_refuse_without_coercion(self):
        for field in ("imported_at", "captured_at"):
            for value in (0, False, "2026-12-02T00:00:00Z", 1.0):
                artifact, association, location = metadata()
                association = association.model_copy(update={field: value})
                self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
                    associations=(association,), locations=(location,)))
        artifact, association, location = metadata()
        unknown = association.model_copy(update={"captured_at": None, "captured_at_original": None,
                                                 "captured_at_offset": None, "captured_at_provenance": "unknown"})
        admitted = r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(unknown,), locations=(location,))
        self.assertEqual(project(admitted).relations[0].state, "metadata_linked_unverified")
        self.refuse(lambda: r.declare_relation_selection(CASE, revision=1, artifacts=(artifact,),
            associations=(unknown.model_copy(update={"imported_at": None}),), locations=(location,)))


if __name__ == "__main__":
    unittest.main()
