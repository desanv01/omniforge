from dataclasses import replace
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import uuid4

from services.api.contracts import ArtifactAssociation, ArtifactPage
from services.api.providers.artifact_list import ArtifactListContext, ArtifactListError, list_case_artifacts
from services.api.providers import artifact_list


class ArtifactListTests(unittest.TestCase):
    def setUp(self):
        self.case = uuid4()
        self.row = ArtifactAssociation(id=uuid4(), case_id=self.case, artifact_id=uuid4(), source_id=uuid4(),
            sha256="a" * 64, bytes=12, media_type="text/plain", original_name="private-name",
            imported_at=datetime.now(timezone.utc), publication_status="committed", warnings=["private-warning"], revision=1)
        self.page = ArtifactPage(items=[self.row], next_cursor="YWJj")
        self.calls = []
        self.auth = []
        def authority():
            self.auth.append(1)
            return True
        def read(limit, cursor):
            self.calls.append((limit, cursor))
            return self.page
        self.ctx = ArtifactListContext(self.case, authority, read)

    def refused(self, context, arguments, code):
        with self.assertRaises(ArtifactListError) as error:
            list_case_artifacts(context, arguments)
        self.assertEqual(error.exception.code, code)
        self.assertNotIn("private", str(error.exception))

    def test_positive_page_projection_and_exact_paging(self):
        result = list_case_artifacts(self.ctx, {"limit": 2, "cursor": "cHJldg=="})
        self.assertEqual(self.calls, [(2, "cHJldg==")])
        self.assertEqual(len(self.auth), 2)
        self.assertEqual(result.next_cursor, "YWJj")
        self.assertEqual(result.items[0].id, self.row.id)
        self.assertEqual(set(result.items[0].model_dump()),
                         {"id", "artifact_id", "source_id", "sha256", "bytes", "media_type", "revision"})
        self.assertNotIn("private", result.model_dump_json())
        self.row.sha256 = "b" * 64
        self.assertEqual(result.items[0].sha256, "a" * 64)

    def test_initial_and_post_reader_stale_authority(self):
        self.refused(replace(self.ctx, authorize=lambda: False), {}, "forbidden")
        self.assertEqual(self.calls, [])
        decision = iter([True, False])
        self.refused(replace(self.ctx, authorize=lambda: next(decision)), {}, "forbidden")
        self.assertEqual(len(self.calls), 1)
        def fail():
            raise RuntimeError("private-authority")
        self.refused(replace(self.ctx, authorize=fail), {}, "forbidden")

    def test_wrong_case_and_unpublished_rows_refuse_whole_page(self):
        for changed in ({"case_id": uuid4()}, {"publication_status": "pending"}, {"publication_status": "failed"}):
            self.page = ArtifactPage(items=[self.row.model_copy(update=changed)], next_cursor=None)
            self.refused(self.ctx, {}, "invalid_page")

    def test_arguments_reject_scope_overrides_and_excess_limits(self):
        for value in ({"case_id": str(self.case)}, {"token": "private"}, {"limit": 101},
                      {"limit": True}, {"cursor": "x" * 101}, {"cursor": "bad/cursor"}):
            self.refused(self.ctx, value, "invalid_arguments")
        self.assertEqual(self.calls, [])

    def test_malformed_page_bounds_cursor_rows_and_no_partial_success(self):
        cases = [None, {"items": []}, ArtifactPage(items=[self.row, self.row], next_cursor=None),
                 ArtifactPage(items=[], next_cursor="YWJj"),
                 ArtifactPage(items=[self.row], next_cursor="bad/cursor"),
                 ArtifactPage(items=[self.row.model_copy(update={"bytes": True})], next_cursor=None),
                 ArtifactPage(items=[self.row.model_copy(update={"sha256": "x"})], next_cursor=None),
                 ArtifactPage(items=[self.row.model_copy(update={"media_type": "bad\nvalue"})], next_cursor=None)]
        for page in cases:
            self.page = page
            self.refused(self.ctx, {}, "invalid_page")
        self.page = ArtifactPage(items=[self.row, self.row.model_copy(update={"id": uuid4()})], next_cursor=None)
        self.refused(self.ctx, {"limit": 1}, "invalid_page")
        self.page = ArtifactPage(items=[self.row], next_cursor="YWJj")
        self.refused(self.ctx, {"cursor": "YWJj"}, "invalid_page")

    def test_empty_terminal_page_and_sanitized_reader_failure(self):
        self.page = ArtifactPage(items=[], next_cursor=None)
        self.assertEqual(list_case_artifacts(self.ctx, {}).items, ())
        def fail(*args):
            raise RuntimeError("private-reader-path")
        self.refused(replace(self.ctx, read_page=fail), {}, "reader_failed")

    def test_page_cursor_and_items_snapshot_survives_validation_mutation(self):
        original_parse = artifact_list.parse_tool_arguments
        original_id = self.row.id
        def mutate_page(name, arguments):
            result = original_parse(name, arguments)
            if "cursor" in arguments:
                self.page.next_cursor = "private-invalid/cursor"
                self.page.items = [self.row] * 101
            return result
        with patch.object(artifact_list, "parse_tool_arguments", side_effect=mutate_page):
            result = list_case_artifacts(self.ctx, {"limit": 1})
        self.assertEqual(result.next_cursor, "YWJj")
        self.assertEqual(len(result.items), 1)
        self.assertEqual(result.items[0].id, original_id)

    def test_row_validation_uses_one_scalar_snapshot(self):
        original_validate = artifact_list.PublishedArtifact.model_validate
        original_id = self.row.id
        def mutate_source(values):
            self.row.case_id = uuid4()
            self.row.publication_status = "pending"
            self.row.sha256 = "b" * 64
            self.row.id = uuid4()
            return original_validate(values)
        with patch.object(artifact_list.PublishedArtifact, "model_validate", side_effect=mutate_source):
            result = list_case_artifacts(self.ctx, {})
        self.assertEqual(result.items[0].id, original_id)
        self.assertEqual(result.items[0].sha256, "a" * 64)
        self.assertEqual(len(self.auth), 2)


if __name__ == "__main__":
    unittest.main()
