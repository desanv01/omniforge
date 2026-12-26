"""The release policy takes precedence over cached availability and old approvals."""
from hashlib import sha256
import threading
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from services.api.errors import Problem
from services.api.review import example, journal
from services.api.workbench.release import project


class ProfileBoundary(TestCase):
    def test_release_hold_denies_new_work_without_touching_runtime(self):
        with (patch.object(example, "_personal_hold", threading.Event()),
              patch.object(example, "_probe", (float("inf"), True)),
              patch.object(example, "_Docker", side_effect=AssertionError)):
            example.hold_for_personal_release()
            example.hold_for_personal_release()
            self.assertFalse(example.available())
            for action in (lambda: journal.preview_data({"kind": "example"}),
                           lambda: example.run(uuid4(), lambda: False)):
                with self.assertRaises(Problem) as failure:
                    action()
                self.assertEqual(failure.exception.code, "example_unavailable")
            report = project(None, None, None, None, None)
            self.assertTrue(any("Training browser disabled" in line for line in report.blockers))
            self.assertEqual(journal.example_preview()["sha256"], sha256(example.PAGE).hexdigest())
