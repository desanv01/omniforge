"""No runtime. Check bounded disclosure, authorization races and request-local timing."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from sqlalchemy import create_engine, text

from services.api.errors import Problem
from services.api.workbench import measure, switch


class SwitchProof(unittest.TestCase):
    def setUp(self):
        self.check = Mock()
        self.ctx = SimpleNamespace(principal_id=uuid4())

    def read(self, first, second):
        engine = Mock()
        conn = Mock()
        conn.execute.return_value.all.side_effect = [first, second]
        engine.begin.return_value = Mock(__enter__=Mock(return_value=conn), __exit__=Mock(return_value=False))
        with patch.object(switch, "owner"):
            result = switch.switch_cases(engine, self.ctx, self.check)
        self.assertEqual(conn.execute.call_count, 2)
        self.assertIn("LIMIT 501 FOR SHARE", str(conn.execute.call_args.args[0]))
        return result

    def test_only_public_fields_and_no_overflow(self):
        for count in [0, 1, 16, 17, 20, 21, 500, 501]:
            rows = [SimpleNamespace(id=i, title="training", updated_at=i, review_epoch=uuid4()) for i in range(count)]
            snapshot = self.read(rows, rows)
            self.assertEqual(snapshot["limited"], count > 500)
            self.assertEqual([r["id"] for r in snapshot["items"]], list(range(min(500, count))))
            self.assertNotIn("review_epoch", str(snapshot))
        self.assertEqual(self.check.call_count, 16)

    def test_revocation_and_recreated_grant_and_session_loss(self):
        old = SimpleNamespace(id=1, title="training", updated_at=0, review_epoch=uuid4())
        for changed in [[], [SimpleNamespace(**{**vars(old), "review_epoch": uuid4()})]]:
            with self.assertRaises(Problem) as failure:
                self.read([old], changed)
            self.assertEqual(failure.exception.status, 409)
        self.check.side_effect = [None, Problem(401, "ended", "unauthenticated", "Session ended")]
        with self.assertRaises(Problem) as failure:
            self.read([old], [old])
        self.assertEqual(failure.exception.status, 401)

    def test_no_sql_text_or_identifiers_in_timing(self):
        engine = create_engine("sqlite://")
        remove = measure.observe(engine)
        timing = measure.Timing(0)
        token = measure.current.set(timing)
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 'private evidence'"))
            self.assertEqual(timing.statements, 1)
            self.assertNotIn("private", timing.header())
            self.assertIn('queries;desc="1"', timing.header())
        finally:
            measure.current.reset(token)
            remove()
            engine.dispose()
        self.assertIsNone(measure.current.get())
