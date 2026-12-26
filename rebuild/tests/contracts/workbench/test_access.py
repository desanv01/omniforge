from unittest import TestCase

from services.api.workbench.access import permits


class Roles(TestCase):
    def test_least_privilege_and_separate_case_checks(self):
        for role in ("owner", "reviewer", "reader", "service"):
            self.assertFalse(permits(role, "read"))
            self.assertFalse(permits(role, "annotate", case_read=True))
            self.assertFalse(permits(role, "future_right", case_read=True, case_write=True, leased=True))
            self.assertEqual(permits(role, "manage"), role == "owner")
            self.assertEqual(permits(role, "restore"), role == "owner")
            self.assertEqual(permits(role, "read", case_read=True), role != "service")
            grant = dict(case_read=True, case_write=True)
            self.assertEqual(permits(role, "annotate", **grant), role in ("reviewer", "owner"))
            self.assertEqual(permits(role, "execute", **grant), role == "owner")
            self.assertFalse(permits(role, "submit_receipt", **grant))
            self.assertEqual(permits(role, "submit_receipt", leased=True, **grant), role == "service")
