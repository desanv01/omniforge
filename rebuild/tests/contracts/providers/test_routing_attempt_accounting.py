import sqlite3
import json
from contextlib import closing
import tempfile
from pathlib import Path
from dataclasses import replace
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget
from adapters.models.routing_gateway import Attempt, GatewayResult, _usage
from adapters.models.routing_attempt_accounting import Snapshot, reconcile, restore, usage, admission
from tests.contracts.providers import test_routing_gateway as scripted

response = scripted.response


class AccountingTests(unittest.TestCase):
    def setUp(self):
        self.run, self.profile = uuid4(), uuid4()
        self.base = Snapshot(run_id=self.run, revision=2,
                             budget=Budget(calls=3, input_tokens=10000, output_tokens=600, wall_seconds=10, tool_bytes=0),
                             profiles=((self.profile, 1),))

    def attempt(self, ordinal=1, pending=False, count=20):
        return Attempt(ordinal, "investigator", self.profile, 1, True, None,
                       _usage(True, 1200, 100, None if pending else response(count, 5)),
                       "pending" if pending else "final")

    def merge(self, rows, snapshot=None, round_number=1, **kwargs):
        return reconcile(snapshot or self.base, run_id=kwargs.get("run_id", self.run),
                         revision=kwargs.get("revision", 2), round_number=round_number,
                         result=GatewayResult(tuple(rows), _usage(), "succeeded", None))

    def test_replay_and_finalization_one_record_no_wrapper_double_count(self):
        pending = self.merge([self.attempt(pending=True)])
        self.assertEqual(admission(pending, elapsed_seconds=1, canceled=False).reason, "pending")
        self.assertEqual(usage(pending).calls, 1)
        final = self.merge([self.attempt()], pending)
        self.assertEqual(len(final.records), 1)
        self.assertEqual(self.merge([self.attempt()], final), final)
        self.assertEqual((usage(final).calls, usage(final).charged_input, usage(final).input_tokens.value), (1, 1200, 20))
        next_round = self.merge([self.attempt()], final, round_number=2)
        state = admission(next_round, elapsed_seconds=3, canceled=False)
        self.assertEqual((state.remaining.calls, state.remaining.input_tokens, state.remaining.output_tokens), (1, 7600, 400))

    def test_unknown_and_overrun_preserved_and_admission_closed(self):
        first = replace(self.attempt(pending=True), status="final", error="provider_timeout")
        state = self.merge([first, self.attempt(2, count=20000)])
        total = usage(state)
        self.assertIsNone(total.input_tokens.value)
        self.assertEqual(total.known_input_subtotal, 20000)
        self.assertEqual(total.charged_input, 21200)
        self.assertEqual(admission(state, elapsed_seconds=1, canceled=False).reason, "budget")
        self.assertEqual(admission(state, elapsed_seconds=10, canceled=False).reason, "deadline")
        self.assertEqual(admission(state, elapsed_seconds=1, canceled=True).reason, "canceled")

    def test_gaps_duplicates_foreign_revision_and_final_mutation_refuse(self):
        for rows, kwargs in (([self.attempt(2)], {}), ([self.attempt(), self.attempt()], {}),
                             ([self.attempt()], {"round_number": 2}), ([self.attempt()], {"run_id": uuid4()}),
                             ([self.attempt()], {"revision": 3}),
                             ([replace(self.attempt(), revision=7)], {}),
                             ([replace(self.attempt(), profile_id=uuid4())], {})):
            with self.assertRaises(ValueError):
                self.merge(rows, **kwargs)
        final = self.merge([self.attempt()])
        with self.assertRaises(ValueError):
            self.merge([self.attempt(count=21)], final)
        with self.assertRaises(ValueError):
            self.merge([self.attempt(pending=True)], final)
        with self.assertRaises(ValueError):
            self.merge([self.attempt()], self.merge([self.attempt(pending=True)]), round_number=2)

    def test_owned_sqlite_snapshot_survives_close_restart_pending(self):
        pending = self.merge([self.attempt(pending=True)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic-accounting.sqlite"
            with closing(sqlite3.connect(path)) as conn, conn:
                conn.execute("create table snapshot (id integer primary key, payload blob not null)")
                conn.execute("insert into snapshot values (1, ?)", (pending.model_dump_json().encode(),))
            with closing(sqlite3.connect(path)) as conn:
                raw = conn.execute("select payload from snapshot where id=1").fetchone()[0]
            restarted = restore(raw, run_id=self.run, revision=2)
            self.assertEqual(restarted, pending)
            self.assertEqual(admission(restarted, elapsed_seconds=2, canceled=False).reason, "pending")
            self.assertEqual(usage(restarted).charged_input, 1200)
            with self.assertRaises(ValueError):
                restore(raw, run_id=uuid4(), revision=2)

    def test_real_scripted_gateway_fallback_uses_attempts_not_aggregate(self):
        fixture = scripted.GatewayTests()
        fixture.setUp()
        try:
            from adapters.models.deepseek import ProviderFailure
            gateway, scripts = fixture.gateway([ProviderFailure("provider_unavailable"), response(25, 7)])
            result = fixture.run_gateway(gateway)
            base = Snapshot(run_id=self.run, revision=2, budget=fixture.budget,
                            profiles=tuple((profile.id, profile.revision) for profile in fixture.profiles))
            merged = self.merge(result.attempts, base)
            self.assertEqual(usage(merged), replace(result.usage, input_tokens=usage(merged).input_tokens,
                                                  output_tokens=usage(merged).output_tokens))
            self.assertEqual(usage(merged).calls, 2)
            self.assertEqual(self.merge(result.attempts, merged), merged)
        finally:
            fixture.doCleanups()

    def test_forged_restore_provenance_and_reservations_refuse(self):
        for dispatched in (True, False):
            row = self.attempt(pending=True) if dispatched else replace(self.attempt(), dispatched=False, usage=_usage())
            snapshot = self.merge([row])
            for direction in ("input_tokens", "output_tokens"):
                for provenance in ("", "independently verified", "PRIVATE", "not dispatched" if dispatched else "provider reported; not independently metered"):
                    forged = json.loads(snapshot.model_dump_json())
                    forged["records"][0][direction]["provenance"] = provenance
                    with self.subTest(dispatched=dispatched, direction=direction, provenance=provenance), self.assertRaises(ValueError):
                        restore(json.dumps(forged).encode(), run_id=self.run, revision=2)
        for pending in (True, False):
            row = self.attempt(pending=True)
            snapshot = self.merge([row if pending else replace(row, status="final", error="provider_timeout")])
            for name, values in (("input", (0, 1, 1024, 66561)), ("output", (0, 513))):
                for amount in values:
                    forged = json.loads(snapshot.model_dump_json())
                    forged["records"][0]["reserved_" + name] = amount
                    forged["records"][0]["charged_" + name] = amount
                    with self.subTest(pending=pending, name=name, amount=amount), self.assertRaises(ValueError):
                        restore(json.dumps(forged).encode(), run_id=self.run, revision=2)
            self.assertEqual(restore(snapshot.model_dump_json().encode(), run_id=self.run, revision=2), snapshot)
        overrun = self.merge([self.attempt(count=20000)])
        self.assertEqual(usage(restore(overrun.model_dump_json().encode(), run_id=self.run, revision=2)).charged_input, 20000)


if __name__ == "__main__":
    unittest.main()
