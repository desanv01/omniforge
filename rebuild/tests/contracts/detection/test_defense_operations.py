"""Offline local replay, with synthetic commit/rollback and lost acknowledgements."""
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch
from uuid import UUID

from fastapi import APIRouter, FastAPI, Header
from pydantic import ValidationError

from services.api.defense import comparisons, engine, lifecycle, operations as api
from services.api.defense.engine_inputs import MAX_BYTES, encoded
from services.api.defense.store import entry_digest, stale, unavailable
from services.api.errors import Problem

if __package__:
    from . import test_defense_library as library_data, test_defense_lifecycle as queue_data
else:
    import test_defense_library as library_data
    import test_defense_lifecycle as queue_data


class LocalLog(queue_data.ScriptedLog):
    def __init__(self):
        super().__init__()
        self.exposures, self.attachments = set(), {}

    def origin(self, pin, *, limit=MAX_BYTES):
        if pin.association_id in self.attachments:
            raw = self.attachments[pin.association_id]
            if len(raw) > limit or pin.association_revision != 1 or sha256(raw).hexdigest() != pin.sha256:
                stale()
            return raw
        return super().origin(pin, limit=limit)

    def append(self, kind, title, body, *, parent_id=None):
        assert self.writable
        key = UUID(int=2000 + len(self.entries))
        row = dict(id=key, kind=kind, case_id=self.case_id, owner_id=self.owner, title=title,
                   series_id=key, parent_id=parent_id, revision=1, restored=False,
                   created_at=self.conn.now, body=encoded(body))
        row["digest"] = entry_digest(row, body)
        self.entries[key] = row, deepcopy(body)
        return key

    def reveal(self, source, action):
        assert self.writable
        prior = source in self.exposures
        self.exposures.add(source)
        return prior


class Session:
    def __init__(self):
        self.log = LocalLog()
        self.open, self.can_write = False, True
        self.after = None

    @contextmanager
    def transaction(self, *, write=False):
        assert not self.open
        if write and not self.can_write:
            unavailable()
        log = self.log
        log.writable = write
        self.open = True
        before = deepcopy((log.entries, log.exposures, log.conn.operations, log.conn.events))
        try:
            yield log
        except BaseException:
            log.entries, log.exposures, log.conn.operations, log.conn.events = before
            raise
        finally:
            self.open = log.writable = False
        if self.after is not None:
            self.after()

    def interrupt_at(self, operation_id, state, callback):
        def once():
            if self.log.conn.operations[operation_id]["state"] == state:
                self.after = None
                callback()
        self.after = once


def command(session, operation, step, *, key=None):
    return api.step(session, key or f"{operation.generation}-{step}", operation.id,
                    api.Step(expected_generation=operation.generation, step=step))


class LostAcknowledgement(RuntimeError):
    pass


def interrupted():
    raise LostAcknowledgement


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.s = Session()
        self.log = self.s.log
        self.source = self.log.comparison()
        self.request = api.Start(expected_revision=1, expected_case_revision=5, comparison_id=self.source)

    def tearDown(self):
        self.assertFalse(self.s.open)
        self.assertFalse(api._owned)

    def reserve(self):
        p = api.start(self.s, "begin", self.request)
        self.assertEqual(p, api.start(self.s, "begin", self.request))
        self.assertEqual(p.state, "previewed")
        return command(self.s, p, "reserve")

    def test_complete_local_flow_and_idempotent_reopen(self):
        r = self.reserve()
        original = engine.compare
        def evaluate(*args, **kwargs):
            self.assertFalse(self.s.open)
            # Concurrent duplicate submission gets status and never a dispatch.
            self.assertEqual(command(self.s, r, "execute").state, "running")
            with self.assertRaises(Problem):
                command(self.s, r, "execute", key="second")
            return original(*args, **kwargs)
        with patch.object(engine, "compare", side_effect=evaluate) as evaluate_call:
            done = command(self.s, r, "execute")
            self.assertEqual(done.state, "committed")
            self.assertEqual(command(self.s, r, "execute"), done)
            with self.assertRaises(Problem):
                command(self.s, r, "stop", key=f"{r.generation}-execute")
            self.assertEqual(api.listing(self.s), [done])
            self.assertEqual([event.phase for event in api.detail(self.s, done.id).events],
                             ["previewed", "reserved", "running", "staged", "committed"])
            result = api.result(self.s, done.id)
            self.assertEqual(result.id, done.entry_id)
            self.assertEqual(result.rerun_of, self.source)
            self.assertEqual(result.result.result_sha256, done.result_sha256)
            self.assertEqual(result.digest, r.draft.request_sha256)
            self.assertEqual(evaluate_call.call_count, 1)
        self.assertEqual(len(self.log.entries), 2)
        self.log.raw += b" "
        with self.assertRaises(Problem):
            api.result(self.s, done.id)

    def test_interruption_after_claim_and_staging_requires_explicit_recovery(self):
        for state in ("running", "staged"):
            with self.subTest(state=state):
                self.s = Session()
                self.log = self.s.log
                self.assertEqual(self.log.comparison(), self.source)
                r = self.reserve()
                self.s.interrupt_at(r.id, state, interrupted)
                with self.assertRaises(LostAcknowledgement):
                    command(self.s, r, "execute")
                saved = command(self.s, r, "execute")
                self.assertEqual(saved.state, state)
                self.assertEqual(len(self.log.entries), 1)
                with self.assertRaises(Problem):
                    api.result(self.s, r.id)
                paused = command(self.s, saved, "recover")
                self.log.session.binding = "9" * 64
                restarted = command(self.s, paused, "resume")
                self.assertNotEqual(restarted.attempt_id, saved.attempt_id)
                self.assertEqual(command(self.s, restarted, "execute").state, "committed")
                self.assertEqual(len(self.log.entries), 2)

    def test_lost_commit_ack_reconciles_exact_bytes_without_second_dispatch(self):
        r = self.reserve()
        self.s.interrupt_at(r.id, "committed", interrupted)
        with self.assertRaises(LostAcknowledgement):
            command(self.s, r, "execute")
        with patch.object(engine, "compare", side_effect=AssertionError) as operation:
            found = command(self.s, r, "execute")
            self.assertEqual(found.state, "committed")
            self.assertEqual(api.result(self.s, found.id).id, found.entry_id)
            with self.assertRaises(Problem):
                command(self.s, found, "recover")
            operation.assert_not_called()
        self.assertEqual(len(self.log.entries), 2)

    def test_interrupted_worker_stop_recovery_and_local_failure(self):
        r = self.reserve()
        self.s.interrupt_at(r.id, "running", interrupted)
        with self.assertRaises(LostAcknowledgement):
            command(self.s, r, "execute")
        running = api.detail(self.s, r.id).status
        stopping = command(self.s, running, "stop")
        canceled = command(self.s, stopping, "recover")
        self.assertEqual(canceled.state, "canceled")
        p = api.start(self.s, "new", self.request)
        r = command(self.s, p, "reserve", key="new-reserve")
        with patch.object(engine, "compare", side_effect=RuntimeError("private detail")):
            failed = command(self.s, r, "execute", key="new-execute")
        self.assertEqual(failed.state, "failed")
        self.assertNotIn("private detail", failed.model_dump_json())
        self.assertEqual(len(self.log.entries), 1)

    def test_cooperative_stop_and_recovery_refused_while_worker_owned(self):
        r = self.reserve()
        original = engine.compare
        worker_observations = []
        def worker(*args, **kwargs):
            current = api.detail(self.s, r.id).status
            stopped = command(self.s, current, "stop")
            self.assertEqual(stopped.state, "stopping")
            with self.assertRaises(Problem) as caught:
                command(self.s, stopped, "recover")
            worker_observations.append(caught.exception.code)
            return original(*args, **kwargs)
        with patch.object(engine, "compare", side_effect=worker):
            self.assertEqual(command(self.s, r, "execute").state, "canceled")
        self.assertEqual(worker_observations, ["defense_busy"])
        self.assertEqual([e.phase for e in api.detail(self.s, r.id).events][-2:], ["stopping", "canceled"])
        self.assertEqual(len(self.log.entries), 1)

    def test_pause_during_calculation_and_cancel_after_stage(self):
        r = self.reserve()
        original = engine.compare
        worker_observations = []
        def worker(*args, **kwargs):
            paused = command(self.s, api.detail(self.s, r.id).status, "pause")
            with self.assertRaises(Problem) as caught:
                command(self.s, paused, "resume")
            worker_observations.append(caught.exception.code)
            return original(*args, **kwargs)
        with patch.object(engine, "compare", side_effect=worker):
            paused = command(self.s, r, "execute")
        self.assertEqual(worker_observations, ["defense_busy"])
        self.assertEqual(paused.state, "paused")
        r = command(self.s, paused, "resume")
        self.s.interrupt_at(r.id, "staged", lambda: command(self.s, api.detail(self.s, r.id).status, "stop"))
        self.assertEqual(command(self.s, r, "execute").state, "canceled")
        self.assertEqual(len(self.log.entries), 1)
        self.assertFalse(self.log.exposures)

    def test_publication_failure_rolls_back_and_session_loss_cannot_publish(self):
        r = self.reserve()
        with patch.object(lifecycle, "commit", side_effect=LostAcknowledgement):
            with self.assertRaises(LostAcknowledgement):
                command(self.s, r, "execute")
        self.assertEqual(len(self.log.entries), 1)
        self.assertFalse(self.log.exposures)
        staged = api.detail(self.s, r.id).status
        self.assertEqual(staged.state, "staged")
        paused = command(self.s, staged, "recover")
        r = command(self.s, paused, "resume")
        self.s.interrupt_at(r.id, "staged", lambda: setattr(self.log.session, "binding", "f" * 64))
        with self.assertRaises(Problem):
            command(self.s, r, "execute")
        self.assertEqual(len(self.log.entries), 1)
        self.assertFalse(self.log.exposures)

    def test_actor_revision_and_external_guards(self):
        for field in ("expected_revision", "expected_case_revision"):
            with self.assertRaises(Problem):
                api.start(self.s, "bad", self.request.model_copy(update={field: 99}))
        current = self.reserve()
        self.s.can_write = False
        self.assertEqual(api.detail(self.s, current.id).status, current)
        with self.assertRaises(Problem):
            command(self.s, current, "execute")
        self.s.can_write = True
        self.log.session.principal.principal_id = UUID(int=99)
        with self.assertRaises(Problem):
            api.detail(self.s, current.id)
        self.log.session.principal.principal_id = UUID(int=2)
        with self.s.transaction(write=True) as log:
            ext = lifecycle.preview(log, "external", queue_data.external())
        self.assertEqual(api.detail(self.s, ext.id).status, ext)
        for action in ("execute", "resume", "stop", "recover", "reserve", "pause"):
            with self.assertRaises(Problem):
                command(self.s, ext, action)
        with self.assertRaises(Problem):
            api.result(self.s, ext.id)

    def test_saved_library_labels_and_tuning_are_recaptured(self):
        # Produce real library revisions using the existing synthetic writer.
        source = library_data.LibraryTests()
        source.setUp()
        selection = source.selection()
        self.log.attachments = source.log.origins
        self.log.entries = source.log.entries
        self.log.exposures = source.log.exposed
        options = selection.options.model_dump()
        initial = engine.compare(source.raw, selection.baseline.model_dump(), selection.candidate.model_dump(),
                                 options=options, tuning=source.trial, labels={"A": "attack"})
        payload = dict(selection=selection.model_dump(mode="json", exclude_none=True),
                       digest=comparisons._content(selection, initial), prior_exposure=True, result=initial)
        with self.s.transaction(write=True) as log:
            target = log.append("comparison", selection.title, payload)
        self.request = self.request.model_copy(update={"comparison_id": target})
        r = self.reserve()
        self.assertEqual(r.draft.dataset_revision, selection.library.dataset.revision)
        with patch.object(engine, "compare", wraps=engine.compare) as run:
            done = command(self.s, r, "execute")
        self.assertEqual(run.call_args.kwargs["labels"], {"A": "attack"})
        self.assertEqual(run.call_args.kwargs["tuning"], source.trial)
        result = api.result(self.s, done.id)
        self.assertEqual(result.result.rows[0].label, "attack")
        self.assertTrue(result.prior_exposure)

    def test_mount_declares_only_typed_request_controls(self):
        app = FastAPI()
        router = APIRouter()
        api.mount(router, lambda: self.s, None, Header(alias="Idempotency-Key"))
        app.include_router(router)
        paths = app.openapi()["paths"]
        page = paths["/operation-pages/{page}"]["get"]["parameters"][0]
        self.assertEqual((page["name"], page["schema"]["minimum"], page["schema"]["maximum"]), ("page", 1, 82))
        self.assertEqual(set(paths), {"/operations", "/operation-pages/{page}", "/operations/{operation_id}",
                                      "/operations/{operation_id}/steps", "/operations/{operation_id}/result"})
        self.assertEqual(set(paths["/operations"]), {"get", "post"})
        self.assertIn("requestBody", paths["/operations/{operation_id}/steps"]["post"])
        for extra in ({"draft": {}}, {"actor": "owner"}, {"labels": {}}, {"approval": True}):
            with self.assertRaises(ValidationError):
                api.Step.model_validate(dict(step="execute", expected_generation=2, **extra))
