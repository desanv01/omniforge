import asyncio
import unittest
from unittest.mock import Mock

from infra.core.transport_diagnostics import observe, serve


class TransportDiagnostics(unittest.TestCase):
    def test_disconnect_is_redacted_and_distinct_from_cancellation_or_application_errors(self):
        loop = asyncio.new_event_loop()
        self.addCleanup(loop.close)
        original, report = Mock(), Mock()
        loop.set_exception_handler(original)
        observe(loop, report)
        reset = ConnectionResetError("private URL")
        reset.winerror = 10054
        lost = "Exception in callback _ProactorBasePipeTransport._call_connection_lost()"
        loop.call_exception_handler({"message": lost, "exception": reset})
        original.assert_not_called()
        report.assert_called_once()
        message = report.call_args.args[0]
        self.assertIn("10054", message)
        self.assertNotIn("private", message)
        for context in ({"message": "application failure", "exception": reset},
                        {"message": lost, "exception": asyncio.CancelledError()},
                        {"message": lost, "exception": ConnectionResetError()}):
            loop.call_exception_handler(context)
            original.assert_called_with(loop, context)
        report.assert_called_once()

    def test_uses_configured_loop_and_settles_it(self):
        listener = object()
        loops = []

        async def run(*, sockets):
            self.assertEqual(sockets, [listener])
            loops.append(asyncio.get_running_loop())
            self.assertIsNotNone(loops[0].get_exception_handler())

        server = Mock(serve=run)
        server.config.get_loop_factory.return_value = asyncio.new_event_loop
        serve(server, listener, Mock())
        self.assertTrue(loops[0].is_closed())
