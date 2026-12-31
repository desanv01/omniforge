"""No sockets, native vault or actual profiles. Only invented test values."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID
import ssl

from pydantic import ValidationError

from adapters.secrets.flash import CredentialUnavailable
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue
from services.api.defense import source_connector as connector, source_transport as transport
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.defense.lifecycle_models import Status
from services.api.defense.source_vault import SplunkKeys, SplunkStore


NOW = datetime(2025, 1, 1, 12, tzinfo=timezone.utc)
READ = connector.Read(channel="audit", start="2025-01-01T09:00:00.123456Z", end="2025-01-01T10:00:00Z")
LEAF = b"imaginary certificate"
PROFILE = connector.Profile(source_id="training", revision=1, host="training.invalid", port=8089,
                            leaf_sha256=sha256(LEAF).hexdigest(), server_guid=UUID(int=100),
                            product_version="10.6.0", account="example-reader", readonly_role="evidence_reader",
                            index="training", audit_sourcetype="audit", alert_sourcetype="alerts",
                            credential_generation=1)
TOKEN = b"dummy-local-test-value"
DATA = b'{"preview":false,"lastrow":true}\n'


class Memory:
    def __init__(self):
        self.values = {}
        self.locked = False
        self.unavailable = False
        self.interrupt = False

    @contextmanager
    def lock(self, directory):
        if self.locked:
            raise RuntimeError()
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def get(self, ref):
        if self.unavailable:
            raise SecretStoreError("unavailable")
        if ref not in self.values:
            raise SecretStoreError("missing")
        return SecretValue(self.values[ref])

    def put(self, ref, value):
        self.values[ref] = value.reveal()
        if self.interrupt:
            raise RuntimeError("discarded local failure")

    def delete(self, ref):
        return self.values.pop(ref, None) is not None


class FixtureKeys(SplunkKeys):
    def __init__(self):
        memory = Memory()
        super().__init__(Path("fixture"), PROFILE.source_pin, ports=memory, store=memory)
        self.binding = dict(owner="test", generation=0, active=None, retiring=None, pending=None, version=1)

    def _owner(self):
        return "test"

    def _state(self, owner):
        return self.binding.copy()

    def _replace(self, previous, **changes):
        assert previous == self.binding and self._ports.locked
        self.binding.update(changes)
        return self.binding.copy()


def entry(**fields):
    return encoded({"entry": [{"name": "display-only", "content": fields}]})


class Adapter:
    def __init__(self):
        self.claimed = False
        self.stale = False
        self.calls = []
        self.opens = self.closes = 0
        self.peer = connector.Peer(PROFILE.host, PROFILE.port, PROFILE.leaf_sha256, True)
        self.bodies = [entry(guid=str(PROFILE.server_guid), version=PROFILE.product_version),
                       entry(username=PROFILE.account, roles=[PROFILE.readonly_role], capabilities=["search"]),
                       DATA]

    def claim(self, draft):
        if self.claimed:
            raise RuntimeError()
        self.claimed = True
        return Status(id=UUID(int=1), attempt_id=UUID(int=2), draft=draft, generation=3,
                      state="running", external=True, outstanding=True, abandoned=False,
                      current_session=True, expires_at=NOW + timedelta(minutes=1), updated_at=NOW,
                      result_sha256=None, approval_digest=None, entry_id=None)

    def current(self, status):
        return status.model_copy(update={"current_session": not self.stale})

    @contextmanager
    def open(self, profile, request, deadline):
        self.opens += 1
        try:
            yield self
        finally:
            self.closes += 1

    def exchange(self, method, path, data, key, limit, deadline):
        assert key.reveal() == TOKEN
        self.calls.append((method, path, data))
        return connector.Reply(200, self.bodies[len(self.calls) - 1], True)


def scripted():
    return connector.ScriptedPeer(PROFILE, tuple(Adapter().bodies))


class Socket:
    server_hostname = PROFILE.host
    context = SimpleNamespace(check_hostname=True, verify_mode=ssl.CERT_REQUIRED)

    def version(self):
        return "TLSv1.3"

    def getpeercert(self, binary_form):
        return LEAF

    def settimeout(self, duration):
        assert 0 < duration <= 20

    def makefile(self, mode):
        return BytesIO(self.wire)


def response(body, *, status=200, headers=b"", framing=None):
    frame = framing if framing is not None else b"Content-Length: %d\r\n" % len(body)
    return (b"HTTP/1.1 %d Test\r\nContent-Type: application/json\r\n" % status +
            headers + frame + b"\r\n" + body)


class FakeHTTPS:
    def __init__(self, wires):
        self.wires = iter(wires)
        self.sock = None
        self.calls = []
        self.closed = self.connected = 0

    def connect(self):
        self.connected += 1
        self.sock = Socket()

    def request(self, method, path, body, headers):
        assert self.auto_open == 0 and headers["Authorization"] == b"Bearer " + TOKEN
        self.calls.append((method, path, body))

    def getresponse(self):
        self.sock.wire = next(self.wires)
        result = self.response_class(self.sock)
        result.begin()
        return result

    def close(self):
        self.closed += 1


class ConnectorTests(TestCase):
    def setUp(self):
        presence = patch("adapters.secrets.flash._present", return_value=True)
        presence.start()
        self.addCleanup(presence.stop)
        self.keys = FixtureKeys()
        self.keys.change("enroll", hidden_input=lambda: SecretValue(TOKEN))
        self.port = Adapter()
        self.plan = connector.preview(PROFILE, READ, 7, NOW, availability="simulation_only")

    def run_once(self, request=READ, **changes):
        params = dict(claim=self.port.claim, current=self.port.current, now=lambda: NOW)
        params.update(changes)
        adapter = params.pop("transport", self.port)
        script = scripted() if adapter is not None else None
        # Isolated protocol doubles exercise framing and lease behavior. The
        # service cannot pass in an arbitrary transport or a credential port.
        with patch.object(connector.ScriptedPeer, "open", side_effect=adapter.open if adapter else None), \
                patch.object(connector.ScriptedPeer, "lease", side_effect=self.keys.lease):
            return connector.perform(PROFILE, request, params.pop("approved", self.plan), script=script, **params)

    def test_no_disabled_or_arbitrary_simulation_dispatch(self):
        unavailable = connector.preview(PROFILE, READ, 7, NOW)
        self.assertNotEqual(unavailable.draft.request_sha256, self.plan.draft.request_sha256)
        for plan, script in ((unavailable, scripted()), (self.plan, self.port),
                             (self.plan, self.keys), (self.plan, transport.DirectHTTPS())):
            with self.assertRaisesRegex(EngineError, "source_disabled"):
                connector.perform(PROFILE, READ, plan, script=script, claim=self.port.claim,
                                  current=self.port.current, now=lambda: NOW)
        self.assertFalse(self.port.claimed)
        self.assertFalse(self.port.calls)

    def test_closed_preview_and_two_probe_check_without_search(self):
        check = connector.Check()
        plan = connector.preview(PROFILE, check, 7, NOW, availability="simulation_only")
        self.assertEqual(plan.draft.action, "splunk_check")
        self.assertIsNone(self.run_once(check, approved=plan).original)
        self.assertEqual([p for _, p, _ in self.port.calls], [connector.INFO, connector.SELF])
        self.assertEqual((self.port.opens, self.port.closes), (1, 1))
        self.assertNotIn(TOKEN.decode(), self.plan.model_dump_json())
        for key in ("host", "query", "credential", "url"):
            with self.assertRaises(ValidationError):
                connector.Read(**READ.model_dump(), **{key: "other"})
        with self.assertRaises(ValidationError):
            connector.Profile(**{**PROFILE.model_dump(), "host": "training.invalid/path"})
        with self.assertRaises(EngineError):
            connector.preview(PROFILE, READ, 7, NOW - timedelta(days=1))

    def test_request_pins_and_one_attempt(self):
        with self.assertRaises(EngineError):
            self.run_once(transport=None)
        with self.assertRaises(EngineError):
            self.run_once(READ.model_copy(update={"channel": "alert"}))
        self.assertFalse(self.port.claimed)
        result = self.run_once()
        self.assertEqual(result.original, DATA)
        self.assertNotIn("lastrow", repr(result))
        self.assertEqual(self.port.calls[-1][:2], ("POST", connector.EXPORT))
        self.assertIn(b"earliest_time=1735722000.123456", self.port.calls[-1][2])
        self.assertIn(b"head+201", self.port.calls[-1][2])
        with self.assertRaises(EngineError):
            self.run_once()
        self.assertEqual(len(self.port.calls), 3)

    def test_decoded_reflection_rejected_before_capture(self):
        def export(value, event_id="one"):
            return encoded(dict(preview=False, lastrow=True, result={
                "event_id": event_id, "_time": READ.start, "_raw": value})) + b"\n"

        escaped = TOKEN.decode().replace("d", r"\u0064", 1)
        # Outer escapes disappear in the export decoder. Inner escapes
        # survive that pass and disappear in the audit field decoder.
        for body in (
                export(TOKEN.decode()),
                export("prefix " + TOKEN.decode()).replace(TOKEN, escaped.encode()),
                export("ordinary", TOKEN.decode()).replace(TOKEN, escaped.encode()),
                export('{"action":"prefix ' + escaped + ' suffix"}'),
                export('{"' + escaped + '":"ordinary"}'),
                export('{"items":[{"action":"' + escaped + '"}]}')):
            self.port = Adapter()
            self.port.bodies[-1] = body
            with patch.object(connector, "Capture") as capture, self.assertRaises(EngineError) as refused:
                self.run_once()
            capture.assert_not_called()
            self.assertEqual(refused.exception.code, "source_attempt_unconfirmed")
            self.assertIsNone(refused.exception.__context__)
            self.assertEqual((self.port.closes, len(self.port.calls)), (1, 3))
            self.assertFalse(self.keys._ports.locked)
        self.port = Adapter()
        positive = export(r'{"action":"\u006cogin"}')
        self.port.bodies[-1] = positive
        self.assertEqual(self.run_once().original, positive)

    def test_identity_wrong_privileged_or_changed_never_searches(self):
        for index, body in ((0, entry(guid="other", version=PROFILE.product_version)),
                            (1, entry(username="display-only", roles=[PROFILE.readonly_role], capabilities=["search"])),
                            (1, entry(username=PROFILE.account, roles=[PROFILE.readonly_role],
                                      capabilities=["search", "admin_all_objects"]))):
            self.port = Adapter()
            self.port.bodies[index] = body
            with self.assertRaises(EngineError):
                self.run_once()
            self.assertEqual((len(self.port.calls), self.port.closes), (index + 1, 1))
        self.port = Adapter()
        self.port.peer = connector.Peer(PROFILE.host, PROFILE.port, "f" * 64, True)
        with self.assertRaises(EngineError):
            self.run_once()
        self.assertFalse(self.port.calls)

    def test_expiry_cancellation_and_uncertainty(self):
        with self.assertRaises(EngineError):
            self.run_once(clock=iter([1, 21]).__next__)
        self.assertEqual(self.port.opens, 0)
        self.port = Adapter()
        with self.assertRaises(EngineError):
            self.run_once(now=lambda: NOW + timedelta(minutes=1))
        self.assertFalse(self.port.calls)
        self.port = Adapter()
        send = self.port.exchange

        def canceled(*args):
            self.port.stale = True
            return send(*args)

        self.port.exchange = canceled
        with self.assertRaises(EngineError):
            self.run_once()
        self.assertEqual((len(self.port.calls), self.port.closes), (1, 1))
        self.port = Adapter()
        with patch.object(self.port, "exchange", side_effect=RuntimeError("private data")) as refused:
            with self.assertRaises(EngineError) as failure:
                self.run_once()
            self.assertIsNone(failure.exception.__context__)
            self.assertNotIn("private", str(failure.exception))
            self.assertEqual(refused.call_count, 1)
        self.assertEqual(self.port.closes, 1)

    def test_vault_separation_rotation_recovery_and_lock(self):
        ref = CredentialRef(self.keys.binding["active"])
        self.assertNotEqual(SplunkStore._target(ref), ref.target)
        self.assertNotIn(TOKEN.decode(), str(self.keys.binding))
        with self.keys.lease(1) as secret:
            with self.assertRaises(CredentialUnavailable):
                self.keys.change("remove")
            self.assertEqual(secret.reveal(), TOKEN)
        with self.assertRaises(SecretStoreError):
            secret.reveal()
        self.keys._ports.interrupt = True
        with self.assertRaises(CredentialUnavailable):
            self.keys.change("rotate", hidden_input=lambda: SecretValue(b"dummy-replacement"))
        self.assertEqual(self.keys.status().state, "needs_reconciliation")
        self.keys._ports.interrupt = False
        self.assertEqual(self.keys.change("recover").state, "ready")
        self.assertEqual(len(self.keys._ports.values), 1)
        self.assertEqual(self.keys.change("rotate", hidden_input=lambda: SecretValue(b"test-next")).generation, 2)
        with self.assertRaises(EngineError):
            self.run_once()
        self.assertEqual(self.port.opens, 0)
        self.keys._ports.unavailable = True
        self.assertEqual(self.keys.status().state, "unavailable")
        self.keys._ports.unavailable = False
        self.assertEqual(self.keys.change("remove").generation, 3)
        self.assertFalse(self.keys._ports.values)

    def direct(self, connection, **changes):
        with patch.object(transport, "_context", return_value=object()), patch.object(
                transport.http.client, "HTTPSConnection", return_value=connection) as factory:
            result = self.run_once(transport=transport.DirectHTTPS(), **changes)
            self.assertEqual(factory.call_args.args, (PROFILE.host, PROFILE.port))
            return result

    def test_same_tick_deadline_never_exceeds_operation_budget(self):
        tick = 44.001
        end = tick + connector.TIMEOUT
        self.assertGreater(end - tick, connector.TIMEOUT)
        con = FakeHTTPS([response(body) for body in self.port.bodies])
        with patch.object(transport, "monotonic", return_value=tick):
            self.assertEqual(transport._remaining(end), connector.TIMEOUT)
            self.assertEqual(self.direct(con, clock=lambda: tick).original, DATA)
        self.assertEqual((con.connected, con.closed, len(con.calls)), (1, 1, 3))
        with patch.object(transport, "monotonic", return_value=end):
            with self.assertRaises(ValueError):
                transport._remaining(end)

    def test_tls_transport_with_real_http_framing_in_memory(self):
        chunked = b"%x\r\n" % len(DATA) + DATA + b"\r\n0\r\n\r\n"
        con = FakeHTTPS([response(b) for b in self.port.bodies[:2]] + [
            response(chunked, framing=b"Transfer-Encoding: chunked\r\n")])
        self.assertEqual(self.direct(con).original, DATA)
        self.assertEqual((con.connected, con.closed, len(con.calls)), (1, 1, 3))

    def test_exact_chunk_separator_before_data_and_terminal_sizes(self):
        first, last = DATA[:3], DATA[3:]
        for middle, final in ((b"\r\n", b"\r\n"), (b"xx", b"\r\n"), (b"\r\n", b"xx"),
                              (b"\n\r", b"\r\n"), (b"\r\n", b"\r ")):
            self.port = Adapter()
            chunked = (b"3\r\n" + first + middle + b"%x\r\n" % len(last) + last + final + b"0\r\n\r\n")
            con = FakeHTTPS([response(b) for b in self.port.bodies[:2]] + [
                response(chunked, framing=b"Transfer-Encoding: chunked\r\n")])
            if middle == final == b"\r\n":
                self.assertEqual(self.direct(con).original, DATA)
            else:
                with self.assertRaises(EngineError) as refused:
                    self.direct(con)
                self.assertEqual(refused.exception.code, "source_attempt_unconfirmed")
            self.assertIs(con.response_class, transport._Response)
            self.assertEqual((con.connected, con.closed, len(con.calls)), (1, 1, 3))

    def test_single_address_no_network_fallback(self):
        socket = transport.socket
        choices = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (name, PROFILE.port))
                   for name in ("example-first.invalid", "example-second.invalid")]
        address = (PROFILE.host, PROFILE.port)
        connect = transport._one_address(PROFILE, transport.monotonic() + 20)
        with patch.object(socket, "getaddrinfo", return_value=choices) as lookup, patch.object(
                socket, "socket") as make:
            make.return_value.connect.side_effect = OSError()
            with self.assertRaises(OSError):
                connect(address)
            with self.assertRaises(ValueError):
                connect(address)
            self.assertEqual((make.call_count, lookup.call_count), (1, 1))
            make.return_value.connect.assert_called_once_with(choices[0][-1])
            make.return_value.close.assert_called_once_with()

    def test_bad_certificate_headers_and_partial_bytes_refuse_without_retry(self):
        con = FakeHTTPS([])
        with patch.object(Socket, "getpeercert", return_value=b"substitution"), self.assertRaises(EngineError):
            self.direct(con)
        self.assertEqual((con.calls, con.closed), ([], 1))
        for bad in (response(b"{}", status=302), response(b"{}", status=403),
                    response(b"{}", headers=b"Location: https://example.invalid\r\n"),
                    response(b"{}", headers=b"Content-Length: 2\r\n"),
                    response(b"{}", headers=b"Content-Encoding: gzip\r\n"),
                    response(b"{}", framing=b"Content-Length: 70000\r\n"),
                    response(self.port.bodies[0], framing=b"Content-Length: 5000\r\n"),
                    response(b"2\r\n{}\r\n0\r\n", framing=b"Transfer-Encoding: chunked\r\n")):
            self.port = Adapter()
            con = FakeHTTPS([bad])
            with self.assertRaises(EngineError):
                self.direct(con)
            self.assertEqual((con.connected, con.closed, len(con.calls)), (1, 1, 1))
