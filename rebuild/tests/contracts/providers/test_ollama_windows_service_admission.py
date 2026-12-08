from dataclasses import replace
import socket
import struct
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from adapters.models import ollama_windows_service_admission as admission
from adapters.models.ollama_local import (
    CANDIDATE_MANIFEST_SHA256, CANDIDATE_MODEL_BLOB_SHA256, LocalChatProfile, LocalChatRequest,
)
from adapters.models.ollama_loopback_transport import make_ollama_loopback_post
from tests.contracts.providers.test_ollama_loopback_transport import CLIENT, RESPONSE, SERVER, FixedSocket


CLIENT_PID, SERVICE_PID = 1357, 2468
HANDLE = 9876
CREATED = 0x0012345678A0B1C2
IMAGE = r"C:\OwnedSynthetic\local-fixture.exe"
RUN = UUID("f45c2b30-a65d-4855-b941-e642ae88ef93")


def tcp_row(local, remote, pid, state=5, local_ip=0x0100007F, remote_ip=0x0100007F):
    return struct.pack("<6I", state, local_ip, socket.htons(local) | 0xABCD0000,
                       remote_ip, socket.htons(remote) | 0xDCBA0000, pid)


def table(*rows):
    return struct.pack("<I", len(rows)) + b"".join(rows)


CLIENT_ROW = tcp_row(CLIENT[1], SERVER[1], CLIENT_PID)
SERVICE_ROW = tcp_row(SERVER[1], CLIENT[1], SERVICE_PID)


class WindowsServiceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.profile = LocalChatProfile(engine_version="0.0.1", engine_sha256="a" * 64,
                                        manifest_sha256=CANDIDATE_MANIFEST_SHA256,
                                        model_blob_sha256=CANDIDATE_MODEL_BLOB_SHA256)
        self.manifest = admission.WindowsExecutableManifest(IMAGE, "0.0.1", "a" * 64)
        self.run_identity = admission.OwnedWindowsServiceRun(RUN, HANDLE, SERVICE_PID, CREATED)
        self.owner = Mock(return_value=True)
        self.kernel = Mock()
        self.kernel.GetProcessId.return_value = SERVICE_PID
        self.kernel.WaitForSingleObject.return_value = 258
        self.kernel.GetProcessTimes.side_effect = self.report_times
        self.kernel.QueryFullProcessImageNameW.side_effect = self.report_image
        self.ip_helper = Mock()
        self.ip_helper.GetExtendedTcpTable.side_effect = self.report_table
        self.wire_table = table(CLIENT_ROW, SERVICE_ROW)
        self.created = CREATED
        self.image = IMAGE
        self.libraries = Mock(side_effect=[self.kernel, self.ip_helper])
        for patcher in (patch.object(admission.sys, "platform", "win32"),
                        patch.object(admission.os, "getpid", return_value=CLIENT_PID),
                        patch.object(admission.ctypes, "WinDLL", self.libraries, create=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def report_times(self, handle, creation, exited, kernel, user):
        self.assertEqual(handle, HANDLE)
        creation._obj.dwHighDateTime = self.created >> 32
        creation._obj.dwLowDateTime = self.created & 0xFFFFFFFF
        return 1

    def report_image(self, handle, flags, output, count):
        self.assertEqual((handle, flags), (HANDLE, 0))
        output.value = self.image
        count._obj.value = len(self.image)
        return 1

    def report_table(self, output, count, order, address_family, table_class, reserved):
        self.assertEqual((order, address_family, table_class, reserved), (False, socket.AF_INET, 4, 0))
        self.assertGreaterEqual(count._obj.value, len(self.wire_table))
        admission.ctypes.memmove(output, self.wire_table, len(self.wire_table))
        count._obj.value = len(self.wire_table)
        return 0

    def make_gate(self, **changes):
        args = dict(enabled=True, profile=self.profile, manifest=self.manifest, run=self.run_identity,
                    admit_owned_peer=self.owner)
        args.update(changes)
        return admission.make_windows_service_admission(**args)

    def test_transport_sends_only_after_positive_scoped_native_identity(self):
        fake_socket = FixedSocket(RESPONSE)
        owner_calls = []

        def owner(run, manifest, local, peer, remaining):
            self.assertEqual((run, manifest, local, peer), (self.run_identity, self.manifest, CLIENT, SERVER))
            self.assertEqual(fake_socket.connects, [SERVER])
            self.assertFalse(fake_socket.sends)
            self.assertGreater(remaining, 0)
            owner_calls.append(remaining)
            return True

        post = make_ollama_loopback_post(admit_service=self.make_gate(admit_owned_peer=owner))
        with patch.object(socket, "socket", return_value=fake_socket):
            response = post(LocalChatRequest(b'{"synthetic":true}', 2))
        self.assertEqual((response.status, response.body), (200, b"{}"))
        self.assertEqual(len(owner_calls), 2)
        self.assertGreaterEqual(owner_calls[0], owner_calls[1])
        self.assertEqual(len(fake_socket.sends), 1)
        self.assertTrue(fake_socket.closed)
        self.assertEqual(self.libraries.call_args_list[0].args, ("kernel32.dll",))
        self.assertEqual(self.libraries.call_args_list[1].args, ("iphlpapi.dll",))
        self.ip_helper.GetExtendedTcpTable.assert_called_once()

    def test_default_disabled_wrong_platform_or_unowned_peer_fails_before_native_io(self):
        self.assertFalse(admission.make_windows_service_admission()(CLIENT, SERVER, 2))
        gate = self.make_gate()
        for local, peer, seconds in ((SERVER, SERVER, 2), (CLIENT, ("127.0.0.1", 80), 2),
                                     (("192.0.2.10", CLIENT[1]), SERVER, 2), (CLIENT, SERVER, float("inf"))):
            with self.subTest(local=local, peer=peer, seconds=seconds):
                self.assertFalse(gate(local, peer, seconds))
        with patch.object(admission.sys, "platform", "linux"):
            self.assertFalse(gate(CLIENT, SERVER, 2))
        self.owner.assert_not_called()
        self.owner.return_value = 1
        self.assertFalse(gate(CLIENT, SERVER, 2))
        self.libraries.assert_not_called()

    def test_metadata_must_match_profile_and_app_must_supply_positive_run_identity(self):
        for manifest in (replace(self.manifest, engine_sha256="b" * 64), replace(self.manifest, engine_version="0.0.2"),
                         replace(self.manifest, image_path=r"\\host\share\name.exe"),
                         replace(self.manifest, image_path=r"C:\x\..\name.exe"),
                         replace(self.manifest, image_path=r"C:\name.exe:other.exe")):
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                self.make_gate(manifest=manifest)
        for run in (replace(self.run_identity, run_id=UUID(int=0)), replace(self.run_identity, process_handle=0),
                    replace(self.run_identity, creation_filetime=0)):
            with self.subTest(run=run), self.assertRaises(ValueError):
                self.make_gate(run=run)
        with self.assertRaises(ValueError):
            self.make_gate(admit_owned_peer=None)
        self.libraries.assert_not_called()

    def test_same_pid_new_creation_wrong_path_or_dead_process_is_denied(self):
        for created, path, status in ((CREATED + 1, IMAGE, 258), (CREATED, r"C:\Other\local-fixture.exe", 258),
                                      (CREATED, IMAGE, 0)):
            self.created, self.image = created, path
            self.kernel.WaitForSingleObject.return_value = status
            self.libraries.side_effect = [self.kernel, self.ip_helper]
            with self.subTest(created=created, path=path, status=status):
                self.assertFalse(self.make_gate()(CLIENT, SERVER, 2))
        self.ip_helper.GetExtendedTcpTable.assert_not_called()

    def test_ambiguous_foreign_disconnected_or_truncated_tcp_identity_is_denied(self):
        for wire in (table(SERVICE_ROW), table(CLIENT_ROW, SERVICE_ROW, SERVICE_ROW),
                     table(CLIENT_ROW, tcp_row(SERVER[1], CLIENT[1], SERVICE_PID + 1)),
                     table(CLIENT_ROW, tcp_row(SERVER[1], CLIENT[1], SERVICE_PID, state=8)),
                     table(CLIENT_ROW, tcp_row(SERVER[1], CLIENT[1], SERVICE_PID, remote_ip=1)),
                     self.wire_table[:-1]):
            self.wire_table = wire
            self.libraries.side_effect = [self.kernel, self.ip_helper]
            with self.subTest(wire=wire):
                self.assertFalse(self.make_gate()(CLIENT, SERVER, 2))

    def test_post_observation_revocation_and_exit_still_prevent_transport_send(self):
        for revoke in (True, False):
            self.owner.side_effect = [True, not revoke]
            self.kernel.WaitForSingleObject.side_effect = [258, 0]
            self.libraries.side_effect = [self.kernel, self.ip_helper]
            fake_socket = FixedSocket(RESPONSE)
            post = make_ollama_loopback_post(admit_service=self.make_gate())
            with (self.subTest(revoke=revoke), patch.object(socket, "socket", return_value=fake_socket),
                  self.assertRaises(PermissionError)):
                post(LocalChatRequest(b"{}", 2))
            self.assertEqual(fake_socket.sends, [])
            self.assertTrue(fake_socket.closed)


if __name__ == "__main__":
    unittest.main()
