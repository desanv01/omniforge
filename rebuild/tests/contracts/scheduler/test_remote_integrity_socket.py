"""One benign owned socketpair exchange plus deterministic socket-policy fakes."""
from dataclasses import replace
import socket
import struct
import threading
import time
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.scheduler import remote_integrity_socket as s
from infra.scheduler import remote_integrity_framing as f
from infra.scheduler import remote_integrity_worker as w
from test_remote_integrity_worker import Fixture


class Clock:
    def __init__(self):self.now=1000
    def __call__(self):return self.now


class FakeSocket:
    def __init__(self):
        self.fd=42;self.close_count=0;self.shutdowns=0;self.data=b'abc';self.fault=None
    def fileno(self):return self.fd
    def getsockopt(self,level,option,*args):
        if option==socket.SO_TYPE:return socket.SOCK_STREAM
        return struct.pack('@HH' if s.os.name=='nt' else '@ii',1 if self.fault=='linger' else 0,0)
    def getpeername(self):
        if self.fault=='disconnected':raise OSError('not connected')
        return ('synthetic-local',0)
    def setblocking(self,value):self.blocking=value
    def recv(self,size):return self.data[:size]
    def send(self,data):return min(2,len(data))
    def shutdown(self,how):self.shutdowns+=1
    def close(self):
        self.close_count+=1
        if self.fault=='close':raise OSError('unknown close')
        self.fd=-1


class Tests(unittest.TestCase):
    def fake(self,fault=None):
        fixture=Fixture();clock=Clock();peer=[f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))]
        sock=FakeSocket();sock.fault=fault
        with patch.object(s.socket,'socket',FakeSocket):
            stream=s.ConnectedIntegritySocket(sock,peer[0],expected_binding_sha256=f.binding_digest(peer[0]),
                deadline_ns=1000001000,current_peer=lambda:peer[0],clock=clock)
        return stream,sock,clock,peer

    def test_actual_owned_socketpair_fixed_exchange_and_teardown(self):
        # Only physical resource scope in this module; no listener/connect/address input.
        left,right=socket.socketpair()
        fixture=Fixture();fixture.clock=time.monotonic_ns
        now=time.monotonic_ns();deadline=now+900000000
        fixture.lease=replace(fixture.lease,expires_ns=now+1000000000)
        fixture.request=replace(fixture.request,lease_sha256=w.lease_digest(fixture.lease))
        fixture.worker=w.RemoteIntegrityWorker(fixture.identity,fixture.lease,
            expected_identity_sha256=fixture.pin,clock=time.monotonic_ns)
        binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        pin=f.binding_digest(binding);client=None;server=None;thread=None;out=[];errors=[]
        try:
            client=s.ConnectedIntegritySocket(left,binding,expected_binding_sha256=pin,
                deadline_ns=deadline,current_peer=lambda:binding)
            server=s.ConnectedIntegritySocket(right,binding,expected_binding_sha256=pin,
                deadline_ns=deadline,current_peer=lambda:binding)
            channel=fixture.channel()
            def serve():
                try:
                    out.append(f.serve_one(f.Framing(server,binding,expected_binding_sha256=pin,deadline_ns=deadline),channel))
                except BaseException as error:errors.append(type(error).__name__)
            thread=threading.Thread(target=serve,name='fixed-integrity-owned-socketpair',daemon=True)
            thread.start()
            result=w.exchange_integrity(f.StreamExchangePort(f.Framing(client,binding,
                expected_binding_sha256=pin,deadline_ns=deadline)),fixture.request,fixture.lease,
                expected_identity_sha256=fixture.pin)
            thread.join(2)
            self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
            self.assertEqual(result.status,'verified');self.assertIsNotNone(result.receipt)
            self.assertEqual(out,[f.ServeResult('response_written',True,True)])
            self.assertEqual(fixture.worker.executions,1);self.assertEqual(fixture.worker.active_channels,0)
            self.assertEqual((left.fileno(),right.fileno()),(-1,-1))
            self.assertEqual((client.close_attempts,server.close_attempts),(1,1))
        finally:
            if client is not None:client.close()
            else:left.close()
            if server is not None:server.close()
            else:right.close()
            if thread is not None:thread.join(2)
        self.assertEqual((client.close_attempts,server.close_attempts),(1,1))

    def test_partial_io_halfclose_eof_and_exact_once_close(self):
        stream,sock,_,_=self.fake()
        with patch.object(s.select,'select',side_effect=lambda r,w,x,t:(r,w,[])):
            self.assertEqual(stream.read(2,1000001000,lambda:False),b'ab')
            self.assertEqual(stream.write(b'abc',1000001000,lambda:False),2)
            stream.finish_write(1000001000,lambda:False);self.assertEqual(sock.shutdowns,1)
            with self.assertRaises(s.SocketStreamError):stream.write(b'a',1000001000,lambda:False)
            with self.assertRaises(s.SocketStreamError):stream.finish_write(1000001000,lambda:False)
            sock.data=b'';self.assertEqual(stream.read(1,1000001000,lambda:False),b'')
        self.assertTrue(stream.close().closed);self.assertTrue(stream.close().closed)
        self.assertEqual(sock.close_count,1)

    def test_stalled_io_deadline_and_poll_ceiling(self):
        stream,sock,clock,_=self.fake();waits=[]
        def stalled(r,w,x,timeout):waits.append(timeout);clock.now+=20000000;return [],[],[]
        with patch.object(s.select,'select',side_effect=stalled):
            with self.assertRaises(s.SocketStreamError):stream.read(1,40001000,lambda:False)
        self.assertTrue(all(0<t<=s.POLL_SECONDS for t in waits));self.assertEqual(len(waits),2)
        self.assertTrue(stream.close().closed)

    def test_cancellation_current_binding_and_backward_clock(self):
        for mode in ('cancel','peer','clock'):
            stream,sock,clock,peer=self.fake()
            def changed(r,w,x,timeout):
                if mode=='peer':peer[0]=replace(peer[0],connection_id=UUID(int=99))
                if mode=='clock':clock.now=0
                return r,w,[]
            calls=[False]
            def canceled():
                if mode=='cancel':calls[0]=not calls[0];return not calls[0]
                return False
            with patch.object(s.select,'select',side_effect=changed):
                with self.assertRaises(s.SocketStreamError):stream.read(1,1000001000,canceled)
            self.assertTrue(stream.close().closed);self.assertEqual(sock.close_count,1)

    def test_close_failure_retained_unknown_no_retry(self):
        stream,sock,_,_=self.fake();sock.fault='close'
        with self.assertRaises(OSError):stream.close()
        self.assertFalse(stream.close().closed);self.assertEqual(sock.close_count,1)

    def test_connected_plain_socket_linger_and_identity_admission(self):
        for fault in ('linger','disconnected'):
            with self.assertRaises((s.SocketStreamError,OSError)):self.fake(fault)
        fixture=Fixture();binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        with self.assertRaises(s.SocketStreamError):s.ConnectedIntegritySocket(object(),binding,
            expected_binding_sha256=f.binding_digest(binding),deadline_ns=time.monotonic_ns()+1000,current_peer=lambda:binding)

    def test_size_boolean_and_deadline_extension_refused(self):
        stream,_,_,_=self.fake()
        for size in (0,True,s.MAX_IO_BYTES+1):
            with self.assertRaises(s.SocketStreamError):stream.read(size,1000001000,lambda:False)
        with self.assertRaises(s.SocketStreamError):stream.write(bytearray(b'a'),1000001000,lambda:False)
        with self.assertRaises(s.SocketStreamError):stream.read(1,1000001001,lambda:False)
        stream.close()


if __name__=='__main__':unittest.main()
