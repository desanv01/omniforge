"""Real byte-stream framing in memory; no socket/listener/child process."""
from dataclasses import replace
import io
import unittest
from uuid import UUID

from infra.scheduler import remote_integrity_framing as f
from infra.scheduler import remote_integrity_worker as w
from test_remote_integrity_worker import Fixture


class Stream:
    def __init__(self,binding,incoming,*,chunk=7):
        self.binding=binding;self.input=io.BytesIO(incoming);self.output=io.BytesIO()
        self.chunk=chunk;self.closes=0;self.finished=0;self.ops=[];self.fault=None;self.hook=None
    def peer_binding(self):return self.binding
    def read(self,size,deadline,canceled):
        self.ops.append(('read',size,deadline))
        if self.hook:self.hook()
        if self.fault=='interrupt':raise KeyboardInterrupt('private control')
        if self.fault=='bad_read':return bytearray(b'x')
        return self.input.read(min(size,self.chunk))
    def write(self,data,deadline,canceled):
        self.ops.append(('write',len(data),deadline))
        if self.hook:self.hook()
        if self.fault=='zero_write':return 0
        if self.fault=='bool_write':return True
        if self.fault=='lost_write':raise ConnectionError('private detail')
        return self.output.write(data[:self.chunk])
    def finish_write(self,deadline,canceled):self.finished+=1
    def close(self):
        self.closes+=1;self.input.close()
        return f.StreamClosed(self.binding.connection_id,self.fault!='cleanup')


def frame(data):return len(data).to_bytes(4,'big')+data


class Tests(unittest.TestCase):
    def setup_exchange(self,chunk=7):
        fixture=Fixture()
        binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        pin=f.binding_digest(binding)
        packet=w.encode_request(fixture.request)
        server=Stream(binding,frame(packet),chunk=chunk)
        framing=f.Framing(server,binding,expected_binding_sha256=pin,deadline_ns=900000000,clock=fixture.clock)
        result=f.serve_one(framing,fixture.channel())
        return fixture,binding,pin,server,result

    def client(self,fixture,binding,pin,stream,**kwargs):
        framing=f.Framing(stream,binding,expected_binding_sha256=pin,deadline_ns=900000000,
            clock=fixture.clock,**kwargs)
        port=f.StreamExchangePort(framing)
        result=w.exchange_integrity(port,fixture.request,fixture.lease,expected_identity_sha256=fixture.pin,clock=fixture.clock)
        return result,framing,port

    def test_actual_partial_request_response_and_existing_receipt_verification(self):
        fixture,binding,pin,server,result=self.setup_exchange(chunk=1)
        self.assertEqual(result,f.ServeResult('response_written',True,True))
        client=Stream(binding,server.output.getvalue(),chunk=1)
        receipt,framing,port=self.client(fixture,binding,pin,client)
        self.assertEqual(receipt.status,'verified')
        self.assertIsNotNone(receipt.receipt);self.assertEqual(fixture.worker.executions,1)
        self.assertEqual(client.output.getvalue(),frame(w.encode_request(fixture.request)))
        self.assertEqual((client.closes,server.closes,client.finished,server.finished),(1,1,1,1))
        self.assertEqual(fixture.worker.active_channels,0)
        with self.assertRaises(f.FramingError):port.exchange(w.encode_request(fixture.request),900000000)
        framing.close();self.assertEqual(client.closes,1)

    def test_truncation_oversize_extra_and_invalid_payload_never_dispatch(self):
        for raw in (b'',b'\0\0',frame(b'bad'),(f.MAX_REQUEST+1).to_bytes(4,'big'),frame(b'x')+b'extra'):
            fixture=Fixture();binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
            stream=Stream(binding,raw)
            framing=f.Framing(stream,binding,expected_binding_sha256=f.binding_digest(binding),
                deadline_ns=900000000,clock=fixture.clock)
            result=f.serve_one(framing,fixture.channel())
            self.assertNotEqual(result.status,'response_written')
            self.assertTrue(result.cleanup_resolved);self.assertTrue(result.worker_cleanup_resolved)
            self.assertEqual(fixture.worker.executions,0);self.assertEqual(fixture.worker.active_channels,0)
            self.assertEqual(stream.closes,1)

    def test_bad_partial_io_and_loss_closes_without_retry(self):
        for fault in ('zero_write','bool_write','lost_write','bad_read'):
            fixture,binding,pin,server,_=self.setup_exchange()
            stream=Stream(binding,server.output.getvalue());stream.fault=fault
            result,_,_=self.client(fixture,binding,pin,stream)
            self.assertIsNone(result.receipt);self.assertEqual(stream.closes,1)
            self.assertLessEqual(stream.finished,1)

    def test_response_truncation_extra_oversize_and_corruption(self):
        fixture,binding,pin,server,_=self.setup_exchange()
        good=server.output.getvalue()
        for raw in (good[:-1],good+b'extra',(f.MAX_RESPONSE+1).to_bytes(4,'big'),frame(b'{}')):
            stream=Stream(binding,raw)
            result,_,_=self.client(fixture,binding,pin,stream)
            self.assertIsNone(result.receipt);self.assertEqual(stream.closes,1)

    def test_identity_admission_mismatch_and_rebind_refuses(self):
        fixture,binding,pin,server,_=self.setup_exchange()
        stream=Stream(binding,server.output.getvalue())
        with self.assertRaises(f.FramingError):f.Framing(stream,binding,expected_binding_sha256='f'*64,deadline_ns=9)
        stream.binding=replace(binding,connection_id=UUID(int=99))
        result,_,_=self.client(fixture,binding,pin,stream)
        self.assertIsNone(result.receipt);self.assertFalse(result.cleanup_resolved)

    def test_cancel_before_mid_io_and_after_close_withholds(self):
        for mode in ('before','mid','close'):
            fixture,binding,pin,server,_=self.setup_exchange();cancel=[mode=='before']
            stream=Stream(binding,server.output.getvalue())
            if mode=='mid':stream.hook=lambda:cancel.__setitem__(0,True)
            if mode=='close':
                original=stream.close
                def close():cancel[0]=True;return original()
                stream.close=close
            result,_,_=self.client(fixture,binding,pin,stream,canceled=lambda:cancel[0])
            self.assertIsNone(result.receipt);self.assertEqual(stream.closes,1)

    def test_exact_deadline_backward_clock_and_late_io_refuse(self):
        for mode in ('before','late','backward'):
            fixture,binding,pin,server,_=self.setup_exchange();stream=Stream(binding,server.output.getvalue())
            if mode=='before':fixture.clock.ns=900000000
            else:stream.hook=lambda: setattr(fixture.clock,'ns',900000000 if mode=='late' else 0)
            result,_,_=self.client(fixture,binding,pin,stream)
            self.assertIsNone(result.receipt);self.assertEqual(stream.closes,1)

    def test_stream_cleanup_unknown_and_worker_cleanup_unknown(self):
        fixture,binding,pin,server,_=self.setup_exchange();stream=Stream(binding,server.output.getvalue());stream.fault='cleanup'
        result,_,_=self.client(fixture,binding,pin,stream)
        self.assertIsNone(result.receipt);self.assertFalse(result.cleanup_resolved)
        fixture=Fixture();binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        stream=Stream(binding,frame(w.encode_request(fixture.request)))
        channel=fixture.channel();original=channel.close;calls=[]
        def close():calls.append(1);original();raise OSError('unknown worker settlement')
        channel.close=close
        result=f.serve_one(f.Framing(stream,binding,expected_binding_sha256=f.binding_digest(binding),
            deadline_ns=900000000,clock=fixture.clock),channel)
        self.assertEqual(len(calls),1);self.assertFalse(result.worker_cleanup_resolved)
        self.assertEqual(stream.output.getvalue(),b'');self.assertEqual(fixture.worker.active_channels,0)

    def test_interrupt_settles_stream_and_worker_then_preserves_control(self):
        fixture=Fixture();binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        stream=Stream(binding,b'');stream.fault='interrupt'
        with self.assertRaises(KeyboardInterrupt):f.serve_one(f.Framing(stream,binding,
            expected_binding_sha256=f.binding_digest(binding),deadline_ns=900000000,clock=fixture.clock),fixture.channel())
        self.assertEqual(stream.closes,1);self.assertEqual(fixture.worker.active_channels,0)

    def test_worker_channel_rebound_settlement_is_not_accepted(self):
        fixture=Fixture();binding=f.PeerBinding(UUID(int=55),fixture.identity,w.lease_digest(fixture.lease))
        stream=Stream(binding,frame(w.encode_request(fixture.request)))
        channel=fixture.channel();original=channel.close
        def close():
            settled=original();channel.channel_id=UUID(int=99)
            return replace(settled,channel_id=channel.channel_id)
        channel.close=close
        result=f.serve_one(f.Framing(stream,binding,expected_binding_sha256=f.binding_digest(binding),
            deadline_ns=900000000,clock=fixture.clock),channel)
        self.assertFalse(result.worker_cleanup_resolved)
        self.assertEqual(stream.output.getvalue(),b'')
        self.assertEqual(fixture.worker.active_channels,0);self.assertEqual(stream.closes,1)


if __name__=='__main__':unittest.main()
