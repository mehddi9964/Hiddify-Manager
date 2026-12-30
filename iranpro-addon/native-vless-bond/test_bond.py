import asyncio
import contextlib
import os
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from peer import Hub, Connector, read, public_dial

class BondTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base=Path(self.temp.name)
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                        "-nodes","-days","1","-subj","/CN=iranpro-bond.internal",
                        "-addext","subjectAltName=DNS:iranpro-bond.internal",
                        "-keyout",str(base/"key"),"-out",str(base/"crt")],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.serverctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.serverctx.load_cert_chain(base/"crt",base/"key")
        self.ctx=ssl.create_default_context(cafile=str(base/"crt"))
        self.token=os.urandom(32)
        self.servers=[]
        self.active=set()
        self.lane_writers=[[],[]]
    async def asyncTearDown(self):
        for s in self.servers:s.close()
        for s in self.servers:await s.wait_closed()
        for w in self.active:w.close()
        await asyncio.sleep(.1)
    async def listen(self,fn,**kwargs):
        server=await asyncio.start_server(fn,"127.0.0.1",0,**kwargs)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]
    async def setup(self,one_lane=False):
        async def echo(r,w):
            self.active.add(w)
            try:
                while data:=await r.read(16384):
                    w.write(data);await w.drain()
                w.write_eof()
            finally:w.close();await w.wait_closed();self.active.discard(w)
        dest=await self.listen(echo)
        async def dial(h,p):
            if (h,p)!=("fixture.test",dest):raise ValueError("fixture")
            return await asyncio.open_connection("127.0.0.1",dest)
        hub=Hub(self.token,dial=dial,limit=8)
        ports=[]
        for i in range(2):
            async def accept(r,w,i=i):
                self.lane_writers[i].append(w)
                await hub.handle(r,w,i)
            target_port=await self.listen(accept,ssl=self.serverctx)
            async def proxy(r,w,target_port=target_port):
                local=None
                try:
                    self.assertEqual(await read(r,3),b"\x05\x01\x00")
                    w.write(b"\x05\x00");await w.drain()
                    self.assertEqual(await read(r,4),b"\x05\x01\x00\x03")
                    name=await read(r,(await read(r,1))[0])
                    self.assertEqual(name,b"iranpro-bond.internal")
                    self.assertEqual(await read(r,2),b"\x01\xbb")
                    remote,local=await asyncio.open_connection("127.0.0.1",target_port)
                    w.write(b"\x05\x00\x00\x01"+b"\0"*6);await w.drain()
                    async def copy(src,dst):
                        while data:=await src.read(65536):
                            dst.write(data);await dst.drain()
                    tasks=[asyncio.create_task(copy(r,local)),asyncio.create_task(copy(remote,w))]
                    try:await asyncio.wait(tasks,return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        for task in tasks:task.cancel()
                        await asyncio.gather(*tasks,return_exceptions=True)
                finally:
                    if local:
                        local.close()
                        with contextlib.suppress(OSError):await local.wait_closed()
                    w.close()
                    with contextlib.suppress(OSError):await w.wait_closed()
            ports.append(await self.listen(proxy))
        if one_lane:
            # Close the first SOCKS listener before any connection.
            self.servers[-3].close()
            await self.servers[-3].wait_closed()
        conn=Connector(self.token,self.ctx,ports=ports,limit=8)
        port=await self.listen(conn.handle)
        r,w=await asyncio.open_connection("127.0.0.1",port)
        self.active.add(w)
        w.write(b"\x05\x01\x00");await w.drain()
        self.assertEqual(await read(r,2),b"\x05\x00")
        h=b"fixture.test"
        w.write(b"\x05\x01\x00\x03"+bytes([len(h)])+h+dest.to_bytes(2,"big"));await w.drain()
        self.assertEqual((await read(r,10))[:2],b"\x05\x00")
        for _ in range(100):
            if all(self.lane_writers) or (one_lane and self.lane_writers[1]):break
            await asyncio.sleep(.01)
        return hub,conn,r,w
    async def transfer(self,r,w,data):
        async def send():
            w.write(data);await w.drain()
        await asyncio.gather(send(),self.verify(r,data))
    async def verify(self,r,data):
        self.assertEqual(await asyncio.wait_for(r.readexactly(len(data)),20),data)
    async def test_dual_lane_and_loss(self):
        hub,c,r,w=await self.setup()
        await self.transfer(r,w,os.urandom(1024*1024))
        self.assertTrue(all(self.lane_writers))
        flow=next(iter(hub.flows.values()))
        self.assertTrue(all(x>0 for x in flow.stream.metrics["sent_bytes"]))
        # Kill one channel during a multi-megabyte transfer.
        async def cut():
            await asyncio.sleep(.015)
            self.lane_writers[0][0].transport.abort()
        payload=os.urandom(2*1024*1024)
        await asyncio.gather(self.transfer(r,w,payload),cut())
        w.write_eof()
        self.assertEqual(await asyncio.wait_for(r.read(),10),b"")
        self.assertGreater(flow.stream.metrics["lane_failures"],0)
        self.assertGreater(flow.stream.metrics["sent_bytes"][1],0)
    async def test_start_with_one_lane(self):
        hub,c,r,w=await self.setup(one_lane=True)
        await self.transfer(r,w,os.urandom(256*1024))
        flow=next(iter(hub.flows.values()))
        self.assertEqual(flow.stream.metrics["sent_bytes"][0],0)
        self.assertGreater(flow.stream.metrics["sent_bytes"][1],0)
        w.write_eof()
        self.assertEqual(await asyncio.wait_for(r.read(),10),b"")
    async def test_private_destinations_rejected(self):
        with self.assertRaises(ValueError):await public_dial("127.0.0.1",80,set())
        with self.assertRaises(ValueError):await public_dial("1.1.1.1",25,set())
    async def test_invalid_token(self):
        # TLS is accepted, but invalid authentication cannot create a flow.
        hub=Hub(self.token,dial=lambda *_:None,limit=2)
        async def accept(r,w):await hub.handle(r,w,0)
        p=await self.listen(accept,ssl=self.serverctx)
        r,w=await asyncio.open_connection("127.0.0.1",p,ssl=self.ctx,server_hostname="iranpro-bond.internal")
        w.write(b"IPB3"+b"x"*32);await w.drain()
        self.assertEqual(await asyncio.wait_for(r.read(),5),b"")
        self.assertEqual(hub.flows,{})
        w.close();await w.wait_closed()
if __name__=="__main__":unittest.main()
