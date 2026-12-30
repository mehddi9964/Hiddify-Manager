import asyncio
import os
import unittest
from websockets.legacy.client import connect
from websockets.exceptions import ConnectionClosed
from cf_ws import Gateway, client, PATH, proof

class CarrierTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.key=os.urandom(32)
        self.dials=0
        async def echo(r,w):
            self.dials+=1
            try:
                while data:=await r.read(32768):
                    w.write(data);await w.drain()
            finally:
                w.close();await w.wait_closed()
        self.echo=await asyncio.start_server(echo,"127.0.0.1",0)
        self.g=Gateway("127.0.0.1",self.key,self.echo.sockets[0].getsockname()[1])
        # Explicit test host and ephemeral port. No public traffic.
        self.g.host="127.0.0.1"
        self.s=await self.g.listen("127.0.0.1",0)
        self.uri="ws://127.0.0.1:"+str(self.s.sockets[0].getsockname()[1])+PATH
        self.g.host="127.0.0.1:"+str(self.s.sockets[0].getsockname()[1])
    async def asyncTearDown(self):
        self.s.close();await self.s.wait_closed()
        self.echo.close();await self.echo.wait_closed()
    async def test_authenticated_echo(self):
        async with connect(self.uri,compression=None,max_size=32768) as ws:
            challenge=await ws.recv()
            await ws.send(proof(self.key,challenge))
            self.assertEqual(await ws.recv(),b"OK")
            for _ in range(32):
                data=os.urandom(32768)
                await ws.send(data)
                result=bytearray()
                while len(result)<len(data):result.extend(await ws.recv())
                self.assertEqual(result,data)
        self.assertEqual(self.dials,1)
    async def test_client_bridge(self):
        async def handler(r,w):
            try:await client(self.uri,self.key,r,w)
            finally:w.close();await w.wait_closed()
        local=await asyncio.start_server(handler,"127.0.0.1",0)
        try:
            r,w=await asyncio.open_connection("127.0.0.1",local.sockets[0].getsockname()[1])
            data=os.urandom(1024*1024)
            w.write(data);await w.drain()
            self.assertEqual(await asyncio.wait_for(r.readexactly(len(data)),10),data)
            w.close();await w.wait_closed()
        finally:local.close();await local.wait_closed()
    async def test_wrong_key_never_dials_ssh(self):
        async with connect(self.uri) as ws:
            challenge=await ws.recv()
            await ws.send(proof(os.urandom(32),challenge))
            with self.assertRaises(ConnectionClosed):await ws.recv()
        self.assertEqual(self.dials,0)
    async def test_replay_never_dials_ssh(self):
        async with connect(self.uri) as ws:
            old=proof(self.key,await ws.recv())
        async with connect(self.uri) as ws:
            await ws.recv()
            await ws.send(old)
            with self.assertRaises(ConnectionClosed):await ws.recv()
        self.assertEqual(self.dials,0)

if __name__=="__main__":unittest.main()
