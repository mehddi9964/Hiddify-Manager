"""Loopback-only TCP SOCKS selector for two native Reverse routes on ONE Iran host.
Never opens a destination socket or resolves the client's hostname. Connections
are passed only to a currently authenticated, configured local SOCKS lane.
"""
import asyncio, time
import monitor

FAILED=b'\x05\x01\x00\x01'+bytes(6)
UNSUPPORTED=b'\x05\x07\x00\x01'+bytes(6)
EXCEPTIONS=(OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError)

async def read_address(reader,atyp):
    if atyp==1:return await monitor.exact(reader,6,5)
    if atyp==4:return await monitor.exact(reader,18,5)
    if atyp==3:
        n=await monitor.exact(reader,1,5)
        if not n[0]:raise ValueError('Empty SOCKS address')
        return n+await monitor.exact(reader,n[0]+2,5)
    raise ValueError('Unsupported SOCKS address')

class Router:
    def __init__(self,ports,token,ctx,*,interval=10,stale=35,limit=256):
        if not 1<=len(ports)<=2 or len(set(ports))!=len(ports) or any(type(p)!=int or not 1<=p<=65535 for p in ports):raise ValueError('Invalid SOCKS lanes')
        self.ports=tuple(ports);self.token=token;self.ctx=ctx
        self.interval=interval;self.stale=stale;self.live={};self.limit=limit;self.active=0
    def mark(self,port):self.live[port]=time.monotonic()
    def available(self):
        now=time.monotonic()
        return [p for p in self.ports if p in self.live and now-self.live[p]<=self.stale]
    async def watch(self,port):
        while True:
            try:await monitor.probe(self.token,self.ctx,port,on_ready=lambda:self.mark(port))
            except EXCEPTIONS:self.live.pop(port,None)
            await asyncio.sleep(self.interval)
    async def connect(self,port,request):
        r,w=await asyncio.wait_for(asyncio.open_connection('127.0.0.1',port,limit=monitor.CHUNK),3)
        try:
            await monitor.send(w,b'\x05\x01\x00')
            if await monitor.exact(r,2,3)!=b'\x05\x00':raise OSError('Lane auth')
            await monitor.send(w,request)
            reply=await monitor.exact(r,4,5)
            if reply[:3]!=b'\x05\x00\x00':raise OSError('Lane unavailable')
            return r,w,reply+await read_address(r,reply[3])
        except BaseException:await monitor.close(w);raise
    async def handle(self,reader,writer):
        if self.active>=self.limit:await monitor.close(writer);return
        self.active+=1;upstream=None
        try:
            h=await monitor.exact(reader,2,5)
            if h[0]!=5 or h[1]==0:return
            methods=await monitor.exact(reader,h[1],5)
            if 0 not in methods:await monitor.send(writer,b'\x05\xff');return
            await monitor.send(writer,b'\x05\x00')
            header=await monitor.exact(reader,4,5)
            if header[:3]!=b'\x05\x01\x00':await monitor.send(writer,UNSUPPORTED);return
            request=header+await read_address(reader,header[3])
            # Only retry before acknowledging CONNECT (never replay user bytes).
            for port in self.available():
                try:r,upstream,reply=await self.connect(port,request);break
                except EXCEPTIONS:self.live.pop(port,None)
            if upstream is None:await monitor.send(writer,FAILED);return
            await monitor.send(writer,reply)
            async def pipe(src,dst):
                while True:
                    data=await asyncio.wait_for(src.read(monitor.CHUNK),600)
                    if not data:
                        if dst.can_write_eof():dst.write_eof()
                        return
                    await monitor.send(dst,data)
            tasks=[asyncio.create_task(pipe(reader,upstream)),asyncio.create_task(pipe(r,writer))]
            try:await asyncio.gather(*tasks)
            finally:
                for t in tasks:t.cancel()
                await asyncio.gather(*tasks,return_exceptions=True)
        except EXCEPTIONS:pass
        finally:
            self.active-=1
            if upstream is not None:await monitor.close(upstream)
            await monitor.close(writer)
    async def run(self,relay_port=0):
        if relay_port in self.ports or not 0<=relay_port<=65535:raise ValueError('Invalid relay port')
        tasks=[asyncio.create_task(self.watch(p)) for p in self.ports]
        server=None
        try:
            if relay_port:server=await asyncio.start_server(self.handle,'127.0.0.1',relay_port,limit=monitor.CHUNK)
            await asyncio.gather(*tasks)
        finally:
            if server:server.close();await server.wait_closed()
            for t in tasks:t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
