"""IPB3 authenticated foreign relay and Iran-side loopback SOCKS connector."""
import argparse, asyncio, hmac, ipaddress, json, os, socket, ssl, struct, uuid
from pathlib import Path
from stream import Stream, close
MAGIC=b"IPB3"
INNER="iranpro-bond.internal"
FOREIGN_PORTS=(19545,19546)
IRAN_LANES=(19547,19548)
IRAN_SOCKS=19549

def available_mib():
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemAvailable:"):return int(line.split()[1])//1024
    except (OSError,ValueError):pass
    return 1024

def capacity():
    try:cpu=len(os.sched_getaffinity(0))
    except AttributeError:cpu=os.cpu_count() or 1
    return max(16,min(128,cpu*48,max(16,(available_mib()-384)//6)))

async def public_dial(host,port,blocked):
    if not 1<=port<=65535 or port in (25,465,587) or not host or len(host)>253:raise ValueError("destination")
    infos=await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host,port,type=socket.SOCK_STREAM),4)
    for _,_,_,_,addr in infos:
        ip=ipaddress.ip_address(addr[0].split("%")[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved or str(ip) in blocked or (ip.version==6 and ip.ipv4_mapped):raise ValueError("private destination")
    for fam,_,_,_,addr in infos[:4]:
        try:return await asyncio.wait_for(asyncio.open_connection(addr[0],port,family=fam,limit=32768),3)
        except (OSError,asyncio.TimeoutError):pass
    raise OSError("destination unavailable")

async def read(r,n,t=6):return await asyncio.wait_for(r.readexactly(n),t)

async def socks_connect(port,ctx):
    r,w=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",port,limit=32768),3)
    try:
        w.write(b"\x05\x01\x00");await w.drain()
        if await read(r,2)!=b"\x05\x00":raise ValueError("SOCKS auth")
        domain=INNER.encode()
        w.write(b"\x05\x01\x00\x03"+bytes([len(domain)])+domain+struct.pack("!H",443));await w.drain()
        h=await read(r,4)
        if h[:2]!=b"\x05\x00":raise OSError("reverse lane unavailable")
        n={1:4,4:16}.get(h[3])
        if n is None:n=(await read(r,1))[0]
        await read(r,n+2)
        await w.start_tls(ctx,server_hostname=INNER,ssl_handshake_timeout=4)
        return r,w
    except BaseException:await close(w);raise

class Flow:
    def __init__(self,host,port):
        self.host=host;self.port=port;self.ready=asyncio.Event();self.done=asyncio.Event()
        self.stream=None;self.claimed=set()

class Hub:
    def __init__(self,token,blocked=(),dial=None,limit=None):
        self.token=token;self.blocked=set(blocked);self.limit=limit or capacity()
        self.dial=dial or (lambda h,p:public_dial(h,p,self.blocked))
        self.flows={};self.connections=0;self.metrics={"completed":0,"failed":0,"retransmits":0,"lane_failures":0,"lane0_bytes":0,"lane1_bytes":0}
    async def handle(self,r,w,lane):
        flow=None;sid=None;owner=False
        if self.connections>=self.limit*2+16:await close(w);return
        self.connections+=1
        try:
            if await read(r,4)!=MAGIC or not hmac.compare_digest(await read(r,32),self.token):return
            sid=await read(r,16);i,n=await read(r,2)
            if i!=lane or not n:return
            host=(await read(r,n)).decode("ascii");port=struct.unpack("!H",await read(r,2))[0]
            flow=self.flows.get(sid)
            if flow is None:
                if len(self.flows)>=self.limit or available_mib()<192:
                    w.write(b"\x02");await w.drain();return
                flow=Flow(host,port);self.flows[sid]=flow;owner=True
            if (flow.host,flow.port)!=(host,port) or i in flow.claimed:return
            flow.claimed.add(i)
            if owner:
                try:flow.stream=Stream(*(await self.dial(host,port)))
                finally:flow.ready.set()
            else:await asyncio.wait_for(flow.ready.wait(),12)
            if flow.stream is None:return
            w.write(b"\x00");await w.drain()
            if not flow.stream.add_lane(i,r,w):return
            if owner:
                try:
                    await flow.stream.run();self.metrics["completed"]+=1
                except (OSError,ValueError,TimeoutError):self.metrics["failed"]+=1
                finally:
                    self.metrics["retransmits"]+=flow.stream.metrics["retransmits"]
                    self.metrics["lane_failures"]+=flow.stream.metrics["lane_failures"]
                    for i,n in enumerate(flow.stream.metrics["sent_bytes"]):self.metrics[f"lane{i}_bytes"]+=n
            else:await flow.done.wait()
        except (OSError,UnicodeError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):
            if owner:self.metrics["failed"]+=1
        finally:
            if owner and flow:
                flow.ready.set();flow.done.set()
                if self.flows.get(sid) is flow:self.flows.pop(sid,None)
                if flow.stream and not flow.stream.done.is_set():
                    flow.stream.done.set();await close(flow.stream.writer)
            self.connections-=1
            await close(w)

async def open_lane(i,port,ctx,token,sid,host,dest):
    w=None
    try:
        r,w=await socks_connect(port,ctx)
        name=host.encode("ascii")
        if not 0<len(name)<=253:raise ValueError("hostname")
        w.write(MAGIC+token+sid+bytes([i,len(name)])+name+struct.pack("!H",dest));await w.drain()
        if await read(r,1,7)!=b"\x00":raise OSError("peer rejected")
        return i,r,w
    except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):
        if w:await close(w)
        return None
    except BaseException:
        if w:await close(w)
        raise

class Connector:
    def __init__(self,token,ctx,ports=IRAN_LANES,limit=None,dial_lane=None):
        self.token=token;self.ctx=ctx;self.ports=ports;self.limit=limit or capacity()
        self.live=0;self.metrics={"completed":0,"failed":0,"single_lane":0,"retransmits":0,"lane_failures":0,"lane0_bytes":0,"lane1_bytes":0}
        self.dial_lane=dial_lane or open_lane
    async def handle(self,r,w):
        if self.live>=self.limit or available_mib()<192:await close(w);return
        self.live+=1;stream=None;tasks=[]
        try:
            v,n=await read(r,2)
            if v!=5 or 0 not in await read(r,n):return
            w.write(b"\x05\x00");await w.drain()
            v,cmd,_,typ=await read(r,4)
            if v!=5 or cmd!=1:raise ValueError("TCP CONNECT only")
            if typ==1:host=socket.inet_ntop(socket.AF_INET,await read(r,4))
            elif typ==4:host=socket.inet_ntop(socket.AF_INET6,await read(r,16))
            elif typ==3:host=(await read(r,(await read(r,1))[0])).decode("ascii")
            else:raise ValueError("address type")
            dest=struct.unpack("!H",await read(r,2))[0];sid=uuid.uuid4().bytes
            tasks=[asyncio.create_task(self.dial_lane(i,p,self.ctx,self.token,sid,host,dest)) for i,p in enumerate(self.ports)]
            pending=set(tasks);ready=[]
            while pending and not ready:
                done,pending=await asyncio.wait(pending,return_when=asyncio.FIRST_COMPLETED)
                ready.extend(res for t in done if (res:=t.result()) is not None)
            if not ready:
                w.write(b"\x05\x04\x00\x01"+b"\0"*6);await w.drain();return
            w.write(b"\x05\x00\x00\x01"+b"\0"*6);await w.drain()
            stream=Stream(r,w)
            for i,lr,lw in ready:stream.add_lane(i,lr,lw)
            async def join_later():
                for t in pending:
                    res=await t
                    if res and not stream.add_lane(*res):await close(res[2])
            join=asyncio.create_task(join_later())
            try:
                await stream.run();self.metrics["completed"]+=1
                if len(stream.lanes)<2:self.metrics["single_lane"]+=1
            finally:
                join.cancel();await asyncio.gather(join,return_exceptions=True)
                for i,n in enumerate(stream.metrics["sent_bytes"]):self.metrics[f"lane{i}_bytes"]+=n
                for k in ("lane_failures","retransmits"):self.metrics[k]+=stream.metrics[k]
        except (OSError,ValueError,UnicodeError,asyncio.TimeoutError,asyncio.IncompleteReadError):
            self.metrics["failed"]+=1
        finally:
            for t in tasks:
                if not t.done():t.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            for t in tasks:
                if not t.cancelled() and t.exception() is None and (res:=t.result()):
                    if not stream or res[0] not in stream.lanes:await close(res[2])
            self.live-=1;await close(w)

async def main():
    p=argparse.ArgumentParser()
    p.add_argument("role",choices=("foreign","iran"));p.add_argument("peer");p.add_argument("--limit",type=int)
    a=p.parse_args();base=Path(a.peer);c=json.loads((base/"peer.json").read_text())
    token=bytes.fromhex(c["token"])
    if len(token)!=32:raise SystemExit("invalid token")
    limit=min(capacity(),a.limit or 128)
    if not 1<=limit<=128:raise SystemExit("limit must be 1..128")
    if a.role=="foreign":
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(base/"relay.crt",base/"relay.key")
        hub=Hub(token,c.get("blocked",[]),limit=limit);servers=[];controller=hub
        for i,p in enumerate(FOREIGN_PORTS):
            async def accept(r,w,lane=i):await hub.handle(r,w,lane)
            servers.append(await asyncio.start_server(accept,"127.0.0.1",p,ssl=ctx,ssl_handshake_timeout=5,limit=32768))
    else:
        ctx=ssl.create_default_context(cafile=str(base/"relay.crt"));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        controller=Connector(token,ctx,limit=limit)
        servers=[await asyncio.start_server(controller.handle,"127.0.0.1",IRAN_SOCKS,limit=32768)]
    print(f"IPB3 {a.role} ready; flow limit {limit}",flush=True)
    async def report():
        last=None
        while True:
            snapshot=dict(controller.metrics)
            snapshot["active"]=len(controller.flows) if a.role=="foreign" else controller.live
            if snapshot!=last:
                print(json.dumps(snapshot,sort_keys=True),flush=True);last=snapshot
            await asyncio.sleep(15)
    reporter=asyncio.create_task(report())
    try:await asyncio.gather(*(s.serve_forever() for s in servers))
    finally:
        reporter.cancel();await asyncio.gather(reporter,return_exceptions=True)
        for s in servers:s.close();await s.wait_closed()
if __name__=="__main__":asyncio.run(main())
