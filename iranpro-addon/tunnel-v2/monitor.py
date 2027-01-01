"""Small authenticated TLS health/speed test through the actual Iran reverse route.

No public health port, no arbitrary targets, periodic tiny pings, explicitly
requested bounded speed tests. The Iranian peer uses a dedicated loopback SOCKS
inbound routed to the native reverse tag.
"""
import argparse, asyncio, contextlib, hmac, json, os, socket, ssl, struct, time
from pathlib import Path
HOST="iranpro-reverse-health.internal"
ORIGIN_PORT=18451
STATS_PORT=18452
SOCKS_PORT=18450
SPEED_BYTES=2*1024*1024
CHUNK=65536
INTERVAL=10
STALE=35
CONTROL="/run/iranpro-reverse-monitor/control.sock"

async def exact(r,n,timeout=10):return await asyncio.wait_for(r.readexactly(n),timeout)
async def close(w):
    w.close()
    with contextlib.suppress(Exception):await asyncio.wait_for(w.wait_closed(),1)
async def send(w,b):
    w.write(b);await asyncio.wait_for(w.drain(),10)
async def read_bytes(r,n):
    while n:
        b=await exact(r,min(n,CHUNK),15);n-=len(b)
async def write_bytes(w,n):
    block=os.urandom(CHUNK)
    while n:
        size=min(n,CHUNK);await send(w,block[:size]);n-=size

def augment(c,port=ORIGIN_PORT,stats=STATS_PORT):
    """Extend only the isolated reverse config; probe bytes are excluded from data stats."""
    import copy
    c=copy.deepcopy(c)
    if c.get("api") or any(o.get("tag")=="reverse-health" for o in c["outbounds"]):
        if any(o.get("tag")=="reverse-health" for o in c["outbounds"]):return c
        if c.get("api",{}).get("tag")!="reverse-stats-api":raise ValueError("Invalid unexpected stats API")
        c.pop("api",None)
        c["inbounds"]=[i for i in c["inbounds"] if i.get("tag")!="reverse-stats-in"]
        c["routing"]["rules"]=[r for r in c["routing"]["rules"] if r.get("outboundTag")!="reverse-stats-api"]
    c["stats"]={}
    c["policy"]={"system":{"statsOutboundUplink":True,"statsOutboundDownlink":True}}
    c["api"]={"tag":"reverse-stats-api","services":["StatsService"]}
    c["inbounds"].append({"tag":"reverse-stats-in","listen":"127.0.0.1","port":stats,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}})
    approval=[{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":port}]
    c["outbounds"].append({"tag":"reverse-health","protocol":"freedom","settings":{"redirect":f"127.0.0.1:{port}","finalRules":approval,"firewall":approval}})
    c["routing"]["rules"][:0]=[
        {"type":"field","inboundTag":["reverse-stats-in"],"outboundTag":"reverse-stats-api"},
        {"type":"field","inboundTag":["iranpro-reverse-in"],"domain":["full:"+HOST],"network":"tcp","port":"443","outboundTag":"reverse-health"}]
    return c

class Monitor:
    def __init__(self,token,path=None):
        self.token=token;self.path=Path(path) if path else None
        self.data={"last_seen":None,"connected_since":None,"disconnects":0,"rtt_ms":None,"connect_ms":None,"speed":None,"rtt_samples":[]}
        if self.path:
            with contextlib.suppress(OSError,ValueError):
                old=json.loads(self.path.read_text())
                self.data.update({k:old[k] for k in self.data if k in old})
        self.pending=False;self.requested=0.;self.running=False;self.active=0
    def persist(self):
        if self.path:
            tmp=self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data));os.replace(tmp,self.path)
    def expire(self):
        now=time.time();last=self.data["last_seen"]
        if self.data["connected_since"] is not None and (not last or now-last>STALE):
            self.data["connected_since"]=None;self.data["disconnects"]+=1;self.persist()
        if self.pending and now-self.requested>120:self.pending=False
    def snapshot(self):
        self.expire();now=time.time()
        return {**self.data,"connected":self.data["connected_since"] is not None,
                "uptime_seconds":max(0,int(now-self.data["connected_since"])) if self.data["connected_since"] else 0,
                "speed_pending":self.pending or self.running,"probe_installed":True}
    async def control(self,r,w):
        try:
            cmd=await exact(r,1,2)
            if cmd==b"S":
                if self.pending or self.running:
                    pass
                elif self.requested and time.time()-self.requested<60:
                    await send(w,json.dumps({"error":"Wait at least 60 seconds between speed tests"}).encode());return
                else:self.pending=True;self.requested=time.time()
            elif cmd!=b"G":return
            await send(w,json.dumps(self.snapshot()).encode())
        finally:await close(w)
    async def handle(self,r,w):
        own_speed=False
        if self.active>=4:await close(w);return
        self.active+=1
        try:
            if not hmac.compare_digest(await exact(r,32,5),self.token):return
            # This response and subsequent timing report cross the real tunnel.
            speed=self.pending and not self.running
            if speed:self.pending=False;self.running=True;own_speed=True
            await send(w,b"S" if speed else b"P")
            rtt,connect=struct.unpack("!II",await exact(r,8))
            if not 0<rtt<=60000 or not 0<connect<=60000:return
            self.expire();now=time.time()
            if self.data["connected_since"] is None:self.data["connected_since"]=now
            samples=self.data.get("rtt_samples",[])
            if not isinstance(samples,list):samples=[]
            samples=[v for v in samples[-29:] if type(v) is int and 0<v<=60000]+[rtt]
            self.data.update(last_seen=now,rtt_ms=rtt,connect_ms=connect,rtt_samples=samples);self.persist()
            if speed:
                await asyncio.wait_for(read_bytes(r,SPEED_BYTES),25)
                await send(w,b"A")
                await asyncio.wait_for(write_bytes(w,SPEED_BYTES),25)
                up,down=struct.unpack("!II",await exact(r,8,15))
                if 0<up<=60000 and 0<down<=60000:
                    self.data["speed"]={"upload_mbps":round(SPEED_BYTES*8/up/1000,2),"download_mbps":round(SPEED_BYTES*8/down/1000,2),"bytes_each":SPEED_BYTES,"at":time.time()}
                    self.data["last_seen"]=time.time();self.persist()
        except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):pass
        finally:
            if own_speed:self.running=False
            self.active-=1;await close(w)

async def socks_connect(port,ctx):
    r,w=await asyncio.wait_for(asyncio.open_connection("127.0.0.1",port,limit=CHUNK),4)
    try:
        await send(w,b"\x05\x01\x00")
        if await exact(r,2)!=b"\x05\x00":raise OSError("SOCKS auth")
        host=HOST.encode();await send(w,b"\x05\x01\x00\x03"+bytes([len(host)])+host+struct.pack("!H",443))
        h=await exact(r,4)
        if h[:2]!=b"\x05\x00":raise OSError("reverse unavailable")
        n={1:4,4:16}.get(h[3])
        if n is None:n=(await exact(r,1))[0]
        await exact(r,n+2)
        await w.start_tls(ctx,server_hostname=HOST,ssl_handshake_timeout=6)
        return r,w
    except BaseException:await close(w);raise

def ms(start):return max(1,int((time.monotonic()-start)*1000))
async def probe(token,ctx,port=SOCKS_PORT,on_ready=None):
    t=time.monotonic();r,w=await socks_connect(port,ctx);connect=ms(t)
    try:
        t=time.monotonic();await send(w,token);mode=await exact(r,1);rtt=ms(t)
        if mode not in (b"P",b"S"):raise ValueError("invalid health response")
        await send(w,struct.pack("!II",rtt,connect))
        if on_ready:on_ready()
        if mode==b"S":
            t=time.monotonic();await asyncio.wait_for(write_bytes(w,SPEED_BYTES),25)
            if await exact(r,1)!=b"A":raise OSError("speed ack")
            up=ms(t);t=time.monotonic();await asyncio.wait_for(read_bytes(r,SPEED_BYTES),25);down=ms(t)
            await send(w,struct.pack("!II",up,down))
        return rtt
    finally:await close(w)

async def run():
    p=argparse.ArgumentParser()
    p.add_argument("role",choices=("foreign","iran"));p.add_argument("directory");p.add_argument("--socks-port",type=int,default=SOCKS_PORT)
    args=p.parse_args();base=Path(args.directory)
    cfg=json.loads((base/"peer.json").read_text());token=bytes.fromhex(cfg["token"])
    if len(token)!=32:raise SystemExit("invalid token")
    if args.role=="iran":
        ctx=ssl.create_default_context(cadata=cfg["certificate"]);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        while True:
            try:await probe(token,ctx,args.socks_port)
            except (OSError,ValueError,asyncio.TimeoutError,asyncio.IncompleteReadError):pass
            await asyncio.sleep(INTERVAL)
    else:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(base/"relay.crt",base/"relay.key")
        monitor=Monitor(token,"/var/lib/iranpro-reverse-monitor/status.json")
        server=await asyncio.start_server(monitor.handle,"127.0.0.1",ORIGIN_PORT,ssl=ctx,ssl_handshake_timeout=5)
        path=Path(CONTROL);path.unlink(missing_ok=True)
        control=await asyncio.start_unix_server(monitor.control,str(path));path.chmod(0o600)
        async with server,control:await asyncio.gather(server.serve_forever(),control.serve_forever())
if __name__=="__main__":asyncio.run(run())

