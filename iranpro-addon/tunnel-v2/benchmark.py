#!/usr/bin/env python3
"""Reproducible, isolated native VLESS Reverse benchmark. No public network.
TLS verification is enabled. Each transport uses identical encrypted identities,
loopback peers, workload, and a single reverse worker pool. Real WAN wins cannot
be inferred from these local results. Logs prove the negotiated XHTTP version.
"""
import argparse, asyncio, contextlib, hashlib, json, os, re, socket, ssl, statistics, struct, subprocess, tempfile, time, uuid
from pathlib import Path

METHODS={'WS':('ws','http/1.1'), 'XHTTP/2':('xhttp','h2'), 'XHTTP/3':('xhttp','h3')}
CHUNK=1<<16

def freeport(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET,kind) as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]

def percentile(values,p):
    return sorted(values)[max(0, int((len(values)-1)*p))]

async def shut(w):
    w.close()
    with contextlib.suppress(Exception): await asyncio.wait_for(w.wait_closed(),1)

async def socks(port,dest):
    r,w=await asyncio.open_connection('127.0.0.1',port)
    try:
        w.write(b'\x05\x01\x00');await w.drain()
        if await r.readexactly(2)!=b'\x05\x00': raise OSError('SOCKS auth')
        w.write(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+dest.to_bytes(2,'big'));await w.drain()
        h=await r.readexactly(4)
        if h[:2]!=b'\x05\x00': raise OSError('SOCKS denied')
        n={1:4,4:16}.get(h[3]); n=n if n is not None else (await r.readexactly(1))[0]
        await r.readexactly(n+2);return r,w
    except BaseException:
        await shut(w);raise

async def serve(r,w,block):
    try:
        while True:
            op=await r.readexactly(1)
            n=struct.unpack('!I',await r.readexactly(4))[0]
            if n>64*1024*1024:raise ValueError('bounded fixture')
            if op==b'U':
                h=hashlib.sha256();left=n
                while left:
                    b=await r.readexactly(min(left,CHUNK));h.update(b);left-=len(b)
                w.write(h.digest());await w.drain()
            elif op==b'D':
                left=n
                while left:
                    b=block[:min(left,CHUNK)];w.write(b);await w.drain();left-=len(b)
            else:raise ValueError('invalid op')
    except (OSError, ValueError, asyncio.IncompleteReadError):pass
    finally:await shut(w)

async def upload(r,w,block,n):
    h=hashlib.sha256();t=time.perf_counter();w.write(b'U'+struct.pack('!I',n))
    left=n
    while left:
        b=block[:min(left,CHUNK)];h.update(b);w.write(b);await w.drain();left-=len(b)
    assert await r.readexactly(32)==h.digest()
    return (time.perf_counter()-t)*1000

async def download(r,w,block,n):
    t=time.perf_counter();w.write(b'D'+struct.pack('!I',n));await w.drain();left=n
    while left:
        b=await r.readexactly(min(left,CHUNK));assert b==block[:len(b)];left-=len(b)
    return (time.perf_counter()-t)*1000

async def req(proxy,dest,block):
    r,w=await socks(proxy,dest)
    try:await upload(r,w,block,64)
    finally:await shut(w)

def proc(binary,config,log,env):
    with log.open('ab') as f:
        return subprocess.Popen([str(binary),'run','-c',str(config)],stdout=f,stderr=subprocess.STDOUT,env=env)

def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:p.wait(timeout=4)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=4)

async def ready(proxy,dest,block,timeout=15):
    start=time.perf_counter()
    while time.perf_counter()-start<timeout:
        try:
            await asyncio.wait_for(req(proxy,dest,block),.9)
            return (time.perf_counter()-start)*1000
        except (OSError,AssertionError,asyncio.TimeoutError,asyncio.IncompleteReadError):await asyncio.sleep(.15)
    raise TimeoutError('reverse worker never ready')

async def bench(binary,method,rounds,probes,mib,concurrency,base,block,dest,xhttp_mode):
    env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent)); transport,alpn=METHODS[method]
    portal=freeport(socket.SOCK_DGRAM if alpn=='h3' else socket.SOCK_STREAM);proxy=freeport()
    cert,key=base/'cert.pem',base/'key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    generated=subprocess.check_output([str(binary),'vlessenc'],text=True)
    dec=re.search(r'"decryption": "([^"]+)"',generated).group(1);enc=re.search(r'"encryption": "([^"]+)"',generated).group(1)
    uid=str(uuid.uuid4())
    def stream(server):
        tls={'alpn':[alpn], 'certificates':[{'certificateFile':str(cert),'keyFile':str(key)}]} if server else {'alpn':[alpn],'serverName':'localhost','certificates':[{'certificateFile':str(cert),'usage':'verify'}]}
        t={'path':'/reverse','host':'localhost'}
        if transport=='xhttp':t['mode']=xhttp_mode
        return {'network':transport,'security':'tls','tlsSettings':tls,transport+'Settings':t}
    iran={'log':{'loglevel':'info'},'inbounds':[{'tag':'portal','listen':'127.0.0.1','port':portal,'protocol':'vless','settings':{'clients':[{'id':uid,'reverse':{'tag':'reverse-out'}}],'decryption':dec},'streamSettings':stream(True)}, {'tag':'users','listen':'127.0.0.1','port':proxy,'protocol':'socks','settings':{'auth':'noauth'}}], 'outbounds':[{'tag':'deny','protocol':'blackhole'}],'routing':{'rules':[{'type':'field','inboundTag':['users'],'outboundTag':'reverse-out'}]}}
    outside={'log':{'loglevel':'info'},'inbounds':[],'outbounds':[{'tag':'deny','protocol':'blackhole'},{'tag':'egress','protocol':'freedom','settings':{'firewall':[{'action':'allow','network':'tcp','ip':['127.0.0.1'],'port':dest}]}},{'tag':'portal','protocol':'vless','settings':{'address':'127.0.0.1','port':portal,'id':uid,'encryption':enc,'reverse':{'tag':'reverse-in'}},'streamSettings':stream(False)}],'routing':{'rules':[{'type':'field','inboundTag':['reverse-in'],'outboundTag':'egress'}]}}
    a,b=base/'iran.json',base/'outside.json';la,lb=base/'iran.log',base/'outside.log';a.write_text(json.dumps(iran));b.write_text(json.dumps(outside))
    for f in (a,b):subprocess.run([str(binary),'run','-test','-c',str(f)],env=env,check=True,capture_output=True,timeout=10)
    p1=p2=None
    try:
        p1=proc(binary,a,la,env);await asyncio.sleep(.3)
        if alpn != 'h3':
            ctx=ssl.create_default_context(cafile=str(cert));ctx.set_alpn_protocols([alpn])
            sr,sw=await asyncio.open_connection('127.0.0.1',portal,ssl=ctx,server_hostname='localhost')
            assert sw.get_extra_info('ssl_object').selected_alpn_protocol()==alpn
            await shut(sw)
        p2=proc(binary,b,lb,env)
        start=await ready(proxy,dest,block)
        r,w=await socks(proxy,dest);lat=[];ups=[];downs=[];n=mib*1024*1024
        try:
            for _ in range(probes):lat.append(await asyncio.wait_for(upload(r,w,block,64),5))
            for _ in range(rounds):
                u=await asyncio.wait_for(upload(r,w,block,n),30);d=await asyncio.wait_for(download(r,w,block,n),30)
                ups.append(n*8/u/1000);downs.append(n*8/d/1000)
        finally:await shut(w)
        async def check():
            try:await asyncio.wait_for(req(proxy,dest,block),8);return True
            except (OSError,AssertionError,asyncio.TimeoutError,asyncio.IncompleteReadError):return False
        success=sum(await asyncio.gather(*(check() for _ in range(concurrency))))
        stop(p2);p2=proc(binary,b,lb,env);recovery=await ready(proxy,dest,block)
        logs=lb.read_text(errors='replace')
        version_confirmed=('HTTP version 3' in logs and 'udp:' in logs) if alpn=='h3' else ('HTTP version auto' in logs) if alpn=='h2' else ('websocket' in logs.lower())
        if not version_confirmed:raise RuntimeError('transport negotiation not confirmed by core logs')
        return {'method':method,'verified_transport':alpn,'xhttp_mode':xhttp_mode if transport=='xhttp' else None,'rtt_median_ms':round(statistics.median(lat),3),'rtt_p95_ms':round(percentile(lat,.95),3),'upload_mbps_median':round(statistics.median(ups),2),'download_mbps_median':round(statistics.median(downs),2),'upload_trials_mbps':[round(x,2) for x in ups],'download_trials_mbps':[round(x,2) for x in downs],'connection_start_ms':round(start,1),'reconnect_ms':round(recovery,1),'concurrent_success':success,'concurrent_total':concurrency,'latency_probes':probes,'bytes_per_direction_per_round':n,'rounds':rounds}
    except Exception:
        for name,f in [('portal',la),('bridge',lb)]:
            if f.exists(): print(name, f.read_text(errors='replace')[-3500:])
        raise
    finally:stop(p2);stop(p1)

async def main(args):
    binary=Path(args.xray).resolve();block=os.urandom(CHUNK)
    target=await asyncio.start_server(lambda r,w:serve(r,w,block),'127.0.0.1',0);dest=target.sockets[0].getsockname()[1]
    results=[]
    try:
        for method in METHODS:
            with tempfile.TemporaryDirectory() as d:
                result=await bench(binary,method,args.rounds,args.probes,args.mib,args.concurrency,Path(d),block,dest,args.xhttp_mode)
                results.append(result);print(json.dumps(result),flush=True)
    finally:target.close();await target.wait_closed()
    document={'scope':'isolated loopback, no Cloudflare, no Psiphon, no injected packet loss','core_version':subprocess.check_output([str(binary),'version'],text=True).splitlines()[0],'results':results}
    Path(args.output).write_text(json.dumps(document,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--xray',required=True);p.add_argument('--output',default='benchmark.json');p.add_argument('--rounds',type=int,default=3);p.add_argument('--probes',type=int,default=40);p.add_argument('--mib',type=int,default=16);p.add_argument('--concurrency',type=int,default=32);p.add_argument('--xhttp-mode',choices=('auto','packet-up','stream-up','stream-one'),default='auto');a=p.parse_args();asyncio.run(main(a))
