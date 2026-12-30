"""Optional actual two-core native encrypted Reverse test; loopback only."""
import asyncio
import contextlib
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from urllib.parse import urlencode
from lanes import foreign, iran_snippet
from peer import Hub, Connector, read

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]

@unittest.skipUnless(os.environ.get("XRAY_BIN"),"Set XRAY_BIN to run actual Xray reverse fixture")
class NativeReverseTest(unittest.IsolatedAsyncioTestCase):
    async def test_real_native_lanes(self):
        binary=Path(os.environ["XRAY_BIN"]).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        token=os.urandom(32)
        servers=[];procs=[]
        async def listen(handler,**kwargs):
            s=await asyncio.start_server(handler,"127.0.0.1",0,**kwargs)
            servers.append(s);return s.sockets[0].getsockname()[1]
        async def echo(r,w):
            try:
                while data:=await r.read(65536):
                    w.write(data);await w.drain()
                w.write_eof()
            finally:
                w.close()
                with contextlib.suppress(OSError):await w.wait_closed()
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            try:
                subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                    "-nodes","-days","1","-subj","/CN=iranpro-bond.internal","-addext","subjectAltName=DNS:iranpro-bond.internal",
                    "-keyout",str(base/"key"),"-out",str(base/"crt")],check=True,capture_output=True)
                serverctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                serverctx.load_cert_chain(base/"crt",base/"key")
                ctx=ssl.create_default_context(cafile=str(base/"crt"))
                dest=await listen(echo)
                async def dial(h,p):
                    if h!="fixture.test" or p!=dest:raise ValueError("fixture")
                    return await asyncio.open_connection("127.0.0.1",dest)
                hub=Hub(token,dial=dial,limit=8)
                relay=[]
                for i in range(2):
                    async def accept(r,w,i=i):await hub.handle(r,w,i)
                    relay.append(await listen(accept,ssl=serverctx))
                ports=[free_port(),free_port()]
                socks=[free_port(),free_port()]
                ids=[str(uuid.uuid4()),str(uuid.uuid4())]
                links=[];callbacks=[]
                for i,cfport in enumerate((80,8080)):
                    keys=subprocess.check_output([binary,"vlessenc"],env=env,text=True,timeout=10)
                    decryption=re.search(r'"decryption"\s*:\s*"([^"]+)"',keys).group(1)
                    encryption=re.search(r'"encryption"\s*:\s*"([^"]+)"',keys).group(1)
                    path=f"/bond-{i}"
                    links.append("vless://"+ids[i]+"@bond.example.test:"+str(cfport)+"?"+urlencode({"type":"ws","security":"none","encryption":encryption,"path":path}))
                    callbacks.append({"tag":f"callback-{i}","listen":"127.0.0.1","port":ports[i],"protocol":"vless",
                        "settings":{"clients":[{"id":ids[i],"reverse":{"tag":f"iranpro-bond-lane-{i}"}}],"decryption":decryption},
                        "streamSettings":{"network":"ws","security":"none","wsSettings":{"path":path}}})
                cfg=foreign(links);iran=iran_snippet();iran["outbounds"]=iran["outbounds"][:1]
                for i in range(2):
                    cfg["outbounds"][1+2*i]["settings"]["redirect"]=f"127.0.0.1:{relay[i]}"
                    cfg["outbounds"][1+2*i]["settings"]["firewall"][0]["port"]=relay[i]
                    cfg["outbounds"][2+2*i]["settings"].update(address="127.0.0.1",port=ports[i])
                    iran["inbounds"][i]["port"]=socks[i]
                iran["inbounds"]+=callbacks
                for name,c in (("iran",iran),("outside",cfg)):
                    path=base/(name+".json");path.write_text(json.dumps(c))
                    subprocess.run([binary,"run","-test","-c",path],env=env,check=True,capture_output=True,timeout=10)
                    log=open(base/(name+".log"),"wb")
                    procs.append(subprocess.Popen([binary,"run","-c",path],env=env,stdout=log,stderr=log))
                    log.close()
                    await asyncio.sleep(.8)
                connector=Connector(token,ctx,ports=socks,limit=8)
                proxy=await listen(connector.handle)
                for attempt in range(10):
                    r,w=await asyncio.open_connection("127.0.0.1",proxy)
                    try:
                        w.write(b"\x05\x01\x00");await w.drain()
                        self.assertEqual(await read(r,2),b"\x05\x00")
                        h=b"fixture.test"
                        w.write(b"\x05\x01\x00\x03"+bytes([len(h)])+h+dest.to_bytes(2,"big"));await w.drain()
                        self.assertEqual((await read(r,10,20))[:2],b"\x05\x00")
                        for _ in range(100):
                            if any(f.stream and len(f.stream.lanes)==2 for f in hub.flows.values()):break
                            await asyncio.sleep(.05)
                        else:raise AssertionError("both lanes not registered")
                        flow=next(f for f in hub.flows.values() if f.stream and len(f.stream.lanes)==2)
                        payload=os.urandom(1024*1024)
                        w.write(payload);await w.drain()
                        self.assertEqual(await asyncio.wait_for(r.readexactly(len(payload)),25),payload)
                        self.assertTrue(all(x>0 for x in flow.stream.metrics["sent_bytes"]))
                        w.write_eof()
                        self.assertEqual(await asyncio.wait_for(r.read(),10),b"")
                        break
                    except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,AssertionError):
                        if attempt==9:raise
                        await asyncio.sleep(1)
                    finally:
                        w.close()
                        with contextlib.suppress(OSError):await w.wait_closed()
            finally:
                for s in servers:s.close();await s.wait_closed()
                for p in procs:
                    p.terminate()
                    try:p.wait(5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
if __name__=="__main__":unittest.main()
