"""Native Xray candidate test while a separate live reverse keeps forwarding."""
import asyncio
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
import uuid
from unittest.mock import patch

from config import config
import candidate
from monitor import HOST, Monitor, probe, SPEED_BYTES
from test_reverse import port, echo, through_socks


class CandidateTest(unittest.IsolatedAsyncioTestCase):
    def test_isolation(self):
        uid=str(uuid.uuid4())
        c=config("test.example.com",443,uid,"/reverse")
        original=json.dumps(c)
        self.assertFalse(candidate.distinct_uuid(c,c))
        self.assertTrue(candidate.distinct_uuid(config("test.example.com",443,str(uuid.uuid4()),"/reverse"),c))
        out=candidate.candidate_config(c)
        self.assertEqual(json.dumps(c),original)
        self.assertNotIn("reverse-public-egress",[o["tag"] for o in out["outbounds"]])
        self.assertEqual(out["routing"]["rules"][-1]["outboundTag"],"deny")

    @unittest.skipUnless(os.environ.get("XRAY_BIN"),"Set XRAY_BIN")
    async def test_native_parallel(self):
        binary=Path(os.environ["XRAY_BIN"]).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        primary,trial=str(uuid.uuid4()),str(uuid.uuid4())
        portal,normal,test=port(),port(),port()
        token=os.urandom(32)
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);cert=base/"relay.crt";key=base/"relay.key"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+HOST,"-addext","subjectAltName=DNS:"+HOST,"-keyout",key,"-out",cert],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
            client=ssl.create_default_context(cafile=str(cert))
            m=Monitor(token);m.pending=True
            server=await asyncio.start_server(m.handle,"127.0.0.1",0,ssl=ctx)
            health=server.sockets[0].getsockname()[1]
            target=await asyncio.start_server(echo,"127.0.0.1",0);dest=target.sockets[0].getsockname()[1]
            live=config("iran.example.com",443,primary,"/reverse")
            with patch.object(candidate,"PORT",health):
                staged=candidate.candidate_config(config("iran.example.com",443,trial,"/reverse"))
            for c,i in ((live,2),(staged,1)):
                o=c["outbounds"][i]
                o["settings"].update(address="127.0.0.1",port=portal)
                o["streamSettings"]["security"]="none";o["streamSettings"].pop("tlsSettings")
                o["streamSettings"]["wsSettings"].pop("host")
            for k in ("finalRules","firewall"):
                live["outbounds"][1]["settings"][k].insert(0,{"action":"allow","network":"tcp","ip":["127.0.0.1"],"port":dest})
            iran={"log":{"loglevel":"warning"},"inbounds":[{"tag":"portal","listen":"127.0.0.1","port":portal,"protocol":"vless","settings":{"clients":[{"id":primary,"reverse":{"tag":"live-out"}},{"id":trial,"reverse":{"tag":"trial-out"}}],"decryption":"none"},"streamSettings":{"network":"ws","security":"none","wsSettings":{"path":"/reverse"}}}]+[
                {"tag":tag,"listen":"127.0.0.1","port":p,"protocol":"socks","settings":{"auth":"noauth"}} for tag,p in (("normal",normal),("test",test))],
                "outbounds":[{"tag":"deny","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","inboundTag":[tag],"outboundTag":out} for tag,out in (("normal","live-out"),("test","trial-out"))]}}
            procs=[]
            async def start(name,c):
                p=base/(name+".json");p.write_text(json.dumps(c))
                subprocess.run([binary,"run","-test","-c",p],env=env,check=True,timeout=10)
                proc=subprocess.Popen([binary,"run","-c",p],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                procs.append(proc);await asyncio.sleep(.8);return proc
            data=os.urandom(64*1024)
            try:
                await start("iran",iran);live_proc=await start("live",live)
                for attempt in range(8):
                    try:
                        self.assertEqual(await asyncio.wait_for(through_socks(normal,dest,data),4),data);break
                    except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError,AssertionError):
                        if attempt==7:raise
                        await asyncio.sleep(.8)
                trial_proc=await start("trial",staged)
                self.assertEqual(await asyncio.wait_for(through_socks(normal,dest,data),6),data)
                for attempt in range(5):
                    try:await asyncio.wait_for(probe(token,client,test),8);break
                    except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError):
                        if attempt==4:raise
                        await asyncio.sleep(.5)
                await asyncio.sleep(.3)
                self.assertTrue(m.snapshot()["connected"])
                self.assertEqual(m.snapshot()["speed"]["bytes_each"],SPEED_BYTES)
                try:
                    denied=await asyncio.wait_for(through_socks(test,dest,data),3)
                    self.assertNotEqual(denied,data)
                except (OSError,asyncio.TimeoutError,asyncio.IncompleteReadError):pass
                trial_proc.terminate();await asyncio.to_thread(trial_proc.wait,5)
                self.assertIsNone(live_proc.poll())
                self.assertEqual(await asyncio.wait_for(through_socks(normal,dest,data),6),data)
                print("PASS candidate real RTT and bidirectional speed, deny normal payload; live reverse works before/during/after")
            finally:
                for p in procs:
                    if p.poll() is None:p.terminate()
                    try:p.wait(5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                for s in (server,target):s.close();await s.wait_closed()
if __name__=="__main__":unittest.main()
