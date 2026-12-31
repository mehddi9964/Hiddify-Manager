"""Encrypted native reverse cold failover through one loopback user selector."""
import asyncio, copy, os, re, socket, ssl, subprocess, tempfile, unittest, uuid, json
from pathlib import Path
from urllib.parse import urlencode
import benchmark as b
import manager as m
import monitor
from peer_router import Router

@unittest.skipUnless(os.environ.get('XRAY_BIN'),'Set XRAY_BIN to test actual core')
class RealFailover(unittest.IsolatedAsyncioTestCase):
    async def test_cold_backup(self):
        binary=Path(os.environ['XRAY_BIN']).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        block=os.urandom(b.CHUNK);token=os.urandom(32)
        async def egress(r,w):
            try:
                h=await r.readexactly(2);assert h[0]==5;assert 0 in await r.readexactly(h[1])
                w.write(b'\x05\x00');await w.drain()
                assert await r.readexactly(4)==b'\x05\x01\x00\x01'
                assert socket.inet_ntoa(await r.readexactly(4))=='8.8.8.8'
                assert await r.readexactly(2)==b'\x01\xbb'
                w.write(b'\x05\x00\x00\x01'+bytes(6));await w.drain()
                await b.serve(r,w,block)
            except (OSError,asyncio.IncompleteReadError):pass
            finally:await b.shut(w)
        socks=await asyncio.start_server(egress,'127.0.0.1',0);egress_port=socks.sockets[0].getsockname()[1]
        processes=[];bridges=[];router_task=None;health=None
        async def wait_for(pred,timeout=12):
            end=asyncio.get_running_loop().time()+timeout
            while asyncio.get_running_loop().time()<end:
                if pred():return
                await asyncio.sleep(.1)
            self.fail('Timed out waiting for health state')
        async def req(port,success=True):
            r,w=await asyncio.open_connection('127.0.0.1',port)
            try:
                w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00'
                w.write(b'\x05\x01\x00\x01'+socket.inet_aton('8.8.8.8')+b'\x01\xbb');await w.drain()
                h=await r.readexactly(4)
                if not success:self.assertNotEqual(h[1],0);return
                self.assertEqual(h[:2],b'\x05\x00');n={1:4,4:16}.get(h[3]);n=n if n is not None else (await r.readexactly(1))[0]
                await r.readexactly(n+2);await b.upload(r,w,block,65536);await b.download(r,w,block,65536)
            finally:await b.shut(w)
        try:
            with tempfile.TemporaryDirectory() as td:
                base=Path(td);cert,key=base/'cert.pem',base/'key.pem'
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,DNS:'+monitor.HOST,'-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
                sslserver=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sslserver.load_cert_chain(cert,key)
                mon=monitor.Monitor(token);health=await asyncio.start_server(mon.handle,'127.0.0.1',0,ssl=sslserver)
                health_port=health.sockets[0].getsockname()[1]
                ctx=ssl.create_default_context(cafile=str(cert));ports=[];links=[];settings=[]
                for transport,alpn in [('ws','http/1.1'),('xhttp','h2')]:
                    gen=subprocess.check_output([str(binary),'vlessenc'],text=True);enc=re.search(r'"encryption": "([^"]+)"',gen).group(1);dec=re.search(r'"decryption": "([^"]+)"',gen).group(1)
                    uid=str(uuid.uuid4());portal=b.freeport();proxy=b.freeport();ports.append(proxy)
                    q={'type':transport,'security':'tls','path':'/reverse','encryption':enc,'alpn':alpn}
                    if transport=='xhttp':q['mode']='stream-one'
                    links.append('vless://'+uid+'@test.example:443?'+urlencode(q));settings.append((transport,alpn,portal,proxy,uid,dec))
                p=m.create_profile('failover','Cold standby',links[0],links[1],ports=(b.freeport(),health_port))
                for idx,(transport,alpn,portal,proxy,uid,dec) in enumerate(settings):
                    pp=copy.deepcopy(p);pp['active_index']=idx;c=m.render(pp,egress_port);o=m.settings(c);o['settings'].update(address='127.0.0.1',port=portal)
                    o['streamSettings']['tlsSettings'].update(serverName='localhost',certificates=[{'certificateFile':str(cert),'usage':'verify'}]);o['streamSettings'][transport+'Settings']['host']='localhost'
                    s={'network':transport,'security':'tls','tlsSettings':{'alpn':[alpn],'certificates':[{'certificateFile':str(cert),'keyFile':str(key)}]},transport+'Settings':{'path':'/reverse','host':'localhost'}}
                    if transport=='xhttp':s['xhttpSettings']['mode']='stream-one'
                    ir={'inbounds':[{'tag':'portal','listen':'127.0.0.1','port':portal,'protocol':'vless','settings':{'clients':[{'id':uid,'reverse':{'tag':'reverse-out'}}],'decryption':dec},'streamSettings':s},{'tag':'users','listen':'127.0.0.1','port':proxy,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'tag':'deny','protocol':'blackhole'}],'routing':{'rules':[{'inboundTag':['users'],'outboundTag':'reverse-out'}]}}
                    for name,cfg in [('iran',ir),('outside',c)]:
                        f=base/f'{idx}-{name}.json';f.write_text(json.dumps(cfg));subprocess.run([str(binary),'run','-test','-c',str(f)],env=env,check=True,capture_output=True)
                        if name=='iran':processes.append(b.proc(binary,f,base/f'{idx}-{name}.log',env))
                        else:bridges.append((f,base/f'{idx}-{name}.log'))
                primary=b.proc(binary,*bridges[0],env);processes.append(primary)
                relay=b.freeport();router=Router(ports,token,ctx,interval=.2,stale=2);router_task=asyncio.create_task(router.run(relay))
                await wait_for(lambda:router.available()==[ports[0]])
                await asyncio.wait_for(req(relay),4)
                b.stop(primary);await wait_for(lambda:not router.available())
                await asyncio.wait_for(req(relay,False),4)
                backup=b.proc(binary,*bridges[1],env);processes.append(backup)
                await wait_for(lambda:router.available()==[ports[1]])
                await asyncio.wait_for(req(relay),4)
                b.stop(backup);await wait_for(lambda:not router.available())
                await asyncio.wait_for(req(relay,False),4)
                print('PASS cold native WS → XHTTP/2 backup, one stable client ingress, no direct fallback')
        finally:
            if router_task:
                router_task.cancel();await asyncio.gather(router_task,return_exceptions=True)
            for proc in processes:b.stop(proc)
            if health:health.close();await health.wait_closed()
            socks.close();await socks.wait_closed()
if __name__=='__main__':unittest.main()
