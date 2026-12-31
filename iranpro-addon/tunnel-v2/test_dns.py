"""No Internet: prove that Xray DNS TCP queries use the selected SOCKS
listener to reach a certificate-verified DNS-over-HTTPS fixture."""
import asyncio, json, os, socket, ssl, subprocess, tempfile, unittest
from pathlib import Path
import benchmark as b
import manager as m
from test_manager import link

@unittest.skipUnless(os.environ.get('XRAY_BIN'),'Set XRAY_BIN to test actual core')
class DNS(unittest.IsolatedAsyncioTestCase):
    async def test_no_plain_dns(self):
        binary=Path(os.environ['XRAY_BIN']).resolve()
        calls=[]
        qname=b'\x07example\x03com\x00'
        query=b'\x00\x01\x01\x00\x00\x01'+bytes(6)+qname+b'\x00\x01\x00\x01'
        answer=b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04'+socket.inet_aton('203.0.113.77')
        async def doh(r,w):
            try:
                # Xray uses HTTP/2 for routed DoH. Minimal fixture responds with
                # a single HPACK static :status and a literal content-type.
                assert await r.readexactly(24)==b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
                def frame(kind,flags,stream,payload=b''):
                    return len(payload).to_bytes(3,'big')+bytes([kind,flags])+stream.to_bytes(4,'big')+payload
                w.write(frame(4,0,0));await w.drain()
                msg=b''
                while True:
                    h=await asyncio.wait_for(r.readexactly(9),5)
                    n=int.from_bytes(h[:3],'big');kind,flags=h[3:5];stream=int.from_bytes(h[5:9],'big')&0x7fffffff
                    data=await r.readexactly(n)
                    if kind==4 and not flags&1:w.write(frame(4,1,0));await w.drain()
                    if kind==0:
                        msg+=data
                        if flags&1:break
                calls.append('doh')
                payload=msg[:2]+b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'+qname+b'\x00\x01\x00\x01'+answer
                ct=b'application/dns-message'
                headers=b'\x88\x0f\x10'+bytes([len(ct)])+ct
                w.write(frame(1,4,stream,headers)+frame(0,1,stream,payload));await w.drain()
            finally:await b.shut(w)
        async def socks(r,w):
            try:
                h=await r.readexactly(2);assert h[0]==5;assert 0 in await r.readexactly(h[1]);w.write(b'\x05\x00');await w.drain()
                h=await r.readexactly(4);assert h==b'\x05\x01\x00\x01',h
                addr=socket.inet_ntoa(await r.readexactly(4));port=int.from_bytes(await r.readexactly(2),'big')
                calls.append((addr,port));assert addr in ('1.1.1.1','8.8.8.8') and port==443
                rr,ww=await asyncio.open_connection('127.0.0.1',doh_port)
                w.write(b'\x05\x00\x00\x01'+bytes(6));await w.drain()
                async def pump(src,dst):
                    while data:=await src.read(65536):dst.write(data);await dst.drain()
                a=asyncio.create_task(pump(r,ww));z=asyncio.create_task(pump(rr,w))
                done,pending=await asyncio.wait([a,z],return_when=asyncio.FIRST_COMPLETED)
                for x in pending:x.cancel()
                await asyncio.gather(a,z,return_exceptions=True);await b.shut(ww)
            except asyncio.IncompleteReadError:pass
            finally:await b.shut(w)
        with tempfile.TemporaryDirectory() as td:
            base=Path(td);cert=base/'cert.pem';key=base/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=1.1.1.1','-addext','subjectAltName=IP:1.1.1.1,IP:8.8.8.8','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key);ctx.set_alpn_protocols(['h2'])
            server=await asyncio.start_server(doh,'127.0.0.1',0,ssl=ctx);doh_port=server.sockets[0].getsockname()[1]
            fixture=await asyncio.start_server(socks,'127.0.0.1',0);np=fixture.sockets[0].getsockname()[1]
            p=m.create_profile('test','DNS',link());c=m.render(p,np)
            c['outbounds']=[o for o in c['outbounds'] if o['tag']!='iran-portal']
            proxy=b.freeport();c['inbounds'].append({'tag':m.TAG,'listen':'127.0.0.1','port':proxy,'protocol':'socks','settings':{'auth':'noauth'}})
            f=base/'xray.json';f.write_text(json.dumps(c));log=base/'core.log'
            env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent),SSL_CERT_FILE=str(cert))
            proc=b.proc(binary,f,log,env)
            try:
                await asyncio.sleep(.5)
                r,w=await asyncio.open_connection('127.0.0.1',proxy)
                try:
                    w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00'
                    w.write(b'\x05\x01\x00\x01'+socket.inet_aton('8.8.8.8')+b'\x00\x35');await w.drain()
                    h=await r.readexactly(4);assert h[:2]==b'\x05\x00';n={1:4,4:16}.get(h[3]);n=n if n is not None else (await r.readexactly(1))[0];await r.readexactly(n+2)
                    w.write(len(query).to_bytes(2,'big')+query);await w.drain()
                    n=int.from_bytes(await asyncio.wait_for(r.readexactly(2),15),'big')
                    answer_msg=await r.readexactly(n)
                    self.assertIn(socket.inet_aton('203.0.113.77'),answer_msg)
                    self.assertIn('doh',calls);self.assertTrue(any(isinstance(x,tuple) and x[1]==443 for x in calls))
                    print('PASS DNS query through certificate-verified DoH and selected SOCKS, no plain DNS')
                finally:await b.shut(w)
            except Exception:
                print(log.read_text(errors='replace')[-3000:]);raise
            finally:b.stop(proc);server.close();fixture.close();await server.wait_closed();await fixture.wait_closed()

if __name__=='__main__':unittest.main()
