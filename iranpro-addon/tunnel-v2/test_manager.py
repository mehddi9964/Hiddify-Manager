"""Verify isolation, egress selection, DNS guards and real Xray payloads."""
import asyncio, copy, json, os, re, socket, ssl, subprocess, tempfile, unittest, uuid
from pathlib import Path
from unittest.mock import patch
import benchmark as b
import manager as m
import monitor
from urllib.parse import urlencode

def link(mode='ws',uid=None):
    return 'vless://'+str(uid or uuid.uuid4())+'@test.example:443?'+('type=ws&security=tls' if mode=='ws' else 'type=xhttp&security=tls&mode=stream-one&alpn='+mode)

def config_pair(port):
    return ({'outbounds':[{'tag':'test-psiphon','protocol':'socks','settings':{'address':'127.0.0.1','port':port}}]},
      {'outbounds':[{'tag':'test-psiphon','type':'psiphon'}],'inbounds':[{'tag':'local','type':'socks','listen':'127.0.0.1','listen_port':port}],
       'route':{'final':'test-psiphon','rules':[{'inbound':['local'],'outbound':'test-psiphon'}]}})

class Tests(unittest.TestCase):
    def test_profiles(self):
        a=m.create_profile('a','A',link(),ports=(25000,25001))
        z=m.create_profile('z','Z',link('h3'),rows=[a],ports=(25002,25003))
        self.assertNotEqual(a['stats_port'],z['stats_port'])
        self.assertEqual(m.transport(z['candidates'][0]),'XHTTP/3')
        with self.assertRaises(ValueError):m.create_profile('z','Z',link(uid=m.identity(a['candidates'][0])),rows=[a])
        with self.assertRaises(ValueError):m.create_profile('../z','Z',link())
        with self.assertRaises(ValueError):m.create_profile('z','Z',link(uid=m.identity(a['candidates'][0])),backup=link(uid=m.identity(a['candidates'][0])))
    def test_egress(self):
        x,c=config_pair(27007)
        p={'egress':'default'}
        self.assertEqual(m.selection(p,x,c),('test-psiphon',27007))
        c['inbounds'][0]['listen_port']=27008;x['outbounds'][0]['settings']['port']=27008
        self.assertEqual(m.selection(p,x,c),('test-psiphon',27008))
        c['route']['final']='direct'
        with self.assertRaises(ValueError):m.selection(p,x,c)
        self.assertEqual(m.selection({'egress':'test-psiphon'},x,c),('test-psiphon',27008))
    def test_direct_and_strict_psiphon(self):
        p=m.create_profile('a','A',link(),egress='direct',ports=(25000,25001))
        self.assertEqual(m.current_selection(p),('direct',None))
        rules=p['candidates'][0]['routing']['rules']
        rules.insert(0,{'type':'field','inboundTag':[m.TAG],'network':'udp','outboundTag':'deny'})
        rules[-1]['network']='tcp'
        c=m.render(p,None,['192.0.2.10'])
        e=next(o for o in c['outbounds'] if o['tag']==m.EGRESS)
        self.assertEqual(e['protocol'],'freedom')
        self.assertIn('192.0.2.10',e['settings']['firewall'][0]['ip'])
        self.assertEqual(c['routing']['rules'][-1]['network'],'tcp,udp')
        self.assertFalse(any(r.get('network')=='udp' and r.get('outboundTag')=='deny' for r in c['routing']['rules']))
        p['egress']='test-psiphon'
        c=m.render(p,27007)
        self.assertEqual(c['routing']['rules'][-1]['network'],'tcp')
        self.assertTrue(any(r.get('network')=='udp' and r.get('outboundTag')=='deny' for r in c['routing']['rules']))
    def test_paired_egress_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);base=root/'profiles';pairroot=root/'pairs';pairroot.mkdir()
            pairid='p'+'1'*16;pair={'id':pairid,'egress':'test-psiphon','revoked':False,'lanes':{'ws':'a','h2':'b'}}
            f=pairroot/(pairid+'.json');m.write(f,pair)
            for mode in pair['lanes']:
                p=m.create_profile(pairid+'-'+mode,mode,link(),egress='test-psiphon',ports=(25000,25001))
                m.write(base/p['id']/'profile.json',p)
            with patch.object(m,'ROOT',root),patch.object(m,'BASE',base),patch.object(m,'STATUS',root/'status.json'),patch.object(m,'local_ips',return_value=[]),patch.object(m,'validate'),patch.object(m,'active',return_value=True),patch.object(m,'system'),patch.object(m,'status_all',return_value={'profiles':[]}),patch.object(m,'deploy',side_effect=lambda p,**kw:m.write(base/p['id']/'profile.json',p)):
                m.locked('egress',i=pairid+'-ws',egress='direct')
                self.assertEqual(m.read(f)['egress'],'direct')
                self.assertTrue(all(m.profile(pairid+'-'+mode)['egress']=='direct' for mode in pair['lanes']))
    def test_guards(self):
        p=m.create_profile('a','A',link('h3'),ports=(25000,25001))
        c=m.render(p,27007,['192.0.2.10'])
        e=next(o for o in c['outbounds'] if o['tag']==m.EGRESS)
        self.assertEqual(e['settings'],{'address':'127.0.0.1','port':27007})
        rules=c['routing']['rules']
        self.assertEqual(rules[0]['outboundTag'],'reverse-stats-api')
        self.assertEqual(rules[2]['outboundTag'],m.EGRESS)
        self.assertEqual(rules[3]['outboundTag'],'iranpro-dns')
        self.assertIn('192.0.2.10',rules[4]['ip'])
        self.assertEqual(rules[-2]['outboundTag'],'deny')
        self.assertEqual(rules[-1]['network'],'tcp')
        self.assertEqual(c['outbounds'][0]['protocol'],'blackhole')
        self.assertEqual(m.transport(p['candidates'][0]),'XHTTP/3')
    def test_recovery(self):
        p=m.create_profile('a','A',link(),backup=link('h2'),ports=(25000,25001));p['desired']=True
        c=m.render(p,27007);state={'last_recovery':120,'recovery_attempts':1}
        with patch.object(m,'rendered',return_value=(c,'selected',27007)),patch.object(m,'read',return_value=c),patch.object(m.Path,'exists',return_value=True),patch.object(m,'active',return_value=True),patch.object(m,'health',return_value={'last_seen':100}),patch.object(m,'runtime',return_value=state),patch.object(m,'write'),patch.object(m,'deploy') as deploy:
            m.reconcile_one(p,now=150);deploy.assert_not_called()
            m.reconcile_one(p,now=190);self.assertEqual(deploy.call_args.args[0]['active_index'],1)
            deploy.reset_mock()
            with patch.object(m,'health',return_value={}):m.reconcile_one(p,now=200);deploy.assert_not_called()
    def test_no_direct_fallback_on_apply(self):
        p=m.create_profile('a','A',link(),ports=(25000,25001));p['desired']=True
        with patch.object(m,'rendered',side_effect=ValueError),patch.object(m,'active',return_value=True),patch.object(m,'runtime',return_value={}),patch.object(m,'write') as write,patch.object(m,'system') as ctl:
            m.reconcile_one(p)
            ctl.assert_called_once_with('stop','a')
            self.assertEqual(write.call_args.args[1]['error'],'selected-egress-unavailable')

@unittest.skipUnless(os.environ.get('XRAY_BIN'),'Set XRAY_BIN to test actual core')
class Real(unittest.IsolatedAsyncioTestCase):
    async def test_three_profiles(self):
        binary=Path(os.environ['XRAY_BIN']).resolve()
        env=dict(os.environ,XRAY_LOCATION_ASSET=str(binary.parent))
        # One synthetic Psiphon SOCKS listener, three separate encrypted reverse peers.
        seen=[];block=os.urandom(b.CHUNK)
        async def fixture(r,w):
            try:
                h=await r.readexactly(2);assert h[0]==5
                assert 0 in await r.readexactly(h[1]);w.write(b'\x05\x00');await w.drain()
                h=await r.readexactly(4);assert h==b'\x05\x01\x00\x01',h
                ip=socket.inet_ntoa(await r.readexactly(4));port=int.from_bytes(await r.readexactly(2),'big')
                assert (ip,port)==('8.8.8.8',443)
                seen.append(ip);w.write(b'\x05\x00\x00\x01'+bytes(6));await w.drain()
                await b.serve(r,w,block)
            except (OSError,asyncio.IncompleteReadError):pass
            finally:await b.shut(w)
        egress=await asyncio.start_server(fixture,'127.0.0.1',0);port=egress.sockets[0].getsockname()[1]
        procs=[];profiles=[];proxies=[]
        async def req(proxy):
            # Benchmark uses loopback targets; in production configuration those
            # are forbidden. Request a public fixture address instead.
            r,w=await asyncio.open_connection('127.0.0.1',proxy)
            try:
                w.write(b'\x05\x01\x00');await w.drain();assert await r.readexactly(2)==b'\x05\x00'
                w.write(b'\x05\x01\x00\x01'+socket.inet_aton('8.8.8.8')+b'\x01\xbb');await w.drain()
                h=await r.readexactly(4);assert h[:2]==b'\x05\x00'
                n={1:4,4:16}.get(h[3]);n=n if n is not None else (await r.readexactly(1))[0]
                await r.readexactly(n+2);await b.upload(r,w,block,65536);await b.download(r,w,block,65536)
            finally:await b.shut(w)
        async def ready(proxy):
            for i in range(32):
                try:await asyncio.wait_for(req(proxy),1.2);return
                except (OSError,AssertionError,asyncio.TimeoutError,asyncio.IncompleteReadError):await asyncio.sleep(.2)
            self.fail('Reverse did not pass payload')
        try:
            with tempfile.TemporaryDirectory() as td:
                base=Path(td);cert,key=base/'cert.pem',base/'key.pem'
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
                for idx,(method,(transport,alpn)) in enumerate(b.METHODS.items()):
                    gen=subprocess.check_output([str(binary),'vlessenc'],text=True)
                    enc=re.search(r'"encryption": "([^"]+)"',gen).group(1);dec=re.search(r'"decryption": "([^"]+)"',gen).group(1)
                    uid=str(uuid.uuid4())
                    portal=b.freeport(socket.SOCK_DGRAM if alpn=='h3' else socket.SOCK_STREAM);proxy=b.freeport();proxies.append(proxy)
                    q={'type':transport,'security':'tls','path':'/reverse','encryption':enc,'alpn':alpn}
                    if transport=='xhttp':q['mode']='stream-one'
                    p=m.create_profile('peer-'+str(idx),method,'vless://'+uid+'@test.example:443?'+urlencode(q),rows=profiles);profiles.append(p)
                    c=m.render(p,port)
                    o=m.settings(c);o['settings'].update(address='127.0.0.1',port=portal)
                    o['streamSettings']['tlsSettings'].update(serverName='localhost',certificates=[{'certificateFile':str(cert),'usage':'verify'}])
                    o['streamSettings'][transport+'Settings']['host']='localhost'
                    s={'network':transport,'security':'tls','tlsSettings':{'alpn':[alpn],'certificates':[{'certificateFile':str(cert),'keyFile':str(key)}]},transport+'Settings':{'path':'/reverse','host':'localhost'}}
                    if transport=='xhttp':s['xhttpSettings']['mode']='stream-one'
                    iran={'inbounds':[{'tag':'portal','listen':'127.0.0.1','port':portal,'protocol':'vless','settings':{'clients':[{'id':uid,'reverse':{'tag':'reverse-out'}}],'decryption':dec},'streamSettings':s},{'tag':'users','listen':'127.0.0.1','port':proxy,'protocol':'socks','settings':{'auth':'noauth'}}],'outbounds':[{'tag':'deny','protocol':'blackhole'}],'routing':{'rules':[{'type':'field','inboundTag':['users'],'outboundTag':'reverse-out'}]}}
                    for name,cfg in [('iran',iran),('outside',c)]:
                        f=base/f'{idx}-{name}.json';f.write_text(json.dumps(cfg));subprocess.run([str(binary),'run','-test','-c',str(f)],env=env,check=True,capture_output=True)
                        procs.append(b.proc(binary,f,base/f'{idx}-{name}.log',env))
                await asyncio.gather(*(ready(proxy) for proxy in proxies))
                for p in profiles:
                    raw=subprocess.check_output([str(binary),'api','statsquery',f'--server=127.0.0.1:{p["stats_port"]}','-pattern','outbound>>>reverse-public-egress>>>traffic>>>'],text=True)
                    self.assertTrue(all(int(x.get('value',0))>=65536 for x in json.loads(raw)['stat']))
                b.stop(procs[1]) # stop the first bridge; other two stay healthy.
                await asyncio.gather(*(asyncio.wait_for(req(proxy),5) for proxy in proxies[1:]))
                self.assertGreaterEqual(len(seen),5)
                print('PASS three real independent reverse profiles, shared SOCKS, and isolation after one bridge stops')
        finally:
            for proc in procs:b.stop(proc)
            egress.close();await egress.wait_closed()

if __name__=='__main__':unittest.main()
