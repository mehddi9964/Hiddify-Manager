import json, tempfile, unittest, os, subprocess, re, uuid, secrets
from urllib.parse import urlencode
from pathlib import Path
from unittest.mock import patch
import pair_api as p

class PairAPI(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.patches=[patch.object(p.m,'ROOT',self.root),patch.object(p.m,'manifests',return_value=[]),patch.object(p.m,'current_selection',return_value=('selected-psiphon',1234)),patch.object(p,'host',side_effect=lambda x:x)]
        for x in self.patches:x.start()
    def tearDown(self):
        for x in reversed(self.patches):x.stop()
        self.tmp.cleanup()
    def issue(self,host='ir.example.com',ws='8080',tls='8443'):
        token=secrets.token_hex(32)
        result=p.handle({'action':'v2-pair-issue','host':host,'ws_port':ws,'tls_port':tls,'egress':'default','token_hash':p.digest(token)})
        self.assertNotIn('token',result);self.assertNotIn(token,json.dumps(result))
        return {**result,'token':token}
    def test_scope(self):
        a=self.issue();b=self.issue('another.example.com');i=a['pair_id'];secret=a['token']
        def remote(op,**kw):return p.handle({'action':'v2-pair-remote','pair_id':i,'token':secret,'op':op,**kw})
        self.assertEqual(remote('info')['pair']['egress'],'selected-psiphon')
        self.assertNotIn(secret,(self.root/'pairs'/(i+'.json')).read_text())
        self.assertNotIn('token',json.dumps(p.handle({'action':'v2-pair-list'})))
        with self.assertRaises(ValueError):p.handle({'action':'v2-pair-remote','pair_id':b['pair_id'],'token':secret,'op':'info'})
        with self.assertRaises(ValueError):remote('egress')
        with self.assertRaises(ValueError):remote('register',mode='ws',link='vless://bad')
        p.handle({'action':'v2-pair-revoke','pair_id':i})
        with self.assertRaises(ValueError):remote('info')
        self.assertEqual(p.authenticated(b['pair_id'],b['token'])['host'],'another.example.com')
    @unittest.skipUnless(os.environ.get('XRAY_BIN'),'native core required')
    def test_register_isolated_immutable(self):
        a=self.issue();i=a['pair_id'];secret=a['token']
        raw=subprocess.check_output([os.environ['XRAY_BIN'],'vlessenc'],text=True)
        enc=re.search(r'"encryption":\s*"([^"]+)"',raw).group(1)
        link='vless://'+str(uuid.uuid4())+'@ir.example.com:8080?'+urlencode({'type':'ws','security':'none','path':'/test','encryption':enc})
        base=self.root/'profiles';base.mkdir()
        profile={}
        def command(action,**kw):
            key=kw['i'];d=base/key
            self.assertEqual(key,i+'-ws')
            if action=='save':
                d.mkdir();(d/'profile.json').touch()
                profile.update(candidates=[p.m.parse_candidate(kw['primary'])],egress=kw['egress'])
            if action=='peer-package':return {'token':'probe-only','certificate':'fixture'}
            return {'ok':True}
        with patch.object(p.m,'path',side_effect=lambda k:base/k),patch.object(p.m,'profile',return_value=profile),patch.object(p.m,'locked',side_effect=command) as calls:
            req={'action':'v2-pair-remote','pair_id':i,'token':secret,'op':'register','mode':'ws','link':link}
            self.assertTrue(p.handle(req)['ok'])
            self.assertTrue(p.handle(req)['ok'])
            self.assertEqual(sum(c.args[0]=='save' for c in calls.call_args_list),1)
            with self.assertRaises(ValueError):p.handle({**req,'link':link.replace('8080','8081')})
            with self.assertRaises(ValueError):p.handle({**req,'link':link.replace('test','modified')})
            self.assertNotIn(secret,json.dumps(p.handle({'action':'v2-pair-list'})))
    def test_port_collision(self):
        self.issue()
        with self.assertRaises(ValueError):self.issue(ws='8443',tls='9000')
        with self.assertRaises(ValueError):self.issue(ws='8444',tls='8444')
if __name__=='__main__':unittest.main()
