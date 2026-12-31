import json, tempfile, unittest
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
        return p.handle({'action':'v2-pair-issue','host':host,'ws_port':ws,'tls_port':tls,'egress':'default'})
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
    def test_port_collision(self):
        self.issue()
        with self.assertRaises(ValueError):self.issue(ws='8443',tls='9000')
        with self.assertRaises(ValueError):self.issue(ws='8444',tls='8444')
if __name__=='__main__':unittest.main()
