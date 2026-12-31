import unittest
from unittest.mock import patch
import panel_api as api

class PanelAPI(unittest.TestCase):
    def test_allowed(self):
        with patch.object(api.manager,'locked',return_value={'ok':True}) as call:
            self.assertTrue(api.handle({'action':'v2-start','id':'iran-1'})['ok'])
            call.assert_called_once_with('start',i='iran-1')
        with patch.object(api.manager,'locked',return_value={'token':'fixture'}) as call:
            self.assertEqual(api.handle({'action':'v2-peer-package','id':'iran-1'})['peer_package'],{'token':'fixture'})
            call.assert_called_once_with('peer-package',i='iran-1')
    def test_reject(self):
        for req in (None,[],{'action':'v2-reconcile'},{'action':'v2-start','id':'../../root'},{'action':'v2-stop','id':'iran-1','command':'sh'},{'action':'v2-start','id':['iran-1']},{'action':'v2-save','id':'iran-1','primary':'x'*4097}):
            with self.subTest(req=str(req)[:100]),patch.object(api.manager,'locked') as call:
                with self.assertRaises(ValueError):api.handle(req)
                call.assert_not_called()
    def test_egress_change(self):
        with patch.object(api.manager,'locked',return_value={'ok':True}) as call:
            api.handle({'action':'v2-egress','id':'iran-1','egress':'psiphon-de'})
            call.assert_called_once_with('egress',i='iran-1',egress='psiphon-de')
    def test_status(self):
        with patch.object(api.manager,'read',return_value={'ok':True,'profiles':[],'secret':'do-not-show','updated_at':1}):
            self.assertNotIn('secret',api.handle({'action':'v2-status'}))
if __name__=='__main__':unittest.main()
