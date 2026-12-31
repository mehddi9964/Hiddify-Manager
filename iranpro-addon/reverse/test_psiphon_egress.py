import unittest
from copy import deepcopy
from config import config, TAG
from control import stats_config
from psiphon_egress import endpoints, configure, EGRESS, GUARD

class PsiphonEgress(unittest.TestCase):
    def fixture(self):
        x={'outbounds':[{'tag':'core-outbound-psiphon-de','protocol':'socks','settings':{'address':'127.0.0.1','port':48764}},
                        {'tag':'remote','protocol':'socks','settings':{'address':'example.com','port':48764}},
                        {'tag':'other','protocol':'socks','settings':{'address':'127.0.0.1','port':12345}}]}
        core={'outbounds':[{'tag':'core-outbound-psiphon-de','type':'psiphon'},{'tag':'direct','type':'direct'}],
              'inbounds':[{'tag':'in-core-outbound-psiphon-de','type':'socks','listen':'127.0.0.1','listen_port':48764},
                          {'tag':'in-other','type':'socks','listen':'127.0.0.1','listen_port':12345}],
              'route':{'rules':[{'inbound':['in-core-outbound-psiphon-de'],'outbound':'core-outbound-psiphon-de'},
                                {'inbound':['in-other'],'outbound':'direct'}]}}
        return x,core
    def test_discovery(self):
        x,core=self.fixture()
        self.assertEqual(endpoints(x,core),{'core-outbound-psiphon-de':48764})
        core['inbounds'][0]['listen']='0.0.0.0'
        self.assertEqual(endpoints(x,core),{})
    def test_guard_and_stats(self):
        original=stats_config(config('iran.example.com',443,'00000000-0000-4000-8000-000000000000','/reverse',blocked=['203.0.113.7']))
        snapshot=deepcopy(original)
        c=configure(original,48764)
        self.assertEqual(original,snapshot)
        self.assertEqual(c['outbounds'][2],original['outbounds'][2])
        self.assertEqual(c['outbounds'][1]['tag'],EGRESS)
        self.assertEqual(c['outbounds'][1]['protocol'],'socks')
        self.assertEqual(c['outbounds'][1]['settings'],{'address':'127.0.0.1','port':48764})
        self.assertEqual(c['routing']['rules'][0],original['routing']['rules'][0])
        guards=[r for r in c['routing']['rules'] if r.get('ruleTag','').startswith(GUARD)]
        self.assertEqual(len(guards),3)
        self.assertIn('203.0.113.7',guards[0]['ip'])
        self.assertEqual(guards[2]['network'],'udp')
        self.assertEqual(c['routing']['rules'][-1]['network'],'tcp')
        self.assertEqual(configure(c,48764),c)
        self.assertEqual(configure(c,48765)['outbounds'][1]['settings']['port'],48765)
    def test_reject_unknown_egress(self):
        c=config('iran.example.com',443,'00000000-0000-4000-8000-000000000000','/reverse')
        c['outbounds'][1]['protocol']='socks'
        with self.assertRaises(ValueError): configure(c,48764)

if __name__=='__main__': unittest.main()
