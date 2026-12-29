"""Isolated test of the pinned overlay probe, no public network calls."""
import importlib.util
import pathlib
import sys
import unittest
from unittest.mock import patch, Mock
import os

source=pathlib.Path(os.environ.get("IRANPRO_PANEL_SRC","services/panel/src"))/"hiddifypanel/proxy_v3/iranpro_probe.py"
spec=importlib.util.spec_from_file_location("iranpro_probe",source)
m=importlib.util.module_from_spec(spec);sys.modules[spec.name]=m;spec.loader.exec_module(m)

class Probe(unittest.TestCase):
    @patch.object(m.subprocess,"run")
    def test_socks_uses_fixed_https_proxy_and_no_argv_credentials(self,run):
        run.return_value=Mock(returncode=0,stdout="ip=203.0.113.8\nloc=DE\nwarp=off"+m.MARK+"200:0.020:110:64")
        result=m.probe(m.Target("socks","127.0.0.1",2001,"test","secret"))
        self.assertEqual(result["country"],"DE")
        self.assertEqual(result["latency_ms"],20)
        args=run.call_args.args[0]
        self.assertIn("socks5h://127.0.0.1:2001",args)
        self.assertIn(m.TRACE,args)
        self.assertNotIn("secret"," ".join(args))
        self.assertIn("test:secret",run.call_args.kwargs["input"])
        self.assertFalse(any(k.lower().endswith("_proxy") for k in run.call_args.kwargs["env"]))
    @patch.object(m.subprocess,"run")
    def test_warp_does_not_accept_direct(self,run):
        run.return_value=Mock(returncode=0,stdout="ip=203.0.113.8\nloc=DE\nwarp=off"+m.MARK+"200:0.020:110:64")
        self.assertEqual(m.probe(m.Target("warp"))["status"],"unreachable")
        self.assertIn("if!warp",run.call_args.args[0])
    @patch.object(m.subprocess,"run")
    def test_bad_endpoint_no_process(self,run):
        self.assertEqual(m.probe(m.Target("socks","http://bad",9000))["status"],"unreachable")
        run.assert_not_called()
    @patch.object(m.subprocess,"run")
    def test_speed(self,run):
        run.side_effect=[Mock(returncode=0,stdout="ip=203.0.113.8\nloc=US"+m.MARK+"200:0.080:110:64"),Mock(returncode=0,stdout=m.MARK+"200:0.5:524288:262144")]
        self.assertEqual(m.probe(m.Target("direct"),True)["speed_mbps"],4.19)
if __name__=="__main__":unittest.main()
