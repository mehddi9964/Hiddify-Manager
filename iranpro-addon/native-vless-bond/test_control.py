import json
import unittest
from unittest.mock import patch, mock_open
import control
from test_lanes import link

class TestControl(unittest.TestCase):
    def test_bad_bundle(self):
        for x in (None, {}, {"peer":{},"certificate":"bad"},
                  {"peer":{"token":"aa"*32,"blocked":["127.0.0.1","8.8.8.8"]},"certificate":"bad"}):
            with self.assertRaises((ValueError,TypeError)):
                control.bundle_valid(x)
    def test_roles(self):
        with patch.object(control,"run") as call:
            for role,action in (("foreign","import"),("iran","export"),("iran","prepare"),("foreign","test"),("iran","restart-user-xray")):
                with self.assertRaises(ValueError):
                    control.dispatch(role,{"action":action})
            call.assert_not_called()
    def test_invalid_links_do_not_call_install(self):
        with patch.object(control,"run") as call:
            with self.assertRaises(ValueError):
                control.dispatch("foreign",{"action":"prepare","links":[link(80),link(80)],"foreign_ip":"8.8.8.8","iran_ip":"1.1.1.1"})
            call.assert_not_called()
    def test_iran_snippet_local(self):
        result=control.dispatch("iran",{"action":"snippet"})
        self.assertEqual([x["listen"] for x in result["snippet"]["inbounds"]],["127.0.0.1"]*2)
    def test_validation_is_not_install(self):
        with patch.object(control,"run") as call:
            r=control.dispatch("foreign",{"action":"validate","links":[link(80),link(8080)]})
            self.assertTrue(r["validated"]); self.assertEqual(call.call_args.args[0][1:3],["run","-test"])
    def test_real_probe_checks_expected_ip(self):
        with patch.object(control,"probe_lanes",return_value=[{"tls_verified":True},{"tls_verified":False}]), patch.object(control,"run") as call, patch("pathlib.Path.read_text",return_value=json.dumps({"blocked":["8.8.8.8","1.1.1.1"]})):
            call.return_value.stdout="1.1.1.1"
            d=control.dispatch("iran",{"action":"test"})
            self.assertFalse(d["verified"])
            self.assertIn("127.0.0.1:19549",call.call_args.args[0])
            call.return_value.stdout="8.8.8.8"
            self.assertTrue(control.dispatch("iran",{"action":"test"})["verified"])

if __name__=="__main__":unittest.main()
