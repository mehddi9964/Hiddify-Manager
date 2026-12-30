import copy
import unittest
from unittest.mock import patch, Mock
import control


def valid(port=20001):
    return {"inbounds": [{"tag": "clients", "port": port, "protocol": "vless",
                          "settings": {"clients": [{"id": "test"}]}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]}


class ConfigTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(control.check_config(valid()), {20001})

    def test_conflict_range(self):
        for port in (80, 443, 9000, 18443, 21000, "20001", True):
            with self.subTest(port=port), self.assertRaises(ValueError):
                control.check_config(valid(port))

    def test_host_access(self):
        for key in ("api", "env", "routingScript", "certificateFile", "keyFile", "metrics"):
            config = valid()
            config["outbounds"][0]["settings"] = {key: "/etc/passwd"}
            with self.subTest(key=key), self.assertRaises(ValueError):
                control.check_config(config)

    def test_no_listen_or_unauthenticated(self):
        for entry in ({"listen": "/tmp/socket"}, {"protocol": "socks"}, {"settings": {"clients": []}}):
            config = valid()
            config["inbounds"][0].update(entry)
            with self.assertRaises(ValueError):
                control.check_config(config)

    def test_duplicate_ports_and_tags(self):
        config = valid()
        config["inbounds"].append(copy.deepcopy(config["inbounds"][0]))
        with self.assertRaises(ValueError):
            control.check_config(config)

    def test_no_file_logs(self):
        config = valid()
        config["log"] = {"error": "/etc/passwd"}
        with self.assertRaises(ValueError):
            control.check_config(config)

    @patch.object(control, "run")
    def test_port_detection(self, run):
        run.return_value = Mock(returncode=0, stdout="tcp LISTEN 0 128 0.0.0.0:20001 0.0.0.0:*\nudp UNCONN 0 0 [::]:20002 [::]:*\n")
        self.assertEqual(control.occupied({20001, 20002, 20003}), {20001, 20002})

    @patch.object(control, "run")
    def test_service_stop_is_independent(self, run):
        run.return_value = Mock(returncode=0)
        control.stop()
        run.assert_called_once_with(["systemctl", "stop", "iranpro-xray.service"])

    @patch.object(control, "stop")
    @patch.object(control, "occupied")
    @patch.object(control, "state")
    @patch.object(control, "load")
    @patch.object(control, "validate")
    def test_new_conflict_does_not_stop(self, validate, load, state, occupied, stop):
        state.return_value = "active"
        load.return_value = valid()
        occupied.return_value = {20002}
        with self.assertRaises(ValueError):
            control.replace(valid(20002))
        stop.assert_not_called()

    def test_reverse_probe_rejected(self):
        config = valid()
        config["outbounds"][0]["settings"] = {"reverse": {"tag": "r"}}
        with self.assertRaises(ValueError):
            control.test_outbound(config, "direct")


if __name__ == "__main__":
    unittest.main()
