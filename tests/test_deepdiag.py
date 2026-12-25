import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest import mock

from rebecca_bot import deepdiag as dd
from rebecca_bot.panel import PanelDB
from test_panel_source import LocalSSH, make_sqlite_panel


class Local(LocalSSH):
    def run_python_json(self, server, script, timeout=60):
        p = subprocess.run(["python3", "-"], input=script, capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(p.stderr[-500:])
        return json.loads(p.stdout)


class ServerTests(unittest.TestCase):
    def test_script_runs_and_measures_this_machine(self):
        cfg = {"panel": {"ssh": {"host": "h"}}, "servers": {}}
        d = dd.server_deep(cfg, Local(), "panel")
        self.assertGreater(d["mem"]["total_mb"], 0)
        self.assertEqual(d["clock_skew"], 0.0)
        self.assertIn("اندازه‌گیری‌ها", dd.format_server(d))

    def titles(self, **d):
        return " | ".join(f[1] for f in dd.server_findings(d))

    def test_findings(self):
        self.assertIn("steal", self.titles(cpu={"steal": 30}))
        self.assertIn("120 ثانیه", self.titles(clock_skew=-120))
        self.assertIn("بسته‌های TCP", self.titles(tcp={"sent": 1000, "retrans": 80}))
        self.assertEqual("", self.titles(tcp={"sent": 20, "retrans": 5}))  # too little traffic to judge
        unit = {"unit": "rebecca.service", "state": "active", "sub": "running", "restarts": 9, "fds": 950, "fd_limit": 1000}
        self.assertIn("ری‌استارت", self.titles(units=[unit]))
        self.assertIn("سقف فایل باز", self.titles(units=[unit]))

    def test_filtered_sites_are_normal_in_iran(self):
        reach = [{"host": "api.telegram.org", "dns": True, "open": False}]
        self.assertEqual("", self.titles(role="iran", reach=reach))
        self.assertIn("نمی‌رسد", self.titles(role="foreign", reach=reach))


class PanelTests(unittest.TestCase):
    def test_sqlite_panel(self):
        cfg, _ = make_sqlite_panel()
        env = {"unit": "rebecca.service", "db_bytes": 1000}
        with mock.patch.object(dd, "probe_server", return_value={"panel_env": env, "panel_health": {"status": -1}}):
            d = dd.panel_deep(cfg, Local(), PanelDB(cfg, Local()))
        self.assertEqual(d["integrity"], "ok")
        self.assertEqual(d["ops"], [("running", 1)])
        self.assertIn("خاموش", d["findings"][0][1])


class TraceTests(unittest.TestCase):
    CFG = {"panel": {"ssh": {"host": "9.9.9.9"}}, "servers": {
        "de1": {"host": "1.1.1.1", "role": "foreign"},
        "ir1": {"host": "2.2.2.2", "role": "iran", "pair": "de1", "tunnel_config": "/t"}}}

    def trace(self, port=443, owner="xray", tunnel_ports=("443",), reachable=True, network="tcp", tunnel_owner="backpack"):
        inbound = {"tag": "in", "port": 443, "protocol": "vless", "streamSettings": {"network": network}}
        snap = {"nodes": [{"id": 1, "name": "n", "address": "1.1.1.1", "status": "connected", "xray_status": "running"}],
                "configs": {1: {"inbounds": [inbound]}},
                "hosts": [{"id": 1, "remark": "r", "inbound_tag": "in", "is_disabled": False, "port": None}]}
        probes = {"de1": {"listeners": [{"port": 443, "process": owner}]},
                  "ir1": {"listeners": [{"port": 443, "process": tunnel_owner}],
                          "backpack_configs": [{"path": "/t", "l3": {"ports": list(tunnel_ports), "peer_ip": "10.0.0.1/30"}}]}}

        def connect(ssh, server, targets):
            return {t["key"]: {"open": reachable, "ms": 5, "err": "refused"} for t in targets}

        with mock.patch.object(dd, "probe_all", return_value=probes), mock.patch.object(dd, "_connect", connect):
            return dd.trace_port(self.CFG, None, SimpleNamespace(snapshot=lambda: snap), port)

    def test_healthy_path(self):
        d = self.trace()
        self.assertTrue(d["ok"], d["steps"])
        self.assertIn("سالم", d["verdict"])

    def test_first_broken_hop_is_named(self):
        self.assertIn("هیچ نودی تعریف نشده", self.trace(port=8080)["verdict"])
        self.assertIn("nginx", self.trace(owner="nginx")["verdict"])
        self.assertIn("فوروارد نمی‌کند", self.trace(tunnel_ports=("80",))["verdict"])
        self.assertIn("فایروال", self.trace(reachable=False)["verdict"])

    def test_udp_is_never_judged_by_a_tcp_test(self):
        d = self.trace(network="kcp", owner="?", reachable=False)
        self.assertTrue(d["ok"])
        self.assertIn("تست نشدند", d["verdict"])


class NetTests(unittest.TestCase):
    def test_link_state(self):
        ok = {"open": True, "avg": 80.0, "jitter": 2.0}
        self.assertEqual(dd.link_state({**ok, "loss": 0.0})[0], "🟢")
        self.assertEqual(dd.link_state({**ok, "loss": 10.0})[0], "🟡")
        self.assertEqual(dd.link_state({"open": True, "loss": 100.0})[0], "🟢")  # ICMP blocked
        self.assertEqual(dd.link_state({"open": False, "loss": 100.0})[0], "🔴")


class LogTests(unittest.TestCase):
    def test_unit_name_is_checked_and_secrets_are_masked(self):
        cfg = {"panel": {"ssh": {"host": "h"}}, "servers": {}}
        ssh = SimpleNamespace(run=lambda *a, **k: SimpleNamespace(stdout="token=abcdef123456", stderr=""))
        for bad in ("x; reboot", "--flush", ""):
            with self.assertRaises(ValueError):
                dd.service_logs(cfg, ssh, "panel", bad)
        self.assertNotIn("abcdef123456", dd.service_logs(cfg, ssh, "panel", "rebecca"))


if __name__ == "__main__":
    unittest.main()
