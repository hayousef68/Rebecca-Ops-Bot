import time
import unittest

from rebecca_bot import errors, fullcheck, health, history, monitor
from rebecca_bot.audit import Finding, run_audit


class DiagnosticsTests(unittest.TestCase):
    def _scan(self, line):
        return errors.scan_errors({"a": {"unit_logs": {"rebecca": {"lines": [line]}}}})

    def test_count_is_exact(self):
        self.assertEqual(self._scan("x panic: boom")[0].count, 1)

    def test_old_event_is_not_auto_fixable(self):
        ev = self._scan("2020-01-01T00:00:00+0000 h x: panic: boom")[0]
        self.assertTrue(ev.stale)
        self.assertIsNone(ev.fix_kind)

    def test_recent_event_stays_fixable(self):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime())
        ev = self._scan(f"{stamp} h x: panic: boom")[0]
        self.assertFalse(ev.stale)
        self.assertEqual(ev.fix_kind, "restart_agent")

    def test_health_thresholds(self):
        codes = [f[1] for f in health.findings({"health": {
            "disks": [{"mount": "/", "used": 97}],
            "bad_services": [{"unit": "rebecca.service", "state": "failed"}],
        }})]
        self.assertEqual(codes, ["health_disk", "health_service"])

    def test_healthy_server_has_no_findings(self):
        self.assertEqual(health.findings({"health": {"disks": [{"mount": "/", "used": 40}]}}), [])


class FullCheckTests(unittest.TestCase):
    """Database down and a service down: detect, fix, verify."""

    def test_detect_fix_verify(self):
        state = {"down": True, "ran": []}

        class SSH:
            def run_python_json(self, server, script, timeout):
                bad = [{"unit": "mariadb.service", "state": "down"}] if state["down"] else []
                return {"health": {"bad_services": bad}}

            def run(self, server, script, timeout=None):
                state["down"] = False
                state["ran"].append(server["host"])
                return type("R", (), {"rc": 0, "stdout": "active", "stderr": ""})()

        class Panel:
            def snapshot(self):
                raise RuntimeError("db down")

        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}}
        result = fullcheck.run(cfg, SSH(), Panel())
        key = next(i["key"] for i in result["issues"] if i["fix"])
        self.assertIn("⚪️", [s[0] for s in result["sections"]])
        out = fullcheck.apply(cfg, SSH(), Panel(), [key])
        self.assertEqual(state["ran"], ["10.0.0.1"])
        self.assertTrue(out[-1].startswith("✅"))

    def test_logs_scanned_when_panel_is_up(self):
        class SSH:
            def run_python_json(self, server, script, timeout):
                return {"unit_logs": {"rebecca": {"lines": ["x panic: boom"]}}}

        class Panel:
            def snapshot(self):
                return {"nodes": [], "configs": {}, "ops": [], "inbounds": [], "hosts": [], "actions": []}

        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}}
        codes = [f.code for f in run_audit(cfg, SSH(), Panel()).findings]
        self.assertIn("log_xray_panic", codes)
        self.assertNotIn("log_scan_failed", codes)

    def test_unsafe_unit_name_gets_no_command(self):
        f = Finding("warn", "health_service", "t", server="a", target="x; rm -rf /")
        self.assertIsNone(fullcheck._plan({"servers": {}}, f))

    def test_alert_only_once_per_critical_issue(self):
        issues = [{"key": "a", "severity": "critical"}, {"key": "b", "severity": "warn"}]
        new, seen = monitor.new_critical(set(), issues)
        self.assertEqual([i["key"] for i in new], ["a"])
        self.assertEqual(monitor.new_critical(seen, issues)[0], [])

    def test_unknown_error_in_any_unit_is_kept(self):
        events = errors.scan_errors({"a": {"unit_logs": {"backpack-l3-x": {"lines": ["FATAL weird thing"]}}}})
        self.assertEqual(events[0].code, "panel_generic_error")


class ProfessionalTests(unittest.TestCase):
    CFG = {"panel": {"ssh": {"host": "10.0.0.1"}},
           "servers": {"n1": {"host": "10.0.0.2", "role": "foreign"}}}

    def _run(self, panel_open, n1_down=False, evil=False):
        node = {"id": 7, "name": "n", "address": "10.0.0.2; rm -rf /" if evil else "10.0.0.2", "port": 62050,
                "status": "disconnected", "xray_status": "stopped", "agent_status": "x", "message": "",
                "desired_revision": 1, "applied_revision": 1, "last_seen_at": None, "api_port": 0,
                "xray_config_mode": "", "name_": ""}

        class SSH:
            def run_python_json(self, server, script, timeout):
                if server["host"] == "10.0.0.2":
                    if n1_down:
                        raise RuntimeError("timeout")
                    return {}
                if "create_connection" in script:
                    return [{"id": 7, "dns": True, "open": panel_open, "err": "refused", "ms": 5}]
                return {}

        class Panel:
            def snapshot(self):
                return {"nodes": [node], "configs": {}, "ops": [], "inbounds": [], "hosts": [], "actions": []}

        self.fakes = (SSH(), Panel())
        return run_audit(self.CFG, *self.fakes)

    def test_closed_port_is_the_root_cause(self):
        report = self._run(panel_open=False)
        by_code = {f.code: f for f in report.findings}
        self.assertIsNone(by_code["net_node_port_closed"].cause)
        self.assertIsNotNone(by_code["node_not_connected"].cause)
        issues = fullcheck.run(self.CFG, *self.fakes)["issues"]
        self.assertEqual([i["code"] for i in issues], ["net_node_port_closed"])
        self.assertGreaterEqual(len(issues[0]["symptoms"]), 2)

    def test_server_down_hides_node_symptoms(self):
        report = self._run(panel_open=True, n1_down=True)
        roots = [f.code for f in report.findings if f.cause is None and f.severity == "critical"]
        self.assertEqual(roots, ["server_unreachable"])

    def test_malicious_node_address_is_never_probed(self):
        report = self._run(panel_open=False, evil=True)
        self.assertNotIn("net_node_port_closed", [f.code for f in report.findings])

    def test_history_tracks_open_and_resolve(self):
        import tempfile
        cfg = {"_path": tempfile.mkdtemp() + "/config.json"}
        issue = {"key": "k", "title": "t", "severity": "critical", "server": "a"}
        self.assertEqual(len(history.record(cfg, [issue], now=100)[0]), 1)
        self.assertEqual(history.record(cfg, [issue], now=200), ([], []))
        _, resolved = history.record(cfg, [], now=700)
        self.assertEqual(history.duration(resolved[0]["resolved"] - resolved[0]["opened"]), "10 دقیقه")


class RealityTests(unittest.TestCase):
    """No false alarms on a normal server, and no fake "fixed" claims."""

    NORMAL = {"loadavg": [0.1, 0.2, 0.1], "health": {
        "disks": [{"mount": "/", "used": 41}, {"mount": "/boot", "used": 88}], "cpus": 2,
        "mem_total_kb": 4000000, "mem_available_kb": 2500000, "ntp_synced": "yes",
        "bad_services": [{"unit": "cloud-init.service", "state": "failed"}]}}

    def test_normal_server_raises_nothing(self):
        self.assertEqual(health.findings(self.NORMAL), [])

    def test_container_clock_is_not_an_error(self):
        probe = {"health": {"ntp_synced": "no", "virt": "lxc"}}
        self.assertEqual(health.findings(probe), [])

    def test_normal_xray_log_noise_is_not_an_error(self):
        self.assertEqual(errors.scan_errors({"a": {"unit_logs": {"x": {"lines": [
            "[Warning] proxy/vless: failed to handle UDP request"]}}}}), [])

    def test_summary_shows_real_numbers(self):
        self.assertIn("دیسک 88٪", health.summary(self.NORMAL))
        self.assertIn("رم 38٪", health.summary(self.NORMAL))

    def _apply(self, after_blip):
        calls = {"n": 0}

        class SSH:
            def run_python_json(self, server, script, timeout):
                calls["n"] += 1
                if after_blip and calls["n"] > 1:
                    raise RuntimeError("timeout")
                state = "down" if calls["n"] == 1 else "ok"
                bad = [{"unit": "mariadb.service", "state": "down"}] if state == "down" else []
                return {"health": {"bad_services": bad, "disks": [{"mount": "/", "used": 40}]}}

            def run(self, server, script, timeout=None):
                return type("R", (), {"rc": 0, "stdout": "active", "stderr": ""})()

        class Panel:
            def snapshot(self):
                raise RuntimeError("db down")

        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}, "_path": __import__("tempfile").mkdtemp() + "/c.json"}
        ssh = SSH()
        key = next(i["key"] for i in fullcheck.run(cfg, ssh, Panel())["issues"] if i["fix"])
        calls["n"] = 0
        return fullcheck.apply(cfg, ssh, Panel(), [key])

    def test_fix_is_confirmed_by_remeasuring(self):
        self.assertIn("✅ برطرف شد", self._apply(after_blip=False)[-1])

    def test_unreachable_after_fix_is_not_called_fixed(self):
        self.assertIn("❓", self._apply(after_blip=True)[-1])


if __name__ == "__main__":
    unittest.main()
