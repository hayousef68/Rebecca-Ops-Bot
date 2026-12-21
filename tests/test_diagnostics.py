import time
import unittest

from rebecca_bot import errors, fullcheck, health, monitor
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


if __name__ == "__main__":
    unittest.main()
