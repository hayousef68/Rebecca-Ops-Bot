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


class DebugRegressionTests(unittest.TestCase):
    """Bugs found while auditing the AI, orphan-xray and log-scanner sections."""

    def test_ai_cannot_run_mutating_commands_unasked(self):
        from rebecca_bot.ai_agent import is_safe_readonly_cmd as ok
        for cmd in ["date -s 2000", "hostname pwned", "ip link set eth0 down", "ip route del default", "ss -K dst 1.2.3.4",
                    "journalctl --vacuum-size=1M", "dmesg -C", "cat /etc/backpack/../shadow", "tail /etc/shadow",
                    "ls /root/.ssh", "curl -I http://attacker.example/", "ping -c 100000 8.8.8.8", "tail -f /var/log/syslog",
                    "systemctl restart nginx", "ps aux | sh"]:
            self.assertFalse(ok(cmd), cmd)

    def test_ai_can_still_run_normal_diagnostics(self):
        from rebecca_bot.ai_agent import is_safe_readonly_cmd as ok
        for cmd in ["ss -ltnp", "df -h", "systemctl status nginx --no-pager", "journalctl -u rebecca -n 50 --no-pager",
                    "ip route show", "ping -c 3 8.8.8.8", "dmesg -T", "cat /etc/backpack/node1.toml", "tail -n 50 /var/log/syslog"]:
            self.assertTrue(ok(cmd), cmd)

    def test_secrets_are_redacted_before_reaching_the_ai(self):
        from rebecca_bot.safecmd import redact
        out = redact('token = "abcd1234efgh" Authorization: Bearer xyz987654')
        self.assertNotIn("abcd1234", out)
        self.assertNotIn("xyz987654", out)

    AGENT = dict(pid=10, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node", ports=[62050], unit="rebecca-node")
    XRAY = dict(pid=11, ppid=10, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[443], unit="rebecca-node")

    def _orphans(self, procs, address="1.1.1.1"):
        from rebecca_bot import runtime as rt
        cfg = {"servers": {"f1": {"host": "1.1.1.1", "role": "foreign"}}}
        node = {"id": 1, "address": address, "port": 62050, "status": "connected"}
        return [(o["pid"], o["kind"]) for o in rt.orphan_xray_procs(cfg, {"f1": {"interesting_procs": procs}}, [node])]

    def test_other_xray_programs_are_not_orphans(self):
        xui = dict(pid=20, ppid=1, exe="/usr/local/x-ui/bin/xray-linux-amd64", args="xray-linux-amd64 -c c.json", ports=[2053], unit="x-ui")
        py = dict(pid=30, ppid=1, exe="/opt/xray-panel/venv/bin/python3", args="python3 app.py", ports=[8080], unit="xraypanel")
        self.assertEqual(self._orphans([self.AGENT, self.XRAY, xui, py]), [])

    def test_domain_address_does_not_make_live_xray_an_orphan(self):
        self.assertEqual(self._orphans([self.AGENT, self.XRAY], address="node.example.com"), [])

    def test_real_leftover_is_found_and_unknown_is_not_auto_fixable(self):
        old = dict(pid=40, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node", ports=[62051], unit="rebecca-node-old")
        oldx = dict(self.XRAY, pid=41, ppid=40, unit="rebecca-node-old")
        lone = dict(self.XRAY, pid=50, ppid=1, unit="")
        self.assertEqual(self._orphans([self.AGENT, self.XRAY, old, oldx, lone]), [(41, "leftover"), (50, "suspect")])

    def test_normal_log_lines_are_not_errors(self):
        for line in ["INFO sqlalchemy.engine.Engine SELECT nodes.id FROM nodes",
                     'level=info msg="request done" error=<nil> status=200',
                     "xray[1]: [Info] app/proxyman: no error, user connected"]:
            self.assertIsNone(errors.classify_line(line), line)

    def test_real_db_errors_are_found(self):
        for line in ["Can't connect to MySQL server on '127.0.0.1'", "sqlalchemy.exc.OperationalError: connection refused"]:
            self.assertEqual(errors.classify_line(line)[0], "panel_db_error", line)

    def test_busy_port_in_panel_is_not_a_tunnel_fix(self):
        ev = errors.scan_errors({"a": {"unit_logs": {"rebecca": {"lines": ["address already in use"]}}}})[0]
        self.assertEqual((ev.code, ev.fix_kind), ("port_in_use", None))


class ServerMatchTests(unittest.TestCase):
    """Reported: 'no configured server matches node address 95.216.159.112'."""

    def setUp(self):
        from rebecca_bot import config
        self.config = config
        config._DNS_CACHE.clear()
        self.orig = config._resolve
        config._resolve = lambda h: frozenset({"95.216.159.112"}) if h == "fi.example.com" else self.orig(h)

    def tearDown(self):
        self.config._resolve = self.orig

    def test_spaces_and_case_do_not_break_matching(self):
        cfg = {"servers": {"fi": {"host": " 95.216.159.112 "}, "d": {"host": "Node.Example.COM"}}}
        self.assertEqual(self.config.server_by_host(cfg, "95.216.159.112")["alias"], "fi")
        self.assertEqual(self.config.server_by_host(cfg, "node.example.com")["alias"], "d")

    def test_server_added_by_domain_matches_ip_node_address(self):
        cfg = {"servers": {"fi": {"host": "fi.example.com"}}}
        self.assertEqual(self.config.server_by_host(cfg, "95.216.159.112")["alias"], "fi")

    def test_different_ips_never_match_and_never_hit_dns(self):
        self.config._resolve = lambda h: (_ for _ in ()).throw(AssertionError("DNS used"))
        self.assertIsNone(self.config.server_by_host({"servers": {"a": {"host": "1.2.3.4"}}}, "5.6.7.8"))

    def test_unregistered_server_error_is_actionable(self):
        from rebecca_bot import runtime as rt
        msg = rt.missing_server_message({"servers": {"a": {"host": "1.2.3.4"}}}, {"id": 21, "address": "95.216.159.112"})
        self.assertIn("95.216.159.112", msg)
        self.assertIn("a=1.2.3.4", msg)
        self.assertIn("تنظیمات", msg)


class GhostTests(unittest.TestCase):
    """Hosts and services left behind by deleted nodes."""

    def _host(self, i, tag, disabled=False):
        return {"id": i, "remark": f"h{i}", "address": "a.example", "port": 443, "inbound_tag": tag, "is_disabled": disabled}

    def test_host_on_unserved_tag_is_a_ghost(self):
        from rebecca_bot import ghosts
        hosts = [self._host(1, "vless-tcp"), self._host(2, "old-tag"), self._host(3, "old-tag", disabled=True)]
        self.assertEqual([h["id"] for h in ghosts.ghost_hosts(hosts, {"vless-tcp"}, True)], [2])

    def test_never_guess_when_a_node_config_is_missing(self):
        from rebecca_bot import ghosts
        self.assertEqual(ghosts.ghost_hosts([self._host(2, "old-tag")], {"vless-tcp"}, configs_complete=False), [])
        self.assertEqual(ghosts.ghost_hosts([self._host(2, "old-tag")], set(), True), [])

    def _unit(self, text, active="inactive", name="rebecca-node-old.service"):
        return {"unit": name, "enabled": "enabled", "active": active,
                "path": f"/etc/systemd/system/{name}", "text": text}

    def _ghost_units(self, unit):
        from rebecca_bot import ghosts
        node = {"id": 1, "port": 62050, "status": "connected"}
        return ghosts.ghost_units({"f1": {"node_units": [unit]}}, [node], {"f1": set()}, {1: "f1"})

    def test_stopped_unit_with_foreign_port_is_a_ghost(self):
        self.assertEqual(len(self._ghost_units(self._unit("Environment=SERVICE_PORT=62099"))), 1)

    def test_unit_of_an_active_node_is_never_a_ghost(self):
        self.assertEqual(self._ghost_units(self._unit("Environment=SERVICE_PORT=62050")), [])

    def test_running_or_undeterminable_unit_is_left_alone(self):
        self.assertEqual(self._ghost_units(self._unit("Environment=SERVICE_PORT=62099", active="active")), [])
        self.assertEqual(self._ghost_units(self._unit("ExecStart=/usr/bin/rebecca-node")), [])

    def test_unsafe_unit_path_is_ignored(self):
        bad = self._unit("Environment=SERVICE_PORT=62099")
        bad["path"] = "/etc/systemd/system/rebecca-node-old.service; rm -rf /"
        self.assertEqual(self._ghost_units(bad), [])

    def test_host_delete_backs_up_first_and_uses_a_transaction(self):
        from rebecca_bot.panel import PanelDB
        queries = []
        panel = PanelDB.__new__(PanelDB)
        panel.query = lambda sql: queries.append(sql) or []
        panel.scalar = lambda sql: queries.append(sql) or "0"
        tag, left = panel.delete_hosts_with_backup([5, 3, "3"])
        self.assertEqual(left, 0)
        self.assertTrue(queries[0].startswith("CREATE TABLE hosts_opsbot_bak_"))
        self.assertIn("IN (3,5)", queries[0])
        self.assertTrue(queries[1].startswith("START TRANSACTION") and queries[1].rstrip().endswith("COMMIT;"))

    def test_fix_for_ghost_unit_refuses_a_running_unit_and_backs_up(self):
        f = Finding("warn", "ghost_unit", "t", server="f1",
                    target="rebecca-node-old.service|/etc/systemd/system/rebecca-node-old.service")
        script = fullcheck._plan({"servers": {}}, f)[2]
        self.assertLess(script.index("is-active"), script.index("cp -a"))
        self.assertLess(script.index("cp -a"), script.index("rm -f"))


class GhostCleanupFlowTests(unittest.TestCase):
    NODE = {"id": 1, "name": "n", "address": "1.1.1.1", "port": 62050, "api_port": 0, "status": "connected",
            "xray_status": "running", "agent_status": "ok", "xray_config_mode": "", "desired_revision": 1,
            "applied_revision": 1, "message": "", "last_seen_at": None}

    def _env(self):
        import tempfile
        state = {"hosts": [(1, "vless-tcp"), (2, "old-tag")], "deleted": []}
        node = self.NODE

        class SSH:
            def run_python_json(self, server, script, timeout):
                if "create_connection" in script:
                    return [{"id": 1, "dns": True, "open": True, "ms": 5}]
                return {"health": {"disks": [{"mount": "/", "used": 10}]}}

        class Panel:
            def snapshot(self_):
                host = lambda i, t: {"id": i, "remark": f"h{i}", "address": "a", "port": 443, "inbound_tag": t,
                                     "is_disabled": False, "security": "", "alpn": ""}
                return {"nodes": [node], "configs": {1: {"inbounds": [{"tag": "vless-tcp"}]}}, "ops": [],
                        "inbounds": [{"id": 1, "tag": "vless-tcp", "uplink": 0, "downlink": 0, "usage_coefficient": 1}],
                        "hosts": [host(i, t) for i, t in state["hosts"]], "actions": [], "phpmyadmin": {}}

            def delete_hosts_with_backup(self_, ids):
                state["deleted"] = list(ids)
                state["hosts"] = [h for h in state["hosts"] if h[0] not in ids]
                return "20261223000000", 0

        cfg = {"panel": {"ssh": {"host": "9.9.9.9"}}, "servers": {"f1": {"host": "1.1.1.1", "role": "foreign"}},
               "_path": tempfile.mkdtemp() + "/c.json"}
        return cfg, SSH(), Panel(), state

    def test_only_the_ghost_host_is_deleted_and_result_is_verified(self):
        cfg, ssh, panel, state = self._env()
        result = fullcheck.run(cfg, ssh, panel)
        issue = next(i for i in result["issues"] if i["code"] == "ghost_host")
        out = fullcheck.apply(cfg, ssh, panel, [issue["key"]])
        self.assertEqual(state["deleted"], [2])
        self.assertTrue(any("حذف شد" in l for l in out))
        self.assertTrue(out[-1].startswith("✅ برطرف شد"), out)
        self.assertNotIn("ghost_host", [i["code"] for i in fullcheck.run(cfg, ssh, panel)["issues"]])


if __name__ == "__main__":
    unittest.main()
