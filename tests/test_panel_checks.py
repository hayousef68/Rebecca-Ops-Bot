import base64
import json
import re
import unittest
from types import SimpleNamespace

from rebecca_bot import fullcheck, health, panel_checks
from rebecca_bot.audit import run_audit
from rebecca_bot.panel import PanelDB


def _b64_json(obj):
    return base64.b64encode(json.dumps(obj).encode()).decode()


def _master_config():
    return {
        "inbounds": [{
            "tag": "master-in", "protocol": "vless", "port": 443,
            "settings": {"clients": [], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "none"},
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["master-in"], "outboundTag": "direct"}]},
    }


class SchemaSnapshotTests(unittest.TestCase):
    COLUMNS = {
        "nodes": ["id", "name", "address", "port", "api_port", "status", "xray_status", "agent_status",
                  "xray_config_mode", "desired_revision", "applied_revision", "message", "last_seen_at",
                  "xray_config", "xray_version"],
        "xray_config": ["id", "data"],
        "users": ["id", "username"],
        "settings": ["id", "phpmyadmin_enabled", "phpmyadmin_port", "phpmyadmin_path",
                     "phpmyadmin_public_url", "phpmyadmin_login_mode"],
        "inbounds": ["id", "tag"],
        "hosts": ["id", "remark", "address", "port", "inbound_tag", "is_disabled", "security", "alpn"],
        "node_operations": ["id", "operation_type", "node_id", "status", "attempts", "last_error",
                            "created_at", "updated_at"],
        "recent_actions": ["id", "action_type", "resource_type", "resource_key", "summary",
                           "actor_username", "created_at"],
        "services": ["id", "name", "used_traffic"],
        "service_hosts": ["service_id", "host_id", "sort"],
    }

    def _ssh(self, data_sql_out):
        calls = []
        columns = self.COLUMNS

        class SSH:
            def run(self, server, script, timeout=None):
                m = re.search(r"echo ([A-Za-z0-9+/=]+) \| base64 -d", script)
                sql = base64.b64decode(m.group(1)).decode() if m else ""
                calls.append(sql)
                if "information_schema.columns" in sql:
                    out = "\n".join(f"{t}\t{c}" for t, cols in columns.items() for c in cols)
                else:
                    out = data_sql_out
                return SimpleNamespace(rc=0, stdout=out + "\n", stderr="")

        return SSH(), calls

    def _data(self):
        custom = {"inbounds": [{"tag": "custom-in", "protocol": "vless", "port": 8443,
                                "settings": {"clients": []}}],
                  "outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {"rules": []}}
        return "\n".join([
            "===NODES===",
            "1\tnode-default\t10.0.0.2\t62050\t62051\tconnected\trunning\tconnected\tdefault\t2\t2\t\t2026-12-23 10:00:00\t1.8.0",
            "2\tnode-custom\t10.0.0.3\t62052\t62053\tconnected\trunning\tconnected\tcustom\t1\t1\t\t2026-12-23 10:00:00\t1.8.0",
            "3\tnode-disabled\t10.0.0.4\t62054\t62055\tdisabled\tstopped\tunknown\tdefault\t1\t1\t\tNULL\t",
            "===CFGS===",
            f"2\t{_b64_json(custom)}",
            "===MASTER_CFG===",
            _b64_json(_master_config()),
            "===OPS===",
            "===INBOUNDS===",
            "1\tmaster-in\t0\t0\t1.0",
            "===HOSTS===",
            "1\th1\tmaster.example\t443\tmaster-in\t0\tinbound_default\tnone",
            "===SERVICES===",
            "===SERVICE_HOSTS===",
            "===ACTIONS===",
            "===SETTINGS===",
            "0\t8080\t/phpmyadmin/\t\trebecca",
            "===OUTBOUND_SUBS===",
            "===TELEGRAM===",
            "===WEBHOOKS===",
            "===TRANSPORTS===",
        ])

    def test_snapshot_is_schema_aware_and_resolves_effective_configs(self):
        ssh, calls = self._ssh(self._data())
        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}}
        snap = PanelDB(cfg, ssh).snapshot()
        data_sql = calls[-1]
        self.assertNotIn("telegram_settings", data_sql)
        self.assertNotIn("webhook_events", data_sql)
        self.assertIn("xray_config", data_sql)
        self.assertEqual(snap["schema"]["missing_required"], [])
        self.assertEqual(snap["schema"]["missing_core"], [])
        # default-mode node inherits master config; custom node uses its own
        self.assertEqual(snap["configs"][1]["inbounds"][0]["tag"], "master-in")
        self.assertEqual(snap["configs"][2]["inbounds"][0]["tag"], "custom-in")
        # disabled nodes stay in the saved-config set (panel IterStoredConfigs only drops deleted)
        self.assertEqual(snap["configs"][3]["inbounds"][0]["tag"], "master-in")
        self.assertEqual(snap["master_config"]["inbounds"][0]["tag"], "master-in")
        self.assertEqual(sorted(snap["custom_configs"]), [2])
        self.assertEqual(snap["settings"]["phpmyadmin_port"], 8080)
        self.assertTrue(snap["settings"]["row_present"])
        self.assertEqual(len(snap["nodes"]), 3)

    def test_missing_required_tables_are_reported_not_fatal(self):
        del self.COLUMNS["xray_config"]
        del self.COLUMNS["users"]
        try:
            ssh, _ = self._ssh(self._data())
            snap = PanelDB({"panel": {"ssh": {"host": "10.0.0.1"}}}, ssh).snapshot()
        finally:
            self.COLUMNS["xray_config"] = ["id", "data"]
            self.COLUMNS["users"] = ["id", "username"]
        self.assertEqual(sorted(snap["schema"]["missing_required"]), ["users", "xray_config"])

    def test_node_config_falls_back_to_master(self):
        ssh, _ = self._ssh(self._data())

        class FakePanel(PanelDB):
            def query(self, sql):
                if "FROM nodes WHERE id=1" in sql:
                    return [["default", ""]]
                if "FROM xray_config" in sql:
                    return [[_b64_json(_master_config())]]
                raise AssertionError(sql)

        cfg = PanelDB({"panel": {"ssh": {"host": "10.0.0.1"}}}, ssh)
        panel = FakePanel.__new__(FakePanel)
        panel.cfg, panel.ssh, panel._cfg_cache = cfg.cfg, ssh, {}
        self.assertEqual(panel.node_config(1)["inbounds"][0]["tag"], "master-in")

    def test_stuck_operations_sql_covers_running_and_deleted_nodes(self):
        queries = []
        panel = PanelDB.__new__(PanelDB)
        panel.query = lambda sql: queries.append(sql) or []
        panel.stuck_operations([1, 2], 10)
        sql = queries[0]
        self.assertIn("'running'", sql)
        self.assertIn("status,''))='deleted'", sql)


class ConfigCheckTests(unittest.TestCase):
    def _codes(self, config, **kw):
        return [c[1] for c in panel_checks.config_issues("master", "master", config, **kw)]

    def _base(self):
        return json.loads(json.dumps(_master_config()))

    def test_valid_master_config_has_no_issues(self):
        self.assertEqual(self._codes(self._base()), [])

    def test_structure_and_duplicate_tags(self):
        cfg = {"inbounds": [{"tag": "a", "protocol": "vless", "port": 443},
                            {"tag": "a", "protocol": "vless", "port": 444},
                            {"tag": "bad,tag", "protocol": "vless", "port": 445},
                            {"protocol": "vless", "port": 446}],
               "outbounds": [{"tag": "d", "protocol": "freedom"}, {"tag": "d", "protocol": "freedom"}, {"protocol": "freedom"}]}
        codes = self._codes(cfg)
        for expected in ("cfg_duplicate_inbound_tag", "cfg_inbound_tag_invalid", "cfg_inbound_tag_missing",
                         "cfg_duplicate_outbound_tag", "cfg_outbound_tag_missing"):
            self.assertIn(expected, codes)
        self.assertIn("cfg_invalid_structure", self._codes({}))

    def test_ports(self):
        self.assertIn("cfg_inbound_invalid", self._codes({"inbounds": [{"tag": "a", "protocol": "vless"}], "outbounds": [{"tag": "d"}]}))
        self.assertIn("cfg_inbound_invalid", self._codes({"inbounds": [{"tag": "a", "protocol": "vless", "port": 70000}], "outbounds": [{"tag": "d"}]}))
        self.assertIn("cfg_inbound_invalid", self._codes({"inbounds": [{"tag": "a", "protocol": "vless", "port": "443,443"}], "outbounds": [{"tag": "d"}]}))
        dup = {"inbounds": [{"tag": "a", "protocol": "vless", "port": 443}, {"tag": "b", "protocol": "vless", "port": 443}],
               "outbounds": [{"tag": "d", "protocol": "freedom"}]}
        self.assertIn("cfg_duplicate_port", self._codes(dup))
        ok = {"inbounds": [{"tag": "a", "protocol": "vless", "port": "443,8443"}], "outbounds": [{"tag": "d", "protocol": "freedom"}]}
        self.assertEqual(self._codes(ok), [])

    def test_vless_flow(self):
        bad_flow = self._base()
        bad_flow["inbounds"][0]["settings"]["flow"] = "xtls-rprx-direct"
        self.assertIn("cfg_inbound_invalid", self._codes(bad_flow))
        bad_network = self._base()
        bad_network["inbounds"][0]["settings"]["flow"] = "xtls-rprx-vision"
        bad_network["inbounds"][0]["streamSettings"] = {"network": "ws", "security": "tls"}
        self.assertIn("cfg_inbound_invalid", self._codes(bad_network))
        good = self._base()
        good["inbounds"][0]["settings"]["flow"] = "xtls-rprx-vision"
        good["inbounds"][0]["streamSettings"] = {"network": "tcp", "security": "tls", "tlsSettings": {}}
        self.assertEqual(self._codes(good), [])

    def test_shadowsocks_2022_password(self):
        cfg = {"inbounds": [{"tag": "ss", "protocol": "shadowsocks", "port": 8388,
                             "settings": {"method": "2022-blake3-aes-256-gcm", "password": "short"}}],
               "outbounds": [{"tag": "d", "protocol": "freedom"}]}
        self.assertIn("cfg_inbound_invalid", self._codes(cfg))
        key = base64.b64encode(b"k" * 32).decode()
        cfg["inbounds"][0]["settings"]["password"] = key
        self.assertEqual(self._codes(cfg), [])

    def test_reality_settings(self):
        cfg = self._base()
        cfg["inbounds"][0]["streamSettings"] = {
            "network": "tcp", "security": "reality",
            "realitySettings": {"target": "example.com:443", "privateKey": "bad", "serverNames": ["example.com"], "shortIds": ["zz"]},
        }
        codes = self._codes(cfg)
        self.assertEqual(codes.count("cfg_inbound_invalid"), 2)  # invalid key + invalid shortId
        cfg["inbounds"][0]["streamSettings"]["realitySettings"] = {
            "target": "example.com:443", "privateKey": base64.urlsafe_b64encode(b"p" * 32).decode().rstrip("="),
            "serverNames": ["example.com"], "shortIds": ["ab12"],
        }
        self.assertEqual(self._codes(cfg), [])

    def test_routing_missing_outbound_and_known_subscription_tags(self):
        cfg = self._base()
        cfg["routing"]["rules"].append({"type": "field", "inboundTag": ["master-in"], "outboundTag": "sub-out-1"})
        self.assertIn("cfg_routing_missing_outbound", self._codes(cfg))
        self.assertEqual(self._codes(cfg, extra_outbound_tags={"sub-out-1"}), [])
        self.assertEqual(self._codes(cfg, outbound_tags_incomplete=True), [])
        cfg["routing"]["rules"].append({"type": "field", "inboundTag": ["gone-in"], "outboundTag": "direct"})
        self.assertIn("cfg_routing_missing_inbound", self._codes(cfg, extra_outbound_tags={"sub-out-1"}))

    def test_managed_outbounds(self):
        cfg = self._base()
        cfg["outbounds"].append({"tag": "tor", "protocol": "socks", "settings": {"servers": [{"address": "10.0.0.5", "port": 9050}]}})
        self.assertIn("cfg_outbound_invalid", self._codes(cfg))
        cfg["outbounds"][-1] = {"tag": "tor", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]}}
        self.assertEqual(self._codes(cfg), [])
        cfg["outbounds"].append({"tag": "tor-2", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]}})
        self.assertIn("cfg_outbound_invalid", self._codes(cfg))


class CertCheckTests(unittest.TestCase):
    def test_certificate_findings(self):
        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}}
        config = {"inbounds": [{"tag": "tls-in", "protocol": "vless", "port": 443,
                                "streamSettings": {"network": "tcp", "security": "tls",
                                                   "tlsSettings": {"certificates": [{"certificateFile": "/etc/ssl/a.crt", "keyFile": "/etc/ssl/a.key"}]}}}],
                  "outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {"rules": []}}
        targets = [("node:1", "نود 1", config, 1)]
        refs = panel_checks.collect_cert_refs(targets)
        self.assertEqual(refs[0]["cert"], "/etc/ssl/a.crt")

        class SSH:
            def run_python_json(self, server, script, timeout):
                return {"files": {}, "pairs": [{
                    "cert": "/etc/ssl/a.crt", "key": "/etc/ssl/a.key",
                    "cert_info": {"exists": True, "error": "", "days_left": -2},
                    "key_info": {"exists": True, "error": "", "days_left": None},
                    "match": False, "pair_error": "TLS certificate/private key is missing, invalid or mismatched",
                }]}

        out = panel_checks.cert_findings(cfg, SSH(), refs)
        codes = [f["code"] for f in out]
        self.assertIn("cfg_cert_expired", codes)
        self.assertIn("cfg_cert_mismatch", codes)
        self.assertTrue(all(f["node_id"] == 1 for f in out))

        class NoSSH:
            def run_python_json(self, *a, **k):
                raise AssertionError("must not be called without certificate files")

        self.assertEqual(panel_checks.cert_findings(cfg, NoSSH(), []), [])


class PanelAuditTests(unittest.TestCase):
    CFG = {"panel": {"ssh": {"host": "10.0.0.1"}},
           "servers": {"f1": {"host": "10.0.0.2", "role": "foreign"},
                       "f3": {"host": "10.0.0.3", "role": "foreign"}}}

    def _run(self):
        master = _master_config()
        custom = {
            "inbounds": [{"tag": "custom-in", "protocol": "vless", "port": 8443,
                          "settings": {"clients": []}, "streamSettings": {"network": "tcp", "security": "none"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["custom-in"], "outboundTag": "ghost-out"}]},
        }
        nodes = [
            {"id": 1, "name": "n1", "address": "10.0.0.2", "port": 62050, "api_port": 62051, "status": "connected",
             "xray_status": "running", "agent_status": "connected", "xray_config_mode": "default",
             "desired_revision": 2, "applied_revision": 2, "message": "", "last_seen_at": None, "xray_version": "1.8.0"},
            {"id": 2, "name": "n2-disabled", "address": "10.0.0.2", "port": 62052, "api_port": 0, "status": "disabled",
             "xray_status": "stopped", "agent_status": "unknown", "xray_config_mode": "default",
             "desired_revision": 1, "applied_revision": 1, "message": "", "last_seen_at": None, "xray_version": ""},
            {"id": 3, "name": "n3-reverse", "address": "10.0.0.3", "port": 62053, "api_port": 0, "status": "connected",
             "xray_status": "running", "agent_status": "connected", "xray_config_mode": "custom",
             "desired_revision": 1, "applied_revision": 1, "message": "", "last_seen_at": None, "xray_version": "1.8.0"},
        ]
        agent1 = dict(pid=10, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node", ports=[62050], unit="rebecca-node")
        xray1 = dict(pid=11, ppid=10, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[443], unit="rebecca-node")
        agent3 = dict(pid=30, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node", ports=[], unit="rebecca-node-3")
        xray3 = dict(pid=31, ppid=30, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[8443], unit="rebecca-node-3")
        probes = {
            "10.0.0.2": {"interesting_procs": [agent1, xray1], "listeners": [
                {"port": 62050, "addr": "0.0.0.0:62050", "process": "rebecca-node", "pid": 10},
                {"port": 443, "addr": "0.0.0.0:443", "process": "xray", "pid": 11}],
                "units": {}, "node_units": [], "backpack_configs": [], "backpack_logs": {}, "unit_logs": {}, "health": {}},
            "10.0.0.3": {"interesting_procs": [agent3, xray3], "listeners": [
                {"port": 8443, "addr": "0.0.0.0:8443", "process": "xray", "pid": 31}],
                "units": {}, "node_units": [], "backpack_configs": [], "backpack_logs": {}, "unit_logs": {}, "health": {}},
            "10.0.0.1": {"health": {"disks": [{"mount": "/", "used": 40}]}, "unit_logs": {}, "interesting_procs": [],
                         "listeners": [], "units": {}, "node_units": [], "backpack_configs": [], "backpack_logs": {}},
        }
        seen_scripts = []

        class SSH:
            def run_python_json(self, server, script, timeout):
                seen_scripts.append((server["host"], script))
                if "create_connection" in script:
                    return [{"id": 1, "dns": True, "open": True, "ms": 5},
                            {"id": 3, "dns": True, "open": False, "err": "refused", "ms": 5}]
                return probes.get(server["host"], {})

        class Panel:
            def snapshot(self):
                return {
                    "nodes": nodes, "configs": {1: master, 2: master, 3: custom}, "custom_configs": {3: custom},
                    "master_config": master, "ops": [
                        {"id": 5, "operation_type": "update_user", "node_id": 1, "status": "retrying", "attempts": 2,
                         "last_error": "node gRPC dial failed", "created_at": "2026-12-23 09:00:00", "updated_at": "2026-12-23 09:05:00"},
                    ],
                    "inbounds": [{"id": 1, "tag": "master-in"}],
                    "hosts": [
                        {"id": 10, "remark": "ok", "address": "a.example", "port": 443, "inbound_tag": "master-in", "is_disabled": False},
                        {"id": 11, "remark": "dead", "address": "b.example", "port": 443, "inbound_tag": "dead-tag", "is_disabled": False},
                        {"id": 12, "remark": "off", "address": "c.example", "port": 443, "inbound_tag": "never-tag", "is_disabled": True},
                    ],
                    "services": [{"id": 1, "name": "paid-service", "used_traffic": 0},
                                 {"id": 2, "name": "empty-service", "used_traffic": 0}],
                    "service_hosts": [{"service_id": 1, "host_id": 10, "sort": 0}, {"service_id": 1, "host_id": 99, "sort": 1}],
                    "actions": [], "settings": {},
                    "outbound_subs": [{"id": 1, "remark": "sub", "enabled": True, "last_error": "timeout", "last_updated": 0, "fetched": ""}],
                    "telegram": [{"use_telegram": True, "token_present": False, "backup_enabled": True, "backup_chat_id": 0,
                                  "logs_chat_id": 0, "admin_chat_ids": "[]", "last_error": "Unauthorized", "backup_last_error": ""}],
                    "webhooks": [{"id": 1, "action": "user_created", "status": "retrying", "attempts": 2, "last_error": "502"}],
                    "transports": [{"node_id": 3, "desired_direction": "reverse", "active_direction": "reverse",
                                    "activating_generation": 0, "identity_revoked": False, "last_error": "waiting_for_node"}],
                    "schema": {"tables": sorted(["nodes", "xray_config", "users", "settings", "inbounds", "hosts",
                                                 "node_operations", "recent_actions", "services", "service_hosts"]),
                               "missing_required": [], "missing_core": []},
                }

        ssh = SSH()
        return run_audit(self.CFG, ssh, Panel()), seen_scripts

    def test_default_node_uses_master_config_and_no_false_alarms(self):
        report, seen = self._run()
        codes = [f.code for f in report.findings]
        self.assertNotIn("node_config_invalid", codes)
        self.assertNotIn("node_not_connected", codes)       # disabled node is intentional
        self.assertNotIn("node_xray_not_running", codes)
        self.assertNotIn("node_agent_missing", codes)       # reverse node matched by unit name
        self.assertNotIn("node_xray_missing", codes)
        self.assertNotIn("net_node_port_closed", codes)     # reverse node is never dialed
        self.assertNotIn("orphan_agent", codes)             # reverse agent has no listening port
        self.assertNotIn("cfg_routing_missing_inbound", codes)
        # active check script must only contain node 1, not the reverse/disabled nodes
        probe_script = next(s for h, s in seen if "create_connection" in s)
        self.assertIn('\\"id\\": 1', probe_script)
        self.assertNotIn('\\"id\\": 3', probe_script)
        self.assertNotIn('\\"id\\": 2', probe_script)

    def test_panel_code_findings_are_reported(self):
        report, _ = self._run()
        by_code = {}
        for f in report.findings:
            by_code.setdefault(f.code, []).append(f)
        routing = by_code["cfg_routing_missing_outbound"][0]
        self.assertEqual(routing.target, "node:3")
        self.assertEqual(routing.node_id, 3)
        self.assertEqual(by_code["ghost_host"][0].target, "11")
        self.assertEqual(by_code["host_unknown_inbound"][0].target, "12")  # disabled host, panel ConfigIssues
        self.assertIn("service_empty", by_code)
        self.assertIn("service_host_dangling", by_code)
        self.assertIn("panel_operation_error", by_code)
        self.assertIn("outbound_sub_error", by_code)
        self.assertIn("panel_telegram_error", by_code)
        self.assertIn("panel_telegram_token_missing", by_code)
        self.assertIn("panel_backup_destination_missing", by_code)
        self.assertIn("webhook_error", by_code)
        self.assertIn("node_transport_error", by_code)
        self.assertEqual(report.panel_diag["config_targets"], 2)

    def test_panel_diag_format_and_sections(self):
        report, _ = self._run()
        result = {"report": report, "ignored": 0, "sections": [], "issues": []}
        for f in report.findings:
            if f.cause is not None or f.severity not in ("critical", "warn"):
                continue
            item = fullcheck._issue(self.CFG, f)
            item["symptoms"] = []
            result["issues"].append(item)
        text = fullcheck.format_panel_diag(result)
        self.assertIn("عیب‌یابی طبق کد پنل Rebecca", text)
        self.assertIn("cfg_routing_missing_outbound", " ".join(i["code"] for i in fullcheck.panel_diag_issues(result)))
        self.assertIn("کانفیگ Xray (طبق کد پنل)", [s[0] for s in fullcheck.SECTIONS])


class RuntimeAndHealthTests(unittest.TestCase):
    def test_reverse_node_agent_matched_by_unit_name(self):
        from rebecca_bot import runtime as rt
        proc = dict(pid=30, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node",
                    ports=[], unit="rebecca-node-3")
        node = {"id": 3, "port": 62053, "status": "connected"}
        self.assertEqual(rt.find_agent_for_node({"interesting_procs": [proc]}, node)["pid"], 30)
        self.assertEqual(rt.orphan_agents({"f": {"interesting_procs": [proc]}}, [node]), [])

    def test_panel_memory_threshold_uses_free_memory(self):
        # 96% used, 40 MB free -> panel ResourceIssues says error (<128 MiB free)
        probe = {"health": {"mem_total_kb": 1_000_000, "mem_available_kb": 40_000, "cpus": 2}}
        codes = health.findings(probe)
        self.assertEqual([(c[0], c[1]) for c in codes], [("critical", "health_memory")])
        # 94% used -> warning
        probe = {"health": {"mem_total_kb": 1_000_000, "mem_available_kb": 60_000, "cpus": 2}}
        self.assertEqual([(c[0], c[1]) for c in health.findings(probe)], [("warn", "health_memory")])

    def test_deleted_node_operation_is_fixable_via_stuck(self):
        f = SimpleNamespace(code="deleted_node_operation", target="op:9", server=None, node_id=2, fixable=True, title="t", detail="")
        self.assertEqual(fullcheck._plan({"servers": {}}, f)[0], "stuck")


if __name__ == "__main__":
    unittest.main()
