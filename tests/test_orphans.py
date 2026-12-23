import base64
import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from rebecca_bot import fixer, fullcheck, orphans
from rebecca_bot.audit import AuditReport, run_audit
from rebecca_bot.panel import PanelDB


def _cfg(**extra):
    base = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}}
    base.update(extra)
    return base


class OrphanAnalysisTests(unittest.TestCase):
    SNAP = {
        "nodes": [
            {"id": 1, "name": "alive", "address": "10.0.0.2", "port": 62050, "status": "connected"},
            {"id": 2, "name": "old", "address": "10.0.0.2", "port": 62051, "status": "deleted"},
        ],
        "configs": {},
        "deleted_configs": {2: {"inbounds": [{"tag": "inb_del1", "port": 444}, {"tag": "inb_del2", "port": 445}]}},
        "inbounds": [
            {"id": 1, "tag": "inb_alive"},
            {"id": 2, "tag": "inb_del1"},
            {"id": 3, "tag": "inb_ghost"},
        ],
        "hosts": [
            {"id": 10, "remark": "dead1", "address": "a.example", "port": 443, "inbound_tag": "inb_del1", "is_disabled": False},
            {"id": 11, "remark": "ghost", "address": "b.example", "port": 443, "inbound_tag": "inb_ghost", "is_disabled": False},
            {"id": 12, "remark": "ok", "address": "c.example", "port": 443, "inbound_tag": "inb_alive", "is_disabled": False},
            {"id": 13, "remark": "empty", "address": "d.example", "port": 443, "inbound_tag": "", "is_disabled": False},
        ],
    }
    NODE_CFG = {1: {"inbounds": [{"tag": "inb_alive", "port": 443}], "outbounds": [{"tag": "direct"}], "routing": {"rules": []}}}

    def test_deleted_node_references_are_found(self):
        st = orphans.analyze(self.SNAP, self.NODE_CFG)
        self.assertTrue(st.complete)
        self.assertEqual(st.active_tags, ["inb_alive"])
        self.assertEqual([i["id"] for i in st.orphan_inbounds], [2, 3])
        self.assertEqual([h["id"] for h in st.orphan_hosts], [10, 11])
        by_tag = {h["inbound_tag"]: h for h in st.orphan_hosts}
        self.assertEqual(by_tag["inb_del1"]["reason"], "deleted_node")
        self.assertEqual(by_tag["inb_del1"]["deleted_nodes"], [{"id": 2, "name": "old"}])
        self.assertEqual(by_tag["inb_ghost"]["reason"], "missing")
        # live host and host without inbound_tag are never touched
        self.assertNotIn(12, [h["id"] for h in st.orphan_hosts])
        self.assertNotIn(13, [h["id"] for h in st.orphan_hosts])
        inb = {i["tag"]: i for i in st.orphan_inbounds}
        self.assertEqual(inb["inb_del1"]["hosts"], 1)
        self.assertEqual(inb["inb_del1"]["reason"], "deleted_node")

    def test_incomplete_scan_reports_no_panel_orphans(self):
        st = orphans.analyze(self.SNAP, {}, complete=False)
        self.assertFalse(st.complete)
        self.assertEqual(st.orphan_hosts, [])
        self.assertEqual(st.orphan_inbounds, [])

    def test_dangling_rules_and_cleanup(self):
        cfg = {
            "inbounds": [{"tag": "A"}],
            "outbounds": [{"tag": "wg1"}],
            "routing": {"rules": [
                {"type": "field", "inboundTag": ["A", "gone"], "outboundTag": "wg1"},
                {"type": "field", "inboundTag": ["gone2"], "outboundTag": "wg1"},
                {"type": "field", "inboundTag": ["A"], "outboundTag": "missing_out"},
                {"type": "field", "inboundTag": ["A"], "outboundTag": "DIRECT"},
            ]},
        }
        dangling = orphans.dangling_rules(cfg)
        self.assertEqual(len(dangling), 3)
        self.assertEqual(dangling[0]["missing_inbounds"], ["gone"])
        self.assertEqual(dangling[2]["missing_outbound"], "missing_out")
        dropped, changes = orphans.clean_rules(cfg)
        self.assertEqual(dropped, 2)
        self.assertEqual(len(changes), 3)
        self.assertEqual(cfg["routing"]["rules"], [
            {"type": "field", "inboundTag": ["A"], "outboundTag": "wg1"},
            {"type": "field", "inboundTag": ["A"], "outboundTag": "DIRECT"},
        ])
        self.assertEqual(orphans.dangling_rules(cfg), [])


class OrphanAuditTests(unittest.TestCase):
    CFG = {"panel": {"ssh": {"host": "10.0.0.1"}},
           "servers": {"f1": {"host": "10.0.0.2", "role": "foreign"}}}

    def _run(self):
        active_cfg = {
            "inbounds": [{"tag": "inb_live", "port": 443}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["inb_live", "inb_dead"], "outboundTag": "direct"}]},
        }
        deleted_cfg = {"inbounds": [{"tag": "inb_dead", "port": 444}]}
        nodes = [
            {"id": 1, "name": "alive", "address": "10.0.0.2", "port": 62050, "api_port": 0, "status": "connected",
             "xray_status": "running", "agent_status": "connected", "message": "", "desired_revision": 1,
             "applied_revision": 1, "last_seen_at": None, "xray_config_mode": "custom"},
            {"id": 2, "name": "old", "address": "10.0.0.2", "port": 62051, "api_port": 0, "status": "deleted",
             "xray_status": "running", "agent_status": "connected", "message": "", "desired_revision": 1,
             "applied_revision": 1, "last_seen_at": None, "xray_config_mode": "custom"},
        ]
        agent = dict(pid=10, ppid=1, args="/usr/local/bin/rebecca-node --port 62050", exe="/usr/local/bin/rebecca-node",
                     ports=[62050], unit="rebecca-node")
        xray_live = dict(pid=11, ppid=10, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[443], unit="rebecca-node")
        agent_old = dict(pid=30, ppid=1, args="/usr/local/bin/rebecca-node --port 62051", exe="/usr/local/bin/rebecca-node",
                         ports=[62051], unit="rebecca-node-old")
        xray_old = dict(pid=31, ppid=30, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[444], unit="rebecca-node-old")
        stray = dict(pid=40, ppid=1, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[443], unit="")
        probe = {
            "interesting_procs": [agent, xray_live, agent_old, xray_old, stray],
            "listeners": [
                {"port": 443, "addr": "0.0.0.0:443", "process": "xray", "pid": 11},
                {"port": 443, "addr": "0.0.0.0:443", "process": "xray", "pid": 40},
                {"port": 444, "addr": "0.0.0.0:444", "process": "xray", "pid": 31},
                {"port": 62050, "addr": "0.0.0.0:62050", "process": "rebecca-node", "pid": 10},
                {"port": 62051, "addr": "0.0.0.0:62051", "process": "rebecca-node", "pid": 30},
            ],
            "units": {}, "backpack_configs": [], "backpack_logs": {}, "unit_logs": {}, "health": {},
            "node_units_enabled": ["rebecca-node", "rebecca-node-old", "rebecca-node-dead"],
        }

        class SSH:
            def run_python_json(self, server, script, timeout):
                if server["host"] == "10.0.0.2":
                    return probe
                if "create_connection" in script:
                    return [{"id": 1, "dns": True, "open": True, "ms": 5}]
                return {}

        class Panel:
            def snapshot(self):
                return {
                    "nodes": nodes, "configs": {1: active_cfg}, "deleted_configs": {2: deleted_cfg},
                    "ops": [], "inbounds": [{"id": 1, "tag": "inb_live"}, {"id": 2, "tag": "inb_dead"}],
                    "hosts": [
                        {"id": 20, "remark": "dead", "address": "dead.example", "port": 443, "inbound_tag": "inb_dead",
                         "is_disabled": False, "security": "tls", "alpn": ""},
                        {"id": 21, "remark": "ok", "address": "ok.example", "port": 443, "inbound_tag": "inb_live",
                         "is_disabled": False, "security": "tls", "alpn": ""},
                    ],
                    "actions": [], "settings": {},
                }

        return run_audit(self.CFG, SSH(), Panel())

    def test_orphan_findings_are_structured_and_attributed(self):
        report = self._run()
        by_code = {}
        for f in report.findings:
            by_code.setdefault(f.code, []).append(f)
        host = by_code["orphan_host"]
        self.assertEqual(len(host), 1)
        self.assertEqual(host[0].target, "20")
        self.assertTrue(host[0].fixable)
        self.assertEqual(host[0].fix_kind, "panel_orphans")
        self.assertIn("نود حذف‌شده #2", host[0].title)
        inb = by_code["orphan_inbound"]
        self.assertEqual([f.target for f in inb], ["2"])
        self.assertEqual(inb[0].severity, "critical")  # referenced by a host
        self.assertEqual(inb[0].fix_kind, "panel_orphans")
        routing = by_code["orphan_routing"]
        self.assertEqual(len(routing), 1)
        self.assertIn("inb_dead", routing[0].detail)
        self.assertEqual(routing[0].fix_kind, "routing_orphans")
        agent = by_code["orphan_agent"]
        self.assertEqual(len(agent), 1)
        self.assertIn("rebecca-node-old", agent[0].title)
        self.assertIn("نود حذف‌شده #2", agent[0].title)
        xray = by_code["orphan_xray"]
        self.assertEqual(len(xray), 1)
        self.assertIn("نود حذف‌شده #2", xray[0].title)
        unit = by_code["orphan_unit"]
        self.assertEqual([f.target for f in unit], ["rebecca-node-dead"])
        self.assertTrue(unit[0].fixable)
        self.assertEqual(report.orphans["orphan_hosts"][0]["id"], 20)
        self.assertTrue(report.orphans["complete"])

    def test_duplicate_listener_is_linked_to_orphan_root_cause(self):
        report = self._run()
        dup = next(f for f in report.findings if f.code == "duplicate_listener")
        agent = next(f for f in report.findings if f.code == "orphan_agent")
        self.assertEqual(dup.cause, (agent.code, agent.server, agent.node_id, agent.target))

    def test_incomplete_config_does_not_emit_panel_orphans(self):
        report = self._run()
        self.assertTrue(report.orphans["complete"])


class OrphanFixTests(unittest.TestCase):
    def _report(self, orphans_data, **kw):
        r = AuditReport()
        r.orphans = orphans_data
        for k, v in kw.items():
            setattr(r, k, v)
        return r

    def test_panel_orphans_deleted_with_backup(self):
        tmp = tempfile.mkdtemp()
        cfg = _cfg(_path=os.path.join(tmp, "config.json"))
        data = {"complete": True, "active_tags": ["a"], "orphan_hosts": [{"id": 10}, {"id": 11}],
                "orphan_inbounds": [{"id": 2}], "orphan_rules": []}

        class Panel:
            def __init__(self):
                self.deleted_hosts = None
                self.deleted_inbounds = None

            def delete_hosts(self, ids):
                self.deleted_hosts = ids
                return len(ids)

            def delete_inbounds(self, ids):
                self.deleted_inbounds = ids
                return len(ids)

        class SSH:
            def __init__(self):
                self.writes = []

            def write_file(self, server, path, content, mode="600"):
                self.writes.append(path)

        panel, ssh = Panel(), SSH()
        out = fixer.fix_panel_orphans(cfg, ssh, panel, self._report(data))
        self.assertEqual(panel.deleted_hosts, [10, 11])
        self.assertEqual(panel.deleted_inbounds, [2])
        self.assertTrue(any("DELETED 2" in l for l in out))
        self.assertTrue(any("DELETED 1" in l for l in out))
        backups = [f for f in os.listdir(os.path.join(tmp, "backups")) if f.startswith("panel-orphans-")]
        self.assertEqual(len(backups), 1)
        self.assertEqual(ssh.writes[-1].rsplit("/", 1)[-1], backups[0])

    def test_panel_orphans_refused_when_scan_incomplete(self):
        cfg = _cfg(_path=os.path.join(tempfile.mkdtemp(), "c.json"))

        class Panel:
            def delete_hosts(self, ids):
                raise AssertionError("must not delete")

            def delete_inbounds(self, ids):
                raise AssertionError("must not delete")

        data = {"complete": False, "active_tags": [], "orphan_hosts": [{"id": 10}], "orphan_inbounds": [{"id": 2}]}
        out = fixer.fix_panel_orphans(cfg, SimpleNamespace(), Panel(), self._report(data))
        self.assertTrue(out[0].startswith("SKIP"))

    def test_routing_orphans_cleaned_validated_and_saved(self):
        tmp = tempfile.mkdtemp()
        cfg = _cfg(_path=os.path.join(tmp, "c.json"))
        node_cfg = {
            "inbounds": [{"tag": "A"}],
            "outbounds": [{"tag": "direct"}],
            "routing": {"rules": [{"inboundTag": ["A", "gone"], "outboundTag": "direct"}]},
        }

        class Panel:
            def __init__(self):
                self.updated = None

            def node_config(self, nid):
                return json.loads(json.dumps(node_cfg))

            def update_node_config(self, nid, cfg):
                self.updated = cfg
                return 7

        report = self._report({"orphan_rules": [{"node_id": 1}]},
                              runtime={1: {"server": {"host": "10.0.0.2"}, "xray_bin": "/usr/bin/xray", "unit": "rebecca-node"}})
        panel = Panel()
        ssh = SimpleNamespace(write_file=lambda *a, **k: None)
        with mock.patch("rebecca_bot.xray.validate_config", return_value=(True, "ok")), \
                mock.patch("rebecca_bot.ops.wait_for_apply", return_value=(True, 7, 7)):
            out = fixer.fix_orphan_routing(cfg, ssh, panel, report)
        self.assertEqual(panel.updated["routing"]["rules"], [{"inboundTag": ["A"], "outboundTag": "direct"}])
        self.assertTrue(any("اعمال شد" in l for l in out))

    def test_routing_orphans_rejected_when_validation_fails(self):
        tmp = tempfile.mkdtemp()
        cfg = _cfg(_path=os.path.join(tmp, "c.json"))
        node_cfg = {"inbounds": [{"tag": "A"}], "outbounds": [{"tag": "direct"}],
                    "routing": {"rules": [{"inboundTag": ["gone"], "outboundTag": "direct"}]}}

        class Panel:
            def node_config(self, nid):
                return json.loads(json.dumps(node_cfg))

            def update_node_config(self, nid, cfg):
                raise AssertionError("must not update invalid config")

        report = self._report({"orphan_rules": [{"node_id": 1}]},
                              runtime={1: {"server": {"host": "10.0.0.2"}, "xray_bin": "/usr/bin/xray", "unit": "rebecca-node"}})
        with mock.patch("rebecca_bot.xray.validate_config", return_value=(False, "bad config")):
            out = fixer.fix_orphan_routing(cfg, SimpleNamespace(), Panel(), report)
        self.assertTrue(any("validation failed" in l for l in out))

    def test_orphan_services_cover_panel_host_and_enabled_units(self):
        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {}, "_path": os.path.join(tempfile.mkdtemp(), "c.json")}
        agent = dict(pid=5, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node",
                     ports=[62099], unit="rebecca-node-dead")
        probe = {"interesting_procs": [agent], "listeners": [], "units": {},
                 "node_units_enabled": ["rebecca-node-dead", "rebecca-node-other"]}
        report = self._report({}, host_probes={"panel-host": probe}, probes={}, runtime={}, active_nodes=[])
        calls = []

        class SSH:
            def run(self, server, script, timeout=None):
                calls.append((server["host"], script))
                return SimpleNamespace(rc=0, stdout="inactive", stderr="")

            def run_python_json(self, server, script, timeout):
                return {"interesting_procs": [], "listeners": [], "units": {},
                        "node_units_enabled": ["rebecca-node-other"]}

        out = fixer.fix_orphan_services(cfg, SSH(), report)
        joined = "\n".join(s for _, s in calls)
        self.assertIn("systemctl stop rebecca-node-dead", joined)
        self.assertIn("systemctl disable rebecca-node-dead", joined)
        self.assertIn("systemctl disable rebecca-node-other", joined)
        self.assertTrue(all(h == "10.0.0.1" for h, _ in calls))
        self.assertTrue(any(l.startswith("STOPPED+DISABLED rebecca-node-dead") for l in out))
        self.assertTrue(any(l.startswith("DISABLED orphan unit rebecca-node-other") for l in out))


class OrphanFullCheckTests(unittest.TestCase):
    def test_plans_and_section(self):
        f_host = SimpleNamespace(code="orphan_host", target="20", server=None, node_id=None, fixable=True, title="t", detail="", severity="critical")
        f_inb = SimpleNamespace(code="orphan_inbound", target="2", server=None, node_id=None, fixable=True, title="t", detail="", severity="warn")
        f_rule = SimpleNamespace(code="orphan_routing", target="rule-0", server=None, node_id=1, fixable=True, title="t", detail="", severity="warn")
        f_agent = SimpleNamespace(code="orphan_agent", target="30", server="f1", node_id=None, fixable=True, title="t", detail="", severity="critical")
        f_unit = SimpleNamespace(code="orphan_unit", target="rebecca-node-old", server="f1", node_id=None, fixable=True, title="t", detail="", severity="warn")
        cfg = {"servers": {}, "panel": {"ssh": {"host": "10.0.0.1"}}}
        self.assertEqual(fullcheck._plan(cfg, f_host)[0], "panel_orphans")
        self.assertEqual(fullcheck._plan(cfg, f_inb)[0], "panel_orphans")
        self.assertEqual(fullcheck._plan(cfg, f_rule)[0], "routing_orphans")
        self.assertEqual(fullcheck._plan(cfg, f_agent)[0], "orphans")
        self.assertEqual(fullcheck._plan(cfg, f_unit)[0], "orphans")
        self.assertEqual(fullcheck._section_for("orphan_host"), 5)
        self.assertEqual(fullcheck._section_for("orphan_agent"), 5)
        self.assertIn("یتیم", fullcheck.SECTIONS[5][0])

    def test_report_is_professional_and_grouped(self):
        class SSH:
            def run_python_json(self, server, script, timeout):
                return {}

        class Panel:
            def snapshot(self):
                raise RuntimeError("db down")

        cfg = _cfg(_path=os.path.join(tempfile.mkdtemp(), "c.json"))
        result = fullcheck.run(cfg, SSH(), Panel())
        text = fullcheck.format_result(result)
        self.assertIn("گزارش تشخیص جامع", text)
        self.assertIn("دامنه بررسی", text)
        self.assertIn("وضعیت بخش‌ها", text)
        self.assertIn("نودها و Xray یتیم", text)
        self.assertIn("نتیجه:", text)
        self.assertEqual(len(result["section_details"]), len(fullcheck.SECTIONS))


    def test_fullcheck_apply_cleans_panel_orphans_and_verifies(self):
        state = {"deleted_hosts": [], "deleted_inbounds": []}
        active_cfg = {"inbounds": [{"tag": "inb_live", "port": 443}], "outbounds": [{"tag": "direct", "protocol": "freedom"}],
                      "routing": {"rules": []}}
        deleted_cfg = {"inbounds": [{"tag": "inb_dead", "port": 444}]}
        agent = dict(pid=10, ppid=1, args="/usr/local/bin/rebecca-node", exe="/usr/local/bin/rebecca-node",
                     ports=[62050], unit="rebecca-node")
        xray_live = dict(pid=11, ppid=10, exe="/usr/local/bin/xray", args="xray run -config stdin:", ports=[443], unit="rebecca-node")

        class SSH:
            def run_python_json(self, server, script, timeout):
                if server["host"] == "10.0.0.2":
                    return {"interesting_procs": [agent, xray_live],
                            "listeners": [{"port": 443, "addr": "0.0.0.0:443", "process": "xray", "pid": 11}],
                            "units": {}, "node_units_enabled": [], "backpack_configs": [], "backpack_logs": {},
                            "unit_logs": {}, "health": {}}
                if "create_connection" in script:
                    return [{"id": 1, "dns": True, "open": True, "ms": 5}]
                return {}

            def run(self, server, script, timeout=None):
                return SimpleNamespace(rc=0, stdout="ok", stderr="")

            def write_file(self, *a, **k):
                pass

        class Panel:
            def snapshot(self):
                nodes = [
                    {"id": 1, "name": "alive", "address": "10.0.0.2", "port": 62050, "api_port": 0, "status": "connected",
                     "xray_status": "running", "agent_status": "connected", "message": "", "desired_revision": 1,
                     "applied_revision": 1, "last_seen_at": None, "xray_config_mode": "custom"},
                    {"id": 2, "name": "old", "address": "10.0.0.2", "port": 62051, "api_port": 0, "status": "deleted",
                     "xray_status": "stopped", "agent_status": "connected", "message": "", "desired_revision": 1,
                     "applied_revision": 1, "last_seen_at": None, "xray_config_mode": "custom"},
                ]
                inbounds = [{"id": 1, "tag": "inb_live"}, {"id": 2, "tag": "inb_dead"}]
                hosts = [
                    {"id": 20, "remark": "dead", "address": "dead.example", "port": 443, "inbound_tag": "inb_dead", "is_disabled": False},
                    {"id": 21, "remark": "ok", "address": "ok.example", "port": 443, "inbound_tag": "inb_live", "is_disabled": False},
                ]
                inbounds = [i for i in inbounds if i["id"] not in state["deleted_inbounds"]]
                hosts = [h for h in hosts if h["id"] not in state["deleted_hosts"]]
                return {"nodes": nodes, "configs": {1: active_cfg}, "deleted_configs": {2: deleted_cfg}, "ops": [],
                        "inbounds": inbounds, "hosts": hosts, "actions": [], "settings": {}}

            def delete_hosts(self, ids):
                state["deleted_hosts"] = ids
                return len(ids)

            def delete_inbounds(self, ids):
                state["deleted_inbounds"] = ids
                return len(ids)

        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}}, "servers": {"f1": {"host": "10.0.0.2", "role": "foreign"}},
               "_path": os.path.join(tempfile.mkdtemp(), "c.json")}
        result = fullcheck.run(cfg, SSH(), Panel())
        key = next(i["key"] for i in result["issues"] if i["code"] == "orphan_host")
        self.assertEqual(key, next(i["key"] for i in result["issues"] if i["code"] == "orphan_inbound"))
        out = fullcheck.apply(cfg, SSH(), Panel(), [key])
        self.assertEqual(state["deleted_hosts"], [20])
        self.assertEqual(state["deleted_inbounds"], [2])
        self.assertTrue(out[-1].startswith("✅ برطرف شد"))
        self.assertIn("1 مورد مشابه", out[-1])


class PanelSnapshotTests(unittest.TestCase):
    def test_deleted_configs_are_fetched(self):
        deleted_cfg = {"inbounds": [{"tag": "inb_dead", "port": 444}]}
        b64 = base64.b64encode(json.dumps(deleted_cfg).encode()).decode()
        raw = "\n".join([
            "===NODES===",
            "1\talive\t10.0.0.2\t62050\t0\tconnected\trunning\tconnected\tcustom\t1\t1\t\t2026-01-01 00:00:00",
            "2\told\t10.0.0.2\t62051\t0\tdeleted\trunning\tconnected\tcustom\t1\t1\t\t2026-01-01 00:00:00",
            "===CFGS===",
            "===DELETED_CFGS===",
            f"2\t{b64}",
            "===OPS===",
            "===INBOUNDS===",
            "===HOSTS===",
            "===ACTIONS===",
            "===SETTINGS===",
        ])

        class SSH:
            def run(self, server, script, timeout=None):
                return SimpleNamespace(rc=0, stdout=raw + "\n", stderr="")

        snap = PanelDB(_cfg(), SSH()).snapshot()
        self.assertEqual([n["id"] for n in snap["nodes"]], [1, 2])
        self.assertEqual(snap["deleted_configs"][2]["inbounds"][0]["tag"], "inb_dead")
        self.assertEqual(snap["configs"], {})


if __name__ == "__main__":
    unittest.main()
