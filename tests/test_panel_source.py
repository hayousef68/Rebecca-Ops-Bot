"""Checks derived from reading the Rebecca (Go) panel source."""
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from types import SimpleNamespace

from rebecca_bot import errors, ghosts, health, timeutil
from rebecca_bot.audit import run_audit
from rebecca_bot.panel import PanelDB, to_sqlite


class LocalSSH:
    """Runs the 'remote' scripts on this machine."""

    def run(self, server, script, timeout=60):
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        return SimpleNamespace(rc=p.returncode, stdout=p.stdout, stderr=p.stderr)


SCHEMA = """
CREATE TABLE users(id INTEGER); CREATE TABLE settings(id INTEGER, phpmyadmin_enabled INT, phpmyadmin_port INT, phpmyadmin_path TEXT, phpmyadmin_public_url TEXT, phpmyadmin_login_mode TEXT);
CREATE TABLE nodes(id INTEGER PRIMARY KEY,name TEXT,address TEXT,port INT,api_port INT,status TEXT,xray_status TEXT,agent_status TEXT,xray_config_mode TEXT,desired_revision INT,applied_revision INT,message TEXT,last_seen_at TEXT,xray_version TEXT,xray_config TEXT);
CREATE TABLE xray_config(id INTEGER PRIMARY KEY, data TEXT);
CREATE TABLE node_operations(id INTEGER PRIMARY KEY,operation_type TEXT,node_id INT,status TEXT,attempts INT,last_error TEXT,created_at TEXT,updated_at TEXT);
CREATE TABLE inbounds(id INTEGER PRIMARY KEY,tag TEXT,uplink INT,downlink INT,usage_coefficient REAL);
CREATE TABLE hosts(id INTEGER PRIMARY KEY,remark TEXT,address TEXT,port INT,inbound_tag TEXT,is_disabled INT,security TEXT,alpn TEXT);
CREATE TABLE services(id INTEGER PRIMARY KEY,name TEXT,used_traffic INT);
CREATE TABLE service_hosts(service_id INT,host_id INT,sort INT);
CREATE TABLE recent_actions(id INTEGER PRIMARY KEY,action_type TEXT,resource_type TEXT,resource_key TEXT,summary TEXT,actor_username TEXT,created_at TEXT);
"""


def make_sqlite_panel():
    d = tempfile.mkdtemp()
    path = d + "/db.sqlite3"
    c = sqlite3.connect(path)
    c.executescript(SCHEMA)
    master = json.dumps({"inbounds": [{"tag": "vless-tcp", "port": 443, "protocol": "vless",
                                       "settings": {"clients": [], "decryption": "none"}}],
                         "outbounds": [{"tag": "direct", "protocol": "freedom"}]})
    c.execute("INSERT INTO nodes VALUES(1,'n1','1.1.1.1',62050,62051,'connected','running','ok','default',1,1,'',"
              "'2026-12-23 20:10:11.123456789+00:00','1.8',NULL)")
    c.execute("INSERT INTO xray_config VALUES(1,?)", (master,))
    c.execute("INSERT INTO inbounds VALUES(1,'vless-tcp',0,0,1.0)")
    c.executemany("INSERT INTO hosts VALUES(?,?,?,?,?,?,?,?)",
                  [(1, "ok", "a.example", 443, "vless-tcp", 0, "inbound_default", "none"),
                   (2, "dead", "b.example", 443, "old-tag", 0, "inbound_default", "none")])
    c.execute("INSERT INTO service_hosts VALUES(1,2,0)")
    c.execute("INSERT INTO node_operations VALUES(5,'sync_config',1,'running',0,'',datetime('now','-1 hour'),datetime('now','-1 hour'))")
    c.commit()
    c.close()
    cfg = {"panel": {"ssh": {"host": "9.9.9.9"}, "db_backend": "sqlite", "sqlite_path": path,
                     "mysql_bin": "mysql", "database": "rebecca"}, "servers": {}}
    return cfg, path


class SqlitePanelTests(unittest.TestCase):
    """Rebecca's default install uses SQLite; the bot used to require the mysql CLI."""

    def test_snapshot_works_on_sqlite(self):
        cfg, _ = make_sqlite_panel()
        panel = PanelDB(cfg, LocalSSH())
        snap = panel.snapshot()
        self.assertEqual(panel.backend, "sqlite")
        self.assertEqual(snap["schema"]["missing_required"], [])
        self.assertEqual([n["id"] for n in snap["nodes"]], [1])
        self.assertIn(1, snap["configs"])  # default-mode node inherits the master config
        self.assertEqual([h["id"] for h in snap["hosts"]], [1, 2])

    def test_stuck_running_operation_is_found(self):
        cfg, _ = make_sqlite_panel()
        self.assertEqual([o["id"] for o in PanelDB(cfg, LocalSSH()).stuck_operations([1], 10)], [5])

    def test_ghost_host_delete_backs_up_and_commits(self):
        cfg, path = make_sqlite_panel()
        tag, left = PanelDB(cfg, LocalSSH()).delete_hosts_with_backup([2])
        con = sqlite3.connect(path)
        self.assertEqual(left, 0)
        self.assertEqual([r[0] for r in con.execute("select id from hosts")], [1])
        self.assertEqual(con.execute(f"select count(*) from hosts_opsbot_bak_{tag}").fetchone()[0], 1)
        self.assertEqual(con.execute("select count(*) from service_hosts").fetchone()[0], 0)

    def test_backend_is_detected_from_the_panels_env_without_leaking_secrets(self):
        d = tempfile.mkdtemp()
        env = d + "/.env"
        with open(env, "w") as fh:
            fh.write('SQLALCHEMY_DATABASE_URL="mysql+pymysql://u:SECRETPW@127.0.0.1:3306/rebecca_prod"\n')
        cfg = {"panel": {"ssh": {"host": "x"}, "env_file": env, "mysql_bin": "mysql", "database": "rebecca"}, "servers": {}}
        panel = PanelDB(cfg, LocalSSH())
        self.assertEqual((panel.detect_backend(), panel.database), ("mysql", "rebecca_prod"))
        with open(env, "w") as fh:
            fh.write('SQLALCHEMY_DATABASE_URL="sqlite:////var/lib/rebecca/db.sqlite3"\n')
        panel = PanelDB(cfg, LocalSSH())
        self.assertEqual((panel.detect_backend(), panel.sqlite_path), ("sqlite", "/var/lib/rebecca/db.sqlite3"))

    def test_mysql_only_sql_is_translated(self):
        self.assertIn("datetime('now','-24 hours')", to_sqlite("x >= NOW() - INTERVAL 24 HOUR"))
        self.assertIn("BEGIN IMMEDIATE", to_sqlite("START TRANSACTION; DELETE FROM t; COMMIT;"))
        self.assertEqual(to_sqlite("SET a=CONVERT(FROM_BASE64('QQ==') USING utf8mb4)"), "SET a=FROM_BASE64('QQ==')")


class TimeTests(unittest.TestCase):
    def test_go_sqlite_timestamps_keep_their_offset(self):
        a = timeutil.parse_utc("2026-12-23 20:10:11.123456789+03:30")
        b = timeutil.parse_utc("2026-12-23 16:40:11")
        self.assertEqual(a, b)
        self.assertIsNone(timeutil.parse_utc("garbage"))


class GoLogTests(unittest.TestCase):
    """Line formats come from internal/app/logging: '[Component] LEVEL message'."""

    CASES = {
        "[Node] WARN node health sweep incomplete checked=12 failed=3 duration=4s": "panel_node_health_sweep",
        "[Node] ERROR update service on node 21 gave up after 5 attempts: i/o timeout": "panel_node_gave_up",
        "[Node] ERROR usage collection failed: context deadline exceeded": "panel_usage_failed",
        "[Node] ERROR recovery worker failed: x": "panel_node_sync_failed",
        "[Runtime] WARN certificate auto-renewal warning: rate limited": "panel_cert_renewal",
        "[Database] ERROR open failed": "panel_db_failure",
        "[Runtime] ERROR driver: bad connection": "panel_db_failure",
        "[Node] ERROR usage flush failed: database is locked": "panel_db_error",
        "goroutine 41 [running]:": "go_panic",
    }

    def test_real_panel_messages_are_classified(self):
        for line, want in self.CASES.items():
            got = errors.classify_line(line)
            self.assertEqual(got and got[0], want, line)

    def test_routine_panel_messages_are_not_errors(self):
        for line in ["[Database] INFO integrity repair removed 3 node operation rows that referenced missing nodes",
                     "[Node] INFO node sync completed", "[Node] INFO usage collection finished"]:
            self.assertIsNone(errors.classify_line(line), line)


class PanelHealthTests(unittest.TestCase):
    ENV = {"unit": "rebecca.service", "port": "8000", "tls": False, "backend": "sqlite",
           "sqlite_path": "/var/lib/rebecca/db.sqlite3", "db_bytes": 8192, "wal_bytes": 0}

    def _codes(self, health_probe, env=None):
        return [f[1] for f in health.findings({"panel_health": health_probe, "panel_env": env or self.ENV})]

    def test_healthy_panel_raises_nothing(self):
        self.assertEqual(self._codes({"status": 200, "ms": 5, "body": "ok"}), [])

    def test_refused_and_unhealthy_are_told_apart(self):
        self.assertEqual(self._codes({"status": 0, "ms": 1, "body": "refused"}), ["panel_not_listening"])
        self.assertEqual(self._codes({"status": 503, "ms": 3, "body": "database is locked"}), ["panel_unhealthy"])

    def test_stopped_service_is_not_reported_as_not_listening(self):
        # the service check reports a stopped unit; a second alarm about the port would be noise
        self.assertEqual(self._codes({"status": -1, "ms": 0, "body": "", "port": "2096", "scheme": "https"}), [])
        self.assertIsNone(health.measure({"panel_health": {"status": -1, "ms": 0}}, "panel_not_listening", ""))

    def test_alarm_names_what_was_tried_and_what_the_process_really_listens_on(self):
        probe = {"panel_env": self.ENV, "panel_health": {
            "status": 0, "ms": 1, "body": "refused", "port": "8000", "scheme": "http",
            "tried": ["http://127.0.0.1:8000"], "listening": ["2096"]}}
        detail = next(f for f in health.findings(probe) if f[1] == "panel_not_listening")[3]
        self.assertIn("8000", detail)
        self.assertIn("2096", detail)

    def test_checked_port_is_shown_even_when_all_is_well(self):
        from types import SimpleNamespace
        from rebecca_bot import fullcheck
        report = SimpleNamespace(host_probes={"asli": {"panel_health": {"status": 200, "ms": 12, "scheme": "https", "port": "2096"}}},
                                 findings=[], active_nodes=[], net={})
        self.assertIn("https://127.0.0.1:2096 ← HTTP 200 در 12ms", "\n".join(fullcheck.measurements(report)))

    def test_sqlite_file_problems(self):
        ok = {"status": 200, "ms": 5, "body": "ok"}
        self.assertEqual(self._codes(ok, {**self.ENV, "db_bytes": None}), ["panel_sqlite_missing"])
        self.assertEqual(self._codes(ok, {**self.ENV, "wal_bytes": 700 * 1024 * 1024}), ["panel_sqlite_wal_large"])

    def test_fix_is_verified_against_the_panels_own_health_endpoint(self):
        good = {"panel_health": {"status": 200, "ms": 9, "body": "ok"}}
        self.assertEqual(health.measure(good, "panel_unhealthy", "")[0], True)
        self.assertEqual(health.measure({"panel_health": {"status": 503, "ms": 9, "body": ""}}, "panel_unhealthy", "")[0], False)


class NodeUnitPortTests(unittest.TestCase):
    """The node installer writes SERVICE_PORT to <app>/.env, not into the unit file."""

    def _ghosts(self, env_port):
        unit = {"unit": "rebecca-node-old.service", "enabled": "enabled", "active": "inactive",
                "path": "/etc/systemd/system/rebecca-node-old.service", "text": "WorkingDirectory=/opt/rebecca-node-old",
                "env_port": env_port}
        node = {"id": 1, "port": 62050, "status": "connected"}
        return ghosts.ghost_units({"f1": {"node_units": [unit]}}, [node], {"f1": set()}, {1: "f1"})

    def test_deleted_nodes_unit_is_found_via_its_env_port(self):
        self.assertEqual(len(self._ghosts("62099")), 1)

    def test_active_nodes_unit_is_not(self):
        self.assertEqual(self._ghosts("62050"), [])


class ConnectingNodeTests(unittest.TestCase):
    def test_connecting_is_a_warning_not_an_outage(self):
        node = {"id": 1, "name": "n", "address": "1.1.1.1", "port": 62050, "api_port": 0, "status": "connecting",
                "xray_status": "unknown", "agent_status": "unknown", "xray_config_mode": "default", "desired_revision": 1,
                "applied_revision": 1, "message": "", "last_seen_at": None}

        class SSH:
            def run_python_json(self, server, script, timeout):
                return {}

        class Panel:
            def snapshot(self):
                return {"nodes": [node], "configs": {1: {"inbounds": []}}, "ops": [], "inbounds": [], "hosts": [], "actions": []}

        cfg = {"panel": {"ssh": {"host": "9.9.9.9"}}, "servers": {"f1": {"host": "1.1.1.1", "role": "foreign"}}}
        found = {f.code: f.severity for f in run_audit(cfg, SSH(), Panel()).findings}
        self.assertEqual(found.get("node_not_connected"), "warn")
        self.assertNotIn("node_xray_not_running", found)


class AgentIdentityTests(unittest.TestCase):
    def test_only_the_real_binary_is_an_agent(self):
        from rebecca_bot.runtime import is_agent_proc
        self.assertTrue(is_agent_proc({"args": "/opt/rebecca-node/bin/rebecca-node", "exe": "/opt/rebecca-node/bin/rebecca-node"}))
        self.assertTrue(is_agent_proc({"args": "/opt/rebecca-node-2/bin/rebecca-node"}))
        for args in ["journalctl -fu rebecca-node", "vim /opt/rebecca-node/.env", "tail -f /var/log/rebecca-node.log",
                     "grep rebecca-node /etc/passwd", "systemctl status rebecca-node"]:
            self.assertFalse(is_agent_proc({"args": args, "exe": "/usr/bin/" + args.split()[0]}), args)


class MySQLTests(unittest.TestCase):
    def test_root_socket_denied_falls_back_to_the_panels_own_user_without_leaking_the_password(self):
        d = tempfile.mkdtemp()
        log = d + "/calls.log"
        fake = d + "/mysql"
        with open(fake, "w") as fh:
            fh.write(f'''#!/bin/bash
echo "ARGS: $* PWD_ENV: ${{MYSQL_PWD:+set}}" >> {log}
cat >/dev/null
case " $* " in *" -u "*) echo 1;; *) echo "ERROR 1045 (28000): Access denied for user 'root'@'localhost'" >&2; exit 1;; esac
''')
        os.chmod(fake, 0o755)
        env = d + "/.env"
        with open(env, "w") as fh:
            fh.write('SQLALCHEMY_DATABASE_URL="mysql+pymysql://rebecca:p%40ssw0rd@127.0.0.1:3306/rebecca"\n')
        cfg = {"panel": {"ssh": {"host": "x"}, "db_backend": "mysql", "env_file": env, "mysql_bin": fake,
                         "database": "rebecca"}, "servers": {}}
        panel = PanelDB(cfg, LocalSSH())
        self.assertTrue(panel.ping())
        calls = open(log).read()
        self.assertIn("-u rebecca", calls)
        self.assertIn("PWD_ENV: set", calls)
        self.assertNotIn("ssw0rd", calls)  # never in argv

    def test_unrelated_mysql_errors_are_not_retried_with_other_credentials(self):
        d = tempfile.mkdtemp()
        fake = d + "/mysql"
        with open(fake, "w") as fh:
            fh.write("#!/bin/bash\ncat >/dev/null\necho \"ERROR 1146: Table 'x' doesn't exist\" >&2\nexit 1\n")
        os.chmod(fake, 0o755)
        panel = PanelDB({"panel": {"ssh": {"host": "x"}, "db_backend": "mysql", "mysql_bin": fake, "database": "rebecca"},
                         "servers": {}}, LocalSSH())
        with self.assertRaises(Exception):
            panel.query("SELECT 1")
        self.assertFalse(panel._env_creds)

    def test_connection_pressure_is_reported(self):
        stats = PanelDB.parse_dbstats([["max_connections", "200"], ["Threads_connected", "196"], ["Max_used_connections", "200"]])
        self.assertEqual([f[1] for f in health.dbstats_findings(stats)], ["db_connections_high"])
        self.assertEqual(health.dbstats_findings({"max_connections": 200, "threads_connected": 20, "max_used_connections": 40}), [])
        self.assertEqual([f[1] for f in health.dbstats_findings({"max_connections": 200, "threads_connected": 20, "max_used_connections": 200})],
                         ["db_connections_exhausted"])

    def test_huge_binlog_is_reported(self):
        codes = [f[1] for f in health.findings({"panel_env": {"backend": "mysql", "binlog_mb": 5000}})]
        self.assertEqual(codes, ["db_binlog_large"])
        self.assertEqual(health.findings({"panel_env": {"backend": "mysql", "binlog_mb": 100}}), [])


if __name__ == "__main__":
    unittest.main()
