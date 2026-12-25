"""The MySQL path against the panel's own table layout (docs/rebecca-mysql-schema.sql).

A stand-in `mysql` command runs the bot's SQL on SQLite. It covers logins, columns, escaping
and the clock; it is not a MySQL server.
"""
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from rebecca_bot.panel import PanelDB, PanelError

ROOT = Path(__file__).resolve().parent.parent
PASSWORD = "p@ss/w:rd#1%"

FAKE_MYSQL = r'''#!%(python)s
import os, re, subprocess, sys
sys.path.insert(0, %(root)r)
from rebecca_bot import panel
import base64
d = %(dir)r
open(d + "/argv.log", "a").write(" ".join(sys.argv[1:]) + "\n")
sql = sys.stdin.read()
tcp = "--protocol=TCP" in sys.argv
if not tcp and os.path.exists(d + "/deny_socket"):
    sys.exit("ERROR 1698 (28000): Access denied for user 'root'@'localhost'")
if tcp and os.environ.get("MYSQL_PWD") != %(password)r:
    sys.exit("ERROR 1045 (28000): Access denied, password " + os.environ.get("MYSQL_PWD", ""))
if "--default-character-set=utf8mb4" not in sys.argv:
    sys.exit("client charset missing")
# This server's local clock is UTC+03:30, so NOW() is not what the panel stores.
sql = re.sub(r"\bNOW\(\)\s*-\s*INTERVAL\s+(\d+)\s+(\w+)", r"datetime('now','+210 minutes','-\1 \2s')", sql)
sql = re.sub(r"\bNOW\(\)", "datetime('now','+210 minutes')", sql)
sql = re.sub(r"SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.columns WHERE TABLE_SCHEMA = DATABASE\(\)",
             "SELECT m.name, p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p WHERE m.type='table'", sql)
sql = re.sub(r"@@(\w+)", "'200'", sql)
sql = re.sub(r"SHOW GLOBAL STATUS[^;]*;", "SELECT 'Threads_connected', 7;", sql)
env = dict(os.environ, OPSBOT_DB=d + "/db", OPSBOT_SQL=base64.b64encode(panel.to_sqlite(sql).encode()).decode())
sys.exit(subprocess.run([sys.executable, "-c", panel._SQLITE_RUNNER], env=env).returncode)
'''

FAKE_DOCKER = r'''#!/bin/bash
if [ "$1" = ps ]; then printf 'web\tnginx:1\nrebecca-mysql-1\tmysql:8.4\n'; exit 0; fi
[ "$1 $2 $3 $4 $5" = "exec -i -e MYSQL_PWD rebecca-mysql-1" ] || { echo "bad docker call: $*" >&2; exit 1; }
shift 5
PATH=%(dir)s/container:$PATH exec "$@"
'''


def sqlite_schema() -> str:
    sql = (ROOT / "docs/rebecca-mysql-schema.sql").read_text(encoding="utf-8")
    sql = re.sub(r"(INTEGER|BIGINT) NOT NULL AUTO_INCREMENT( PRIMARY KEY)?", "INTEGER PRIMARY KEY", sql)
    sql = re.sub(r", PRIMARY KEY \(id\)", "", sql)
    return re.sub(r", UNIQUE KEY \w+", ", UNIQUE", sql)


class MySQLPanelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "bin").mkdir()
        (self.dir / "container").mkdir()
        self.env_file = self.dir / "panel.env"
        # The spelling of the panel's .env.example, with a percent-encoded password.
        self.env_file.write_text('# SQLALCHEMY_DATABASE_URL = "sqlite:///db.sqlite3"\n'
                                 'SQLALCHEMY_DATABASE_URL = "mysql+pymysql://rebecca:p%40ss%2Fw%3Ard%231%25@127.0.0.1:3306/rebecca"\n')
        self.install("bin/mysql")
        con = self.con = sqlite3.connect(self.dir / "db")
        self.addCleanup(con.close)
        con.executescript(sqlite_schema())
        master = json.dumps({"inbounds": [{"tag": "vless-tcp", "port": 443}]})
        con.execute("INSERT INTO nodes(id,name,address,port,api_port,status) VALUES(1,'آلمان','1.1.1.1',62050,62051,'connected')")
        con.execute("INSERT INTO xray_config(id,data) VALUES(1,?)", (master,))
        con.execute("INSERT INTO inbounds(id,tag) VALUES(1,'vless-tcp')")
        con.execute("INSERT INTO hosts(id,remark,address,inbound_tag) VALUES(1,'هاست 🇩🇪','a.example','vless-tcp')")
        con.execute("INSERT INTO services(id,name) VALUES(1,'s')")
        con.execute("INSERT INTO service_hosts(service_id,host_id) VALUES(1,1)")
        con.execute("INSERT INTO settings(id) VALUES(1)")
        con.execute("INSERT INTO telegram_settings(id,admin_chat_ids,last_error) VALUES(1,'[5]','line1\nline2\tx')")
        con.execute("INSERT INTO outbound_subscriptions(id,url,last_error,last_fetched_outbounds,link_identities) VALUES(1,'u','',?,'')",
                    (json.dumps([{"tag": 'a"b\\c'}]),))
        con.execute("INSERT INTO node_control_transports(node_id,desired_direction,desired_generation,active_direction,active_generation,profile) VALUES(1,'direct',1,'direct',1,'')")
        con.execute("INSERT INTO recent_actions(id,action_type,resource_type,resource_key,actor_username,auth_source,summary,after_hash,created_at) VALUES(1,'a','r','k','admin','x','s','h',datetime('now','-23 hours'))")
        for oid, age in ((1, "-1 minute"), (2, "-1 hour")):
            con.execute("INSERT INTO node_operations(id,operation_type,node_id,payload,status,idempotency_key,created_at,updated_at) "
                        "VALUES(?,'sync_config',1,'{}','running',?,datetime('now',?),datetime('now',?))", (oid, str(oid), age, age))
        con.commit()

    def install(self, name, text=FAKE_MYSQL):
        p = self.dir / name
        p.write_text(text % {"python": sys.executable, "root": str(ROOT), "dir": str(self.dir), "password": PASSWORD})
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    def panel(self, **extra):
        env = dict(os.environ, PATH=f"{self.dir}/bin:{os.environ['PATH']}")

        class SSH:
            def run(self, server, script, timeout=60):
                p = subprocess.run(["bash", "-s"], input=script, env=env, capture_output=True, text=True)
                return SimpleNamespace(rc=p.returncode, stdout=p.stdout, stderr=p.stderr)

        return PanelDB({"panel": {"ssh": {"host": "9.9.9.9"}, "env_file": str(self.env_file), **extra}, "servers": {}}, SSH())

    def check_snapshot(self, panel):
        snap = panel.snapshot()
        self.assertEqual(panel.backend, "mysql")
        self.assertEqual(snap["schema"]["missing_required"] + snap["schema"]["missing_core"], [])
        self.assertEqual(snap["nodes"][0]["name"], "آلمان")
        self.assertEqual(snap["hosts"][0]["remark"], "هاست 🇩🇪")
        self.assertIsNone(snap["hosts"][0]["port"])
        self.assertIn(1, snap["configs"])
        self.assertEqual(snap["telegram"][0]["last_error"], "line1\nline2\tx")
        self.assertEqual(json.loads(snap["outbound_subs"][0]["fetched"])[0]["tag"], 'a"b\\c')
        for key in ("inbounds", "services", "service_hosts", "ops", "actions", "transports", "dbstats"):
            self.assertTrue(snap[key], key)
        return snap

    def test_snapshot_over_the_root_socket(self):
        self.check_snapshot(self.panel())

    def test_falls_back_to_the_panel_user_without_leaking_the_password(self):
        (self.dir / "deny_socket").touch()
        self.check_snapshot(self.panel())
        self.assertNotIn(PASSWORD, (self.dir / "argv.log").read_text())

    def test_wrong_password_is_masked(self):
        (self.dir / "deny_socket").touch()
        self.env_file.write_text('SQLALCHEMY_DATABASE_URL="mysql+pymysql://rebecca:Wrong-Secret9@127.0.0.1/rebecca"\n')
        with self.assertRaises(PanelError) as e:
            self.panel().ping()
        self.assertNotIn("Wrong-Secret9", str(e.exception))
        self.assertIn("1045", str(e.exception))

    @unittest.skipIf(any(os.path.exists(f"{d}/{c}") for d in os.environ["PATH"].split(":") for c in ("mysql", "mariadb")),
                     "a real client is installed")
    def test_mariadb_client_and_docker_only_hosts(self):
        (self.dir / "bin/mysql").rename(self.dir / "bin/mariadb")
        self.check_snapshot(self.panel())
        (self.dir / "bin/mariadb").rename(self.dir / "container/mysql")
        self.install("bin/docker", FAKE_DOCKER)
        self.check_snapshot(self.panel())

    def test_a_fresh_operation_is_not_stuck_on_a_server_outside_utc(self):
        panel = self.panel()
        self.assertEqual([o["id"] for o in panel.stuck_operations([1], 10)], [2])
        self.assertEqual(len(panel.recent_actions(24)), 1)

    def test_marked_operation_gets_a_utc_time(self):
        self.panel().mark_operation_done(2)
        row = self.con.execute("SELECT status, abs(strftime('%s',updated_at)-strftime('%s','now')) < 60 FROM node_operations WHERE id=2").fetchone()
        self.assertEqual(row, ("done", 1))

    def test_config_write_switches_the_node_to_custom(self):
        cfg = {"inbounds": [], "remark": "سلام"}
        panel = self.panel()
        self.assertEqual(panel.update_node_config(1, cfg), 1)
        self.assertEqual(panel.node_config(1), cfg)

    def test_host_delete_keeps_a_backup(self):
        tag, left = self.panel().delete_hosts_with_backup([1])
        self.assertEqual(left, 0)
        self.assertEqual(self.con.execute(f"SELECT COUNT(*) FROM hosts_opsbot_bak_{tag}").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
