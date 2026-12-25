"""One test per bug that was found in review; each fails on the code before the fix."""
import asyncio
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

import paramiko
from telegram.error import BadRequest

import bot
from rebecca_bot import audit, cli, fixer, formatting, heal, history, monitor, ops
from rebecca_bot.panel import PanelDB
from rebecca_bot.ssh import SSHCommandError, SSHManager
from test_panel_source import LocalSSH, make_sqlite_panel


class _Server(paramiko.ServerInterface):
    def __init__(self, state):
        self.state = state

    def check_auth_password(self, user, password):
        self.state["logins"] += 1
        return paramiko.AUTH_SUCCESSFUL if password == "ok" else paramiko.AUTH_FAILED

    def get_allowed_auths(self, user):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, chan, command):
        self.state["execs"] += 1
        threading.Thread(target=self.state["reply"], args=(chan,), daemon=True).start()
        return True


class SSHTests(unittest.TestCase):
    """Against a real SSH server on localhost."""

    def setUp(self):
        self.state = {"logins": 0, "execs": 0, "reply": lambda chan: None}
        key = paramiko.RSAKey.generate(2048)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.keep = []

        def accept():
            while True:
                try:
                    conn, _ = self.sock.accept()
                except OSError:
                    return
                tr = paramiko.Transport(conn)
                tr.add_server_key(key)
                tr.start_server(server=_Server(self.state))
                self.keep.append(tr)

        threading.Thread(target=accept, daemon=True).start()
        self.server = {"host": "127.0.0.1", "port": self.sock.getsockname()[1], "user": "root", "password": "ok"}
        self.ssh = SSHManager(timeout=5, retries=3)

    def tearDown(self):
        self.ssh.close()
        self.sock.close()
        for tr in self.keep:
            tr.close()

    def test_a_command_that_timed_out_is_not_run_again(self):
        with self.assertRaises(SSHCommandError):
            self.ssh.run(self.server, "systemctl restart x", timeout=1)
        self.assertEqual(self.state["execs"], 1)

    def test_wrong_password_is_tried_once(self):
        with self.assertRaises(SSHCommandError):
            self.ssh.run({**self.server, "password": "bad"}, "true")
        self.assertEqual(self.state["logins"], 1)

    def test_output_after_the_exit_status_is_kept(self):
        def reply(chan):
            chan.send_exit_status(0)
            time.sleep(0.3)
            chan.sendall(b"late")
            chan.close()

        self.state["reply"] = reply
        self.assertEqual(self.ssh.run(self.server, "true").stdout, "late")

    def test_dead_host_does_not_block_a_healthy_one(self):
        def reply(chan):
            while chan.recv(1024):  # a real shell reads its script before it exits
                pass
            chan.sendall(b"hi")
            chan.send_exit_status(0)
            chan.close()

        self.state["reply"] = reply
        silent = socket.create_server(("127.0.0.1", 0))  # accepts TCP, never speaks SSH
        dead = {**self.server, "port": silent.getsockname()[1]}
        self.ssh.retries = 1
        t = threading.Thread(target=lambda: self.assertRaises(SSHCommandError, self.ssh.run, dead, "true"))
        t.start()
        time.sleep(0.3)
        start = time.time()
        self.assertEqual(self.ssh.run(self.server, "true").stdout, "hi")
        self.assertLess(time.time() - start, 3)
        t.join()
        silent.close()


class PanelTests(unittest.TestCase):
    def test_marking_an_operation_done_works_on_sqlite(self):
        cfg, _ = make_sqlite_panel()
        panel = PanelDB(cfg, LocalSSH())
        panel.mark_operation_done(5)
        self.assertEqual(panel.node_operations()[0]["status"], "done")

    def test_node_config_sees_changes_made_in_the_panel(self):
        cfg, path = make_sqlite_panel()
        panel = PanelDB(cfg, LocalSSH())
        panel.node_config(1)
        import sqlite3
        con = sqlite3.connect(path)
        con.execute("UPDATE xray_config SET data=?", (json.dumps({"inbounds": [{"tag": "new"}]}),))
        con.commit()
        con.close()
        self.assertEqual(panel.node_config(1)["inbounds"][0]["tag"], "new")


class BackupTests(unittest.TestCase):
    """The backup must hold the config that is being replaced."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cfg = {"_path": self.dir + "/config.json", "servers": {}, "panel": {"ssh": {"host": "h"}}}
        self.report = SimpleNamespace(runtime={1: {"server": {"host": "h", "alias": "a"}, "xray_bin": "/x", "unit": "u"}})
        self.stored = {"old": 1}
        self.panel = SimpleNamespace(node_config=lambda n: json.loads(json.dumps(self.stored)),
                                     update_node_config=lambda n, c: self.written.append(c) or 2)
        self.written = []
        self.ssh = SimpleNamespace(write_file=lambda *a, **k: None,
                                   run=lambda *a, **k: SimpleNamespace(rc=0, stdout="", stderr=""))

    def _backups(self):
        from pathlib import Path
        return sorted(Path(self.dir, "backups").glob("node1-*.json"))

    def test_heal_backs_up_the_old_config(self):
        with mock.patch.object(heal.xray, "validate_config", return_value=(True, "")), \
                mock.patch.object(heal.ops, "wait_for_apply", return_value=(True, 2, 2)):
            heal._apply_node_config(self.cfg, self.ssh, self.panel, self.report, 1, {"new": 1}, "t")
        self.assertEqual(json.loads(self._backups()[0].read_text()), {"old": 1})

    def test_wireguard_backs_up_the_old_config(self):
        import base64
        key = base64.b64encode(b"k" * 32).decode()
        note = f"[Interface]\nPrivateKey={key}\nAddress=10.0.0.2\n[Peer]\nPublicKey={key}\nEndpoint=h.example:51820\n"
        self.stored = {"inbounds": [], "outbounds": [{"tag": "direct"}]}
        self.panel.nodes = lambda: [{"id": 1, "status": "connected", "address": "h", "port": 1}]
        info = {"agent": {"pid": 1}, "xray": {"pid": 2}, "xray_bin": "/x", "unit": "u"}
        with mock.patch.object(ops.rt, "node_server", return_value={"host": "h", "alias": "a"}), \
                mock.patch.object(ops, "probe_server", return_value={}), \
                mock.patch.object(ops.rt, "node_runtime_map", return_value={1: info}), \
                mock.patch.object(ops.xray, "validate_config", return_value=(True, "")), \
                mock.patch.object(ops, "wait_for_apply", return_value=(True, 2, 2)):
            ops.apply_wireguard_outbound(self.cfg, self.ssh, self.panel, 1, note)
        self.assertEqual(json.loads(self._backups()[0].read_text()), self.stored)
        self.assertEqual(len(self.written[0]["outbounds"]), 2)

    def test_rollback_skips_a_backup_xray_rejects(self):
        import os
        os.makedirs(self.dir + "/backups")
        for ts, good in (("20260101-000000", True), ("20260102-000000", False)):
            with open(f"{self.dir}/backups/node1-{ts}.json", "w") as f:
                json.dump({"good": good}, f)
        with mock.patch.object(heal.xray, "validate_config", side_effect=lambda s, sv, b, c: (c.get("good", False), "")), \
                mock.patch.object(heal.ops, "wait_for_apply", return_value=(True, 2, 2)):
            ok, _ = heal.rollback_node_config(self.cfg, self.ssh, self.panel, self.report, 1)
        self.assertTrue(ok)
        self.assertEqual(self.written, [{"good": True}])


class HealTests(unittest.TestCase):
    def test_disabled_nodes_are_not_restarted(self):
        report = audit.AuditReport(active_nodes=[{"id": 1, "status": "disabled", "xray_status": "stopped"}])
        with mock.patch.object(heal.fixer, "restart_node_agent") as restart:
            heal.heal_all({"servers": {}}, None, None, report)
        restart.assert_not_called()


class TunnelTests(unittest.TestCase):
    def _dedupe(self, text):
        path = tempfile.mkdtemp() + "/t.toml"
        with open(path, "w") as f:
            f.write(text)

        class SSH:
            def run(self, server, script, timeout=None):
                p = subprocess.run(["bash", "-c", script.replace("/root/backups", path + ".bak.d")], capture_output=True, text=True)
                return SimpleNamespace(rc=p.returncode, stdout=p.stdout, stderr=p.stderr)

        fixer.dedupe_tunnel_ports({"servers": {"ir": {"host": "h", "tunnel_config": path}}}, SSH(), "ir")
        import tomllib
        with open(path, "rb") as f:
            return tomllib.load(f)["l3"]["ports"]

    def test_dedupe_keeps_numeric_and_single_quoted_ports(self):
        self.assertEqual(self._dedupe("[l3]\nports = [443, 443, 8443]\n"), [443, 8443])
        self.assertEqual(self._dedupe("[l3]\nports = ['443', '443']\n"), ["443"])

    def _outage(self, minutes_ago):
        tehran = timezone(timedelta(hours=3, minutes=30))
        stamp = (datetime.now(tehran) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S%z")
        cfg = {"panel": {"ssh": {"host": "10.0.0.1"}},
               "servers": {"ir": {"host": "10.0.0.1", "role": "iran", "tunnel_unit": "u", "tunnel_config": "/c"}}}
        probe = {"units": {"u": {"ActiveState": "active"}}, "backpack_configs": [{"path": "/c", "l3": {}}],
                 "backpack_logs": {"u": {"still_not_answering": 1, "last_lines": [f"{stamp} h x: port still not answering"]}}}
        snap = {"nodes": [], "configs": {}, "ops": [], "inbounds": [], "hosts": [], "actions": []}
        ssh = SimpleNamespace(run_python_json=lambda *a, **k: {})
        report = audit.run_audit(cfg, ssh, SimpleNamespace(snapshot=lambda: snap), probes={"ir": probe})
        return next(f.severity for f in report.findings if f.code == "tunnel_not_answering")

    def test_old_outage_on_a_server_in_tehran_time_is_not_critical(self):
        self.assertEqual(self._outage(90), "warn")
        self.assertEqual(self._outage(2), "critical")


class MonitorTests(unittest.TestCase):
    def test_nothing_is_called_resolved_while_its_server_is_unreachable(self):
        cfg = {"_path": tempfile.mkdtemp() + "/config.json"}
        disk = {"key": "d", "title": "disk", "severity": "critical", "server": "de1", "code": "health_disk"}
        down = {"key": "s", "title": "down", "severity": "critical", "server": "de1", "code": "server_unreachable"}
        history.record(cfg, [disk])
        self.assertEqual(history.record(cfg, [down], None, monitor.unmeasured([down]))[1], [])
        self.assertEqual({e["key"] for e in history.record(cfg, [], None, monitor.unmeasured([]))[1]}, {"d", "s"})


class BotTests(unittest.TestCase):
    CFG = {"telegram": {"allowed_user_ids": [1]}, "panel": {"ssh": {"host": ""}}, "servers": {}}

    def _press(self, data, answer=None):
        sent = []

        async def reply(text, **kw):
            sent.append(text)

        async def ok(*a, **k):
            if answer:
                raise answer
        msg = SimpleNamespace(reply_text=reply)
        query = SimpleNamespace(data=data, answer=ok, message=msg, edit_message_text=reply)
        update = SimpleNamespace(effective_user=SimpleNamespace(id=1), effective_message=msg, callback_query=query,
                                 effective_chat=SimpleNamespace(id=1))
        ctx = SimpleNamespace(application=SimpleNamespace(bot_data={"cfg": self.CFG}), user_data={}, args=[], bot_data={})
        asyncio.run((bot.on_callback if data else bot.cmd_start)(update, ctx))
        return sent[0]

    def test_start_and_home_open_the_main_menu(self):
        self.assertIn("مدیریت Rebecca", self._press(""))
        self.assertIn("مدیریت Rebecca", self._press("menu:home"))

    def test_an_expired_button_press_still_works(self):
        self.assertIn("مدیریت Rebecca", self._press("menu:home", BadRequest("Query is too old")))

    def test_oversized_line_is_split(self):
        self.assertTrue(all(len(c) <= 3900 for c in formatting.split_text("a " * 5000)))

    def test_validate_note_command_runs(self):
        import base64
        d = tempfile.mkdtemp()
        key = base64.b64encode(b"k" * 32).decode()
        with open(d + "/n", "w") as f:
            f.write(f"[Interface]\nPrivateKey={key}\nAddress=10.0.0.2\n[Peer]\nPublicKey={key}\nEndpoint=h:1\n")
        with open(d + "/c.json", "w") as f:
            json.dump(self.CFG, f)
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["--config", d + "/c.json", "validate-note", "--file", d + "/n"]), 0)


if __name__ == "__main__":
    unittest.main()


class EnvFirstAssignmentWinsTests(unittest.TestCase):
    """The panel parses its own .env and keeps the first value of a repeated key."""

    def _env(self, body):
        d = tempfile.mkdtemp()
        with open(d + "/.env", "w") as fh:
            fh.write(body)
        return d + "/.env"

    def test_probe_reads_the_first_port(self):
        from rebecca_bot import remote_probe
        src = remote_probe.REMOTE_SCRIPT
        block = src[src.index("def parse_env(path):"):src.index("for envf in")]
        ns = {}
        exec(block, ns)  # noqa: S102 - the function under test, taken from the probe script
        kv = ns["parse_env"](self._env("export UVICORN_PORT=2096\nUVICORN_PORT=8000\n"))
        self.assertEqual(kv["UVICORN_PORT"], "2096")

    def test_database_url_reader_uses_the_first_url(self):
        from rebecca_bot import panel
        ns = {}
        exec(panel._ENV_READER, ns)  # noqa: S102
        path = self._env('SQLALCHEMY_DATABASE_URL="mysql+pymysql://u:p@127.0.0.1/first"\n'
                         'SQLALCHEMY_DATABASE_URL="sqlite:////tmp/second.db"\n')
        old = os.environ.get("OPSBOT_ENV")
        os.environ["OPSBOT_ENV"] = path
        try:
            url, _ = ns["read_url"]()
        finally:
            os.environ.pop("OPSBOT_ENV", None) if old is None else os.environ.__setitem__("OPSBOT_ENV", old)
        self.assertTrue(url.endswith("/first"), url)
