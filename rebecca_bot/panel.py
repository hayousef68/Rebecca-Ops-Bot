from __future__ import annotations

import base64
import copy
import json
from typing import Any

from .config import panel_server
from .ssh import SSHManager


class PanelError(RuntimeError):
    pass


class PanelDB:
    """Rebecca panel database access through SSH + mysql CLI.

    Using SSH+mysql avoids exposing the database port and avoids adding a MySQL
    driver dependency. Every query is sent base64-encoded to prevent shell/SQL
    quoting mistakes.
    """

    def __init__(self, cfg: dict[str, Any], ssh: SSHManager):
        self.cfg = cfg
        self.ssh = ssh
        self.server = panel_server(cfg)
        self.mysql_bin = cfg["panel"].get("mysql_bin", "mysql")
        self.database = cfg["panel"].get("database", "rebecca")
        self._cfg_cache: dict[int, dict[str, Any]] = {}

    def _run_sql(self, sql: str) -> str:
        b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
        script = f"set -o pipefail\necho {b64} | base64 -d | {self.mysql_bin} -N -B {self.database}"
        res = self.ssh.run(self.server, script, timeout=60)
        if res.rc != 0:
            msg = (res.stderr or res.stdout).strip()
            raise PanelError(f"panel query failed: {msg[:500]}")
        return res.stdout

    def query(self, sql: str) -> list[list[str | None]]:
        raw = self._run_sql(sql)
        rows: list[list[str | None]] = []
        for line in raw.splitlines():
            if line == "":
                continue
            cols = line.split("\t")
            rows.append([None if c == "NULL" else c for c in cols])
        return rows

    def scalar(self, sql: str) -> str | None:
        rows = self.query(sql)
        if not rows or not rows[0]:
            return None
        return rows[0][0]

    def ping(self) -> bool:
        return self.scalar("SELECT 1") == "1"

    def snapshot(self) -> dict[str, Any]:
        """Fetch all audit data in one mysql invocation to minimize round-trips."""
        sql = """
SELECT '===NODES===';
SELECT id,name,address,port,api_port,status,xray_status,agent_status,xray_config_mode,desired_revision,applied_revision,LEFT(COALESCE(message,''),180),last_seen_at FROM nodes ORDER BY id;
SELECT '===CFGS===';
SELECT id, REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),'') FROM nodes WHERE status != 'deleted' AND xray_config IS NOT NULL;
SELECT '===DELETED_CFGS===';
SELECT id, REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),'') FROM nodes WHERE status = 'deleted' AND xray_config IS NOT NULL;
SELECT '===OPS===';
SELECT id,operation_type,node_id,status,attempts,LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),created_at,updated_at FROM node_operations ORDER BY id DESC LIMIT 200;
SELECT '===INBOUNDS===';
SELECT id,tag,uplink,downlink,usage_coefficient FROM inbounds ORDER BY id;
SELECT '===HOSTS===';
SELECT id,remark,address,port,inbound_tag,is_disabled,security,alpn FROM hosts ORDER BY id;
SELECT '===ACTIONS===';
SELECT id,action_type,resource_type,resource_key,LEFT(COALESCE(summary,''),160),actor_username,created_at FROM recent_actions WHERE created_at >= NOW() - INTERVAL 24 HOUR ORDER BY id DESC LIMIT 60;
SELECT '===SETTINGS===';
SELECT phpmyadmin_enabled,phpmyadmin_port,phpmyadmin_path,COALESCE(phpmyadmin_public_url,''),COALESCE(phpmyadmin_login_mode,'') FROM settings LIMIT 1;
"""
        raw = self._run_sql(sql)
        sections: dict[str, list[list[str | None]]] = {}
        current: str | None = None
        for line in raw.splitlines():
            if line.startswith("===") and line.endswith("==="):
                current = line.strip("=")
                sections[current] = []
                continue
            if current is None or line == "":
                continue
            sections[current].append([None if c == "NULL" else c for c in line.split("\t")])

        nodes = []
        for r in sections.get("NODES", []):
            if len(r) < 13:
                continue
            nodes.append({
                "id": int(r[0] or 0), "name": r[1] or "", "address": r[2] or "",
                "port": int(r[3] or 0), "api_port": int(r[4] or 0), "status": r[5] or "",
                "xray_status": r[6] or "", "agent_status": r[7] or "",
                "xray_config_mode": r[8] or "", "desired_revision": int(r[9] or 0),
                "applied_revision": int(r[10] or 0), "message": r[11] or "", "last_seen_at": r[12],
            })
        configs: dict[int, dict[str, Any]] = {}
        deleted_configs: dict[int, dict[str, Any]] = {}
        for r in sections.get("CFGS", []):
            if len(r) < 2 or not r[1]:
                continue
            try:
                nid = int(r[0] or 0)
                cfg = json.loads(base64.b64decode("".join(str(r[1]).split())).decode("utf-8"))
                configs[nid] = cfg
            except Exception:  # noqa: BLE001
                continue
        for r in sections.get("DELETED_CFGS", []):
            if len(r) < 2 or not r[1]:
                continue
            try:
                nid = int(r[0] or 0)
                deleted_configs[nid] = json.loads(base64.b64decode("".join(str(r[1]).split())).decode("utf-8"))
            except Exception:  # noqa: BLE001
                continue
        self._cfg_cache.update(configs)
        ops = []
        for r in sections.get("OPS", []):
            if len(r) < 8:
                continue
            ops.append({
                "id": int(r[0] or 0), "operation_type": r[1] or "",
                "node_id": None if r[2] is None else int(r[2]), "status": r[3] or "",
                "attempts": int(r[4] or 0), "last_error": r[5] or "",
                "created_at": r[6], "updated_at": r[7],
            })
        inbounds = []
        for r in sections.get("INBOUNDS", []):
            if len(r) < 5:
                continue
            inbounds.append({
                "id": int(r[0] or 0), "tag": r[1] or "", "uplink": int(r[2] or 0),
                "downlink": int(r[3] or 0), "usage_coefficient": float(r[4] or 1),
            })
        hosts = []
        for r in sections.get("HOSTS", []):
            if len(r) < 8:
                continue
            hosts.append({
                "id": int(r[0] or 0), "remark": r[1] or "", "address": r[2] or "",
                "port": None if r[3] is None else int(r[3]), "inbound_tag": r[4] or "",
                "is_disabled": bool(int(r[5] or 0)), "security": r[6] or "", "alpn": r[7] or "",
            })
        actions = []
        for r in sections.get("ACTIONS", []):
            if len(r) < 7:
                continue
            actions.append({
                "id": int(r[0] or 0), "action_type": r[1] or "", "resource_type": r[2] or "",
                "resource_key": r[3] or "", "summary": r[4] or "", "actor": r[5] or "",
                "created_at": r[6],
            })
        settings = {
            "phpmyadmin_enabled": "1" if sections.get("SETTINGS") and str(sections["SETTINGS"][0][0] or "0") in ("1", "true", "True") else "0",
            "phpmyadmin_port": int(sections["SETTINGS"][0][1] or 2096)
            if sections.get("SETTINGS") and str(sections["SETTINGS"][0][1] or "").isdigit() else 2096,
            "phpmyadmin_path": (sections["SETTINGS"][0][2] or "/phpmyadmin/") if sections.get("SETTINGS") else "/phpmyadmin/",
            "phpmyadmin_public_url": (sections["SETTINGS"][0][3] or "") if sections.get("SETTINGS") else "",
            "phpmyadmin_login_mode": (sections["SETTINGS"][0][4] or "") if sections.get("SETTINGS") else "",
        }
        return {
            "nodes": nodes, "configs": configs, "deleted_configs": deleted_configs, "ops": ops,
            "inbounds": inbounds, "hosts": hosts, "actions": actions, "settings": settings,
        }

    # ---- nodes -----------------------------------------------------------
    def nodes(self) -> list[dict[str, Any]]:
        sql = (
            "SELECT id,name,address,port,api_port,status,xray_status,agent_status,"
            "xray_config_mode,desired_revision,applied_revision,LEFT(COALESCE(message,''),180),"
            "last_seen_at FROM nodes ORDER BY id"
        )
        out: list[dict[str, Any]] = []
        for r in self.query(sql):
            out.append(
                {
                    "id": int(r[0] or 0),
                    "name": r[1] or "",
                    "address": r[2] or "",
                    "port": int(r[3] or 0),
                    "api_port": int(r[4] or 0),
                    "status": r[5] or "",
                    "xray_status": r[6] or "",
                    "agent_status": r[7] or "",
                    "xray_config_mode": r[8] or "",
                    "desired_revision": int(r[9] or 0),
                    "applied_revision": int(r[10] or 0),
                    "message": r[11] or "",
                    "last_seen_at": r[12],
                }
            )
        return out

    def active_nodes(self) -> list[dict[str, Any]]:
        return [n for n in self.nodes() if n["status"] != "deleted"]

    def node_config(self, node_id: int) -> dict[str, Any]:
        nid = int(node_id)
        if nid in self._cfg_cache:
            return copy.deepcopy(self._cfg_cache[nid])
        # TO_BASE64 wraps lines at 76 chars; remove newlines before decoding.
        b64 = self.scalar(
            f"SELECT REPLACE(REPLACE(TO_BASE64(xray_config), CHAR(10), ''), CHAR(13), '') "
            f"FROM nodes WHERE id={nid}"
        )
        if not b64:
            raise PanelError(f"node {nid} has no xray_config")
        b64 = "".join(str(b64).split())
        try:
            cfg = json.loads(base64.b64decode(b64).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise PanelError(f"node {nid} config is not valid JSON: {exc}") from exc
        self._cfg_cache[nid] = cfg
        return copy.deepcopy(cfg)

    def update_node_config(self, node_id: int, cfg: dict[str, Any]) -> int:
        payload = json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        b64 = base64.b64encode(payload).decode("ascii")
        if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in b64):
            raise PanelError("unexpected characters in base64 payload")
        sql = (
            f"UPDATE nodes SET xray_config=CONVERT(FROM_BASE64('{b64}') USING utf8mb4), "
            f"desired_revision=desired_revision+1 WHERE id={int(node_id)}; "
            f"SELECT desired_revision FROM nodes WHERE id={int(node_id)}"
        )
        rows = self.query(sql)
        if not rows or not rows[-1]:
            raise PanelError(f"failed to update node {node_id}")
        self._cfg_cache.pop(int(node_id), None)
        return int(rows[-1][0] or 0)

    # ---- inbounds / hosts / services ------------------------------------
    def inbounds(self) -> list[dict[str, Any]]:
        rows = self.query("SELECT id,tag,uplink,downlink,usage_coefficient FROM inbounds ORDER BY id")
        return [
            {
                "id": int(r[0] or 0),
                "tag": r[1] or "",
                "uplink": int(r[2] or 0),
                "downlink": int(r[3] or 0),
                "usage_coefficient": float(r[4] or 1),
            }
            for r in rows
        ]

    def hosts(self) -> list[dict[str, Any]]:
        rows = self.query(
            "SELECT id,remark,address,port,inbound_tag,is_disabled,security,alpn FROM hosts ORDER BY id"
        )
        return [
            {
                "id": int(r[0] or 0),
                "remark": r[1] or "",
                "address": r[2] or "",
                "port": None if r[3] is None else int(r[3]),
                "inbound_tag": r[4] or "",
                "is_disabled": bool(int(r[5] or 0)),
                "security": r[6] or "",
                "alpn": r[7] or "",
            }
            for r in rows
        ]

    def delete_hosts(self, ids: list[int]) -> int:
        """Delete host rows (and their service links). Returns number of hosts removed."""
        clean = sorted({int(x) for x in ids if int(x) > 0})
        if not clean:
            return 0
        in_list = ",".join(str(x) for x in clean)
        # service_hosts may not exist on every panel build; host deletion must still work.
        try:
            self.query(f"DELETE FROM service_hosts WHERE host_id IN ({in_list})")
        except PanelError:
            pass
        rows = self.query(f"DELETE FROM hosts WHERE id IN ({in_list}); SELECT ROW_COUNT();")
        return int(rows[-1][0] or 0) if rows and rows[-1] else 0

    def delete_inbounds(self, ids: list[int]) -> int:
        """Delete inbound rows by id. Returns number of rows removed."""
        clean = sorted({int(x) for x in ids if int(x) > 0})
        if not clean:
            return 0
        in_list = ",".join(str(x) for x in clean)
        rows = self.query(f"DELETE FROM inbounds WHERE id IN ({in_list}); SELECT ROW_COUNT();")
        return int(rows[-1][0] or 0) if rows and rows[-1] else 0

    def services(self) -> list[dict[str, Any]]:
        rows = self.query("SELECT id,name,used_traffic FROM services ORDER BY id")
        return [{"id": int(r[0] or 0), "name": r[1] or "", "used_traffic": int(r[2] or 0)} for r in rows]

    def service_hosts(self) -> list[dict[str, Any]]:
        rows = self.query("SELECT service_id,host_id,sort FROM service_hosts ORDER BY service_id,sort")
        return [{"service_id": int(r[0] or 0), "host_id": int(r[1] or 0), "sort": int(r[2] or 0)} for r in rows]

    # ---- operations / audit ---------------------------------------------
    def node_operations(self, limit: int = 50) -> list[dict[str, Any]]:
        sql = (
            "SELECT id,operation_type,node_id,status,attempts,"
            "LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),"
            f"created_at,updated_at FROM node_operations ORDER BY id DESC LIMIT {int(limit)}"
        )
        out = []
        for r in self.query(sql):
            if len(r) < 8:
                continue
            out.append(
                {
                    "id": int(r[0] or 0),
                    "operation_type": r[1] or "",
                    "node_id": None if r[2] is None else int(r[2]),
                    "status": r[3] or "",
                    "attempts": int(r[4] or 0),
                    "last_error": r[5] or "",
                    "created_at": r[6],
                    "updated_at": r[7],
                }
            )
        return out

    def stuck_operations(self, active_node_ids: list[int], older_minutes: int = 10) -> list[dict[str, Any]]:
        if not active_node_ids:
            return []
        ids = ",".join(str(int(x)) for x in active_node_ids)
        sql = (
            "SELECT id,operation_type,node_id,status,attempts,"
            "LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),"
            "created_at,updated_at FROM node_operations "
            f"WHERE node_id IN ({ids}) AND status IN ('pending','retrying') "
            f"AND updated_at <= NOW() - INTERVAL {int(older_minutes)} MINUTE ORDER BY id"
        )
        out = []
        for r in self.query(sql):
            out.append(
                {
                    "id": int(r[0] or 0),
                    "operation_type": r[1] or "",
                    "node_id": int(r[2] or 0),
                    "status": r[3] or "",
                    "attempts": int(r[4] or 0),
                    "last_error": r[5] or "",
                    "created_at": r[6],
                    "updated_at": r[7],
                }
            )
        return out

    def mark_operation_done(self, op_id: int) -> None:
        self.query(
            f"UPDATE node_operations SET status='done',attempts=0,last_error=NULL,updated_at=NOW() WHERE id={int(op_id)}"
        )

    def recent_actions(self, hours: int = 24, limit: int = 40) -> list[dict[str, Any]]:
        sql = (
            "SELECT id,action_type,resource_type,resource_key,LEFT(COALESCE(summary,''),160),"
            "actor_username,created_at FROM recent_actions "
            f"WHERE created_at >= NOW() - INTERVAL {int(hours)} HOUR ORDER BY id DESC LIMIT {int(limit)}"
        )
        return [
            {
                "id": int(r[0] or 0),
                "action_type": r[1] or "",
                "resource_type": r[2] or "",
                "resource_key": r[3] or "",
                "summary": r[4] or "",
                "actor": r[5] or "",
                "created_at": r[6],
            }
            for r in self.query(sql)
        ]
