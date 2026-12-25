from __future__ import annotations

import base64
import re
import shlex
import copy
import json
from typing import Any

from .config import panel_server
from .ssh import SSHManager

# Tables the current Rebecca panel (Go) requires for a healthy install (see system.Diagnostics).
REQUIRED_TABLES = ("users", "nodes", "settings", "xray_config")
# Tables the bot needs for its own checks; missing ones are reported as warnings.
CORE_TABLES = ("inbounds", "hosts", "node_operations")


class PanelError(RuntimeError):
    pass


def _decode_b64_json(value: Any) -> dict[str, Any] | None:
    if not value:
        return None
    try:
        return json.loads(base64.b64decode("".join(str(value).split())).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


# Runs SQL against the panel's SQLite file on the panel host. It mimics `mysql -N -B`
# output (tab separated, NULL, escaped) so one parser serves both backends.
_SQLITE_RUNNER = r'''
import base64, os, re, sqlite3, urllib.parse
sql = base64.b64decode(os.environ["OPSBOT_SQL"]).decode()
path = os.environ["OPSBOT_DB"]

def split(text):
    out, cur, quote = [], [], None
    for ch in text:
        if quote:
            cur.append(ch)
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == ";":
            s = "".join(cur).strip()
            out += [s] if s else []
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    return out + ([s] if s else [])

stmts = split(sql)
ro = all(re.match(r"(?is)\s*(select|pragma)\b", s) for s in stmts)
conn = sqlite3.connect("file:" + urllib.parse.quote(path) + ("?mode=ro" if ro else ""), uri=True, timeout=30)
conn.isolation_level = None
conn.execute("PRAGMA busy_timeout=30000")
conn.create_function("TO_BASE64", 1, lambda v: None if v is None else base64.b64encode(v if isinstance(v, (bytes, bytearray)) else str(v).encode()).decode())
conn.create_function("FROM_BASE64", 1, lambda v: None if v is None else base64.b64decode(v).decode("utf-8", "replace"))
conn.create_function("OPS_LEFT", 2, lambda s, n: None if s is None else str(s)[:int(n)])

def fmt(v):
    if v is None:
        return "NULL"
    if isinstance(v, (bytes, bytearray)):
        v = v.decode("utf-8", "replace")
    return str(v).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")

for s in stmts:
    cur = conn.execute(s)
    if cur.description:
        for row in cur.fetchall():
            print("\t".join(fmt(v) for v in row))
'''

# Finds the database URL exactly as the panel sees it: KEY="v" (installer) and KEY = "v"
# (.env.example) are both valid, and the FIRST assignment wins: the panel reads its own .env
# (the unit only sets REBECCA_ENV_FILE, there is no EnvironmentFile=).
_ENV_READER = r'''
import glob, os, re
def read_url():
    cands = [c for c in [os.environ.get("OPSBOT_ENV", "")] if c] + ["/opt/rebecca/.env"] + sorted(glob.glob("/opt/*/.env"))
    for path in cands:
        try:
            lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        kv = {}
        for l in lines:
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", l)
            if not m:
                continue
            v = m.group(2)
            q = re.match(r"([\"'])(.*?)\1", v)
            kv.setdefault(m.group(1), q.group(2) if q else re.split(r"\s+#", v)[0].strip())
        url = kv.get("SQLALCHEMY_DATABASE_URL") or kv.get("DATABASE_URL")
        if url:
            return url, path
    return "", ""
'''

# Prints only what the bot needs (never the password).
_DETECT_SCRIPT = _ENV_READER + r'''
import json
from urllib.parse import unquote, urlparse
url, path = read_url()
if not url:
    print(json.dumps({"backend": "unknown"}))
elif url.startswith("sqlite"):
    p = url.split("sqlite:///", 1)[1] if url.startswith("sqlite:///") else urlparse(url).path
    print(json.dumps({"backend": "sqlite", "path": p, "env": path}))
else:
    print(json.dumps({"backend": "mysql", "database": unquote(urlparse(url).path.lstrip("/")), "env": path}))
'''

# MySQL/MariaDB with the panel's own credentials, for when the root socket login is not
# available (root has a password, the database runs in Docker or on another host). The
# password is read and used on the panel host only: it travels in MYSQL_PWD, never in argv,
# output or back to the bot.
_MYSQL_ENV_RUNNER = _ENV_READER + r'''
import base64, shlex, shutil, subprocess, sys
from urllib.parse import unquote, urlparse
sql = base64.b64decode(os.environ["OPSBOT_SQL"])
url, _ = read_url()
if not url.startswith(("mysql", "mariadb")):
    sys.exit("no MySQL SQLALCHEMY_DATABASE_URL found in the panel .env")
u = urlparse(url)
pwd = unquote(u.password or "")
env = dict(os.environ, MYSQL_PWD=pwd)
# The panel always uses TCP, so "localhost" must not silently become the unix socket.
args = ["-N", "-B", "--default-character-set=utf8mb4", "--protocol=TCP", "-h", u.hostname or "127.0.0.1",
        "-P", str(u.port or 3306), "-u", unquote(u.username or ""), unquote(u.path.lstrip("/"))]
base = shlex.split(os.environ.get("OPSBOT_MYSQL") or "mysql")
client = next((c for c in (base, ["mysql"], ["mariadb"]) if c and shutil.which(c[0])), None)
if client is None and shutil.which("docker"):
    # Docker installs have no client on the host; the database container has one.
    ps = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"], capture_output=True, text=True).stdout
    names = [l.split("\t")[0] for l in ps.splitlines() if re.search(r"(^|/)(mysql|mariadb)(:|@|$)", l.split("\t")[-1])]
    names.sort(key=lambda n: "rebecca" not in n)
    if names:
        client = ["docker", "exec", "-i", "-e", "MYSQL_PWD", names[0], "sh", "-c",
                  'c=$(command -v mysql || command -v mariadb) && exec "$c" "$@"', "sh"]
if client is None:
    sys.exit("no mysql/mariadb client found on the panel server; install default-mysql-client or mariadb-client")
p = subprocess.run(client + args, input=sql, env=env, capture_output=True)
err = p.stderr.decode("utf-8", "replace")
sys.stdout.buffer.write(p.stdout)
sys.stderr.write(err.replace(pwd, "***") if pwd else err)
sys.exit(p.returncode)
'''
# Only failures from before the first statement runs, so nothing is ever executed twice.
_SOCKET_DENIED = re.compile(r"ERROR (1045|1044|1698|2002|2003)\b|Access denied for user|Can't connect to|No such file or directory|command not found|no mysql client", re.I)

_ESC = re.compile(r"\\(.)", re.S)
_ESC_MAP = {"n": "\n", "t": "\t", "r": "\r", "0": "\0"}


def _unescape(col: str) -> str | None:
    """Undo the escaping of `mysql -B` (newline, tab, NUL and backslash)."""
    if col == "NULL":
        return None
    return _ESC.sub(lambda m: _ESC_MAP.get(m.group(1), m.group(1)), col) if "\\" in col else col

_HOURS = re.compile(r"(?:NOW|UTC_TIMESTAMP)\(\)\s*-\s*INTERVAL\s+(\d+)\s+(HOUR|MINUTE)", re.I)
_CONVERT = re.compile(r"CONVERT\((FROM_BASE64\('[^']*'\))\s+USING\s+\w+\)", re.I)


def to_sqlite(sql: str) -> str:
    """The few MySQL-only constructs the bot uses, in SQLite form."""
    sql = _HOURS.sub(lambda m: f"datetime('now','-{m.group(1)} {m.group(2).lower()}s')", sql)
    sql = _CONVERT.sub(r"\1", sql)
    sql = re.sub(r"\b(?:NOW|UTC_TIMESTAMP)\(\)", "datetime('now')", sql, flags=re.I)
    # LEFT is a join keyword in SQLite: older builds reject LEFT(x,n) even when a function has that name.
    sql = re.sub(r"\bLEFT\(", "OPS_LEFT(", sql, flags=re.I)
    return re.sub(r"START\s+TRANSACTION", "BEGIN IMMEDIATE", sql, flags=re.I)


class PanelDB:
    """Rebecca panel database access through SSH + mysql CLI.

    Using SSH+mysql avoids exposing the database port and avoids adding a MySQL
    driver dependency. Every query is sent base64-encoded to prevent shell/SQL
    quoting mistakes.

    The snapshot is schema-aware: it reads information_schema first and only
    selects columns/tables that exist, so an older or newer panel build (or a
    partially restored database) never turns the whole check into
    "panel_unreachable".
    """

    def __init__(self, cfg: dict[str, Any], ssh: SSHManager):
        self.cfg = cfg
        self.ssh = ssh
        self.server = panel_server(cfg)
        self.mysql_bin = cfg["panel"].get("mysql_bin", "mysql")
        self.database = cfg["panel"].get("database", "rebecca")
        self._schema: dict[str, set[str]] | None = None
        self._pcfg = cfg["panel"]
        self.backend: str | None = None  # "mysql" | "sqlite", detected lazily
        self.sqlite_path: str = str(self._pcfg.get("sqlite_path") or "")
        self._env_creds = str(self._pcfg.get("db_auth") or "auto").lower() == "env"

    def detect_backend(self) -> str:
        """Ask the panel host which database the panel really uses (from its own .env)."""
        if self.backend:
            return self.backend
        forced = str(self._pcfg.get("db_backend") or "auto").lower()
        if forced == "sqlite" and self.sqlite_path:
            self.backend = "sqlite"
            return self.backend
        if forced == "mysql":
            self.backend = "mysql"
            return self.backend
        found: dict[str, Any] = {}
        env = shlex.quote(str(self._pcfg.get("env_file") or ""))
        try:
            res = self.ssh.run(self.server, f"OPSBOT_ENV={env} python3 -c {shlex.quote(_DETECT_SCRIPT)}", timeout=30)
            found = json.loads(res.stdout.strip().splitlines()[-1]) if res.rc == 0 and res.stdout.strip() else {}
        except Exception:  # noqa: BLE001 - fall back to the historical MySQL behaviour
            found = {}
        self.backend = "sqlite" if found.get("backend") == "sqlite" else "mysql"
        if self.backend == "sqlite":
            self.sqlite_path = self.sqlite_path or str(found.get("path") or "")
        elif found.get("database"):
            self.database = str(found["database"])  # the panel's own .env is authoritative
        return self.backend

    def _run_sql(self, sql: str) -> str:
        if self.detect_backend() == "sqlite":
            b64 = base64.b64encode(to_sqlite(sql).encode("utf-8")).decode("ascii")
            script = (f"OPSBOT_SQL={b64} OPSBOT_DB={shlex.quote(self.sqlite_path)} "
                      f"python3 -c {shlex.quote(_SQLITE_RUNNER)}")
            res = self.ssh.run(self.server, script, timeout=90)
            if res.rc != 0:
                raise PanelError(f"panel query failed: {(res.stderr or res.stdout).strip()[-500:]}")
            return res.stdout
        b64 = base64.b64encode(sql.encode("utf-8")).decode("ascii")
        if not self._env_creds:
            # Newer MariaDB packages ship only the "mariadb" command.
            script = (f"set -o pipefail\nc={shlex.quote(self.mysql_bin)}\n"
                      "command -v ${c%% *} >/dev/null 2>&1 || c=mariadb\n"
                      "command -v ${c%% *} >/dev/null 2>&1 || { echo 'no mysql client' >&2; exit 127; }\n"
                      f"echo {b64} | base64 -d | $c -N -B --default-character-set=utf8mb4 {shlex.quote(self.database)}")
            res = self.ssh.run(self.server, script, timeout=60)
            if res.rc == 0:
                return res.stdout
            msg = (res.stderr or res.stdout).strip()
            if str(self._pcfg.get("db_auth") or "auto").lower() == "socket" or not _SOCKET_DENIED.search(msg):
                raise PanelError(f"panel query failed: {msg[:500]}")
            self._env_creds = True  # root socket login is unavailable: use the panel's own DB user from now on
        env = shlex.quote(str(self._pcfg.get("env_file") or ""))
        script = (f"OPSBOT_SQL={b64} OPSBOT_ENV={env} OPSBOT_MYSQL={shlex.quote(self.mysql_bin)} "
                  f"python3 -c {shlex.quote(_MYSQL_ENV_RUNNER)}")
        res = self.ssh.run(self.server, script, timeout=60)
        if res.rc != 0:
            raise PanelError(f"panel query failed: {(res.stderr or res.stdout).strip()[:500]}")
        return res.stdout

    def query(self, sql: str) -> list[list[str | None]]:
        raw = self._run_sql(sql)
        rows: list[list[str | None]] = []
        for line in raw.split("\n"):
            if line == "":
                continue
            cols = line.split("\t")
            rows.append([_unescape(c) for c in cols])
        return rows

    def scalar(self, sql: str) -> str | None:
        rows = self.query(sql)
        if not rows or not rows[0]:
            return None
        return rows[0][0]

    def ping(self) -> bool:
        return self.scalar("SELECT 1") == "1"

    def schema(self) -> dict[str, set[str]]:
        """table -> columns for the panel database (cached)."""
        if self._schema is not None:
            return self._schema
        if self.detect_backend() == "sqlite":
            rows = self.query(
                "SELECT m.name, p.name FROM sqlite_master m JOIN pragma_table_info(m.name) p WHERE m.type='table'"
            )
        else:
            rows = self.query(
                "SELECT TABLE_NAME, COLUMN_NAME FROM information_schema.columns "
                "WHERE TABLE_SCHEMA = DATABASE()"
            )
        cols: dict[str, set[str]] = {}
        for r in rows:
            if len(r) >= 2 and r[0] and r[1]:
                cols.setdefault(str(r[0]), set()).add(str(r[1]))
        self._schema = cols
        return cols

    # ---- snapshot ---------------------------------------------------------
    @staticmethod
    def _expr(cols: set[str], name: str, fallback: str, table: str | None = None) -> str:
        if name in cols:
            return f"{table}.{name}" if table else name
        return f"{fallback} AS {name}"

    def _snapshot_sql(self, schema: dict[str, set[str]]) -> str:
        parts: list[str] = ["SELECT '===NODES===';"]

        ncols = schema.get("nodes", set())
        node_fields = [
            self._expr(ncols, "id", "0"),
            self._expr(ncols, "name", "''"),
            self._expr(ncols, "address", "''"),
            self._expr(ncols, "port", "0"),
            self._expr(ncols, "api_port", "0"),
            self._expr(ncols, "status", "''"),
            self._expr(ncols, "xray_status", "'unknown'"),
            self._expr(ncols, "agent_status", "'unknown'"),
            self._expr(ncols, "xray_config_mode", "'default'"),
            self._expr(ncols, "desired_revision", "0"),
            self._expr(ncols, "applied_revision", "0"),
            "LEFT(COALESCE(message,''),180) AS message" if "message" in ncols else "'' AS message",
            self._expr(ncols, "last_seen_at", "NULL"),
            self._expr(ncols, "xray_version", "''"),
        ]
        parts.append(f"SELECT {','.join(node_fields)} FROM nodes ORDER BY id;")

        # Custom node configs only; default-mode nodes inherit the master config below.
        parts.append("SELECT '===CFGS===';")
        if "xray_config" in ncols and "xray_config_mode" in ncols:
            parts.append(
                "SELECT id, REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),'') FROM nodes "
                "WHERE LOWER(COALESCE(status,'')) != 'deleted' AND LOWER(COALESCE(xray_config_mode,'default')) = 'custom' "
                "AND xray_config IS NOT NULL;"
            )
        elif "xray_config" in ncols:
            parts.append(
                "SELECT id, REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),'') FROM nodes "
                "WHERE LOWER(COALESCE(status,'')) != 'deleted' AND xray_config IS NOT NULL;"
            )

        parts.append("SELECT '===MASTER_CFG===';")
        if "xray_config" in schema and "data" in schema["xray_config"]:
            parts.append("SELECT REPLACE(REPLACE(TO_BASE64(data),CHAR(10),''),CHAR(13),'') FROM xray_config WHERE id=1 LIMIT 1;")

        parts.append("SELECT '===OPS===';")
        if "node_operations" in schema:
            ocols = schema["node_operations"]
            parts.append(
                "SELECT id,operation_type,node_id,status,attempts,"
                "LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),"
                "created_at,updated_at FROM node_operations ORDER BY id DESC LIMIT 200;"
            )

        parts.append("SELECT '===INBOUNDS===';")
        if "inbounds" in schema:
            icols = schema["inbounds"]
            parts.append(
                "SELECT id,tag,"
                + self._expr(icols, "uplink", "0")
                + ","
                + self._expr(icols, "downlink", "0")
                + ","
                + self._expr(icols, "usage_coefficient", "1.0")
                + " FROM inbounds ORDER BY id;"
            )

        parts.append("SELECT '===HOSTS===';")
        if "hosts" in schema:
            hcols = schema["hosts"]
            parts.append(
                "SELECT id,"
                + self._expr(hcols, "remark", "''")
                + ","
                + self._expr(hcols, "address", "''")
                + ",port,"
                + self._expr(hcols, "inbound_tag", "''")
                + ","
                + self._expr(hcols, "is_disabled", "0")
                + ","
                + self._expr(hcols, "security", "'inbound_default'")
                + ","
                + self._expr(hcols, "alpn", "'none'")
                + " FROM hosts ORDER BY id;"
            )

        parts.append("SELECT '===SERVICES===';")
        if "services" in schema:
            scols = schema["services"]
            parts.append(
                "SELECT id,"
                + self._expr(scols, "name", "''")
                + ","
                + self._expr(scols, "used_traffic", "0")
                + " FROM services ORDER BY id;"
            )

        parts.append("SELECT '===SERVICE_HOSTS===';")
        if "service_hosts" in schema:
            parts.append("SELECT service_id,host_id,sort FROM service_hosts ORDER BY service_id,sort;")

        parts.append("SELECT '===ACTIONS===';")
        if "recent_actions" in schema:
            rcols = schema["recent_actions"]
            parts.append(
                "SELECT id,action_type,resource_type,resource_key,LEFT(COALESCE(summary,''),160),"
                "actor_username,created_at FROM recent_actions "
                "WHERE created_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR ORDER BY id DESC LIMIT 60;"
            )

        parts.append("SELECT '===SETTINGS===';")
        if "settings" in schema:
            tcols = schema["settings"]
            parts.append(
                "SELECT "
                + self._expr(tcols, "phpmyadmin_enabled", "0")
                + ","
                + self._expr(tcols, "phpmyadmin_port", "8080")
                + ","
                + self._expr(tcols, "phpmyadmin_path", "'/phpmyadmin/'")
                + ","
                + self._expr(tcols, "phpmyadmin_public_url", "''")
                + ","
                + self._expr(tcols, "phpmyadmin_login_mode", "'rebecca'")
                + " FROM settings LIMIT 1;"
            )

        parts.append("SELECT '===OUTBOUND_SUBS===';")
        if "outbound_subscriptions" in schema:
            bcols = schema["outbound_subscriptions"]
            parts.append(
                "SELECT id,"
                + self._expr(bcols, "remark", "''")
                + ","
                + self._expr(bcols, "enabled", "1")
                + ",LEFT(COALESCE(last_error,''),240),"
                + self._expr(bcols, "last_updated", "0")
                + ",LEFT(COALESCE(last_fetched_outbounds,''),200000)"
                + " FROM outbound_subscriptions ORDER BY id;"
            )

        parts.append("SELECT '===TELEGRAM===';")
        if "telegram_settings" in schema:
            gcols = schema["telegram_settings"]
            parts.append(
                "SELECT "
                + self._expr(gcols, "use_telegram", "0")
                + ",CASE WHEN TRIM(COALESCE(api_token,''))='' THEN 0 ELSE 1 END,"
                + self._expr(gcols, "backup_enabled", "0")
                + ","
                + self._expr(gcols, "backup_chat_id", "0")
                + ","
                + self._expr(gcols, "logs_chat_id", "0")
                + ","
                + self._expr(gcols, "admin_chat_ids", "'[]'")
                + ",LEFT(COALESCE(" + ("last_error" if "last_error" in gcols else "''") + ",''),240)"
                + ",LEFT(COALESCE(" + ("backup_last_error" if "backup_last_error" in gcols else "''") + ",''),240)"
                + " FROM telegram_settings ORDER BY id LIMIT 5;"
            )

        parts.append("SELECT '===WEBHOOKS===';")
        if "webhook_events" in schema:
            parts.append(
                "SELECT id,action,status,attempts,LEFT(COALESCE(last_error,''),240) FROM webhook_events "
                "WHERE status <> 'done' AND TRIM(COALESCE(last_error,'')) <> '' ORDER BY id DESC LIMIT 20;"
            )

        parts.append("SELECT '===DBSTATS===';")
        if self.backend != "sqlite":
            parts.append(
                "SELECT 'max_connections', @@max_connections;"
                "SELECT 'log_bin', @@log_bin;"
                "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Max_used_connections','Aborted_connects');"
            )

        parts.append("SELECT '===TRANSPORTS===';")
        if "node_control_transports" in schema:
            parts.append(
                "SELECT node_id,desired_direction,active_direction,activating_generation,identity_revoked,"
                "LEFT(COALESCE(last_error,''),200) FROM node_control_transports ORDER BY node_id;"
            )
        return "\n".join(parts)

    @staticmethod
    def parse_dbstats(rows: list[list[str | None]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in rows:
            if len(r) >= 2 and r[0] and (r[1] or "").lstrip("-").isdigit():
                out[str(r[0]).lower()] = int(r[1])
        return out

    def _parse_sections(self, raw: str) -> dict[str, list[list[str | None]]]:
        sections: dict[str, list[list[str | None]]] = {}
        current: str | None = None
        for line in raw.split("\n"):
            if line.startswith("===") and line.endswith("==="):
                current = line.strip("=")
                sections[current] = []
                continue
            if current is None or line == "":
                continue
            sections[current].append([_unescape(c) for c in line.split("\t")])
        return sections

    def _parse_snapshot(self, sections: dict[str, list[list[str | None]]], schema_tables: list[str], missing_required: list[str], missing_core: list[str]) -> dict[str, Any]:
        nodes = []
        for r in sections.get("NODES", []):
            if len(r) < 13:
                continue
            nodes.append({
                "id": int(r[0] or 0), "name": r[1] or "", "address": r[2] or "",
                "port": int(r[3] or 0), "api_port": int(r[4] or 0), "status": r[5] or "",
                "xray_status": r[6] or "", "agent_status": r[7] or "",
                "xray_config_mode": r[8] or "default", "desired_revision": int(r[9] or 0),
                "applied_revision": int(r[10] or 0), "message": r[11] or "", "last_seen_at": r[12],
                "xray_version": (r[13] or "") if len(r) > 13 else "",
            })
        custom_configs: dict[int, dict[str, Any]] = {}
        for r in sections.get("CFGS", []):
            if len(r) < 2:
                continue
            cfg = _decode_b64_json(r[1])
            if cfg is not None:
                custom_configs[int(r[0] or 0)] = cfg
        master_config = None
        for r in sections.get("MASTER_CFG", []):
            master_config = _decode_b64_json(r[0] if r else None)
            break

        # Effective config per non-deleted node, exactly like the panel's NodeRawConfig:
        # custom mode uses nodes.xray_config, everything else uses the master xray_config.
        configs: dict[int, dict[str, Any]] = {}
        for n in nodes:
            if n["status"] == "deleted":
                continue
            nid = int(n["id"])
            mode = (n.get("xray_config_mode") or "default").lower()
            custom = custom_configs.get(nid)
            if mode == "custom" and custom:
                configs[nid] = custom
            elif master_config is not None:
                configs[nid] = copy.deepcopy(master_config)
            elif custom:
                configs[nid] = custom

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
            if len(r) < 2:
                continue
            inbounds.append({
                "id": int(r[0] or 0), "tag": r[1] or "",
                "uplink": int(r[2] or 0) if len(r) > 2 else 0,
                "downlink": int(r[3] or 0) if len(r) > 3 else 0,
                "usage_coefficient": float(r[4] or 1) if len(r) > 4 else 1.0,
            })
        hosts = []
        for r in sections.get("HOSTS", []):
            if len(r) < 5:
                continue
            hosts.append({
                "id": int(r[0] or 0), "remark": r[1] or "", "address": r[2] or "",
                "port": None if r[3] is None else int(r[3]), "inbound_tag": r[4] or "",
                "is_disabled": bool(int(r[5] or 0)) if len(r) > 5 else False,
                "security": (r[6] or "") if len(r) > 6 else "",
                "alpn": (r[7] or "") if len(r) > 7 else "",
            })
        services = []
        for r in sections.get("SERVICES", []):
            if len(r) < 2:
                continue
            services.append({"id": int(r[0] or 0), "name": r[1] or "",
                             "used_traffic": int(r[2] or 0) if len(r) > 2 else 0})
        service_hosts = []
        for r in sections.get("SERVICE_HOSTS", []):
            if len(r) < 2:
                continue
            service_hosts.append({"service_id": int(r[0] or 0), "host_id": int(r[1] or 0),
                                  "sort": int(r[2] or 0) if len(r) > 2 else 0})
        actions = []
        for r in sections.get("ACTIONS", []):
            if len(r) < 7:
                continue
            actions.append({
                "id": int(r[0] or 0), "action_type": r[1] or "", "resource_type": r[2] or "",
                "resource_key": r[3] or "", "summary": r[4] or "", "actor": r[5] or "",
                "created_at": r[6],
            })
        st_rows = sections.get("SETTINGS", [])
        st = st_rows[0] if st_rows else []
        settings = {
            "phpmyadmin_enabled": "1" if len(st) > 0 and str(st[0] or "0") in ("1", "true", "True") else "0",
            "phpmyadmin_port": int(st[1] or 8080) if len(st) > 1 and str(st[1] or "").isdigit() else 8080,
            "phpmyadmin_path": (st[2] or "/phpmyadmin/") if len(st) > 2 else "/phpmyadmin/",
            "phpmyadmin_public_url": (st[3] or "") if len(st) > 3 else "",
            "phpmyadmin_login_mode": (st[4] or "rebecca") if len(st) > 4 else "rebecca",
            "row_present": bool(st_rows),
        }
        outbound_subs = []
        for r in sections.get("OUTBOUND_SUBS", []):
            if len(r) < 4:
                continue
            outbound_subs.append({
                "id": int(r[0] or 0), "remark": r[1] or "",
                "enabled": bool(int(r[2] or 0)),
                "last_error": r[3] or "",
                "last_updated": int(r[4] or 0) if len(r) > 4 else 0,
                "fetched": (r[5] or "") if len(r) > 5 else "",
            })
        telegram = []
        for r in sections.get("TELEGRAM", []):
            if len(r) < 8:
                continue
            telegram.append({
                "use_telegram": bool(int(r[0] or 0)),
                "token_present": bool(int(r[1] or 0)),
                "backup_enabled": bool(int(r[2] or 0)),
                "backup_chat_id": int(r[3] or 0), "logs_chat_id": int(r[4] or 0),
                "admin_chat_ids": r[5] or "[]",
                "last_error": r[6] or "", "backup_last_error": r[7] or "",
            })
        webhooks = []
        for r in sections.get("WEBHOOKS", []):
            if len(r) < 5:
                continue
            webhooks.append({"id": int(r[0] or 0), "action": r[1] or "", "status": r[2] or "",
                             "attempts": int(r[3] or 0), "last_error": r[4] or ""})
        transports = []
        for r in sections.get("TRANSPORTS", []):
            if len(r) < 5:
                continue
            transports.append({
                "node_id": int(r[0] or 0), "desired_direction": r[1] or "",
                "active_direction": r[2] or "", "activating_generation": int(r[3] or 0),
                "identity_revoked": bool(int(r[4] or 0)),
                "last_error": (r[5] or "") if len(r) > 5 else "",
            })
        return {
            "nodes": nodes, "configs": configs, "custom_configs": custom_configs,
            "master_config": master_config, "ops": ops, "inbounds": inbounds, "hosts": hosts,
            "services": services, "service_hosts": service_hosts, "actions": actions,
            "settings": settings, "outbound_subs": outbound_subs, "telegram": telegram,
            "webhooks": webhooks, "transports": transports,
            "dbstats": self.parse_dbstats(sections.get("DBSTATS", [])),
            "schema": {
                "tables": schema_tables,
                "missing_required": missing_required,
                "missing_core": missing_core,
            },
        }

    def _legacy_snapshot(self) -> dict[str, Any]:
        """Fallback when information_schema is unavailable: the previous fixed query."""
        sql = """
SELECT '===NODES===';
SELECT id,name,address,port,api_port,status,xray_status,agent_status,xray_config_mode,desired_revision,applied_revision,LEFT(COALESCE(message,''),180),last_seen_at FROM nodes ORDER BY id;
SELECT '===CFGS===';
SELECT id, REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),'') FROM nodes WHERE status != 'deleted' AND xray_config IS NOT NULL;
SELECT '===OPS===';
SELECT id,operation_type,node_id,status,attempts,LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),created_at,updated_at FROM node_operations ORDER BY id DESC LIMIT 200;
SELECT '===INBOUNDS===';
SELECT id,tag,uplink,downlink,usage_coefficient FROM inbounds ORDER BY id;
SELECT '===HOSTS===';
SELECT id,remark,address,port,inbound_tag,is_disabled,security,alpn FROM hosts ORDER BY id;
SELECT '===ACTIONS===';
SELECT id,action_type,resource_type,resource_key,LEFT(COALESCE(summary,''),160),actor_username,created_at FROM recent_actions WHERE created_at >= UTC_TIMESTAMP() - INTERVAL 24 HOUR ORDER BY id DESC LIMIT 60;
SELECT '===SETTINGS===';
SELECT phpmyadmin_enabled,phpmyadmin_port,phpmyadmin_path,COALESCE(phpmyadmin_public_url,''),COALESCE(phpmyadmin_login_mode,'') FROM settings LIMIT 1;
"""
        sections = self._parse_sections(self._run_sql(sql))
        snap = self._parse_snapshot(sections, [], [], [])
        # Legacy snapshot has no master table: custom configs are the effective configs.
        snap["configs"] = {nid: cfg for nid, cfg in snap["custom_configs"].items()}
        snap["schema"] = {}
        return snap

    def snapshot(self) -> dict[str, Any]:
        """Fetch all audit data in at most two mysql invocations (schema + data)."""
        try:
            schema = self.schema()
        except Exception:  # noqa: BLE001
            return self._legacy_snapshot()
        if not schema:
            return self._legacy_snapshot()
        tables = sorted(schema)
        missing_required = [t for t in REQUIRED_TABLES if t not in schema]
        missing_core = [t for t in CORE_TABLES if t not in schema]
        raw = self._run_sql(self._snapshot_sql(schema))
        sections = self._parse_sections(raw)
        return self._parse_snapshot(sections, tables, missing_required, missing_core)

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

    def _master_config(self) -> dict[str, Any] | None:
        try:
            b64 = self.scalar(
                "SELECT REPLACE(REPLACE(TO_BASE64(data),CHAR(10),''),CHAR(13),'') "
                "FROM xray_config WHERE id=1 LIMIT 1"
            )
        except PanelError:
            return None
        return _decode_b64_json(b64)

    def node_config(self, node_id: int) -> dict[str, Any]:
        """Effective config of a node: custom config, otherwise the master xray_config.

        Always read from the database: callers edit this and write it back, so a cached copy
        would silently undo whatever was changed in the panel since the last read.
        """
        nid = int(node_id)
        rows = self.query(
            f"SELECT LOWER(COALESCE(xray_config_mode,'default')), "
            f"COALESCE(REPLACE(REPLACE(TO_BASE64(xray_config),CHAR(10),''),CHAR(13),''),'') "
            f"FROM nodes WHERE id={nid}"
        )
        mode = (rows[0][0] or "default") if rows and rows[0] else "default"
        cfg = _decode_b64_json(rows[0][1]) if rows and len(rows[0]) > 1 else None
        if mode != "custom" or cfg is None:
            cfg = self._master_config()
        if cfg is None:
            raise PanelError(f"node {nid} has no xray_config and master config is empty")
        return cfg

    def update_node_config(self, node_id: int, cfg: dict[str, Any]) -> int:
        payload = json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        b64 = base64.b64encode(payload).decode("ascii")
        if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in b64):
            raise PanelError("unexpected characters in base64 payload")
        set_mode = ""
        try:
            if "xray_config_mode" in self.schema().get("nodes", set()):
                # The panel ignores nodes.xray_config while the mode is "default".
                set_mode = ", xray_config_mode='custom'"
        except Exception:  # noqa: BLE001
            pass
        sql = (
            f"UPDATE nodes SET xray_config=CONVERT(FROM_BASE64('{b64}') USING utf8mb4){set_mode}, "
            f"desired_revision=desired_revision+1 WHERE id={int(node_id)}; "
            f"SELECT desired_revision FROM nodes WHERE id={int(node_id)}"
        )
        rows = self.query(sql)
        if not rows or not rows[-1]:
            raise PanelError(f"failed to update node {node_id}")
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
        """Open operations older than the threshold, including stale running rows.

        The panel's maintenance recovers stale 'running' rows and drops operations of
        deleted nodes; anything still open after the threshold is really stuck.
        """
        cond = "node_id IN (SELECT id FROM nodes WHERE LOWER(COALESCE(status,''))='deleted')"
        if active_node_ids:
            ids = ",".join(str(int(x)) for x in active_node_ids)
            cond = f"node_id IN ({ids}) OR {cond}"
        sql = (
            "SELECT id,operation_type,node_id,status,attempts,"
            "LEFT(REPLACE(REPLACE(COALESCE(last_error,''),CHAR(10),' '),CHAR(13),' '),240),"
            "created_at,updated_at FROM node_operations "
            f"WHERE ({cond}) AND status IN ('pending','retrying','running') "
            f"AND updated_at <= UTC_TIMESTAMP() - INTERVAL {int(older_minutes)} MINUTE ORDER BY id"
        )
        out = []
        for r in self.query(sql):
            if len(r) < 8:
                continue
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

    def delete_hosts_with_backup(self, ids: list[int]) -> tuple[str, int]:
        """Back the rows up inside the database, then delete them atomically.

        Returns (backup table suffix, rows still present). Restore with
        INSERT INTO hosts SELECT * FROM hosts_opsbot_bak_<suffix>.
        """
        import time

        ids = sorted({int(i) for i in ids})
        if not ids:
            return "", 0
        lst, tag = ",".join(str(i) for i in ids), time.strftime("%Y%m%d%H%M%S")
        self.query(
            f"CREATE TABLE hosts_opsbot_bak_{tag} AS SELECT * FROM hosts WHERE id IN ({lst});"
            f"CREATE TABLE service_hosts_opsbot_bak_{tag} AS SELECT * FROM service_hosts WHERE host_id IN ({lst});"
        )
        # Single transaction: a failure leaves both tables untouched.
        self.query(
            f"START TRANSACTION; DELETE FROM service_hosts WHERE host_id IN ({lst}); "
            f"DELETE FROM hosts WHERE id IN ({lst}); COMMIT;"
        )
        return tag, int(self.scalar(f"SELECT COUNT(*) FROM hosts WHERE id IN ({lst})") or 0)

    def mark_operation_done(self, op_id: int) -> None:
        self.query(
            f"UPDATE node_operations SET status='done',attempts=0,last_error=NULL,updated_at=UTC_TIMESTAMP() WHERE id={int(op_id)}"
        )

    def recent_actions(self, hours: int = 24, limit: int = 40) -> list[dict[str, Any]]:
        sql = (
            "SELECT id,action_type,resource_type,resource_key,LEFT(COALESCE(summary,''),160),"
            "actor_username,created_at FROM recent_actions "
            f"WHERE created_at >= UTC_TIMESTAMP() - INTERVAL {int(hours)} HOUR ORDER BY id DESC LIMIT {int(limit)}"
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
