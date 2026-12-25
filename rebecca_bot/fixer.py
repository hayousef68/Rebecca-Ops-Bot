from __future__ import annotations

import datetime as dt
import shlex
import time
from typing import Any

from . import runtime as rt
from .audit import AuditReport
from .config import audit_settings
from .panel import PanelDB
from .remote_probe import probe_server
from .ssh import SSHManager


def _active_units(report: AuditReport) -> set[str]:
    units: set[str] = set()
    for info in report.runtime.values():
        u = info.get("unit")
        if u:
            units.add(u)
    return units


def fix_orphan_services(cfg: dict[str, Any], ssh: SSHManager, report: AuditReport) -> list[str]:
    """Stop+disable services belonging to deleted/orphan nodes and kill orphan xray.

    Never touches units that belong to an active panel node.
    """
    messages: list[str] = []
    active_units = _active_units(report)
    orphan_agents = rt.orphan_agents(report.probes, report.active_nodes)
    stopped_units: set[str] = set()
    for o in orphan_agents:
        unit = o.get("unit") or ""
        if not unit:
            continue
        if unit in active_units:
            messages.append(f"SKIP {unit}: belongs to an active node")
            continue
        if unit.startswith("backpack"):
            messages.append(f"SKIP {unit}: tunnel unit")
            continue
        server = dict(cfg["servers"][o["server_alias"]])
        server["alias"] = o["server_alias"]
        res = ssh.run(server, "U={u}; systemctl stop \"$U\"; systemctl disable \"$U\" 2>&1; sleep 0.5; systemctl is-active \"$U\" || true".format(u=shlex.quote(unit)), timeout=45)
        state = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "unknown"
        stopped_units.add(unit)
        messages.append(f"STOPPED+DISABLED {unit} on {o['server_alias']} (was pid={o['pid']} ports={o['ports']}); now={state}")

    # Kill leftover xray processes that are not children of an active agent.
    for alias, srv in cfg["servers"].items():
        if srv["role"] != "foreign":
            continue
        server = dict(srv)
        server["alias"] = alias
        probe = probe_server(cfg, ssh, server)
        report.probes[alias] = probe
        for o in rt.orphan_xray_procs(cfg, {alias: probe}, report.active_nodes):
            # Fresh probe, provable leftovers only; anything unmanaged is left alone.
            if o["kind"] != "leftover" or o["unit"] in active_units:
                continue
            pid, ppid = int(o["pid"]), int(o["ppid"] or 0)
            # Re-check on the host right before killing: the pid may have been reused or re-parented.
            cmd = (
                f'if [ "$(ps -o ppid= -p {pid} | tr -d " ")" = "{ppid}" ] && ps -o args= -p {pid} | grep -q xray; '
                f"then kill -TERM {pid}; sleep 1; kill -0 {pid} 2>/dev/null && kill -KILL {pid}; echo killed; "
                "else echo changed; fi"
            )
            res = ssh.run(server, cmd, timeout=20)
            if "killed" in res.stdout:
                messages.append(f"KILLED orphan xray pid={pid} on {alias} (unit={o['unit'] or '?'})")
            else:
                messages.append(f"SKIP xray pid={pid} on {alias}: process changed since scan")
    return messages


def fix_stuck_operations(
    cfg: dict[str, Any],
    ssh: SSHManager,
    panel: PanelDB,
    report: AuditReport,
    restart_agents: bool = True,
) -> list[str]:
    messages: list[str] = []
    settings = audit_settings(cfg)
    active_ids = [n["id"] for n in report.active_nodes]
    try:
        stuck = panel.stuck_operations(active_ids, settings["stuck_op_minutes"])
    except Exception as exc:  # noqa: BLE001
        return [f"ERROR reading stuck operations: {exc}"]
    for op in stuck:
        # Be conservative: only drop operations that already failed/retried/ran, or are
        # the known sync_config blocker. A plain queued user op is left for the
        # agent to process after restart.
        if op["status"] == "running" or op["attempts"] > 0 or op["last_error"] or op["operation_type"] == "sync_config":
            panel.mark_operation_done(op["id"])
            messages.append(f"MARKED DONE operation id={op['id']} node={op['node_id']} type={op['operation_type']}")
        else:
            messages.append(f"LEFT PENDING operation id={op['id']} node={op['node_id']} type={op['operation_type']} (will retry after agent restart)")
    if not restart_agents:
        return messages
    # If a node still has desired != applied, restart its agent once to force a resync.
    nodes = {n["id"]: n for n in panel.nodes()}
    for nid in active_ids:
        n = nodes.get(nid)
        if not n or n["desired_revision"] == n["applied_revision"]:
            continue
        if n.get("status") in ("disabled", "limited"):
            continue  # intentionally inactive in the panel; do not wake it up
        info = report.runtime.get(nid, {})
        server = info.get("server")
        unit = info.get("unit")
        if not server or not unit:
            continue
        messages.append(f"RESTART {unit} on {info['server_alias']} to apply revision {n['desired_revision']}")
        ssh.run(server, f"systemctl restart {unit}", timeout=45)
        time.sleep(3)
    return messages


def dedupe_tunnel_ports(cfg: dict[str, Any], ssh: SSHManager, server_alias: str) -> list[str]:
    messages: list[str] = []
    srv = dict(cfg["servers"][server_alias])
    srv["alias"] = server_alias
    cfg_path = srv.get("tunnel_config")
    if not cfg_path:
        return [f"ERROR: no tunnel_config configured for {server_alias}"]
    ts = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    backup = f"/root/backups/{cfg_path.rsplit('/', 1)[-1]}.opsbot-{ts}.bak"
    script = r"""
set -e
mkdir -p /root/backups
cp -a __CFG_PATH__ __BACKUP__
python3 - <<'PY'
import json, re, tomllib
p = __CFG_PATH_LIT__
s = open(p, encoding='utf-8').read()
ports = tomllib.loads(s).get('l3', {}).get('ports')
if not isinstance(ports, list) or not ports:
    raise SystemExit('l3.ports not found; nothing changed')
m = re.search(r'(?m)^[ \t]*ports\s*=\s*\[([^\]]*)\]', s)
if not m:
    raise SystemExit('ports line not found')
seen = []
for x in ports:
    if x not in seen:
        seen.append(x)
new = 'ports        = [' + ', '.join(json.dumps(x) for x in seen) + ']'
s2 = s[:m.start()] + new + s[m.end():]
c = tomllib.loads(s2)
if c.get('l3', {}).get('ports') != seen:
    raise SystemExit('unexpected config layout; nothing changed')
open(p, 'w', encoding='utf-8').write(s2)
print('PORTS=' + ','.join(str(x) for x in c.get('l3', {}).get('ports', [])))
PY
"""
    script = script.replace("__CFG_PATH_LIT__", repr(cfg_path)).replace("__CFG_PATH__", shlex.quote(cfg_path)).replace("__BACKUP__", shlex.quote(backup))
    res = ssh.run(srv, script, timeout=30)
    if res.rc != 0:
        return [f"ERROR dedupe {server_alias}: {(res.stderr or res.stdout).strip()[:300]}"]
    line = next((l for l in res.stdout.splitlines() if l.startswith("PORTS=")), "PORTS=")
    messages.append(f"DEDUPED {cfg_path} on {server_alias}: {line[6:]} (backup: {backup})")
    messages.append("NOTE: config file updated; running tunnel keeps old list until restart (cron or manual restart).")
    return messages


def restart_unit(cfg: dict[str, Any], ssh: SSHManager, server_alias: str, unit: str) -> str:
    srv = dict(cfg["servers"][server_alias])
    srv["alias"] = server_alias
    res = ssh.run(srv, f"systemctl restart {unit} && sleep 2 && systemctl is-active {unit}", timeout=60)
    out = (res.stdout + res.stderr).strip().splitlines()
    return out[-1] if out else f"rc={res.rc}"


def restart_node_agent(cfg: dict[str, Any], ssh: SSHManager, report: AuditReport, node_id: int) -> str:
    info = report.runtime.get(int(node_id))
    if not info or not info.get("server") or not info.get("unit"):
        return f"ERROR: no unit found for node {node_id}"
    return restart_unit(cfg, ssh, info["server_alias"], info["unit"])


def delete_ghost_hosts(panel: Any, ids: list[int]) -> list[str]:
    tag, left = panel.delete_hosts_with_backup(ids)
    if left:
        return [f"❌ {left} هاست هنوز در دیتابیس مانده است (بکاپ: hosts_opsbot_bak_{tag})"]
    return [f"{len(ids)} هاست یتیم حذف شد. بکاپ در دیتابیس: hosts_opsbot_bak_{tag} (بازگردانی: INSERT INTO hosts SELECT * FROM hosts_opsbot_bak_{tag})"]
