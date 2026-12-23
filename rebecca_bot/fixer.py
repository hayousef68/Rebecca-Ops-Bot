from __future__ import annotations

import base64
import datetime as dt
import json
import re
import time
from pathlib import Path
from typing import Any

from . import runtime as rt
from . import xray
from .audit import AuditReport, _ports_from_l3
from .config import audit_settings, panel_server
from .panel import PanelDB
from .remote_probe import probe_server
from .ssh import SSHManager

_UNIT = re.compile(r"^[A-Za-z0-9_.@:-]+$")


def _active_units(report: AuditReport) -> set[str]:
    units: set[str] = set()
    for info in report.runtime.values():
        u = info.get("unit")
        if u:
            units.add(u)
    return units


def _server_for(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    """Server dict for a probe alias; 'panel-host' is not in cfg['servers']."""
    srv = (cfg.get("servers") or {}).get(alias)
    if srv:
        out = dict(srv)
        out["alias"] = alias
        return out
    out = panel_server(cfg)
    out["alias"] = alias
    return out


def _all_host_aliases(cfg: dict[str, Any], report: AuditReport) -> list[str]:
    aliases = list((cfg.get("servers") or {}).keys())
    probes = report.host_probes or {}
    for alias in probes:
        if alias not in aliases:
            aliases.append(alias)
    return aliases


def _backup_dir(cfg: dict[str, Any]) -> Path:
    raw = audit_settings(cfg)["local_backup_dir"]
    p = Path(raw)
    if not p.is_absolute():
        p = Path(cfg.get("_path", ".")).resolve().parent / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def fix_orphan_services(cfg: dict[str, Any], ssh: SSHManager, report: AuditReport) -> list[str]:
    """Stop+disable services belonging to deleted/orphan nodes and kill orphan xray.

    Covers every host the bot knows (foreign, iran and the panel host) and never touches
    units that belong to an active panel node.
    """
    messages: list[str] = []
    active_units = _active_units(report)
    host_probes = report.host_probes or report.probes
    orphan_agents = rt.orphan_agents(host_probes, report.active_nodes)
    stopped_units: set[str] = set()
    for o in orphan_agents:
        unit = o.get("unit") or ""
        alias = o["server_alias"]
        server = _server_for(cfg, alias)
        if unit and not _UNIT.match(unit):
            messages.append(f"SKIP {unit}: unsafe unit name")
            continue
        if unit:
            if unit in active_units:
                messages.append(f"SKIP {unit}: belongs to an active node")
                continue
            if unit.startswith("backpack"):
                messages.append(f"SKIP {unit}: tunnel unit")
                continue
            res = ssh.run(server, f"systemctl stop {unit}; systemctl disable {unit} 2>&1; sleep 0.5; systemctl is-active {unit} || true", timeout=45)
            state = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "unknown"
            stopped_units.add(unit)
            messages.append(f"STOPPED+DISABLED {unit} on {alias} (was pid={o['pid']} ports={o['ports']}); now={state}")
        else:
            # Unit-less leftover agent: verify the pid on the host right before killing it.
            pid = int(o["pid"])
            cmd = (
                f"if ps -o args= -p {pid} | grep -q rebecca-node; "
                f"then kill -TERM {pid}; sleep 1; kill -0 {pid} 2>/dev/null && kill -KILL {pid}; echo killed; "
                "else echo changed; fi"
            )
            res = ssh.run(server, cmd, timeout=20)
            if "killed" in res.stdout:
                messages.append(f"KILLED orphan agent pid={pid} on {alias} (no unit)")
            else:
                messages.append(f"SKIP agent pid={pid} on {alias}: process changed since scan")

    # Units still enabled for deleted nodes although no process is running (would return on reboot).
    for alias in _all_host_aliases(cfg, report):
        probe = host_probes.get(alias, {})
        for unit in probe.get("node_units_enabled") or []:
            unit = str(unit)
            if not unit.startswith("rebecca-node") or not _UNIT.match(unit):
                continue
            if unit in active_units or unit in stopped_units:
                continue
            server = _server_for(cfg, alias)
            res = ssh.run(server, f"systemctl disable {unit} 2>&1; echo DISABLED", timeout=30)
            messages.append(f"DISABLED orphan unit {unit} on {alias} (was enabled, not running)")

    # Kill leftover xray processes that are not children of an active agent, on every host.
    for alias in _all_host_aliases(cfg, report):
        server = _server_for(cfg, alias)
        try:
            probe = probe_server(cfg, ssh, server)
        except Exception as exc:  # noqa: BLE001
            messages.append(f"SKIP xray scan {alias}: {exc}")
            continue
        report.host_probes[alias] = probe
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


def fix_panel_orphans(cfg: dict[str, Any], ssh: SSHManager, panel: PanelDB, report: AuditReport) -> list[str]:
    """Delete orphan hosts and inbounds from the panel database (with a backup first).

    Orphan = references an inbound tag that exists on no active node (typically left over
    from a deleted node). Those are exactly the entries clients show as unavailable.
    """
    data = getattr(report, "orphans", None) or {}
    hosts = list(data.get("orphan_hosts") or [])
    inbounds = list(data.get("orphan_inbounds") or [])
    if not hosts and not inbounds:
        return ["ℹ️ هاست یا اینباند یتیمی در پنل نیست."]
    if not data.get("complete", True) or not data.get("active_tags"):
        return ["SKIP: کانفیگ نودهای فعال کامل خوانده نشد؛ برای جلوگیری از حذف اشتباه، پاک‌سازی پنل انجام نشد."]
    ts = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    payload = json.dumps({"generated_at": ts, "orphan_hosts": hosts, "orphan_inbounds": inbounds},
                         ensure_ascii=False, indent=2).encode("utf-8")
    local = _backup_dir(cfg) / f"panel-orphans-{ts}.json"
    local.write_bytes(payload)
    messages = [f"BACKUP {local}"]
    try:
        remote = audit_settings(cfg)["backup_dir"].rstrip("/") + f"/panel-orphans-{ts}.json"
        ssh.write_file(panel_server(cfg), remote, payload, mode="600")
        messages.append(f"BACKUP remote {remote}")
    except Exception:  # noqa: BLE001 - local backup is enough to proceed
        pass
    host_ids = [int(h["id"]) for h in hosts if int(h.get("id") or 0) > 0]
    inb_ids = [int(i["id"]) for i in inbounds if int(i.get("id") or 0) > 0]
    if host_ids:
        try:
            n = panel.delete_hosts(host_ids)
            messages.append(f"DELETED {n} هاست یتیم از پنل (ids={host_ids})")
        except Exception as exc:  # noqa: BLE001
            messages.append(f"ERROR deleting orphan hosts: {exc}")
    if inb_ids:
        try:
            n = panel.delete_inbounds(inb_ids)
            messages.append(f"DELETED {n} اینباند یتیم از پنل (ids={inb_ids})")
        except Exception as exc:  # noqa: BLE001
            messages.append(f"ERROR deleting orphan inbounds: {exc}")
    return messages


def fix_orphan_routing(cfg: dict[str, Any], ssh: SSHManager, panel: PanelDB, report: AuditReport) -> list[str]:
    """Remove routing references to missing inbounds/outbounds from active node configs."""
    from . import ops
    from . import orphans as orph

    rules = (getattr(report, "orphans", None) or {}).get("orphan_rules") or []
    node_ids = sorted({int(r["node_id"]) for r in rules})
    if not node_ids:
        return ["ℹ️ قانون روتینگ ناموجودی در کانفیگ نودها نیست."]
    messages: list[str] = []
    for nid in node_ids:
        info = report.runtime.get(nid, {})
        server = info.get("server")
        xray_bin = info.get("xray_bin")
        unit = info.get("unit")
        if not server or not xray_bin:
            messages.append(f"SKIP node {nid}: server/xray not found")
            continue
        try:
            node_cfg = panel.node_config(nid)
        except Exception as exc:  # noqa: BLE001
            messages.append(f"ERROR node {nid}: {exc}")
            continue
        _, changes = orph.clean_rules(node_cfg)
        if not changes:
            continue
        ok, out = xray.validate_config(ssh, server, xray_bin, node_cfg)
        if not ok:
            messages.append(f"ERROR node {nid}: config validation failed: {out[-300:]}")
            continue
        ts = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
        payload = json.dumps(node_cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        local = _backup_dir(cfg) / f"node{nid}-{ts}.json"
        local.write_bytes(payload)
        try:
            remote = audit_settings(cfg)["backup_dir"].rstrip("/") + f"/node{nid}-{ts}.json"
            ssh.write_file(server, remote, payload, mode="600")
        except Exception:  # noqa: BLE001
            pass
        desired = panel.update_node_config(nid, node_cfg)
        applied_ok, desired_now, applied_now = ops.wait_for_apply(panel, nid, desired, timeout=45)
        if not applied_ok and unit:
            ssh.run(server, f"systemctl restart {unit}", timeout=60)
            applied_ok, desired_now, applied_now = ops.wait_for_apply(panel, nid, desired, timeout=45)
        messages.append(
            f"node {nid}: {len(changes)} تغییر روتینگ اعمال شد "
            f"(applied={applied_ok} rev={applied_now}/{desired_now} backup={local.name})"
        )
        messages += [f"node {nid}: {c}" for c in changes]
    return messages


def fix_all_orphans(cfg: dict[str, Any], ssh: SSHManager, panel: PanelDB, report: AuditReport) -> list[str]:
    """Full orphan cleanup: server processes/units, panel hosts/inbounds, dangling routing."""
    messages: list[str] = []
    for fn, args in (
        (fix_orphan_services, (cfg, ssh, report)),
        (fix_panel_orphans, (cfg, ssh, panel, report)),
        (fix_orphan_routing, (cfg, ssh, panel, report)),
    ):
        try:
            messages += fn(*args)
        except Exception as exc:  # noqa: BLE001
            messages.append(f"ERROR {fn.__name__}: {exc}")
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
        # Be conservative: only drop operations that already failed/retried or are
        # the known sync_config blocker. A plain queued user op is left for the
        # agent to process after restart.
        if op["attempts"] > 0 or op["last_error"] or op["operation_type"] == "sync_config":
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
import re, tomllib
p = __CFG_PATH_LIT__
s = open(p, encoding='utf-8').read()
m = re.search(r'ports\s*=\s*\[([^\]]*)\]', s)
if not m:
    raise SystemExit('ports line not found')
ports = re.findall(r'"([^"]+)"', m.group(1))
seen = []
for x in ports:
    if x not in seen:
        seen.append(x)
new = 'ports        = [' + ', '.join('"%s"' % x for x in seen) + ']'
s2 = s[:m.start()] + new + s[m.end():]
open(p, 'w', encoding='utf-8').write(s2)
c = tomllib.loads(open(p, encoding='utf-8').read())
print('PORTS=' + ','.join(str(x) for x in c.get('l3', {}).get('ports', [])))
PY
"""
    script = script.replace("__CFG_PATH_LIT__", repr(cfg_path)).replace("__CFG_PATH__", cfg_path).replace("__BACKUP__", backup)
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
