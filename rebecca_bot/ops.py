from __future__ import annotations

import datetime as dt
import json
import time
from pathlib import Path
from typing import Any

from . import fixer
from . import runtime as rt
from . import wireguard as wg
from . import xray
from .audit import AuditReport, run_audit
from .config import audit_settings
from .panel import PanelDB, PanelError
from .remote_probe import probe_server
from .ssh import SSHManager, SSHCommandError


class OpsError(RuntimeError):
    pass


def make_ssh(cfg: dict[str, Any]) -> SSHManager:
    s = cfg.get("ssh") or {}
    return SSHManager(timeout=int(s.get("timeout", 20)), retries=int(s.get("retries", 3)))


def make_panel(cfg: dict[str, Any], ssh: SSHManager) -> PanelDB:
    return PanelDB(cfg, ssh)


def _local_backup_dir(cfg: dict[str, Any]) -> Path:
    settings = audit_settings(cfg)
    raw = settings["local_backup_dir"]
    p = Path(raw)
    if not p.is_absolute():
        p = Path(cfg.get("_path", ".")).resolve().parent / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def _remote_backup(cfg: dict[str, Any], ssh: SSHManager, server: dict[str, Any], name: str, content: bytes) -> str:
    settings = audit_settings(cfg)
    remote_dir = settings["backup_dir"].rstrip("/")
    remote_path = f"{remote_dir}/{name}"
    ssh.write_file(server, remote_path, content, mode="600")
    return remote_path


def wait_for_apply(panel: PanelDB, node_id: int, target_revision: int, timeout: int = 60) -> tuple[bool, int, int]:
    deadline = time.time() + timeout
    applied = 0
    desired = target_revision
    while time.time() < deadline:
        nodes = {n["id"]: n for n in panel.nodes()}
        n = nodes.get(node_id)
        if n:
            applied = n["applied_revision"]
            desired = n["desired_revision"]
            if applied >= target_revision and desired == applied:
                return True, desired, applied
        time.sleep(2)
    return False, desired, applied


def apply_wireguard_outbound(
    cfg: dict[str, Any],
    ssh: SSHManager,
    panel: PanelDB,
    node_id: int,
    note_text: str,
    port: int | None = None,
    tag: str | None = None,
) -> dict[str, Any]:
    note = wg.parse_wireguard_note(note_text)
    nodes = panel.nodes()
    node = next((n for n in nodes if n["id"] == int(node_id)), None)
    if not node:
        raise OpsError(f"node {node_id} not found")
    if node["status"] == "deleted":
        raise OpsError(f"node {node_id} is deleted")
    server = rt.node_server(cfg, node)
    if not server:
        raise OpsError(f"no configured server matches node address {node['address']}")
    probe = probe_server(cfg, ssh, server)
    rmap = rt.node_runtime_map(cfg, {server["alias"]: probe}, [node])
    info = rmap.get(int(node_id), {})
    xray_bin = info.get("xray_bin")
    unit = info.get("unit")
    if not info.get("agent") or not info.get("xray") or not xray_bin:
        raise OpsError(info.get("error") or "node agent/xray not found on server")

    node_cfg = panel.node_config(int(node_id))
    if port is not None:
        inbound_tags = wg.inbound_tags_for_port(node_cfg, int(port))
        if not inbound_tags:
            raise OpsError(f"no inbound found on node {node_id} with port {port}")
    else:
        inbound_tags = []
    final_tag = (tag or (f"wg_{port}" if port is not None else f"wg_node{node_id}")).strip()
    outbound = wg.build_wireguard_outbound(note, final_tag)
    action = wg.upsert_outbound(node_cfg, outbound)
    if inbound_tags:
        wg.upsert_routing_rule(node_cfg, inbound_tags, final_tag)

    ok, validation_output = xray.validate_config(ssh, server, xray_bin, node_cfg)
    if not ok:
        raise OpsError(f"xray config validation failed:\n{validation_output[-1200:]}")

    ts = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    payload = json.dumps(node_cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    local_dir = _local_backup_dir(cfg)
    local_backup = local_dir / f"node{node_id}-{ts}.json"
    local_backup.write_bytes(payload)
    remote_backup = ""
    try:
        remote_backup = _remote_backup(cfg, ssh, server, f"node{node_id}-{ts}.json", payload)
    except Exception:  # noqa: BLE001
        remote_backup = ""

    desired = panel.update_node_config(int(node_id), node_cfg)
    applied_ok, desired_now, applied_now = wait_for_apply(panel, int(node_id), desired, timeout=45)
    restarted = False
    if not applied_ok and unit:
        ssh.run(server, f"systemctl restart {unit}", timeout=60)
        restarted = True
        applied_ok, desired_now, applied_now = wait_for_apply(panel, int(node_id), desired, timeout=45)

    live_outbounds: list[str] = []
    api_port = info.get("api_port") or xray.api_port_from_config(node_cfg)
    if api_port:
        try:
            live_outbounds = xray.parse_lso(xray.run_api(ssh, server, xray_bin, api_port, "lso"))
        except Exception:  # noqa: BLE001
            live_outbounds = []

    return {
        "ok": applied_ok and (final_tag in live_outbounds or not live_outbounds),
        "tag": final_tag,
        "outbound_action": action,
        "node_id": int(node_id),
        "port": port,
        "inbound_tags": inbound_tags,
        "desired": desired_now,
        "applied": applied_now,
        "applied_ok": applied_ok,
        "restarted_agent": restarted,
        "backup_local": str(local_backup),
        "backup_remote": remote_backup,
        "validation": validation_output[-400:],
        "live_outbounds": live_outbounds,
        "note_summary": {
            "addresses": note["addresses"],
            "mtu": note["mtu"],
            "endpoints": [p["endpoint"] for p in note["peers"]],
            "keepalive": [p.get("keepAlive") for p in note["peers"]],
            "preshared": any("preSharedKey" in p for p in note["peers"]),
        },
    }


def fix_safe(cfg: dict[str, Any], ssh: SSHManager, panel: PanelDB, report: AuditReport) -> list[str]:
    messages: list[str] = []
    try:
        messages += fixer.fix_orphan_services(cfg, ssh, report)
    except Exception as exc:  # noqa: BLE001
        messages.append(f"ERROR orphan fix: {exc}")
    try:
        messages += fixer.fix_stuck_operations(cfg, ssh, panel, report)
    except Exception as exc:  # noqa: BLE001
        messages.append(f"ERROR stuck-ops fix: {exc}")
    for f in report.findings:
        if f.code == "tunnel_duplicate_ports" and f.server:
            try:
                messages += fixer.dedupe_tunnel_ports(cfg, ssh, f.server)
            except Exception as exc:  # noqa: BLE001
                messages.append(f"ERROR dedupe {f.server}: {exc}")
    return messages


def get_report(cfg: dict[str, Any], ssh: SSHManager | None = None, panel: PanelDB | None = None, check_runtime: bool = True) -> AuditReport:
    ssh = ssh or make_ssh(cfg)
    panel = panel or make_panel(cfg, ssh)
    return run_audit(cfg, ssh, panel, check_runtime=check_runtime)
