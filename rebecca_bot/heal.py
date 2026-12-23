from __future__ import annotations

import datetime as dt
import json
import re
import time
from pathlib import Path
from typing import Any

from . import fixer, ops
from . import runtime as rt
from . import wireguard as wg
from . import xray
from .audit import AuditReport
from .config import audit_settings
from .remote_probe import probe_server
from .ssh import SSHManager


def _local_dir(cfg: dict[str, Any]) -> Path:
    raw = audit_settings(cfg)["local_backup_dir"]
    p = Path(raw)
    if not p.is_absolute():
        p = Path(cfg.get("_path", ".")).resolve().parent / p
    p.mkdir(parents=True, exist_ok=True)
    return p


def _find_key_in_other_nodes(cfg: dict[str, Any], panel: Any, node_id: int, outbound: dict[str, Any], field: str) -> str | None:
    """Find a valid replacement key for the same WireGuard endpoint on another active node."""
    peers = (outbound.get("settings") or {}).get("peers") or []
    endpoints = {p.get("endpoint") for p in peers if p.get("endpoint")}
    if not endpoints:
        return None
    try:
        nodes = [n for n in panel.active_nodes() if n["id"] != node_id]
    except Exception:  # noqa: BLE001
        return None
    for n in nodes:
        try:
            c = panel.node_config(n["id"])
        except Exception:  # noqa: BLE001
            continue
        for ob in c.get("outbounds", []) or []:
            if ob.get("protocol") != "wireguard":
                continue
            s = ob.get("settings") or {}
            ob_peers = s.get("peers") or []
            ob_eps = {p.get("endpoint") for p in ob_peers if p.get("endpoint")}
            if not endpoints & ob_eps:
                continue
            if field == "secretKey":
                try:
                    return wg.validate_wg_key(s.get("secretKey", ""), "candidate secretKey")
                except wg.WireGuardNoteError:
                    continue
            if field in ("publicKey", "preSharedKey"):
                for p in ob_peers:
                    if p.get("endpoint") in endpoints and p.get(field):
                        try:
                            return wg.validate_wg_key(p[field], f"candidate {field}")
                        except wg.WireGuardNoteError:
                            continue
    return None


def _repair_wireguard_keys(cfg: dict[str, Any], panel: Any, node_id: int, node_cfg: dict[str, Any]) -> list[str]:
    changes: list[str] = []
    outbounds = node_cfg.get("outbounds", []) or []
    removed_tags: set[str] = set()
    for ob in outbounds:
        if ob.get("protocol") != "wireguard":
            continue
        tag = str(ob.get("tag") or "?")
        s = ob.get("settings") or {}
        try:
            wg.validate_wg_key(s.get("secretKey", ""), "secretKey")
        except wg.WireGuardNoteError:
            repl = _find_key_in_other_nodes(cfg, panel, node_id, ob, "secretKey")
            if repl:
                s["secretKey"] = repl
                changes.append(f"{tag}: secretKey از نود دیگر اصلاح شد")
            else:
                removed_tags.add(tag)
                changes.append(f"{tag}: کلید نامعتبر بود و جایگزینی پیدا نشد؛ اوتباند حذف شد")
                continue
        for idx, peer in enumerate(s.get("peers") or []):
            try:
                wg.validate_wg_key(peer.get("publicKey", ""), "publicKey")
            except wg.WireGuardNoteError:
                repl = _find_key_in_other_nodes(cfg, panel, node_id, ob, "publicKey")
                if repl:
                    peer["publicKey"] = repl
                    changes.append(f"{tag}: publicKey از نود دیگر اصلاح شد")
                else:
                    removed_tags.add(tag)
                    changes.append(f"{tag}: publicKey نامعتبر بود و جایگزینی پیدا نشد؛ اوتباند حذف شد")
                    break
            if peer.get("preSharedKey"):
                try:
                    wg.validate_wg_key(peer["preSharedKey"], "preSharedKey")
                except wg.WireGuardNoteError:
                    peer.pop("preSharedKey", None)
                    changes.append(f"{tag}: preSharedKey نامعتبر حذف شد")
    if removed_tags:
        node_cfg["outbounds"] = [o for o in node_cfg.get("outbounds", []) if str(o.get("tag")) not in removed_tags]
        for rule in (node_cfg.get("routing") or {}).get("rules", []) or []:
            if rule.get("outboundTag") in removed_tags:
                rule["outboundTag"] = "DIRECT"
                changes.append("روتینگ اوتباند حذف‌شده به DIRECT تغییر یافت")
    return changes


def _apply_node_config(cfg: dict[str, Any], ssh: SSHManager, panel: Any, report: AuditReport, node_id: int, new_cfg: dict[str, Any], reason: str) -> tuple[bool, list[str]]:
    msgs: list[str] = []
    info = report.runtime.get(int(node_id), {})
    server = info.get("server")
    xray_bin = info.get("xray_bin")
    unit = info.get("unit")
    if not server or not xray_bin:
        return False, [f"node {node_id}: server/xray binary not found"]
    ok, out = xray.validate_config(ssh, server, xray_bin, new_cfg)
    if not ok:
        return False, [f"node {node_id}: config validation failed: {out[-400:]}"]
    ts = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    payload = json.dumps(new_cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    local = _local_dir(cfg) / f"node{node_id}-{ts}.json"
    local.write_bytes(payload)
    try:
        remote_dir = audit_settings(cfg)["backup_dir"].rstrip("/")
        ssh.write_file(server, f"{remote_dir}/node{node_id}-{ts}.json", payload, mode="600")
    except Exception:  # noqa: BLE001
        pass
    desired = panel.update_node_config(int(node_id), new_cfg)
    applied_ok, desired_now, applied_now = ops.wait_for_apply(panel, int(node_id), desired, timeout=45)
    if not applied_ok and unit:
        ssh.run(server, f"systemctl restart {unit}", timeout=60)
        applied_ok, desired_now, applied_now = ops.wait_for_apply(panel, int(node_id), desired, timeout=45)
    msgs.append(f"node {node_id}: {reason} applied={applied_ok} rev={applied_now}/{desired_now} backup={local.name}")
    return applied_ok, msgs


def rollback_node_config(cfg: dict[str, Any], ssh: SSHManager, panel: Any, report: AuditReport, node_id: int) -> tuple[bool, list[str]]:
    info = report.runtime.get(int(node_id), {})
    server = info.get("server")
    xray_bin = info.get("xray_bin")
    candidates: list[Path] = []
    ldir = _local_dir(cfg)
    if ldir.exists():
        candidates += sorted(ldir.glob(f"node{node_id}-*.json"), reverse=True)
    if server:
        try:
            remote_dir = audit_settings(cfg)["backup_dir"].rstrip("/")
            raw = ssh.run_checked(server, f"ls -1t {remote_dir}/node{node_id}-*.json 2>/dev/null | head -10", timeout=20)
            for line in raw.splitlines():
                p = line.strip()
                if p:
                    try:
                        txt = ssh.read_file(server, p)
                        candidates.append(Path(p))
                        # validate directly from remote content
                        c = json.loads(txt)
                        if xray_bin:
                            ok, _ = xray.validate_config(ssh, server, xray_bin, c)
                            if ok:
                                return _apply_node_config(cfg, ssh, panel, report, node_id, c, f"rollback from {p}")
                    except Exception:  # noqa: BLE001
                        continue
        except Exception:  # noqa: BLE001
            pass
    for p in candidates:
        if not p.exists():
            continue
        try:
            c = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        return _apply_node_config(cfg, ssh, panel, report, node_id, c, f"rollback from {p.name}")
    return False, [f"node {node_id}: no valid backup found for rollback"]


def heal_all(cfg: dict[str, Any], ssh: SSHManager, panel: Any, report: AuditReport) -> dict[str, Any]:
    actions: list[str] = []
    manual: list[str] = []

    # 1) Orphan services / duplicate listeners / panel orphan hosts+inbounds / dangling routing
    try:
        actions += fixer.fix_all_orphans(cfg, ssh, panel, report)
    except Exception as exc:  # noqa: BLE001
        actions.append(f"ERROR orphan fix: {exc}")

    # 2) Stuck operations and node gRPC errors
    need_restart_nodes: set[int] = set()
    codes = {(f.code, f.node_id, f.server) for f in report.findings}
    has_stuck = any(f.code in ("stuck_operation", "node_revision_mismatch", "log_handler_not_found") for f in report.findings)
    if has_stuck:
        try:
            actions += fixer.fix_stuck_operations(cfg, ssh, panel, report)
        except Exception as exc:  # noqa: BLE001
            actions.append(f"ERROR stuck fix: {exc}")

    # 3) Node config repair (invalid WireGuard keys, failed apply) / rollback
    for n in report.active_nodes:
        nid = int(n["id"])
        node_codes = {f.code for f in report.findings if f.node_id == nid}
        log_codes = {f.code for f in report.findings if f.node_id == nid}
        if node_codes & {"log_invalid_wireguard_key", "log_runtime_apply_failed", "config_issue", "log_config_repair"}:
            try:
                node_cfg = panel.node_config(nid)
                changes = _repair_wireguard_keys(cfg, panel, nid, node_cfg)
                if changes:
                    ok, msgs = _apply_node_config(cfg, ssh, panel, report, nid, node_cfg, "repair wireguard keys")
                    actions += msgs
                    actions += [f"node {nid}: {c}" for c in changes]
                    if not ok:
                        rb_ok, rb_msgs = rollback_node_config(cfg, ssh, panel, report, nid)
                        actions += rb_msgs
                else:
                    # Config keys are fine; validation failure means something else -> rollback
                    ok, out = xray.validate_config(ssh, report.runtime[nid]["server"], report.runtime[nid]["xray_bin"], node_cfg)
                    if not ok:
                        rb_ok, rb_msgs = rollback_node_config(cfg, ssh, panel, report, nid)
                        actions += rb_msgs
            except Exception as exc:  # noqa: BLE001
                actions.append(f"ERROR config repair node {nid}: {exc}")

    # 4) Xray recovery / panic / gRPC failures -> restart agent
    for f in report.findings:
        if f.code in ("log_xray_recovery", "log_xray_panic", "log_node_grpc", "log_xray_not_running") and f.node_id:
            need_restart_nodes.add(int(f.node_id))
    # Also if panel says xray not running
    for n in report.active_nodes:
        if n.get("xray_status") != "running" or n.get("status") != "connected":
            need_restart_nodes.add(int(n["id"]))
    for nid in sorted(need_restart_nodes):
        try:
            msg = fixer.restart_node_agent(cfg, ssh, report, nid)
            actions.append(f"RESTART node {nid} agent -> {msg}")
        except Exception as exc:  # noqa: BLE001
            actions.append(f"ERROR restart node {nid}: {exc}")

    # 5) Tunnel config duplicates
    for alias, srv in cfg["servers"].items():
        if srv["role"] != "iran":
            continue
        try:
            if any(f.code in ("tunnel_duplicate_ports", "tunnel_bind_errors", "log_tunnel_bind") and f.server == alias for f in report.findings):
                actions += fixer.dedupe_tunnel_ports(cfg, ssh, alias)
        except Exception as exc:  # noqa: BLE001
            actions.append(f"ERROR dedupe {alias}: {exc}")

    # 6) Tunnel handshake / peer mismatch cannot be guessed safely
    for f in report.findings:
        if f.code in ("tunnel_handshake_failed", "tunnel_peer_mismatch", "log_tunnel_handshake"):
            manual.append(f"{f.server}: {f.title} — {f.detail[:160]}")
    for ev in report.errors:
        if ev.code in ("tunnel_handshake", "panel_telegram_network", "panel_generic_error"):
            if ev.code == "tunnel_handshake":
                manual.append(f"{ev.server}/{ev.unit}: {ev.title} (count={ev.count})")
            else:
                manual.append(f"{ev.server}/{ev.unit}: {ev.title} (count={ev.count}) — معمولاً گذرا؛ در صورت تکرار بررسی شود")

    # dedupe manual lines
    seen: set[str] = set()
    manual = [x for x in manual if not (x in seen or seen.add(x))]
    return {"actions": actions, "manual": manual}
