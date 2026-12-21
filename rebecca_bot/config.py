from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


class ConfigError(RuntimeError):
    pass


def load_config(path: str | None = None) -> dict[str, Any]:
    cfg_path = Path(path or os.environ.get("OPSBOT_CONFIG") or Path(__file__).resolve().parent.parent / "config.json")
    if not cfg_path.exists():
        raise ConfigError(f"config file not found: {cfg_path}")
    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    _validate(cfg)
    cfg["_path"] = str(cfg_path)
    return cfg


def _validate(cfg: dict[str, Any]) -> None:
    for key in ("telegram", "panel", "servers"):
        if key not in cfg:
            raise ConfigError(f"missing config section: {key}")
    servers = cfg["servers"]
    if not isinstance(servers, dict) or not servers:
        raise ConfigError("servers section must be a non-empty object")
    for alias, srv in servers.items():
        for key in ("role", "host", "user"):
            if key not in srv:
                raise ConfigError(f"server {alias} missing {key}")
        if srv["role"] not in ("foreign", "iran"):
            raise ConfigError(f"server {alias} role must be foreign or iran")
        if srv["role"] == "iran" and "pair" not in srv:
            raise ConfigError(f"iran server {alias} must define pair")
    panel = cfg["panel"]
    if "ssh" not in panel:
        raise ConfigError("panel.ssh is required")


def server_by_host(cfg: dict[str, Any], host: str) -> dict[str, Any] | None:
    host = (host or "").strip()
    for alias, srv in cfg["servers"].items():
        if srv.get("host") == host:
            out = dict(srv)
            out["alias"] = alias
            return out
    return None


def server_alias(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    srv = cfg["servers"].get(alias)
    if not srv:
        raise ConfigError(f"unknown server alias: {alias}")
    out = dict(srv)
    out["alias"] = alias
    return out


def iter_servers(cfg: dict[str, Any], role: str | None = None):
    for alias, srv in cfg["servers"].items():
        if role and srv.get("role") != role:
            continue
        out = dict(srv)
        out["alias"] = alias
        yield out


def panel_server(cfg: dict[str, Any]) -> dict[str, Any]:
    ssh = dict(cfg["panel"]["ssh"])
    ssh.setdefault("port", 22)
    ssh["alias"] = "panel"
    return ssh


def audit_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    a = cfg.get("audit") or {}
    return {
        "backup_dir": a.get("backup_dir", "/root/backups/opsbot"),
        "local_backup_dir": a.get("local_backup_dir", "./backups"),
        "stuck_op_minutes": int(a.get("stuck_op_minutes", 10)),
        "tunnel_log_lookback_minutes": int(a.get("tunnel_log_lookback_minutes", 240)),
        "log_lookback_hours": int(a.get("log_lookback_hours", 24)),
        "ignored_forward_ports": set(int(x) for x in a.get("ignored_forward_ports", [6644, 7790])),
    }
