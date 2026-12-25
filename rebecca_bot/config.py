from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any


class ConfigError(RuntimeError):
    pass


_ALIAS_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
_PLACEHOLDER_HOSTS = {"", "203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13", "203.0.113.14"}
_PLACEHOLDER_SECRETS = {"", "CHANGE_ME", "PUT_YOUR_BOT_TOKEN_HERE", "PUT_YOUR_API_KEY_HERE"}


def default_config(token: str = "", allowed_user_ids: list[int] | None = None) -> dict[str, Any]:
    return {
        "telegram": {
            "token": token,
            "allowed_user_ids": [int(x) for x in (allowed_user_ids or [])],
            "admin_chat_ids": [],
        },
        "panel": {
            "ssh": {
                "host": "",
                "port": 22,
                "user": "root",
                "password": "",
            },
            "mysql_bin": "mysql",
            "database": "rebecca",
        },
        "servers": {},
        "audit": {
            "backup_dir": "/root/backups/opsbot",
            "local_backup_dir": "./backups",
            "stuck_op_minutes": 10,
            "tunnel_log_lookback_minutes": 240,
            "ignored_forward_ports": [6644, 7790],
            "log_lookback_hours": 24,
        },
        "ssh": {
            "timeout": 20,
            "retries": 3,
        },
        "ai": {
            "enabled": True,
            "provider": "gemini",
            "api_key": "",
            "base_url": "",
            "model": "gemini-3.5-flash-lite",
            "temperature": 0.2,
            "max_history": 14,
            "allow_ssh_exec": True,
        },
    }


def config_path(path: str | None = None) -> Path:
    return Path(path or os.environ.get("OPSBOT_CONFIG") or Path(__file__).resolve().parent.parent / "config.json")


def load_config(path: str | None = None) -> dict[str, Any]:
    cfg_path = config_path(path)
    if not cfg_path.exists():
        raise ConfigError(f"config file not found: {cfg_path}")
    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    _normalize_and_validate(cfg)
    cfg["_path"] = str(cfg_path)
    return cfg


def save_config(cfg: dict[str, Any], path: str | Path | None = None) -> Path:
    target = Path(path or cfg.get("_path") or config_path())
    data = copy.deepcopy(cfg)
    data.pop("_path", None)
    _normalize_and_validate(data)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    cfg["_path"] = str(target)
    return target


def _normalize_and_validate(cfg: dict[str, Any]) -> None:
    if not isinstance(cfg, dict):
        raise ConfigError("config root must be a JSON object")
    if "telegram" not in cfg or not isinstance(cfg["telegram"], dict):
        raise ConfigError("missing config section: telegram")
    cfg.setdefault("panel", {})
    if not isinstance(cfg["panel"], dict):
        raise ConfigError("panel section must be an object")
    panel = cfg["panel"]
    panel.setdefault("ssh", {"host": "", "port": 22, "user": "root", "password": ""})
    if not isinstance(panel["ssh"], dict):
        raise ConfigError("panel.ssh must be an object")
    panel["ssh"].setdefault("host", "")
    panel["ssh"].setdefault("port", 22)
    panel["ssh"].setdefault("user", "root")
    panel["ssh"].setdefault("password", "")
    panel.setdefault("mysql_bin", "mysql")
    panel.setdefault("database", "rebecca")

    cfg.setdefault("servers", {})
    servers = cfg["servers"]
    if not isinstance(servers, dict):
        raise ConfigError("servers section must be an object")
    for alias, srv in servers.items():
        if not isinstance(srv, dict):
            raise ConfigError(f"server {alias} must be an object")
        for key in ("role", "host", "user"):
            if key not in srv:
                raise ConfigError(f"server {alias} missing {key}")
        if srv["role"] not in ("foreign", "iran"):
            raise ConfigError(f"server {alias} role must be foreign or iran")
        if srv["role"] == "iran" and "pair" not in srv:
            srv["pair"] = ""

    cfg.setdefault("audit", {})
    cfg.setdefault("ssh", {"timeout": 20, "retries": 3})

    ai = cfg.setdefault("ai", {})
    if not isinstance(ai, dict):
        cfg["ai"] = {}
        ai = cfg["ai"]
    ai.setdefault("enabled", True)
    ai.setdefault("provider", "gemini")
    ai.setdefault("api_key", "")
    ai.setdefault("base_url", "")
    ai.setdefault("model", "gemini-3.5-flash-lite" if ai.get("provider") == "gemini" else "gpt-4o-mini")
    ai.setdefault("temperature", 0.2)
    ai.setdefault("max_history", 14)
    ai.setdefault("allow_ssh_exec", True)


def validate_alias(alias: str) -> str:
    clean = (alias or "").strip()
    if not _ALIAS_RE.match(clean):
        raise ConfigError("نام کوتاه سرور باید فقط شامل حروف انگلیسی، عدد، _ یا - باشد (حداکثر ۲۰ کاراکتر).")
    return clean


def is_panel_configured(cfg: dict[str, Any]) -> bool:
    ssh = (cfg.get("panel") or {}).get("ssh") or {}
    host = str(ssh.get("host") or "").strip()
    return bool(host) and host not in _PLACEHOLDER_HOSTS


def is_server_configured(srv: dict[str, Any]) -> bool:
    host = str(srv.get("host") or "").strip()
    return bool(host) and host not in _PLACEHOLDER_HOSTS


def is_ai_configured(cfg: dict[str, Any]) -> bool:
    ai = cfg.get("ai") or {}
    key = str(ai.get("api_key") or "").strip()
    return bool(ai.get("enabled", True)) and bool(key) and key not in _PLACEHOLDER_SECRETS and not key.startswith("PUT_")


def ai_settings(cfg: dict[str, Any]) -> dict[str, Any]:
    ai = cfg.get("ai") or {}
    provider = str(ai.get("provider") or "gemini").strip().lower()
    if provider not in ("gemini", "openai"):
        provider = "gemini"
    default_model = "gemini-3.5-flash-lite" if provider == "gemini" else "gpt-4o-mini"
    return {
        "enabled": bool(ai.get("enabled", True)),
        "provider": provider,
        "api_key": str(ai.get("api_key") or "").strip(),
        "base_url": str(ai.get("base_url") or "").strip().rstrip("/"),
        "model": str(ai.get("model") or default_model).strip(),
        "temperature": float(ai.get("temperature", 0.2)),
        "max_history": max(4, min(30, int(ai.get("max_history", 14)))),
        "allow_ssh_exec": bool(ai.get("allow_ssh_exec", True)),
    }


def mask_secret(value: str | None, show_prefix: int = 0) -> str:
    s = str(value or "").strip()
    if not s or s in _PLACEHOLDER_SECRETS or s.startswith("PUT_"):
        return "تنظیم نشده"
    if show_prefix > 0 and len(s) > show_prefix + 4:
        return s[:show_prefix] + "••••" + s[-4:]
    return "••••••••"


_DNS_CACHE: dict[str, tuple[float, frozenset[str]]] = {}


def _norm_host(host: str) -> str:
    return (host or "").strip().strip("[]").rstrip(".").lower()


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _resolve(host: str) -> frozenset[str]:
    """IP addresses of a host name (cached; failures are cached briefly too)."""
    import socket
    import time

    if _is_ip(host):
        return frozenset({host})
    cached = _DNS_CACHE.get(host)
    if cached and time.time() < cached[0]:
        return cached[1]
    try:
        ips = frozenset(i[4][0] for i in socket.getaddrinfo(host, None))
        ttl = 300
    except OSError:
        ips, ttl = frozenset(), 60
    _DNS_CACHE[host] = (time.time() + ttl, ips)
    return ips


def server_by_host(cfg: dict[str, Any], host: str) -> dict[str, Any] | None:
    """Find the configured server for a node address.

    Tolerates case, spaces and brackets, and matches a domain against an IP (either way)
    by resolving it, since the panel and the bot may reference the same machine differently.
    """
    want = _norm_host(host)
    if not want:
        return None
    servers = cfg.get("servers", {})
    for alias, srv in servers.items():
        if _norm_host(srv.get("host", "")) == want:
            return {**srv, "alias": alias}
    want_ips: frozenset[str] | None = None
    for alias, srv in servers.items():
        have = _norm_host(srv.get("host", ""))
        if not have or (_is_ip(want) and _is_ip(have)):
            continue  # two different literal IPs can never match
        want_ips = _resolve(want) if want_ips is None else want_ips
        if want_ips & _resolve(have):
            return {**srv, "alias": alias}
    return None


def server_alias(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    srv = cfg.get("servers", {}).get(alias)
    if not srv:
        raise ConfigError(f"unknown server alias: {alias}")
    out = dict(srv)
    out["alias"] = alias
    return out


def iter_servers(cfg: dict[str, Any], role: str | None = None):
    for alias, srv in cfg.get("servers", {}).items():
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
