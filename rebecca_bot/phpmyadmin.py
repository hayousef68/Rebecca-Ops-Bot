from __future__ import annotations

import json
import os
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .config import panel_server
from .ssh import SSHManager

REMOTE_SCRIPT = r'''
import glob
import json
import os
import re
import shlex
import socket
import subprocess
import time
from urllib.parse import urlsplit

SETTINGS = json.loads(__SETTINGS_JSON__)

def sh(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""

def unit_of(pid):
    try:
        cg = open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace").read().strip().splitlines()[-1]
        m = re.search(r"system\.slice/([^/]+)\.service", cg)
        return m.group(1) if m else ""
    except Exception:
        return ""

out = {
    "ok": True,
    "enabled": bool(SETTINGS.get("enabled")),
    "port": int(SETTINGS.get("port") or 8080),
    "path": SETTINGS.get("path") or "",
    "public_url": SETTINGS.get("public_url_display") or "",
    "login_mode": SETTINGS.get("login_mode") or "",
    "services": {},
    "listeners": [],
    "gateway_port": 0,
    "gateway_listeners": [],
    "files": {"phpmyadmin_dir": False, "index_php": False, "fpm_sockets": [], "fpm_tcp_9000": False},
    "http": {"available": False},
    "warnings": [],
    "checked_at": time.time(),
    "hostname": socket.gethostname(),
}

# Service states. Only status is collected; no credentials are read or printed.
service_names = [
    "mysql", "mariadb", "mysqld",
    "php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php8.0-fpm", "php7.4-fpm", "php-fpm",
    "rebecca-server", "rebecca", "rebecca-webapp",
]
for unit in service_names:
    state = sh("systemctl is-active " + shlex.quote(unit)).strip().splitlines()
    if state:
        out["services"][unit] = state[-1].strip()

# Listening TCP sockets with owning process.
raw_listeners = []
ss_out = sh("ss -Htlnp")
for line in ss_out.splitlines():
    parts = line.split()
    if len(parts) < 5:
        continue
    local = parts[3]
    if ":" not in local or not local.rsplit(":", 1)[-1].isdigit():
        continue
    port = int(local.rsplit(":", 1)[-1])
    procs = re.findall(r'\("([^"]+)",pid=(\d+)', line)
    if not procs:
        raw_listeners.append({"port": port, "addr": local, "process": "?", "pid": 0, "unit": ""})
        continue
    for name, pid in procs:
        raw_listeners.append({"port": port, "addr": local, "process": name, "pid": int(pid), "unit": unit_of(pid)})

# Rebecca currently serves embedded phpMyAdmin through the panel gateway, not
# through the phpmyadmin_port DB field. Determine the real gateway port from the
# public URL, or from a public listener owned by Rebecca.
gateway_port = 0
if SETTINGS.get("public_url"):
    try:
        parsed = urlsplit(SETTINGS["public_url"])
        if parsed.port:
            gateway_port = int(parsed.port)
    except Exception:
        pass
if not gateway_port:
    candidates = [
        l for l in raw_listeners
        if "rebecca" in (str(l.get("process") or "") + " " + str(l.get("unit") or "")).lower()
        and not str(l.get("addr") or "").startswith("127.0.0.1:")
    ]
    if candidates:
        gateway_port = int(candidates[0]["port"])
out["gateway_port"] = gateway_port
out["gateway_listeners"] = [l for l in raw_listeners if int(l["port"]) == gateway_port][:8]
out["listeners"] = [
    l for l in raw_listeners
    if int(l["port"]) in (out["port"], gateway_port)
][:20]

# Files required by the local php-fpm proxy path used by Rebecca.
out["files"]["phpmyadmin_dir"] = os.path.isdir("/usr/share/phpmyadmin")
out["files"]["index_php"] = os.path.isfile("/usr/share/phpmyadmin/index.php")
out["files"]["fpm_sockets"] = sorted(glob.glob("/run/php/php*-fpm.sock"))
out["files"]["fpm_tcp_9000"] = any(
    int(l["port"]) == 9000 and str(l.get("addr") or "").startswith("127.0.0.1")
    for l in raw_listeners
)

# HTTP reachability. 401/403 are expected without an admin session and mean the
# gateway route exists. The public URL is sanitized before it is stored.
if sh("command -v curl"):
    out["http"]["available"] = True
    def curl_code(url, host_header=None):
        cmd = ["curl", "-k", "-sS", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code}"]
        if host_header:
            cmd += ["-H", "Host: " + host_header]
        cmd.append(url)
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
            code = (p.stdout or "").strip()
            err = (p.stderr or "").strip()
            return {"code": code, "error": err[:200]}
        except Exception as exc:
            return {"code": "", "error": str(exc)[:200]}
    base_port = gateway_port or out["port"]
    local_host = ""
    local_scheme = "http"
    if SETTINGS.get("public_url"):
        try:
            parsed_public = urlsplit(SETTINGS["public_url"])
            local_host = parsed_public.netloc
            local_scheme = parsed_public.scheme or "http"
        except Exception:
            local_host = ""
    out["http"]["local"] = curl_code(
        f"{local_scheme}://127.0.0.1:{base_port}/api/settings/phpmyadmin/embed/",
        local_host or None,
    )
    if SETTINGS.get("public_url"):
        out["http"]["public"] = curl_code(SETTINGS["public_url"])
else:
    out["warnings"].append("curl روی سرور پنل موجود نیست؛ بررسی HTTP انجام نشد.")

print(json.dumps(out, ensure_ascii=False))
'''


def sanitize_url(raw: str | None) -> str:
    """Remove credentials and query strings from a URL before showing it."""
    value = (raw or "").strip()
    if not value:
        return ""
    try:
        parts = urlsplit(value)
        if not parts.scheme or not parts.netloc:
            return value[:180]
        host = parts.hostname or ""
        try:
            port = f":{parts.port}" if parts.port else ""
        except ValueError:
            port = ""
        return urlunsplit((parts.scheme, f"{host}{port}", parts.path, "", ""))
    except Exception:  # noqa: BLE001
        return "<URL hidden>"


def probe(cfg: dict[str, Any], ssh: SSHManager, settings: dict[str, Any] | None) -> dict[str, Any]:
    s = settings or {}
    payload = {
        "enabled": str(s.get("phpmyadmin_enabled") or "0") in ("1", "true", "True"),
        "port": int(s.get("phpmyadmin_port") or 8080),
        "path": s.get("phpmyadmin_path") or "/phpmyadmin/",
        "public_url": s.get("phpmyadmin_public_url") or "",
        "public_url_display": sanitize_url(s.get("phpmyadmin_public_url")),
        "login_mode": s.get("phpmyadmin_login_mode") or "",
    }
    script = REMOTE_SCRIPT.replace("__SETTINGS_JSON__", repr(json.dumps(payload, ensure_ascii=False)))
    try:
        return ssh.run_python_json(panel_server(cfg), script, timeout=45)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "error": str(exc)[:300],
            "enabled": payload["enabled"],
            "port": payload["port"],
            "path": payload["path"],
            "public_url": payload["public_url_display"],
            "login_mode": payload["login_mode"],
            "services": {},
            "listeners": [],
            "gateway_port": 0,
            "gateway_listeners": [],
            "files": {},
            "http": {"available": False},
            "warnings": [],
        }


_OK_HTTP_CODES = {"200", "201", "204", "301", "302", "303", "307", "308", "401", "403"}


def _http_problem(http: dict[str, Any], key: str, label: str, enabled: bool) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    entry = (http.get(key) or {}) if isinstance(http, dict) else {}
    code = str(entry.get("code") or "").strip()
    error = str(entry.get("error") or "").strip()
    if not enabled or code in _OK_HTTP_CODES:
        return out
    if code == "000" or (not code and error):
        out.append({
            "severity": "warn",
            "code": f"phpmyadmin_{key}_unreachable",
            "title": f"phpMyAdmin {label} قابل دسترس نیست",
            "detail": f"http_code={code or '-'} error={error[:160]}",
        })
    elif code:
        out.append({
            "severity": "critical" if code.startswith("5") else "warn",
            "code": f"phpmyadmin_{key}_http_error",
            "title": f"phpMyAdmin {label} پاسخ غیرعادی داد",
            "detail": f"http_code={code} error={error[:160]}",
        })
    return out


def findings(data: dict[str, Any] | None) -> list[dict[str, str]]:
    """Convert a phpMyAdmin probe result into audit finding dictionaries."""
    d = data or {}
    out: list[dict[str, str]] = []
    if not d.get("ok", True):
        return [{
            "severity": "warn",
            "code": "phpmyadmin_probe_failed",
            "title": "بررسی phpMyAdmin ناموفق بود",
            "detail": str(d.get("error") or "unknown error")[:240],
        }]

    enabled = bool(d.get("enabled"))
    port = int(d.get("port") or 8080)
    gateway_port = int(d.get("gateway_port") or 0)
    path = str(d.get("path") or "")
    services = d.get("services") or {}
    gateway_listeners = d.get("gateway_listeners") or []

    if not enabled:
        out.append({
            "severity": "info",
            "code": "phpmyadmin_disabled",
            "title": "phpMyAdmin در تنظیمات پنل غیرفعال است",
            "detail": "برای فعالسازی از تنظیمات پنل Rebecca use.phpMyAdmin را روشن کنید.",
        })
        return out

    if not path.startswith("/"):
        out.append({
            "severity": "warn",
            "code": "phpmyadmin_path_invalid",
            "title": "مسیر phpMyAdmin در تنظیمات پنل معتبر نیست",
            "detail": f"path={path or '(empty)'}",
        })

    if not gateway_listeners:
        out.append({
            "severity": "critical",
            "code": "phpmyadmin_gateway_not_listening",
            "title": f"پورت gateway پنل ({gateway_port or '?'}) شنود نمی‌شود",
            "detail": "phpMyAdmin از طریق همین gateway سرو میشود.",
        })
    elif not any(
        "rebecca" in str(l.get("process") or "").lower()
        or "rebecca" in str(l.get("unit") or "").lower()
        for l in gateway_listeners
    ):
        owners = ", ".join(
            f"{l.get('process') or '?'}[pid={l.get('pid') or 0},unit={l.get('unit') or '-'}]"
            for l in gateway_listeners[:4]
        )
        out.append({
            "severity": "warn",
            "code": "phpmyadmin_unexpected_gateway_listener",
            "title": f"پورت gateway ({gateway_port}) توسط پردازش غیرمنتظره شنود می‌شود",
            "detail": owners,
        })

    if port != gateway_port:
        out.append({
            "severity": "info",
            "code": "phpmyadmin_port_metadata",
            "title": "پورت phpMyAdmin تنظیم‌شده با پورت سرویسدهی پنل متفاوت است",
            "detail": (
                f"phpmyadmin_port={port}, gateway={gateway_port or '?'}؛ در Rebecca فعلی phpMyAdmin "
                "از طریق gateway پنل و php-fpm محلی سرو میشود، نه پورت جداگانه."
            ),
        })

    files = d.get("files") or {}
    missing_files = []
    if not files.get("index_php"):
        missing_files.append("/usr/share/phpmyadmin/index.php")
    if not files.get("fpm_sockets") and not files.get("fpm_tcp_9000"):
        missing_files.append("php-fpm socket")
    if missing_files:
        out.append({
            "severity": "warn",
            "code": "phpmyadmin_runtime_files_missing",
            "title": "فایلها/سوکت php-fpm لازم برای phpMyAdmin پیدا نشد",
            "detail": ", ".join(missing_files),
        })

    db_units = ("mysql", "mariadb", "mysqld")
    db_states = {u: services.get(u) for u in db_units if u in services}
    if db_states and not any(v == "active" for v in db_states.values()):
        out.append({
            "severity": "critical",
            "code": "phpmyadmin_db_not_active",
            "title": "سرویس دیتابیس پنل فعال نیست",
            "detail": ", ".join(f"{k}={v}" for k, v in db_states.items()),
        })
    elif not db_states:
        out.append({
            "severity": "warn",
            "code": "phpmyadmin_db_unknown",
            "title": "وضعیت سرویس دیتابیس پنل مشخص نیست",
            "detail": "هیچ سرویس mysql/mariadb در systemctl پیدا نشد.",
        })

    php_states = {k: v for k, v in services.items() if k.startswith("php")}
    if php_states and not any(v == "active" for v in php_states.values()):
        out.append({
            "severity": "warn",
            "code": "phpmyadmin_php_not_active",
            "title": "هیچ سرویس PHP-FPM فعالی پیدا نشد",
            "detail": ", ".join(f"{k}={v}" for k, v in php_states.items()),
        })

    rebecca_states = {k: v for k, v in services.items() if "rebecca" in k}
    if rebecca_states and not any(v == "active" for v in rebecca_states.values()):
        out.append({
            "severity": "critical",
            "code": "phpmyadmin_rebecca_not_active",
            "title": "سرویس Rebecca روی پنل فعال نیست",
            "detail": ", ".join(f"{k}={v}" for k, v in rebecca_states.items()),
        })

    http = d.get("http") or {}
    if isinstance(http, dict) and http.get("available"):
        out += _http_problem(http, "local", "محلی", enabled)
        out += _http_problem(http, "public", "عمومی", enabled)
    for warning in d.get("warnings") or []:
        out.append({
            "severity": "info",
            "code": "phpmyadmin_check_note",
            "title": "یادداشت بررسی phpMyAdmin",
            "detail": str(warning)[:220],
        })
    return out
