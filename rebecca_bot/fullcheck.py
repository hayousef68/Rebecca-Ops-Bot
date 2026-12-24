"""End-to-end check of the panel and servers, with per-issue fixes."""
from __future__ import annotations

import hashlib
import re
import shlex
from typing import Any

from . import fixer, health, history, ops
from .config import panel_server
from .health import hint_for

PANEL_HOST = "panel-host"
_UNIT = re.compile(r"^[A-Za-z0-9_.@:-]+$")

SECTIONS: list[tuple[str, tuple[str, ...]]] = [
    ("اتصال پنل و سرورها", ("server_", "servers_", "panel_unreachable", "panel_not_listening", "panel_unhealthy", "panel_slow", "panel_sqlite", "net_")),
    ("سلامت سیستم (دیسک، رم، CPU، ساعت)", ("health_disk", "health_inode", "health_memory", "health_load", "health_conntrack", "health_time")),
    ("سرویس‌ها و کانتینرها", ("health_service", "health_docker")),
    ("گواهی TLS و phpMyAdmin", ("health_cert", "phpmyadmin_")),
    ("نودها و Xray", ("node_", "xray_", "inbound_", "outbound_", "config_", "orphan_", "duplicate_")),
    ("کانفیگ Xray (طبق کد پنل)", ("cfg_", "host_unknown_inbound", "host_invalid", "service_", "config_inbound_extra")),
    ("یتیم‌ها و کانفیگ‌های اشتباه", ("ghost_", "panel_inbound_missing")),
    ("پنل: دیتابیس، عملیات و اعلان‌ها", ("db_", "panel_", "outbound_sub_", "webhook_", "node_transport_", "stuck_", "failed_", "deleted_node_operation")),
    ("تانل‌ها", ("tunnel_", "foreign_port")),
    ("لاگ‌ها", ("log_",)),
]
# Codes produced by panel_checks (derived from the panel's own diagnostics code).
PANEL_DIAG_PREFIXES = (
    "cfg_", "db_", "panel_", "outbound_sub_", "webhook_", "node_transport_",
    "service_", "host_unknown_inbound", "host_invalid", "deleted_node_operation",
    "stuck_operation", "failed_operation",
)
# Still meaningful when the panel database cannot be read.
_WITHOUT_PANEL = 4  # sections from this index on need the panel database


def server_for(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    if alias in cfg["servers"]:
        return {**cfg["servers"][alias], "alias": alias}
    return {**panel_server(cfg), "alias": alias}


def _plan(cfg: dict[str, Any], f: Any) -> tuple[str, str, str] | None:
    """Return (kind, human description, shell script) for a fixable finding."""
    code, target = f.code, f.target or ""
    if code == "health_service" and _UNIT.match(target):
        u = shlex.quote(target)
        return "shell", f"ری‌استارت سرویس {target}", (
            f"systemctl is-enabled -q {u} || {{ echo 'service is disabled'; exit 1; }}\n"
            f"systemctl reset-failed {u}; systemctl restart {u} && sleep 3 && systemctl is-active {u}"
        )
    if code in ("panel_not_listening", "panel_unhealthy", "panel_sqlite_wal_large") and target.endswith(".service") and _UNIT.match(target):
        u = shlex.quote(target)
        return "shell", f"ری‌استارت سرویس پنل {target}", f"systemctl restart {u} && sleep 6 && systemctl is-active {u}"
    if code == "health_docker" and _UNIT.match(target):
        return "shell", f"ری‌استارت کانتینر {target}", f"docker restart {shlex.quote(target)}"
    if code == "health_disk":
        return "shell", "پاک‌سازی: لاگ‌های آرشیوی journal تا ۵۰۰ مگابایت و کش apt", (
            "journalctl --vacuum-size=500M; command -v apt-get >/dev/null && apt-get clean; df -h /"
        )
    if code == "health_time":
        return "shell", "فعال‌سازی همگام‌سازی ساعت (NTP)", "timedatectl set-ntp true"
    if code == "health_conntrack":
        return "shell", "دو برابر کردن سقف conntrack (دائمی)", (
            "set -e\nn=$(( $(cat /proc/sys/net/netfilter/nf_conntrack_max) * 2 ))\n"
            "echo \"net.netfilter.nf_conntrack_max=$n\" > /etc/sysctl.d/99-opsbot.conf\n"
            "sysctl -p /etc/sysctl.d/99-opsbot.conf"
        )
    cert = re.match(r"^/etc/letsencrypt/live/([A-Za-z0-9_.-]+)/cert\.pem$", target)
    if code == "health_cert" and cert:
        return "shell", f"تمدید گواهی {cert.group(1)} با certbot", (
            f"certbot renew --cert-name {shlex.quote(cert.group(1))} && {{ systemctl reload nginx 2>/dev/null || true; }}"
        )
    if code in ("node_not_connected", "node_xray_not_running") and f.node_id:
        return "node", f"ری‌استارت ایجنت نود {f.node_id}", ""
    if code in ("stuck_operation", "node_revision_mismatch", "deleted_node_operation"):
        return "stuck", "رفع عملیات گیرکرده همه نودها (و ری‌استارت ایجنت در صورت نیاز)", ""
    if code == "ghost_host" and f.target.isdigit():
        return "ghost_host", f"حذف هاست یتیم {f.target} (با بکاپ در دیتابیس)", ""
    if code == "ghost_unit":
        unit, _, path = f.target.partition("|")
        if _UNIT.match(unit) and re.fullmatch(r"/(?:etc|lib|usr/lib)/systemd/system/rebecca-node[A-Za-z0-9_.@-]*\.service", path):
            u, p = shlex.quote(unit), shlex.quote(path)
            return "shell", f"حذف سرویس باقی‌مانده {unit} (با بکاپ در /root/opsbot-backup)", (
                f"systemctl is-active -q {u} && {{ echo 'unit is running; refusing'; exit 1; }}\n"
                f"mkdir -p /root/opsbot-backup && cp -a {p} /root/opsbot-backup/ || exit 1\n"
                f"systemctl disable {u} 2>&1; rm -f {p}; systemctl daemon-reload; systemctl reset-failed {u} 2>/dev/null; echo removed"
            )
    if code in ("orphan_agent", "orphan_xray") or (code == "duplicate_listener" and f.fixable):
        return "orphans", "توقف سرویس‌ها و پردازش‌های یتیم", ""
    if code in ("tunnel_duplicate_ports", "tunnel_bind_errors") and f.server in cfg["servers"]:
        return "dedupe", f"حذف پورت تکراری تانل {f.server}", ""
    if code == "tunnel_not_active" and f.server in cfg["servers"]:
        unit = str(cfg["servers"][f.server].get("tunnel_unit") or "")
        if _UNIT.match(unit):
            return "shell", f"ری‌استارت تانل {unit}", (
                f"systemctl restart {shlex.quote(unit)} && sleep 3 && systemctl is-active {shlex.quote(unit)}"
            )
    return None


def _issue(cfg: dict[str, Any], f: Any) -> dict[str, Any]:
    plan = _plan(cfg, f)
    # Global fixes share one key so they are offered (and run) once.
    if plan and plan[0] in ("stuck", "orphans"):
        ident = plan[0]
    else:
        # Log findings have no target; their title carries the unit name.
        unit = f.title if f.code.startswith("log_") else f.target
        ident = f"{f.code}|{f.server}|{f.node_id}|{unit}"
    return {
        "key": hashlib.sha1(ident.encode()).hexdigest()[:8],
        "severity": f.severity, "code": f.code, "title": f.title, "detail": str(f.detail)[:200],
        "server": f.server, "hint": hint_for(f.code), "fix": plan[1] if plan else None,
    }


_LAST: dict[str, Any] = {"time": 0.0, "result": None}


def cached(max_age: float) -> dict[str, Any] | None:
    import time
    return _LAST["result"] if time.time() - _LAST["time"] < max_age else None


def run(cfg: dict[str, Any], ssh: Any, panel: Any) -> dict[str, Any]:
    report = ops.get_report(cfg, ssh, panel, check_runtime=True)
    order = {"critical": 0, "warn": 1}
    found = sorted((f for f in report.findings if f.severity in order), key=lambda f: order[f.severity])
    ignored = history.load_ignored(cfg)
    found = [f for f in found if _issue(cfg, f)["key"] not in ignored]
    roots = [f for f in found if f.cause is None]
    symptoms: dict[tuple, list[str]] = {}
    for f in found:
        if f.cause is not None:
            symptoms.setdefault(f.cause, []).append(f.title)
    panel_down = any(f.code == "panel_unreachable" for f in found)
    sections = []
    for i, (name, prefixes) in enumerate(SECTIONS):
        hits = [f for f in found if f.code.startswith(prefixes)]
        if any(f.severity == "critical" for f in hits):
            mark = "🔴"
        elif hits:
            mark = "🟡"
        else:
            mark = "⚪️" if panel_down and i >= _WITHOUT_PANEL else "✅"
        sections.append((mark, name, len(hits)))
    import time
    result = {"report": report, "ignored": len(ignored), "sections": sections, "issues": [{**_issue(cfg, f), "symptoms": symptoms.get((f.code, f.server, f.node_id, f.target), [])} for f in roots]}
    _LAST.update(time=time.time(), result=result)
    return result


def apply(cfg: dict[str, Any], ssh: Any, panel: Any, keys: list[str]) -> list[str]:
    """Fix the given issues, then re-check and say what is really resolved."""
    result = run(cfg, ssh, panel)
    report = result["report"]
    todo: dict[str, tuple[Any, dict[str, Any]]] = {}
    ghost_ids: list[int] = []
    for f in report.findings:
        item = _issue(cfg, f)
        if item["key"] in keys and item["fix"]:
            todo.setdefault(item["key"], (f, item))
    if not todo:
        return ["موردی برای رفع پیدا نشد (احتمالاً قبلاً رفع شده است)."]
    lines: list[str] = []
    for f, item in todo.values():
        kind, label, script = _plan(cfg, f)
        try:
            if kind == "shell":
                res = ssh.run(server_for(cfg, f.server), script, timeout=180)
                out = (res.stdout + res.stderr).strip()[-300:]
                lines.append(f"{label}: دستور {'بدون خطا اجرا شد' if res.rc == 0 else 'با خطا تمام شد'} {out} — نتیجهٔ واقعی در بررسی مجدد:")
            elif kind == "node":
                lines.append(f"{label}: {fixer.restart_node_agent(cfg, ssh, report, f.node_id)}")
            elif kind == "ghost_host":
                ghost_ids.append(int(f.target))
            elif kind == "stuck":
                lines += fixer.fix_stuck_operations(cfg, ssh, panel, report)
            elif kind == "orphans":
                lines += fixer.fix_orphan_services(cfg, ssh, report)
            else:
                lines += fixer.dedupe_tunnel_ports(cfg, ssh, f.server)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"{label}: خطا {exc}")
    if ghost_ids:
        try:
            lines += fixer.delete_ghost_hosts(panel, ghost_ids)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"حذف هاست‌های یتیم: خطا {exc}")
    after = ops.get_report(cfg, ssh, panel, check_runtime=True)
    still = {_issue(cfg, f)["key"]: f for f in after.findings}
    panel_down = any(f.code == "panel_unreachable" for f in after.findings)
    unreachable = {f.server for f in after.findings if f.code == "server_unreachable"}
    for key, (f, item) in todo.items():
        probe = after.host_probes.get(f.server or "", {})
        measured = health.measure(probe, f.code, f.target) if f.code.startswith("health_") else None
        if key in still:
            lines.append(f"❌ هنوز باقی است: {item['title']} (الان: {still[key].detail})")
        elif measured is not None:
            ok, value = measured
            lines.append(f"{'✅ برطرف شد' if ok else '❌ هنوز باقی است'}: {item['title']} — اندازه‌گیری مجدد: {value}")
        elif f.server in unreachable or panel_down or f.code.startswith("health_"):
            lines.append(f"❓ نامشخص: {item['title']} — بعد از رفع، سرور قابل اندازه‌گیری نبود؛ /check را دوباره بزنید.")
        else:
            lines.append(f"✅ برطرف شد: {item['title']} (در بررسی مجدد دیده نشد)")
    return lines


def measurements(report: Any) -> list[str]:
    """Real numbers behind the verdict, so a normal state is visible, not assumed."""
    out = [f"{alias}: {health.summary(p)}" for alias, p in report.host_probes.items()]
    if any(f.code == "panel_unreachable" for f in report.findings):
        out.append("دیتابیس پنل: پاسخ نداد")
    else:
        out.append(f"دیتابیس پنل: پاسخ داد ({len(report.active_nodes)} نود فعال)")
    for alias, probe in report.host_probes.items():
        ph = probe.get("panel_health")
        if ph:
            out.append(f"سرویس پنل ({alias}): متوقف است" if ph["status"] == -1 else
                       f"سلامت‌سنج پنل ({alias}): {ph['scheme']}://127.0.0.1:{ph['port']} ← HTTP {ph['status'] or 'بدون پاسخ'}"
                       + (f" در {ph['ms']}ms" if ph["status"] else ""))
    for n in report.active_nodes:
        net = report.net.get(n["id"])
        link = "—" if not net else (f"پورت باز {net['ms']}ms" if net.get("open") else "پورت بسته")
        out.append(f"نود {n['id']} ({n['name']}): {n['status']}، Xray {n['xray_status']}، {link}")
    pd = getattr(report, "panel_diag", None) or {}
    if pd:
        out.append(f"بررسی کد پنل: {pd.get('config_targets', 0)} کانفیگ Xray بررسی شد · {pd.get('findings', 0)} یافته")
    return out


def panel_diag_issues(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [i for i in result["issues"] if str(i["code"]).startswith(PANEL_DIAG_PREFIXES)]


def format_panel_diag(result: dict[str, Any]) -> str:
    """Short view of the checks that mirror the Rebecca panel source code."""
    from .formatting import esc

    issues = panel_diag_issues(result)
    rep = result["report"]
    pd = getattr(rep, "panel_diag", None) or {}
    schema = pd.get("schema") or {}
    lines = ["🩺 <b>عیب‌یابی طبق کد پنل Rebecca</b>", ""]
    if schema:
        missing = (schema.get("missing_required") or []) + (schema.get("missing_core") or [])
        lines.append(f"دیتابیس: {len(schema.get('tables') or [])} جدول شناسایی شد" + (f" · جدول جامانده: {esc(', '.join(missing))}" if missing else " · جداول ضروری کامل"))
    lines.append(f"کانفیگ‌های Xray بررسی‌شده: {pd.get('config_targets', 0)} (master + کانفیگ‌های اختصاصی نودها)")
    lines.append(f"نودهای فعال: {len(rep.active_nodes)} · هاست‌ها: {(rep.ghost_stats or {}).get('hosts', 0)}")
    if not issues:
        lines.append("\n✅ طبق قواعد خود پنل ایرادی پیدا نشد.")
        return "\n".join(lines)
    for num, i in enumerate(issues, 1):
        lines.append(f"\n<b>{num}.</b> {'🔴' if i['severity'] == 'critical' else '🟡'} <b>{esc(i['title'])}</b>")
        if i["detail"]:
            lines.append(f"<code>{esc(i['detail'])}</code>")
        if i["hint"]:
            lines.append(f"💡 {esc(i['hint'])}")
        lines.append(f"🔧 {esc(i['fix'])}" if i["fix"] else "✋ نیاز به بررسی دستی")
    return "\n".join(lines)


ORPHAN_CODES = ("orphan_agent", "orphan_xray", "xray_unverified", "ghost_", "orphan_host", "panel_inbound_missing", "node_server_unknown")


def format_orphans(result: dict[str, Any]) -> str:
    from .formatting import esc

    rep = result["report"]
    st = rep.ghost_stats or {}
    lines = ["🧹 <b>یتیم‌ها و کانفیگ‌های اشتباه</b>", ""]
    lines.append(f"بررسی شد: {st.get('hosts', 0)} هاست · {len(rep.active_nodes)} نود فعال · {len(rep.host_probes)} سرور")
    if rep.active_nodes and not st.get("complete"):
        lines.append("⚠️ کانفیگ همهٔ نودها خوانده نشد؛ هاست‌ها عمداً بررسی نشدند تا چیز سالمی پاک نشود.")
    items = [i for i in result["issues"] if i["code"].startswith(ORPHAN_CODES)]
    if not items:
        lines.append("\n✅ یتیمی پیدا نشد.")
    for n, i in enumerate(items, 1):
        lines.append(f"\n<b>{n}.</b> 🟡 <b>{esc(i['title'])}</b>")
        if i["detail"]:
            lines.append(f"<code>{esc(i['detail'])}</code>")
        if i["hint"]:
            lines.append(f"💡 {esc(i['hint'])}")
        lines.append(f"🧽 {esc(i['fix'])}" if i["fix"] else "✋ فقط گزارش؛ پاک‌سازی خودکار ندارد")
    return "\n".join(lines)


def format_result(result: dict[str, Any]) -> str:
    from .formatting import esc

    lines = ["🧭 <b>بررسی صفر تا صد</b>", ""]
    lines += [f"{mark} {name}" + (f" — {n} مورد" if n else "") for mark, name, n in result["sections"]]
    lines += ["", "📊 <b>اندازه‌گیری‌های انجام‌شده</b>"]
    lines += [f"• {esc(l)}" for l in measurements(result["report"])]
    if result.get("ignored"):
        lines.append(f"🙈 {result['ignored']} مورد نادیده‌گرفته‌شده (/ignored)")
    if not result["issues"]:
        lines.append("\n✅ ایرادی پیدا نشد؛ وضعیت نرمال است.")
    for num, i in enumerate(result["issues"], 1):
        lines.append(f"\n<b>{num}.</b> {'🔴' if i['severity'] == 'critical' else '🟡'} <b>{esc(i['title'])}</b>")
        if i["detail"]:
            lines.append(f"<code>{esc(i['detail'])}</code>")
        if i["hint"]:
            lines.append(f"💡 {esc(i['hint'])}")
        lines.append(f"🔧 {esc(i['fix'])}" if i["fix"] else "✋ نیاز به بررسی دستی")
        if i.get("symptoms"):
            lines.append(f"↳ علت اصلی {len(i['symptoms'])} علامت دیگر است: " + esc("؛ ".join(i["symptoms"][:3])))
    return "\n".join(lines)
