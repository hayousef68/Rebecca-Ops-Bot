"""End-to-end check of the panel and servers, with per-issue fixes."""
from __future__ import annotations

import hashlib
import re
import shlex
import time
from typing import Any

from . import fixer, health, history, ops
from .config import panel_server
from .health import hint_for, impact_for

PANEL_HOST = "panel-host"
_UNIT = re.compile(r"^[A-Za-z0-9_.@:-]+$")

SECTIONS: list[tuple[str, tuple[str, ...]]] = [
    ("اتصال پنل و سرورها", ("server_", "servers_", "panel_unreachable", "net_")),
    ("سلامت سیستم (دیسک، رم، CPU، ساعت)", ("health_disk", "health_inode", "health_memory", "health_load", "health_conntrack", "health_time")),
    ("سرویس‌ها و کانتینرها", ("health_service", "health_docker")),
    ("گواهی TLS و phpMyAdmin", ("health_cert", "phpmyadmin_")),
    ("نودها و Xray", ("node_", "xray_", "inbound_", "outbound_", "config_", "duplicate_", "stuck_", "failed_")),
    ("نودها و Xray یتیم", ("orphan_", "xray_unverified", "stale_deleted", "deleted_", "config_inbound_extra")),
    ("تانل‌ها", ("tunnel_", "foreign_port")),
    ("لاگ‌ها", ("log_",)),
]
# Still meaningful when the panel database cannot be read.
_WITHOUT_PANEL = 4
# Fixes that cover several findings at once; all of them share one button/key.
_GLOBAL_KINDS = ("stuck", "orphans", "panel_orphans", "routing_orphans")


def server_for(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    if alias in cfg["servers"]:
        return {**cfg["servers"][alias], "alias": alias}
    return {**panel_server(cfg), "alias": alias}


def _section_for(code: str) -> int:
    for i, (_, prefixes) in enumerate(SECTIONS):
        if code.startswith(prefixes):
            return i
    return len(SECTIONS) - 1


def _plan(cfg: dict[str, Any], f: Any) -> tuple[str, str, str] | None:
    """Return (kind, human description, shell script) for a fixable finding."""
    code, target = f.code, f.target or ""
    if code == "health_service" and _UNIT.match(target):
        u = shlex.quote(target)
        return "shell", f"ری‌استارت سرویس {target}", (
            f"systemctl is-enabled -q {u} || {{ echo 'service is disabled'; exit 1; }}\n"
            f"systemctl reset-failed {u}; systemctl restart {u} && sleep 3 && systemctl is-active {u}"
        )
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
    if code in ("stuck_operation", "node_revision_mismatch"):
        return "stuck", "رفع عملیات گیرکرده همه نودها (و ری‌استارت ایجنت در صورت نیاز)", ""
    if code in ("orphan_agent", "orphan_xray", "orphan_unit") or (code == "duplicate_listener" and f.fixable):
        return "orphans", "توقف سرویس‌ها و پردازش‌های یتیم روی سرورها (نود حذف‌شده)", ""
    if code in ("orphan_host", "orphan_inbound"):
        return "panel_orphans", "حذف هاست‌ها و اینباندهای یتیم از پنل (با بکاپ)", ""
    if code == "orphan_routing":
        return "routing_orphans", "پاک‌سازی ارجاع‌های روتینگ ناموجود در کانفیگ نودها (با بکاپ و xray -test)", ""
    if code in ("tunnel_duplicate_ports", "tunnel_bind_errors") and f.server in cfg.get("servers", {}):
        return "dedupe", f"حذف پورت تکراری تانل {f.server}", ""
    if code == "tunnel_not_active" and f.server in cfg.get("servers", {}):
        unit = str(cfg["servers"][f.server].get("tunnel_unit") or "")
        if _UNIT.match(unit):
            return "shell", f"ری‌استارت تانل {unit}", (
                f"systemctl restart {shlex.quote(unit)} && sleep 3 && systemctl is-active {shlex.quote(unit)}"
            )
    return None


def _issue(cfg: dict[str, Any], f: Any) -> dict[str, Any]:
    plan = _plan(cfg, f)
    # Global fixes share one key so they are offered (and run) once.
    if plan and plan[0] in _GLOBAL_KINDS:
        ident = plan[0]
    else:
        # Log findings have no target; their title carries the unit name.
        unit = f.title if f.code.startswith("log_") else f.target
        ident = f"{f.code}|{f.server}|{f.node_id}|{unit}"
    return {
        "key": hashlib.sha1(ident.encode()).hexdigest()[:8],
        "severity": f.severity, "code": f.code, "title": f.title, "detail": str(f.detail)[:300],
        "server": f.server, "node_id": f.node_id,
        "section": _section_for(f.code),
        "impact": impact_for(f.code),
        "hint": hint_for(f.code), "fix": plan[1] if plan else None,
        "fix_kind": plan[0] if plan else None,
    }


_LAST: dict[str, Any] = {"time": 0.0, "result": None}


def cached(max_age: float) -> dict[str, Any] | None:
    return _LAST["result"] if time.time() - _LAST["time"] < max_age else None


def _health_line(report: Any) -> str:
    worst_disk = worst_mem = 0
    worst_load = 0.0
    for p in (report.host_probes or {}).values():
        h = p.get("health") or {}
        for d in h.get("disks") or []:
            worst_disk = max(worst_disk, int(d.get("used") or 0))
        if h.get("mem_total_kb") and h.get("mem_available_kb") is not None:
            worst_mem = max(worst_mem, round(100 * (1 - h["mem_available_kb"] / h["mem_total_kb"])))
        load = p.get("loadavg") or []
        cpus = h.get("cpus") or 0
        if load and cpus:
            worst_load = max(worst_load, round(load[1] / cpus, 2))
    parts = []
    if worst_disk:
        parts.append(f"بیشترین دیسک {worst_disk}٪")
    if worst_mem:
        parts.append(f"بیشترین رم {worst_mem}٪")
    if worst_load:
        parts.append(f"بار CPU {worst_load}")
    return " · ".join(parts)


def _section_details(cfg: dict[str, Any], report: Any) -> list[str]:
    """One short, evidence-based summary line per section (shown even when healthy)."""
    probes = report.host_probes or {}
    ok_servers = sum(1 for p in probes.values() if not p.get("probe_error"))
    total_servers = len(probes)
    panel_down = any(f.code == "panel_unreachable" for f in report.findings)
    details: list[str] = []

    details.append((f"پنل پاسخ نداد · {ok_servers}/{total_servers} سرور در دسترس" if panel_down
                    else f"پنل متصل · {ok_servers}/{total_servers} سرور در دسترس"))

    details.append(_health_line(report) or "داده سلامت ثبت نشد")

    bad_units = sum(len((p.get("health") or {}).get("bad_services") or []) for p in probes.values() if not p.get("probe_error"))
    bad_containers = sum(len((p.get("health") or {}).get("bad_containers") or []) for p in probes.values() if not p.get("probe_error"))
    details.append("سرویس‌های حیاتی سالم" if not bad_units and not bad_containers
                   else f"{bad_units} سرویس خراب · {bad_containers} کانتینر ناسالم")

    certs = [c for p in probes.values() for c in ((p.get("health") or {}).get("certs") or [])]
    min_days = min((c["days_left"] for c in certs), default=None)
    cert_txt = f"نزدیک‌ترین انقضای گواهی {min_days} روز" if min_days is not None else "گواهی بررسی نشد"
    pma = report.phpmyadmin or {}
    details.append(cert_txt + (" · phpMyAdmin فعال" if pma.get("enabled") else ""))

    nodes = report.active_nodes
    running = sum(1 for n in nodes if n.get("xray_status") == "running")
    net = report.net or {}
    reach = sum(1 for r in net.values() if r.get("open"))
    details.append(f"{len(nodes)} نود فعال · Xray {running}/{len(nodes)} · پورت باز {reach}/{len(net)}")

    if panel_down:
        details.append("نیازمند دیتابیس پنل")
    else:
        orph = getattr(report, "orphans", None) or {}
        if not orph.get("complete", True):
            details.append("بررسی ناقص: کانفیگ بعضی نودهای فعال خوانده نشد")
        else:
            hosts_n = len(orph.get("orphan_hosts") or [])
            inb_n = len(orph.get("orphan_inbounds") or [])
            rules_n = len(orph.get("orphan_rules") or [])
            proc_n = sum(1 for f in report.findings if f.code in ("orphan_agent", "orphan_xray", "orphan_unit", "xray_unverified", "duplicate_listener"))
            if not any((hosts_n, inb_n, rules_n, proc_n)):
                details.append("موردی نیست")
            else:
                details.append(f"{hosts_n} هاست · {inb_n} اینباند · {rules_n} قانون روتینگ · {proc_n} پردازش/سرویس")

    iran = [(a, s) for a, s in (cfg.get("servers") or {}).items() if s.get("role") == "iran"]
    active_tunnels = 0
    for alias, srv in iran:
        unit = srv.get("tunnel_unit") or ""
        if ((probes.get(alias) or {}).get("units") or {}).get(unit, {}).get("ActiveState") == "active":
            active_tunnels += 1
    details.append(f"{active_tunnels}/{len(iran)} تانل فعال")

    errors = getattr(report, "errors", []) or []
    details.append(f"{len(errors)} خطا در لاگ‌های ۲۴ ساعت اخیر" if errors else "خطایی در لاگ‌ها نیست")
    return details


def run(cfg: dict[str, Any], ssh: Any, panel: Any) -> dict[str, Any]:
    started = time.time()
    report = ops.get_report(cfg, ssh, panel, check_runtime=True)
    elapsed = time.time() - started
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
    orph_state = getattr(report, "orphans", None) or {}
    orph_incomplete = bool(orph_state) and not orph_state.get("complete", True)
    sections = []
    for i, (name, prefixes) in enumerate(SECTIONS):
        hits = [f for f in found if f.code.startswith(prefixes)]
        if any(f.severity == "critical" for f in hits):
            mark = "🔴"
        elif hits:
            mark = "🟡"
        elif (panel_down and i >= _WITHOUT_PANEL) or (i == 5 and orph_incomplete and not panel_down):
            mark = "⚪️"
        else:
            mark = "✅"
        sections.append((mark, name, len(hits)))
    issues: list[dict[str, Any]] = []
    for f in roots:
        item = _issue(cfg, f)
        item["symptoms"] = symptoms.get((f.code, f.server, f.node_id, f.target), [])
        issues.append(item)
    issues.sort(key=lambda i: (i.get("section", 99), 0 if i["severity"] == "critical" else 1, i["code"], i["title"]))
    orph = getattr(report, "orphans", None) or {}
    scope = {
        "servers": len(report.probes),
        "servers_ok": sum(1 for p in (report.probes or {}).values() if not p.get("probe_error")),
        "active_nodes": len(report.active_nodes),
        "deleted_nodes": len(orph.get("deleted_nodes") or []) if orph else len([n for n in report.nodes if n.get("status") == "deleted"]),
        "inbounds": orph.get("inbounds_total", 0),
        "hosts": orph.get("hosts_total", 0),
    }
    result = {
        "report": report, "ignored": len(ignored), "sections": sections,
        "section_details": _section_details(cfg, report), "issues": issues,
        "scope": scope, "duration": round(elapsed, 1), "generated_at": time.time(),
    }
    _LAST.update(time=time.time(), result=result)
    return result


def apply(cfg: dict[str, Any], ssh: Any, panel: Any, keys: list[str]) -> list[str]:
    """Fix the given issues, then re-check and say what is really resolved."""
    result = run(cfg, ssh, panel)
    report = result["report"]
    wanted = set(keys)
    todo: dict[str, tuple[list[Any], dict[str, Any], tuple[str, str, str]]] = {}
    for f in report.findings:
        item = _issue(cfg, f)
        if item["key"] in wanted and item["fix"]:
            plan = _plan(cfg, f)
            if plan is None:
                continue
            todo.setdefault(item["key"], ([], item, plan))[0].append(f)
    if not todo:
        return ["موردی برای رفع پیدا نشد (احتمالاً قبلاً رفع شده است)."]
    lines: list[str] = []
    for key, (findings, item, plan) in todo.items():
        kind, label, script = plan
        f0 = findings[0]
        try:
            if kind == "shell":
                res = ssh.run(server_for(cfg, f0.server), script, timeout=180)
                out = (res.stdout + res.stderr).strip()[-300:]
                lines.append(f"{label}: دستور {'بدون خطا اجرا شد' if res.rc == 0 else 'با خطا تمام شد'} {out} — نتیجهٔ واقعی در بررسی مجدد:")
            elif kind == "node":
                lines.append(f"{label}: {fixer.restart_node_agent(cfg, ssh, report, f0.node_id)}")
            elif kind == "stuck":
                lines += fixer.fix_stuck_operations(cfg, ssh, panel, report)
            elif kind == "orphans":
                lines += fixer.fix_orphan_services(cfg, ssh, report)
            elif kind == "panel_orphans":
                lines += fixer.fix_panel_orphans(cfg, ssh, panel, report)
            elif kind == "routing_orphans":
                lines += fixer.fix_orphan_routing(cfg, ssh, panel, report)
            else:
                lines += fixer.dedupe_tunnel_ports(cfg, ssh, f0.server)
        except Exception as exc:  # noqa: BLE001
            lines.append(f"{label}: خطا {exc}")
    after = ops.get_report(cfg, ssh, panel, check_runtime=True)
    still = {_issue(cfg, f)["key"]: f for f in after.findings}
    panel_down = any(f.code == "panel_unreachable" for f in after.findings)
    unreachable = {f.server for f in after.findings if f.code == "server_unreachable"}
    for key, (findings, item, plan) in todo.items():
        f = findings[0]
        extra = f" و {len(findings) - 1} مورد مشابه" if len(findings) > 1 else ""
        probe = after.host_probes.get(f.server or "", {})
        measured = health.measure(probe, f.code, f.target) if f.code.startswith("health_") else None
        if key in still:
            lines.append(f"❌ هنوز باقی است: {item['title']}{extra} (الان: {still[key].detail})")
        elif measured is not None:
            ok, value = measured
            lines.append(f"{'✅ برطرف شد' if ok else '❌ هنوز باقی است'}: {item['title']}{extra} — اندازه‌گیری مجدد: {value}")
        elif f.server in unreachable or (panel_down and f.node_id is not None) or f.code.startswith("health_"):
            lines.append(f"❓ نامشخص: {item['title']}{extra} — بعد از رفع، سرور قابل اندازه‌گیری نبود؛ /check را دوباره بزنید.")
        else:
            lines.append(f"✅ برطرف شد: {item['title']}{extra} (در بررسی مجدد دیده نشد)")
    return lines


def measurements(report: Any) -> list[str]:
    """Real numbers behind the verdict, so a normal state is visible, not assumed."""
    out = [f"{alias}: {health.summary(p)}" for alias, p in report.host_probes.items()]
    if any(f.code == "panel_unreachable" for f in report.findings):
        out.append("دیتابیس پنل: پاسخ نداد")
    else:
        orph = getattr(report, "orphans", None) or {}
        out.append(f"دیتابیس پنل: پاسخ داد ({len(report.active_nodes)} نود فعال)")
        out.append(
            f"پنل: {len([n for n in report.nodes if n.get('status') == 'deleted'])} نود حذف‌شده · "
            f"{orph.get('inbounds_total', 0)} اینباند · {orph.get('hosts_total', 0)} هاست · "
            f"{len(orph.get('active_tags') or [])} تگ فعال روی نودها"
        )
        out.append(
            f"ارجاعات یتیم: {len(orph.get('orphan_hosts') or [])} هاست · "
            f"{len(orph.get('orphan_inbounds') or [])} اینباند · {len(orph.get('orphan_rules') or [])} قانون روتینگ"
        )
    for n in report.active_nodes:
        net = report.net.get(n["id"])
        link = "—" if not net else (f"پورت باز {net['ms']}ms" if net.get("open") else "پورت بسته")
        out.append(f"نود {n['id']} ({n['name']}): {n['status']}، Xray {n['xray_status']}، {link}")
    return out


def format_result(result: dict[str, Any]) -> str:
    from .formatting import esc

    issues = result["issues"]
    scope = result.get("scope") or {}
    crit = [i for i in issues if i["severity"] == "critical"]
    warn = [i for i in issues if i["severity"] == "warn"]
    fixable = [i for i in issues if i.get("fix")]

    lines = ["🧭 <b>گزارش تشخیص جامع پنل و سرورها</b>"]
    meta = []
    if result.get("generated_at"):
        meta.append(time.strftime("%Y-%m-%d %H:%M", time.localtime(result["generated_at"])))
    if result.get("duration") is not None:
        meta.append(f"مدت {result['duration']:.1f} ثانیه")
    if meta:
        lines.append("🕒 " + " · ".join(meta))
    lines.append(
        f"📡 دامنه بررسی: {scope.get('servers', 0)} سرور · {scope.get('active_nodes', 0)} نود فعال · "
        f"{scope.get('deleted_nodes', 0)} نود حذف‌شده · {scope.get('inbounds', 0)} اینباند · {scope.get('hosts', 0)} هاست"
    )
    lines.append("")
    if not issues:
        lines.append("🏁 <b>نتیجه: ✅ سالم</b> — هیچ ایراد بحرانی یا هشداری پیدا نشد.")
    elif crit:
        lines.append(f"🏁 <b>نتیجه: 🔴 نیازمند اقدام</b> — {len(crit)} بحرانی، {len(warn)} هشدار")
    else:
        lines.append(f"🏁 <b>نتیجه: 🟡 قابل قبول با هشدار</b> — {len(warn)} هشدار")
    if fixable:
        lines.append(f"🔧 {len(fixable)} مورد قابل رفع خودکار (فقط با تأیید شما اجرا می‌شود)")
    if crit:
        lines.append("⚠️ <b>بحرانی‌ها:</b> " + esc("؛ ".join(i["title"] for i in crit[:3])))
    lines.append("")
    lines.append("📋 <b>وضعیت بخش‌ها</b>")
    details = result.get("section_details") or []
    for idx, (mark, name, n) in enumerate(result["sections"]):
        suffix = f" — {n} مورد" if n else ""
        det = f" · {esc(details[idx])}" if idx < len(details) and details[idx] else ""
        lines.append(f"{mark} {esc(name)}{suffix}{det}")
    if result.get("ignored"):
        lines.append(f"🙈 {result['ignored']} مورد نادیده‌گرفته‌شده (/ignored)")

    if issues:
        lines.append("")
        lines.append("🔎 <b>جزئیات یافته‌ها (به ترتیب اهمیت)</b>")
        current = None
        for num, i in enumerate(issues, 1):
            si = i.get("section", 0)
            if si != current:
                current = si
                lines.append(f"\n<b>— {esc(SECTIONS[si][0])} —</b>")
            icon = "🔴" if i["severity"] == "critical" else "🟡"
            lines.append(f"<b>{num}.</b> {icon} <b>{esc(i['title'])}</b>")
            if i.get("impact"):
                lines.append(f"📌 تاثیر: {esc(i['impact'])}")
            if i["detail"]:
                lines.append(f"🔍 شاهد: <code>{esc(i['detail'])}</code>")
            if i["hint"]:
                lines.append(f"💡 راه‌حل: {esc(i['hint'])}")
            lines.append(f"🔧 {esc(i['fix'])}" if i["fix"] else "✋ نیاز به بررسی دستی")
            if i.get("symptoms"):
                lines.append(
                    f"↳ علت اصلی {len(i['symptoms'])} علامت دیگر است: " + esc("؛ ".join(i["symptoms"][:3]))
                )
    lines += ["", "📊 <b>اندازه‌گیری‌های انجام‌شده</b>"]
    lines += [f"• {esc(l)}" for l in measurements(result["report"])]
    return "\n".join(lines)
