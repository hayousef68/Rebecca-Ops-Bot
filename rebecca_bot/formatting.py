from __future__ import annotations

import html
from typing import Any

from . import phpmyadmin as pma
from . import wireguard as wg
from .health import hint_for


def esc(value: Any) -> str:
    return html.escape(str(value), quote=False)


def split_text(text: str, limit: int = 3900) -> list[str]:
    if len(text) <= limit:
        return [text]
    chunks: list[str] = []
    cur = ""
    lines: list[str] = []
    for line in text.split("\n"):
        while len(line) > limit:  # a single oversized line would be rejected by Telegram
            cut = line.rfind(" ", 1, limit)
            cut = cut if cut > 0 else limit
            lines.append(line[:cut])
            line = line[cut:].lstrip(" ")
        lines.append(line)
    for line in lines:
        if len(cur) + len(line) + 1 > limit:
            if cur:
                chunks.append(cur)
            cur = line
        else:
            cur = f"{cur}\n{line}" if cur else line
    if cur:
        chunks.append(cur)
    return chunks


def format_errors(events: list[Any], findings: list[Any] | None = None) -> str:
    problems = [f for f in findings or [] if str(f.code).startswith(("health_", "server_", "servers_", "panel_unreachable"))]
    head: list[str] = []
    for f in problems:
        head.append(f"{'🔴' if f.severity == 'critical' else '🟡'} <b>{esc(f.title)}</b>")
        if hint_for(f.code):
            head.append(f"   💡 {esc(hint_for(f.code))}")
    if head:
        head = ["🖥 <b>مشکلات سرور</b>", *head, ""]
        if not events:
            return "\n".join(head)
    if not events:
        return "✅ خطایی در لاگ‌های پنل، نودها، Xray و تانل‌ها پیدا نشد."
    icon = {"critical": "🔴", "warn": "🟡", "info": "🔵"}
    lines = [*head, "🧾 <b>خطاهای شناسایی‌شده در لاگ‌ها</b>", ""]
    for ev in events:
        fix = " 🔧 قابل رفع خودکار" if ev.fix_kind else ""
        old = " (قدیمی)" if getattr(ev, "stale", False) else ""
        lines.append(f"{icon.get(ev.severity, '•')} <b>{esc(ev.title)}</b>{old}{fix}")
        if hint_for(f"log_{ev.code}"):
            lines.append(f"   💡 {esc(hint_for('log_' + ev.code))}")
        lines.append(f"   سرور/واحد: <code>{esc(ev.server)} / {esc(ev.unit)}</code> | تکرار: <b>{ev.count}</b>")
        if ev.last_line:
            last = ev.last_line.replace("\n", " ")
            lines.append(f"   آخرین خط: <code>{esc(last[:220])}</code>")
    return "\n".join(lines)


def format_phpmyadmin(data: dict[str, Any] | None) -> str:
    d = data or {}
    if not d:
        return "ℹ️ هنوز بررسی phpMyAdmin انجام نشده است."
    lines = ["🔐 <b>وضعیت phpMyAdmin پنل</b>", ""]
    lines.append(f"• وضعیت در تنظیمات: <b>{'فعال' if d.get('enabled') else 'غیرفعال'}</b>")
    lines.append(f"• پورت تنظیمشده: <code>{esc(d.get('port') or '-')}</code> | gateway: <code>{esc(d.get('gateway_port') or '-')}</code> | مسیر: <code>{esc(d.get('path') or '-')}</code>")

    listeners = d.get("gateway_listeners") or d.get("listeners") or []
    if listeners:
        owners = ", ".join(
            f"{l.get('process') or '?'}[pid={l.get('pid') or 0},unit={l.get('unit') or '-'}]"
            for l in listeners[:4]
        )
        lines.append(f"• شنودکننده: ✅ <code>{esc(owners)}</code>")
    else:
        lines.append("• شنودکننده: ❌ پورتی یافت نشد")

    services = d.get("services") or {}
    active = [k for k, v in services.items() if v == "active"]
    inactive = [f"{k}={v}" for k, v in services.items() if v != "active"]
    lines.append(f"• سرویس‌های فعال: <code>{esc(', '.join(active) or '-')}</code>")
    if inactive:
        lines.append(f"• سرویس‌های غیرفعال: <code>{esc(', '.join(inactive))}</code>")

    http = d.get("http") or {}
    local = http.get("local") or {}
    public = http.get("public") or {}
    lines.append(f"• HTTP محلی: <code>{esc(local.get('code') or '-')}</code>")
    if d.get("public_url"):
        lines.append(f"• URL عمومی: <code>{esc(d.get('public_url'))}</code>")
        lines.append(f"• HTTP عمومی: <code>{esc(public.get('code') or '-')}</code>")
    if d.get("login_mode"):
        lines.append(f"• حالت ورود: <code>{esc(d.get('login_mode'))}</code>")

    items = pma.findings(d)
    if items:
        lines.append("\n⚠️ <b>نتیجه بررسی:</b>")
        icon = {"critical": "🔴", "warn": "🟡", "info": "🔵"}
        for item in items[:12]:
            lines.append(f"{icon.get(item['severity'], '•')} {esc(item['title'])}")
            if item.get("detail"):
                lines.append(f"   <code>{esc(item['detail'][:180])}</code>")
    else:
        lines.append("\n✅ مشکلی در phpMyAdmin پیدا نشد.")
    return "\n".join(lines)


def format_heal(result: dict[str, Any], remaining: Any | None = None) -> str:
    lines = ["🩹 <b>نتیجه رفع خودکار</b>"]
    actions = result.get("actions") or []
    if actions:
        for a in actions:
            lines.append(f"• {esc(a)}")
    else:
        lines.append("• تغییری لازم نبود.")
    manual = result.get("manual") or []
    if manual:
        lines.append("\n⚠️ <b>نیاز به تصمیم/بررسی دستی:</b>")
        for m in manual[:15]:
            lines.append(f"• {esc(m)}")
    if remaining is not None:
        c = remaining.counts()
        lines.append(f"\n📊 وضعیت بعد از رفع: 🔴 {c.get('critical', 0)} | 🟡 {c.get('warn', 0)} | 🔵 {c.get('info', 0)}")
    return "\n".join(lines)


def format_audit(report: Any) -> str:
    c = report.counts()
    lines = [
        "🩺 <b>گزارش بررسی کامل</b>",
        f"🔴 بحرانی: <b>{c.get('critical', 0)}</b> | 🟡 هشدار: <b>{c.get('warn', 0)}</b> | 🔵 اطلاع: <b>{c.get('info', 0)}</b>",
        "",
    ]
    pma_data = getattr(report, "phpmyadmin", None)
    if pma_data:
        pma_bad = [f for f in report.findings if str(f.code).startswith("phpmyadmin_")]
        pma_icon = "✅" if not pma_bad else "⚠️"
        local_code = ((pma_data.get("http") or {}).get("local") or {}).get("code") or "-"
        lines.append(
            f"{pma_icon} phpMyAdmin: <b>{'فعال' if pma_data.get('enabled') else 'غیرفعال'}</b> | "
            f"پورت <code>{esc(pma_data.get('port') or '-')}</code>/gateway <code>{esc(pma_data.get('gateway_port') or '-')}</code> | HTTP محلی <code>{esc(local_code)}</code>"
        )
        lines.append("")
    if not report.findings:
        lines.append("✅ هیچ مشکلی پیدا نشد.")
        return "\n".join(lines)

    order = {"critical": 0, "warn": 1, "info": 2}
    icon = {"critical": "🔴", "warn": "🟡", "info": "🔵"}
    findings = sorted(report.findings, key=lambda f: (order.get(f.severity, 9), f.code))
    for f in findings:
        fix = " 🔧" if f.fixable else ""
        lines.append(f"{icon.get(f.severity, '•')} <b>{esc(f.title)}</b>{fix}")
        if f.detail:
            detail = str(f.detail).replace("\n", " ")
            if len(detail) > 220:
                detail = detail[:217] + "..."
            lines.append(f"   <code>{esc(detail)}</code>")
        if hint_for(f.code):
            lines.append(f"   💡 {esc(hint_for(f.code))}")
    return "\n".join(lines)


def format_nodes(nodes: list[dict[str, Any]], runtime: dict[int, dict[str, Any]] | None = None) -> str:
    runtime = runtime or {}
    lines = ["🖥 <b>نودهای پنل</b>"]
    for n in nodes:
        mark = "✅" if n["status"] == "connected" and n["xray_status"] == "running" else ("🗑" if n["status"] == "deleted" else "⚠️")
        rev = f"{n['applied_revision']}/{n['desired_revision']}"
        lines.append(
            f"{mark} <b>#{n['id']} {esc(n['name'])}</b> — {esc(n['address'])}:{n['port']} | "
            f"{esc(n['status'])}/{esc(n['xray_status'])} | rev {rev}"
        )
        info = runtime.get(n["id"])
        if info and info.get("server"):
            ag = info.get("agent")
            xr = info.get("xray")
            lines.append(
                f"   agent_pid={ag['pid'] if ag else '-'} xray_pid={xr['pid'] if xr else '-'} unit={esc(info.get('unit') or '-')}"
            )
    return "\n".join(lines)


def format_ports(matrix: dict[str, Any], ignored: set[int] | None = None) -> str:
    ignored = ignored or set()
    lines = ["🔌 <b>ماتریس پورت‌ها</b>"]
    foreign = matrix.get("foreign", {})
    iran = matrix.get("iran", {})
    for alias, data in foreign.items():
        ports = " ".join(str(p) for p in data.get("ports", []))
        lines.append(f"\n🌍 <b>{esc(alias)}</b> ({esc(data.get('host'))}) Xray: <code>{esc(ports)}</code>")
    for alias, data in iran.items():
        cfg = " ".join(str(p) for p in data.get("config_ports", []))
        lis = " ".join(str(p) for p in data.get("listening", []))
        lines.append(f"\n🇮🇷 <b>{esc(alias)}</b> ({esc(data.get('host'))}) tunnel→{esc(data.get('pair'))}")
        lines.append(f"   config: <code>{esc(cfg)}</code>")
        lines.append(f"   listen: <code>{esc(lis)}</code>")
        pair_ports = set(foreign.get(data.get("pair"), {}).get("ports", []))
        missing = sorted(p for p in pair_ports if p not in set(data.get("config_ports", [])) and p not in ignored)
        if missing:
            lines.append(f"   ⚠️ روی خارج هست ولی فوروارد نشده: <code>{esc(' '.join(str(p) for p in missing))}</code>")
    if ignored:
        lines.append(f"\nℹ️ پورت‌های نادیده‌گرفته‌شده (طبق کانفیگ): <code>{esc(' '.join(str(p) for p in sorted(ignored)))}</code>")
    return "\n".join(lines)


def format_inbounds(inbounds: list[dict[str, Any]], hosts: list[dict[str, Any]]) -> str:
    by_tag: dict[str, list[dict[str, Any]]] = {}
    for h in hosts:
        by_tag.setdefault(h["inbound_tag"], []).append(h)
    lines = [f"📥 <b>اینباندهای پنل</b> ({len(inbounds)})"]
    for i in inbounds:
        hs = by_tag.get(i["tag"], [])
        addrs = ", ".join(sorted({h["address"] for h in hs})) or "-"
        lines.append(f"• <b>{esc(i['tag'])}</b> (id={i['id']}) ← {esc(addrs)}")
    return "\n".join(lines)


def format_outbounds(cfg: dict[str, Any], node_id: int) -> str:
    lines = [f"📤 <b>اوتباندها و روتینگ نود {node_id}</b>"]
    for ob in cfg.get("outbounds", []) or []:
        proto = ob.get("protocol", "?")
        extra = ""
        if proto == "wireguard":
            s = ob.get("settings") or {}
            eps = [p.get("endpoint") for p in s.get("peers", [])]
            extra = f" endpoint={','.join(str(e) for e in eps)}"
        lines.append(f"• <b>{esc(ob.get('tag'))}</b> [{esc(proto)}]{esc(extra)}")
    lines.append("\n🧭 <b>روتینگ:</b>")
    for rule in (cfg.get("routing") or {}).get("rules", []) or []:
        it = rule.get("inboundTag")
        if isinstance(it, str):
            it = [it]
        if it:
            lines.append(f"• {esc(', '.join(it))} → <b>{esc(rule.get('outboundTag'))}</b>")
        else:
            lines.append(f"• {esc({k: v for k, v in rule.items() if k != 'type'})} → <b>{esc(rule.get('outboundTag'))}</b>")
    issues = wg.config_link_issues(cfg)
    if issues:
        lines.append("\n⚠️ مشکلات کانفیگ:")
        for issue in issues[:10]:
            lines.append(f"• {esc(issue)}")
    return "\n".join(lines)


def format_wg_result(res: dict[str, Any]) -> str:
    ok = "✅" if res.get("ok") else "⚠️"
    lines = [
        f"{ok} <b>اوتباند WireGuard اعمال شد</b>" if res.get("ok") else f"{ok} <b>اوتباند ذخیره شد ولی تأیید زنده کامل نیست</b>",
        f"• نود: <b>{res.get('node_id')}</b>",
        f"• تگ: <code>{esc(res.get('tag'))}</code> ({esc(res.get('outbound_action'))})",
    ]
    if res.get("port"):
        lines.append(f"• پورت: <b>{res.get('port')}</b> → inbound: <code>{esc(', '.join(res.get('inbound_tags') or []))}</code>")
    else:
        lines.append("• روتینگ: فقط اوتباند اضافه شد (بدون تغییر روتینگ)")
    lines.append(f"• revision: desired={res.get('desired')} applied={res.get('applied')}")
    if res.get("restarted_agent"):
        lines.append("• ایجنت برای اعمال کانفیگ ری‌استارت شد")
    if res.get("live_outbounds"):
        live = "✅" if res.get("tag") in res["live_outbounds"] else "❌"
        lines.append(f"• تأیید زنده: {live}")
    lines.append(f"• بکاپ: <code>{esc(res.get('backup_local'))}</code>")
    if res.get("backup_remote"):
        lines.append(f"• بکاپ سرور: <code>{esc(res.get('backup_remote'))}</code>")
    return "\n".join(lines)
