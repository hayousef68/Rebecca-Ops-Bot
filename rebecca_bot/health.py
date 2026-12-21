"""Read-only server health findings and troubleshooting hints."""
from __future__ import annotations

from typing import Any

HINTS: dict[str, str] = {
    "server_unreachable": "IP، پورت SSH، رمز و فایروال را بررسی کنید؛ از کنسول دیتاسنتر روشن بودن سرور را ببینید.",
    "health_disk": "با du -xh / --max-depth=2 | sort -h جای پرشده را پیدا کنید؛ لاگ‌ها: journalctl --vacuum-size=500M",
    "health_inode": "تعداد فایل‌ها زیاد است: df -i و پوشه‌های session/cache/log را بررسی کنید.",
    "health_memory": "با ps aux --sort=-rss | head پردازش پرمصرف را ببینید؛ swap اضافه کنید.",
    "health_load": "با top پردازش پرمصرف CPU را پیدا کنید.",
    "health_conntrack": "مقدار net.netfilter.nf_conntrack_max را بالا ببرید و اتصال‌های غیرعادی را بررسی کنید.",
    "health_time": "timedatectl set-ntp true ؛ ساعت نادرست باعث خطای TLS و پروتکل‌های Xray می‌شود.",
    "health_service": "journalctl -u <سرویس> -n 100 --no-pager و systemctl status <سرویس>",
    "health_docker": "docker logs --tail 100 <کانتینر>",
    "health_cert": "گواهی را تمدید کنید (certbot renew یا acme.sh) و سرویس را ری‌استارت کنید.",
    "node_not_connected": "سرویس rebecca-node و باز بودن پورت ایجنت از سمت پنل را بررسی کنید.",
    "node_xray_not_running": "لاگ ایجنت نود را ببینید و کانفیگ را با xray -test بسنجید.",
    "tunnel_not_active": "journalctl -u <واحد تانل> -n 100",
    "tunnel_handshake_failed": "addr و token دو سمت تانل و باز بودن پورت در فایروال خارج را بررسی کنید.",
    "log_panel_db_error": "وضعیت MySQL/MariaDB، رمز کاربر دیتابیس و فضای دیسک پنل را بررسی کنید.",
    "log_oom": "کمبود RAM یا پر شدن conntrack: free -h و dmesg -T",
    "log_node_grpc": "پورت api/agent نود و فایروال بین پنل و نود را بررسی کنید.",
}


def hint_for(code: str) -> str:
    return HINTS.get(code) or HINTS.get(code.replace("oldlog_", "log_", 1), "")


def findings(probe: dict[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """Return (severity, code, title, detail) for one server probe."""
    h = probe.get("health") or {}
    out: list[tuple[str, str, str, str, str]] = []

    def level(value: float, warn: float, crit: float, code: str, title: str, detail: str, target: str = "") -> None:
        if value >= warn:
            out.append(("critical" if value >= crit else "warn", code, title, detail, target))

    for d in h.get("disks") or []:
        level(d["used"], 85, 95, "health_disk", f"دیسک {d['mount']} {d['used']}٪ پر است", f"mount={d['mount']}", d["mount"])
    for d in h.get("inodes") or []:
        level(d["used"], 85, 95, "health_inode", f"inode مسیر {d['mount']} {d['used']}٪ پر است", f"mount={d['mount']}")
    total, avail = h.get("mem_total_kb") or 0, h.get("mem_available_kb")
    if total and avail is not None:
        used = round(100 * (1 - avail / total))
        level(used, 90, 97, "health_memory", f"حافظه {used}٪ مصرف شده", f"available={avail // 1024}MB")
    load, cpus = probe.get("loadavg"), h.get("cpus") or 0
    if load and cpus:
        level(load[1] / cpus, 1.5, 3, "health_load", "بار CPU بالاست", f"load5={load[1]} cpus={cpus}")
    if h.get("conntrack_max"):
        pct = round(100 * (h.get("conntrack_count") or 0) / h["conntrack_max"])
        level(pct, 80, 95, "health_conntrack", f"جدول conntrack {pct}٪ پر است", f"max={h['conntrack_max']}")
    if h.get("ntp_synced") == "no":
        out.append(("warn", "health_time", "ساعت سرور همگام نیست", "NTPSynchronized=no", ""))
    for s in h.get("bad_services") or []:
        relevant = any(k in s["unit"] for k in ("rebecca", "xray", "backpack", "mysql", "mariadb", "nginx", "docker"))
        out.append(("critical" if relevant else "warn", "health_service",
                    f"سرویس {s['unit']} خراب است یا مدام ری‌استارت می‌شود", f"state={s['state']}", s["unit"]))
    for c in h.get("certs") or []:
        days = c["days_left"]
        if days < 14:
            title = "گواهی TLS منقضی شده" if days < 0 else f"گواهی TLS تا {days} روز دیگر منقضی می‌شود"
            out.append(("critical" if days < 3 else "warn", "health_cert", title, c["path"], c["path"]))
    for c in h.get("bad_containers") or []:
        out.append(("critical", "health_docker", f"کانتینر {c['name']} سالم نیست", c["status"], c["name"]))
    return out
