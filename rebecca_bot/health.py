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
    "net_node_port_closed": "از سرور نود فایروال و روشن بودن rebecca-node را بررسی کنید: ss -ltnp | grep <پورت>",
    "net_node_dns_failed": "رکورد DNS آدرس نود را بررسی کنید یا آن را با IP جایگزین کنید.",
    "net_node_slow": "کیفیت مسیر شبکه یا بار سرور نود را بررسی کنید (ping و mtr از پنل).",
    "port_in_use": "ss -ltnp | grep <پورت> را بزنید و پردازش قدیمی یا تکراری را پیدا کنید.",
    "log_port_in_use": "ss -ltnp | grep <پورت> را بزنید و پردازش قدیمی یا تکراری را پیدا کنید.",
    "orphan_xray": "Xray باقی‌مانده از نود حذف‌شده است؛ با تأیید شما متوقف می‌شود.",
    "orphan_agent": "ایجنت نود حذف‌شده هنوز اجراست؛ سرویس آن متوقف و غیرفعال می‌شود.",
    "orphan_unit": "سرویس یتیم هنوز enable است و با ریبوت برمی‌گردد؛ غیرفعال می‌شود.",
    "orphan_host": "این هاست به اینباندی اشاره می‌کند که روی هیچ نود فعالی نیست؛ با پاک‌سازی از سابسکریپشن کاربران حذف می‌شود.",
    "orphan_inbound": "اینباند در جدول پنل هست ولی روی هیچ نود فعالی سرو نمی‌شود؛ با پاک‌سازی حذف می‌شود.",
    "orphan_routing": "قانون روتینگ به اینباند/اوتباند ناموجود اشاره می‌کند؛ با اعتبارسنجی xray -test و بکاپ اصلاح می‌شود.",
    "stale_deleted_node_row": "ردیف نود حذف‌شده در دیتابیس باقی می‌ماند؛ مهم این است که سرویس/پردازش آن روی سرور خاموش باشد.",
    "orphan_check_incomplete": "کانفیگ Xray بعضی نودهای فعال خوانده نشد؛ ابتدا خطای کانفیگ همان نود را رفع کنید تا بررسی یتیم‌ها کامل شود.",
    "xray_unverified": "ps -o pid,ppid,args -p <pid> و systemctl status را ببینید؛ اگر از Rebecca نیست دست نزنید.",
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


IMPACTS: dict[str, str] = {
    "orphan_host": "کاربران این کانفیگ را در کلاینت «ناموجود» می‌بینند و سابسکریپشن خراب به نظر می‌رسد.",
    "orphan_inbound": "اینباند مرده در پنل و سابسکریپشن‌ها باقی می‌ماند و کاربران کانفیگ بی‌اثر دریافت می‌کنند.",
    "orphan_routing": "قانون روتینگ به اینباند/اوتباند حذف‌شده وصل است؛ ممکن است Xray خطا بدهد یا ترافیک مسیر درست نرود.",
    "orphan_agent": "ایجنت نود حذف‌شده هنوز اجراست، پورت و منابع سرور را اشغال می‌کند و با نود فعال تداخل پورت می‌سازد.",
    "orphan_xray": "Xray نود حذف‌شده هنوز روی پورت‌های قدیمی گوش می‌دهد؛ باعث تداخل پورت و خطای «پورت مشغول» می‌شود.",
    "orphan_unit": "سرویس یتیم با هر ریبوت دوباره بالا می‌آید و مشکل را برمی‌گرداند.",
    "duplicate_listener": "دو پردازش روی یک پورت گوش می‌دهند؛ ترافیک کاربران ممکن است به Xray اشتباه برود یا قطع شود.",
    "net_node_port_closed": "پنل نمی‌تواند به ایجنت نود وصل شود؛ کاربران این نود قطع هستند.",
    "net_node_dns_failed": "آدرس نود حل نمی‌شود؛ پنل و کاربران به این نود دسترسی ندارند.",
    "node_not_connected": "نود در پنل آفلاین است و کانفیگ‌هایش برای کاربران کار نمی‌کند.",
    "node_xray_not_running": "Xray نود اجرا نمی‌شود؛ کاربران این نود قطع هستند.",
    "tunnel_not_active": "تانل فعال نیست؛ ترافیک کاربران از مسیر خارج عبور نمی‌کند.",
    "tunnel_handshake_failed": "هندشیک تانل برقرار نمی‌شود؛ کاربران این مسیر قطع هستند.",
    "tunnel_peer_mismatch": "کانفیگ دو سمت تانل هم‌خوان نیست؛ اتصال برقرار نمی‌شود.",
    "panel_unreachable": "ربات به دیتابیس پنل دسترسی ندارد؛ بررسی‌های وابسته به پنل ممکن نیست.",
    "server_unreachable": "سرور از طریق SSH در دسترس نیست؛ همه بررسی‌ها و رفع‌های آن سرور ممکن نیست.",
    "health_disk": "با پر شدن دیسک، دیتابیس، لاگ‌ها و Xray از کار می‌افتند.",
    "health_memory": "کمبود حافظه باعث OOM و ری‌استارت شدن سرویس‌ها می‌شود.",
    "health_service": "سرویس حیاتی خراب است و بخشی از سرویس‌دهی مختل می‌شود.",
}


def impact_for(code: str) -> str:
    return IMPACTS.get(code) or IMPACTS.get(code.replace("oldlog_", "log_", 1), "")


def findings(probe: dict[str, Any]) -> list[tuple[str, str, str, str, str]]:
    """Return (severity, code, title, detail) for one server probe."""
    h = probe.get("health") or {}
    out: list[tuple[str, str, str, str, str]] = []

    def level(value: float, warn: float, crit: float, code: str, title: str, detail: str, target: str = "") -> None:
        if value >= warn:
            out.append(("critical" if value >= crit else "warn", code, title, detail, target))

    for d in h.get("disks") or []:
        level(d["used"], 90, 95, "health_disk", f"دیسک {d['mount']} {d['used']}٪ پر است", f"mount={d['mount']}", d["mount"])
    for d in h.get("inodes") or []:
        level(d["used"], 90, 95, "health_inode", f"inode مسیر {d['mount']} {d['used']}٪ پر است", f"mount={d['mount']}")
    total, avail = h.get("mem_total_kb") or 0, h.get("mem_available_kb")
    if total and avail is not None:
        used = round(100 * (1 - avail / total))
        level(used, 90, 97, "health_memory", f"حافظه {used}٪ مصرف شده", f"available={avail // 1024}MB")
    load, cpus = probe.get("loadavg"), h.get("cpus") or 0
    if load and cpus:
        level(load[1] / cpus, 2, 4, "health_load", "بار CPU بالاست", f"load5={load[1]} cpus={cpus}")
    if h.get("conntrack_max"):
        pct = round(100 * (h.get("conntrack_count") or 0) / h["conntrack_max"])
        level(pct, 80, 95, "health_conntrack", f"جدول conntrack {pct}٪ پر است", f"max={h['conntrack_max']}")
    if h.get("ntp_synced") == "no" and not h.get("virt"):
        out.append(("warn", "health_time", "ساعت سرور همگام نیست", "NTPSynchronized=no", ""))
    for s in h.get("bad_services") or []:
        # Only units the panel stack depends on; unrelated failed units (cloud-init, snapd...) are noise.
        if any(k in s["unit"] for k in ("rebecca", "xray", "backpack", "mysql", "mariadb", "nginx", "docker")):
            out.append(("critical", "health_service", f"سرویس {s['unit']} خراب یا متوقف است",
                        f"state={s['state']}", s["unit"]))
    for c in h.get("certs") or []:
        days = c["days_left"]
        if days < 14:
            title = "گواهی TLS منقضی شده" if days < 0 else f"گواهی TLS تا {days} روز دیگر منقضی می‌شود"
            out.append(("critical" if days < 3 else "warn", "health_cert", title, c["path"], c["path"]))
    for c in h.get("bad_containers") or []:
        out.append(("critical", "health_docker", f"کانتینر {c['name']} سالم نیست", c["status"], c["name"]))
    return out


def measure(probe: dict[str, Any], code: str, target: str) -> tuple[bool, str] | None:
    """Re-measure one check. None means it could not be measured (so nothing may be claimed)."""
    h = probe.get("health")
    if probe.get("probe_error") or not h:
        return None
    if code in ("health_disk", "health_inode"):
        for d in h.get("disks" if code == "health_disk" else "inodes") or []:
            if d["mount"] == target:
                return d["used"] < 90, f"{d['used']}٪"
        return None
    if code == "health_service":
        bad = {s["unit"] for s in h.get("bad_services") or []}
        return target not in bad, "فعال" if target not in bad else "هنوز خراب"
    if code == "health_docker":
        bad = {c["name"] for c in h.get("bad_containers") or []}
        return target not in bad, "سالم" if target not in bad else "هنوز خراب"
    if code == "health_time":
        return h.get("ntp_synced") != "no", f"NTP={h.get('ntp_synced') or '?'}"
    if code == "health_conntrack" and h.get("conntrack_max"):
        pct = round(100 * (h.get("conntrack_count") or 0) / h["conntrack_max"])
        return pct < 80, f"{pct}٪"
    if code == "health_cert":
        for c in h.get("certs") or []:
            if c["path"] == target:
                return c["days_left"] >= 14, f"{c['days_left']} روز"
    return None


def summary(probe: dict[str, Any]) -> str:
    """One line of real measurements, shown even when everything is normal."""
    h = probe.get("health") or {}
    if probe.get("probe_error") or not h:
        return "اندازه‌گیری نشد"
    parts = []
    if h.get("disks"):
        worst = max(h["disks"], key=lambda d: d["used"])
        parts.append(f"دیسک {worst['used']}٪")
    if h.get("mem_total_kb") and h.get("mem_available_kb") is not None:
        parts.append(f"رم {round(100 * (1 - h['mem_available_kb'] / h['mem_total_kb']))}٪")
    if probe.get("loadavg"):
        parts.append(f"بار {probe['loadavg'][1]}")
    if h.get("conntrack_max"):
        parts.append(f"conntrack {round(100 * (h.get('conntrack_count') or 0) / h['conntrack_max'])}٪")
    parts.append("ساعت ✔" if h.get("ntp_synced") != "no" else "ساعت ✘")
    return " · ".join(parts)
