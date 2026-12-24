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
    "xray_unverified": "ps -o pid,ppid,args -p <pid> و systemctl status را ببینید؛ اگر از Rebecca نیست دست نزنید.",
    "ghost_host": "این هاست در اشتراک کاربران می‌آید ولی اینباندش روی هیچ نود فعالی نیست؛ حذفش کلاینت‌ها را از ناموجودها پاک می‌کند.",
    "ghost_unit": "سرویس نود حذف‌شده است و بعد از ری‌بوت دوباره بالا می‌آید و پورت را اشغال می‌کند.",
    "panel_inbound_missing": "ردیف اینباندهای قدیمی در پنل است؛ برای ایمنی خودکار پاک نمی‌شود (روی تنظیمات کاربران اثر دارد).",
    "panel_not_listening": "سرویس پنل خاموش است یا روی پورت دیگری گوش می‌دهد؛ journalctl -u rebecca -n 80 را ببینید.",
    "panel_unhealthy": "متن خطا از سلامت‌سنج خود پنل است (شامل ping دیتابیس)؛ دیتابیس و فضای دیسک را بررسی کنید.",
    "panel_slow": "پنل جواب می‌دهد ولی کند است؛ بار CPU/رم و دیتابیس را ببینید.",
    "panel_sqlite_missing": "مسیر SQLALCHEMY_DATABASE_URL در /opt/rebecca/.env را با فایل واقعی مقایسه کنید (بازیابی بکاپ؟).",
    "panel_sqlite_wal_large": "پنل را ری‌استارت کنید تا checkpoint انجام شود و فایل WAL کوچک شود.",
    "panel_db_failure": "خطای دیتابیس در لاگ پنل؛ SQLite: قفل/دسترسی فایل، MySQL: رمز و تعداد اتصال‌ها.",
    "panel_node_health_sweep": "بعضی نودها به بررسی سلامت پاسخ نداده‌اند؛ نودهای قطع را در /check ببینید.",
    "panel_node_gave_up": "پنل بعد از چند تلاش از رساندن تغییر به نود ناامید شد؛ ارتباط نود را درست و عملیات را دوباره صف کنید.",
    "panel_node_sync_failed": "همگام‌سازی نودها خطا دارد؛ معمولاً ریشه‌اش دیتابیس یا نود قطع است.",
    "panel_usage_failed": "ثبت مصرف شکست خورده؛ اگر ادامه دارد دیتابیس و اتصال نودها را بررسی کنید.",
    "panel_cert_renewal": "تمدید گواهی پنل شکست خورده؛ دامنه و پورت 80 و certbot را بررسی کنید.",
    "go_panic": "برنامه Go کرش کرده؛ بخش اطراف stack trace را در journalctl بخوانید و آن را گزارش دهید.",
    "db_connections_high": "پنل تا ۶۴ اتصال باز می‌کند؛ max_connections را در my.cnf بالا ببرید (نصب‌کننده ۲۰۰ می‌گذارد) و برنامه‌های دیگرِ متصل به دیتابیس را بررسی کنید.",
    "db_connections_exhausted": "علت «Too many connections» در لاگ‌ها همین است؛ max_connections را بالا ببرید.",
    "db_binlog_large": "binary log دیسک را پر می‌کند. نصب‌کنندهٔ Rebecca آن را خاموش می‌کند (skip-log-bin)؛ همان را در تنظیمات MySQL بگذارید و با PURGE BINARY LOGS فایل‌های قدیمی را پاک کنید.",
    "health_cert": "گواهی را تمدید کنید (certbot renew یا acme.sh) و سرویس را ری‌استارت کنید.",
    "node_not_connected": "سرویس rebecca-node و باز بودن پورت ایجنت از سمت پنل را بررسی کنید.",
    "node_xray_not_running": "لاگ ایجنت نود را ببینید و کانفیگ را با xray -test بسنجید.",
    "tunnel_not_active": "journalctl -u <واحد تانل> -n 100",
    "tunnel_handshake_failed": "addr و token دو سمت تانل و باز بودن پورت در فایروال خارج را بررسی کنید.",
    "log_panel_db_error": "وضعیت MySQL/MariaDB، رمز کاربر دیتابیس و فضای دیسک پنل را بررسی کنید.",
    "log_oom": "کمبود RAM یا پر شدن conntrack: free -h و dmesg -T",
    "log_node_grpc": "پورت api/agent نود و فایروال بین پنل و نود را بررسی کنید.",
    "node_agent_degraded": "پیام نود در ستون message آمده؛ ایجنت را ری‌استارت کنید و لاگ rebecca-node را ببینید.",
    "cfg_invalid_structure": "کانفیگ ذخیره‌شده ناقص است (inbounds/outbounds ندارد)؛ در داشبورد بخش Xray آن را بازبینی و ذخیره کنید.",
    "cfg_inbound_tag_missing": "همهٔ اینباندها باید تگ یکتا داشته باشند؛ تگ خالی را در کانفیگ Xray پر کنید.",
    "cfg_inbound_tag_invalid": "کاراکتر کاما در تگ اینباند مجاز نیست؛ نام تگ را در کانفیگ Xray عوض کنید.",
    "cfg_duplicate_inbound_tag": "تگ اینباند تکراری است و Xray کانفیگ را رد می‌کند؛ تگ‌ها را یکتا کنید.",
    "cfg_duplicate_outbound_tag": "تگ اوتباند تکراری است؛ در کانفیگ Xray تگ‌ها را یکتا کنید.",
    "cfg_outbound_tag_missing": "یک اوتباند بدون تگ در کانفیگ هست؛ تگ برایش بگذارید.",
    "cfg_inbound_invalid": "پیام دقیق اعتبارسنجی خود پنل در جزئیات آمده؛ همان مورد (پورت، flow، REALITY، Shadowsocks 2022، شبکه) را در کانفیگ Xray اصلاح کنید.",
    "cfg_duplicate_port": "دو اینباند روی یک پورت در یک کانفیگ گوش می‌دهند؛ یکی را تغییر دهید یا fallback درست کنید.",
    "cfg_routing_missing_outbound": "قانون روتینگ به اوتباندی اشاره می‌کند که در کانفیگ نیست؛ Xray آن را رد می‌کند یا ترافیک مسیر درست نمی‌رود.",
    "cfg_routing_missing_inbound": "قانون روتینگ به اینباندی اشاره می‌کند که در کانفیگ نیست؛ تگ را اصلاح یا قانون را حذف کنید.",
    "cfg_outbound_invalid": "اوتباند مدیریت‌شده (tor/windscribe/psiphon) باید SOCKS روی loopback با پورت مجاز باشد؛ تنظیماتش را درست کنید.",
    "cfg_cert_file": "فایل گواهی/کلید TLS که کانفیگ به آن اشاره می‌کند روی سرور پنل خوانا نیست؛ پنل این فایل‌ها را قبل از ارسال به نود داخل کانفیگ می‌کند و نبودشان باعث خطای نود می‌شود.",
    "cfg_cert_expired": "گواهی TLS منقضی شده؛ از بخش مدیریت گواهی پنل تمدید/جایگزین کنید.",
    "cfg_cert_expiring": "گواهی TLS نزدیک انقضاست؛ همین حالا تمدید کنید.",
    "cfg_cert_mismatch": "گواهی و کلید خصوصی با هم جفت نیستند؛ فایل‌های درست را در کانفیگ بگذارید.",
    "host_unknown_inbound": "این هاست به تگی اشاره می‌کند که در هیچ کانفیگ ذخیره‌شده‌ای نیست؛ در داشبورد پنل هاست را اصلاح یا حذف کنید.",
    "service_empty": "این سرویس هیچ هاستی ندارد؛ کاربرانش اشتراک خالی می‌گیرند. هاست به سرویس اضافه کنید.",
    "service_host_dangling": "اتصال سرویس به هاست حذف‌شده در جدول service_hosts مانده؛ در پنل سرویس را ویرایش و هاست‌ها را دوباره ذخیره کنید.",
    "host_invalid": "آدرس/پورت/تگ اینباند هاست ناقص است؛ در بخش هاست‌های پنل اصلاحش کنید.",
    "db_table_missing": "جدول ضروری دیتابیس پنل نیست؛ restore یا migration پنل (rebecca migrate up) کامل نشده است.",
    "db_settings_missing": "ردیف تنظیمات پنل نیست؛ پنل را یک‌بار اجرا/مهاجرت کنید تا ردیف settings ساخته شود.",
    "panel_operation_error": "عملیات پنل روی این نود در حال retry با خطاست؛ علت در last_error آمده. اتصال نود/کانفیگ را بررسی کنید.",
    "panel_global_op_stuck": "عملیات سراسری پنل (مثل sync_config master) بیش از حد در صف مانده؛ سرویس پنل/coordinator و اتصال نودها را بررسی کنید.",
    "deleted_node_operation": "عملیات باز نود حذف‌شده در صف مانده؛ با تأیید شما done می‌شود (پنل هم این ردیف‌ها را drop می‌کند).",
    "outbound_sub_error": "اشتراک اوتباند پنل در آخرین به‌روزرسانی خطا داشته؛ URL و دسترسی خروجی سرور را بررسی کنید.",
    "panel_telegram_error": "خطای ربات تلگرام پنل را در تنظیمات تلگرام داشبورد ببینید (توکن/پروکسی/شبکه).",
    "panel_backup_error": "بکاپ تلگرامی پنل خطا داشته؛ مقصد و توکن را در تنظیمات تلگرام بررسی کنید.",
    "panel_telegram_token_missing": "تلگرام یا بکاپ فعال است ولی api_token خالی است؛ توکن ربات را در تنظیمات وارد کنید.",
    "panel_backup_destination_missing": "بکاپ زمان‌بندی‌شده فعال است ولی backup_chat_id/logs_chat_id/ادمین خالی است؛ مقصد را تنظیم کنید.",
    "webhook_error": "وبهوک پنل در ارسال رویداد خطا داشته؛ آدرس/secret و دسترسی سرور را بررسی کنید.",
    "node_transport_revoked": "هویت مدیریتی معکوس نود باطل شده؛ باید با rotate-control-certificate و bootstrap جدید دوباره ثبت شود.",
    "node_transport_error": "اتصال مدیریتی نود خطا دارد؛ در داشبورد «Test saved connection» را بزنید و جهت/پروکسی را بررسی کنید.",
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
        detail = f"mount={d['mount']}" + (f" free={d['free_mb']}MB" if d.get("free_mb") is not None else "")
        level(d["used"], 90, 95, "health_disk", f"دیسک {d['mount']} {d['used']}٪ پر است", detail, d["mount"])
    for d in h.get("inodes") or []:
        level(d["used"], 90, 95, "health_inode", f"inode مسیر {d['mount']} {d['used']}٪ پر است", f"mount={d['mount']}")
    total, avail = h.get("mem_total_kb") or 0, h.get("mem_available_kb")
    if total and avail is not None:
        used = round(100 * (1 - avail / total))
        free_mb = avail // 1024
        # Panel system.ResourceIssues: >=95% with <128 MiB free is an error.
        crit_at = 97 if free_mb >= 128 else 95
        level(used, 90, crit_at, "health_memory", f"حافظه {used}٪ مصرف شده", f"available={free_mb}MB")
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
    ph, penv = probe.get("panel_health"), probe.get("panel_env") or {}
    if ph is not None and ph["status"] != -1:
        unit = penv.get("unit", "")
        where = f"{ph.get('scheme', 'http')}://127.0.0.1:{ph.get('port', penv.get('port', '8000'))}"
        tried = "، ".join(ph.get("tried") or [])
        if ph["status"] == 0:
            out.append(("critical", "panel_not_listening", f"پنل روی هیچ‌کدام از پورت‌های بررسی‌شده پاسخ نمی‌دهد",
                        f"{ph.get('body', '')} — بررسی‌شده: {tried}؛ پورت‌های واقعی پروسه: {ph.get('listening') or 'هیچ'}", unit))
        elif ph["status"] != 200:
            # /__rebecca_api/healthz pings the database itself, so its error text names the cause.
            out.append(("critical", "panel_unhealthy", f"سلامت‌سنج پنل خطا می‌دهد (HTTP {ph['status']})", ph.get("body", ""), unit))
        elif ph["ms"] > 2000:
            out.append(("warn", "panel_slow", f"پاسخ پنل کند است ({ph['ms']}ms)", where, ""))
    if (penv.get("binlog_mb") or 0) > 2048:
        out.append(("warn", "db_binlog_large", f"binary logهای MySQL {penv['binlog_mb'] // 1024}GB فضا گرفته‌اند",
                    "log_bin روشن است و فایل‌ها پاک نمی‌شوند", ""))
    if penv.get("backend") == "sqlite":
        if penv.get("db_bytes") is None:
            out.append(("critical", "panel_sqlite_missing", "فایل دیتابیس SQLite پنل پیدا نشد", penv.get("sqlite_path", ""), ""))
        elif (penv.get("wal_bytes") or 0) > 512 * 1024 * 1024:
            out.append(("warn", "panel_sqlite_wal_large", f"فایل WAL دیتابیس {penv['wal_bytes'] // (1024 * 1024)}MB است",
                        "checkpoint انجام نمی‌شود؛ معمولاً یک اتصال طولانی بازمانده است", unit))
    pc = probe.get("panel_cert")
    if pc and pc["days_left"] < 14:
        title = "گواهی TLS پنل منقضی شده" if pc["days_left"] < 0 else f"گواهی TLS پنل تا {pc['days_left']} روز دیگر منقضی می‌شود"
        out.append(("critical" if pc["days_left"] < 3 else "warn", "health_cert", title, pc["path"], pc["path"]))
    for c in h.get("certs") or []:
        days = c["days_left"]
        if days < 14:
            title = "گواهی TLS منقضی شده" if days < 0 else f"گواهی TLS تا {days} روز دیگر منقضی می‌شود"
            out.append(("critical" if days < 3 else "warn", "health_cert", title, c["path"], c["path"]))
    for c in h.get("bad_containers") or []:
        out.append(("critical", "health_docker", f"کانتینر {c['name']} سالم نیست", c["status"], c["name"]))
    return out


def dbstats_findings(stats: dict[str, int]) -> list[tuple[str, str, str, str, str]]:
    """MySQL/MariaDB connection pressure. The panel's pool opens up to 64 connections."""
    out: list[tuple[str, str, str, str, str]] = []
    cap, used = stats.get("max_connections") or 0, stats.get("threads_connected") or 0
    if cap:
        pct = round(100 * used / cap)
        if pct >= 80:
            out.append(("critical" if pct >= 95 else "warn", "db_connections_high",
                        f"اتصال‌های دیتابیس {pct}٪ پر است ({used} از {cap})", "", ""))
        elif stats.get("max_used_connections", 0) >= cap:
            out.append(("warn", "db_connections_exhausted", f"دیتابیس از زمان راه‌اندازی به سقف {cap} اتصال رسیده است",
                        f"max_used={stats['max_used_connections']} aborted_connects={stats.get('aborted_connects', 0)}", ""))
    return out


def measure(probe: dict[str, Any], code: str, target: str) -> tuple[bool, str] | None:
    """Re-measure one check. None means it could not be measured (so nothing may be claimed)."""
    if probe.get("probe_error"):
        return None
    if code in ("panel_not_listening", "panel_unhealthy", "panel_slow"):
        ph = probe.get("panel_health")
        if not ph or ph["status"] == -1:
            return None
        return (ph["status"] == 200 and ph["ms"] <= 2000, f"HTTP {ph['status']} در {ph['ms']}ms")
    h = probe.get("health")
    if not h:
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
