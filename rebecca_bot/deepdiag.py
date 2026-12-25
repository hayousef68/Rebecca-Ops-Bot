"""On-demand deep diagnostics: one server, the panel, one port end to end, the network between servers.

Everything here is read-only. The remote scripts never print command lines, environments or
credentials, so the output is safe to show in chat and to hand to a colleague.
"""
from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import errors, fullcheck, panel_checks, safecmd
from . import runtime as rt
from .config import iter_servers, panel_server, server_alias
from .remote_probe import probe_all, probe_server

UNIT_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,80}$")
_HOST = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
_ICON = {"critical": "🔴", "warn": "🟡", "info": "🔵"}
# Xray transports that run over UDP: a TCP connect says nothing about them.
_UDP_NETWORKS = {"kcp", "mkcp", "quic", "h3", "hysteria"}
_UDP_PROTOCOLS = {"hysteria", "wireguard", "awg", "l2tp", "ikev2", "masque"}

SERVER_SCRIPT = r'''
import collections, glob, json, os, re, socket, subprocess, time
out = {"t_start": time.time(), "hostname": socket.gethostname()}

def sh(cmd, timeout=12):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout).stdout or ""
    except Exception:
        return ""

def read(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ""

def cpu():
    p = read("/proc/stat").splitlines()
    return [int(x) for x in p[0].split()[1:9]] if p else []

def tcp():
    rows = [l.split() for l in read("/proc/net/snmp").splitlines() if l.startswith("Tcp:")]
    return dict(zip(rows[0][1:], rows[1][1:])) if len(rows) == 2 else {}

def net():
    d = {}
    for l in read("/proc/net/dev").splitlines()[2:]:
        name, _, rest = l.partition(":")
        v = rest.split()
        if len(v) >= 12 and name.strip() != "lo":
            d[name.strip()] = [int(v[0]), int(v[8]), int(v[2]) + int(v[10]), int(v[3]) + int(v[11])]
    return d

c0, t0, n0, w0 = cpu(), tcp(), net(), time.time()
time.sleep(3)
c1, t1, n1, w1 = cpu(), tcp(), net(), time.time()
delta = [b - a for a, b in zip(c0, c1)]
total = sum(delta)
if len(delta) == 8 and total > 0:
    out["cpu"] = {"busy": round(100 * (total - delta[3] - delta[4]) / total), "iowait": round(100 * delta[4] / total),
                  "steal": round(100 * delta[7] / total)}
sent = int(t1.get("OutSegs", 0)) - int(t0.get("OutSegs", 0))
retr = int(t1.get("RetransSegs", 0)) - int(t0.get("RetransSegs", 0))
out["tcp"] = {"sent": sent, "retrans": retr}
out["net"] = [{"iface": k, "rx_mbit": round((v[0] - n0[k][0]) * 8 / 1e6 / (w1 - w0), 1),
               "tx_mbit": round((v[1] - n0[k][1]) * 8 / 1e6 / (w1 - w0), 1),
               "errors": v[2] - n0[k][2], "drops": v[3] - n0[k][3]} for k, v in n1.items() if k in n0]

out["cpus"] = os.cpu_count()
out["load"] = list(os.getloadavg())
out["uptime"] = float((read("/proc/uptime").split() or ["0"])[0])
out["kernel"] = os.uname().release
m = re.search(r'PRETTY_NAME="?([^"\n]+)', read("/etc/os-release"))
out["os"] = m.group(1) if m else ""
mem = {k: int(v) for k, v in re.findall(r"^(\w+):\s+(\d+)", read("/proc/meminfo"), re.M)}
out["mem"] = {"total_mb": mem.get("MemTotal", 0) // 1024, "avail_mb": mem.get("MemAvailable", 0) // 1024,
              "swap_total_mb": mem.get("SwapTotal", 0) // 1024,
              "swap_used_mb": (mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)) // 1024}
def top(key):
    rows = []
    for l in sh("ps -eo pid=,pcpu=,rss=,comm= --sort=-" + key + " | head -8").splitlines():
        p = l.split(None, 3)
        if len(p) == 4 and p[3] not in ("ps", "sh", "head"):
            rows.append({"pid": int(p[0]), "cpu": float(p[1]), "rss_mb": int(p[2]) // 1024, "name": p[3]})
    return rows[:5]
out["top_cpu"], out["top_mem"] = top("pcpu"), top("rss")

disks = []
for l in sh("df -Pm -x tmpfs -x devtmpfs -x overlay -x squashfs").splitlines()[1:]:
    p = l.split()
    if len(p) >= 6 and p[4].rstrip("%").isdigit():
        disks.append({"mount": " ".join(p[5:]), "used": int(p[4].rstrip("%")), "free_mb": int(p[3])})
out["disks"] = disks
big = []
for l in sh("timeout 15 du -xm --max-depth=2 /var /opt /root /home 2>/dev/null | sort -rn | head -40", 20).splitlines():
    size, _, path = l.partition("\t")
    if size.isdigit() and int(size) >= 200 and path not in ("/var", "/opt", "/root", "/home"):
        big.append({"path": path, "mb": int(size)})
out["big_dirs"] = big[:6]
fn = read("/proc/sys/fs/file-nr").split()
out["files"] = {"used": int(fn[0]), "max": int(fn[2])} if len(fn) == 3 else {}
out["sysctl"] = {k: read("/proc/sys/" + k.replace(".", "/")).strip() for k in
                 ("net.ipv4.tcp_congestion_control", "net.core.default_qdisc", "net.ipv4.ip_forward", "net.core.somaxconn")}
out["tcp_states"] = dict(collections.Counter(l.split()[0] for l in sh("ss -Htan").splitlines() if l.split()))
out["reboot_required"] = os.path.exists("/var/run/reboot-required")
out["ufw"] = "active" if "Status: active" in sh("ufw status 2>/dev/null") else ""

units = []
seen = set()
for l in sh("systemctl list-units --type=service --all --plain --no-legend 2>/dev/null").splitlines():
    u = l.split()[0] if l.split() else ""
    if u in seen or not re.match(r"(rebecca|xray|x-ui|backpack|mysql|mariadb|nginx|docker)", u):
        continue
    seen.add(u)
    d = dict(x.split("=", 1) for x in sh("systemctl show '" + u + "' -p ActiveState,SubState,NRestarts,MainPID,MemoryCurrent,LimitNOFILE,ActiveEnterTimestampMonotonic").splitlines() if "=" in x)
    pid = d.get("MainPID", "0")
    fds = limit = None
    if pid.isdigit() and int(pid) > 0:
        try:
            fds = len(os.listdir("/proc/" + pid + "/fd"))
        except Exception:
            pass
        lm = re.search(r"Max open files\s+(\d+)", read("/proc/" + pid + "/limits"))
        limit = int(lm.group(1)) if lm else None
    started = d.get("ActiveEnterTimestampMonotonic", "0")
    num = lambda k: int(d[k]) if d.get(k, "").isdigit() and int(d[k]) < 2 ** 62 else None
    units.append({"unit": u, "state": d.get("ActiveState", ""), "sub": d.get("SubState", ""), "restarts": num("NRestarts") or 0,
                  "mem_mb": (num("MemoryCurrent") or 0) // 1048576, "fds": fds, "fd_limit": limit,
                  "up_s": int(out["uptime"] - int(started) / 1e6) if started.isdigit() and int(started) else None})
out["units"] = units
out["failed_units"] = [l.split()[0] for l in sh("systemctl list-units --state=failed --plain --no-legend 2>/dev/null").splitlines() if l.split()]
auth = sh("journalctl -u ssh -u sshd --since '-24 hours' --no-pager -o cat 2>/dev/null | grep -cE 'Failed password|Invalid user'").strip()
out["ssh_failed"] = int(auth) if auth.isdigit() else 0

reach = []
for host, port in (("api.telegram.org", 443), ("github.com", 443), ("1.1.1.1", 443)):
    r = {"host": host, "dns": True, "open": False, "ms": None}
    t = time.time()
    try:
        socket.getaddrinfo(host, port)
        r["dns_ms"] = int((time.time() - t) * 1000)
        t = time.time()
        socket.create_connection((host, port), 4).close()
        r["open"], r["ms"] = True, int((time.time() - t) * 1000)
    except socket.gaierror:
        r["dns"] = False
    except Exception:
        pass
    reach.append(r)
out["reach"] = reach
out["t_end"] = time.time()
print(json.dumps(out))
'''

CONNECT_SCRIPT = r'''
import json, re, socket, subprocess, time
targets = json.loads(__TARGETS__)
out = []
for t in targets:
    r = {"key": t["key"], "open": None, "ms": None, "err": ""}
    if t.get("port"):
        s = time.time()
        try:
            socket.create_connection((t["host"], t["port"]), 5).close()
            r["open"], r["ms"] = True, int((time.time() - s) * 1000)
        except Exception as e:
            r["open"], r["err"] = False, str(e)[:80]
    if t.get("ping"):
        try:
            p = subprocess.run(["ping", "-c", str(t["ping"]), "-i", "0.3", "-W", "2", t["host"]], capture_output=True, text=True, timeout=25).stdout
            m = re.search(r"([\d.]+)% packet loss", p)
            r["loss"] = float(m.group(1)) if m else None
            m = re.search(r"= [\d.]+/([\d.]+)/([\d.]+)/([\d.]+)", p)
            if m:
                r["avg"], r["max"], r["jitter"] = float(m.group(1)), float(m.group(2)), float(m.group(3))
        except Exception as e:
            r["loss"] = None
    out.append(r)
print(json.dumps(out))
'''

LATENCY_SCRIPT = r'''
import json, ssl, time, urllib.error, urllib.request
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
out = []
for _ in range(5):
    t = time.time()
    code = 0
    try:
        with urllib.request.urlopen(__URL__, timeout=6, context=ctx) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        pass
    out.append({"code": code, "ms": int((time.time() - t) * 1000)})
    time.sleep(0.2)
print(json.dumps(out))
'''


def esc(value: Any) -> str:
    from .formatting import esc as _esc

    return _esc(value)


def resolve(cfg: dict[str, Any], alias: str) -> dict[str, Any]:
    return panel_server(cfg) if alias == "panel" else server_alias(cfg, alias)


def _span(seconds: float | None) -> str:
    if seconds is None:
        return "?"
    m = max(0, int(seconds)) // 60
    if m >= 1440:
        return f"{m // 1440} روز و {m % 1440 // 60} ساعت"
    return f"{m // 60} ساعت و {m % 60} دقیقه" if m >= 60 else f"{m} دقیقه"


# ---------------- one server ----------------

def server_deep(cfg: dict[str, Any], ssh: Any, alias: str) -> dict[str, Any]:
    srv = resolve(cfg, alias)
    t0 = time.time()
    data = ssh.run_python_json(srv, SERVER_SCRIPT, timeout=90)
    t1 = time.time()
    # The remote run happened between t0 and t1 on our clock; anything outside that is clock error.
    ahead, behind = data["t_end"] - t1, t0 - data["t_start"]
    data["clock_skew"] = round(ahead if ahead > 0 else -behind if behind > 0 else 0.0, 1)
    data["alias"], data["role"] = alias, srv.get("role", "panel")
    data["findings"] = server_findings(data)
    return data


def server_findings(d: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(severity, title, what to do), most serious first."""
    out: list[tuple[str, str, str]] = []

    def add(sev: str, title: str, hint: str) -> None:
        out.append((sev, title, hint))

    skew = abs(d.get("clock_skew") or 0)
    if skew > 30:
        add("critical" if skew > 90 else "warn", f"ساعت سرور حدود {int(skew)} ثانیه با سرور ربات فرق دارد",
            "timedatectl set-ntp true ؛ VMess با اختلاف بیش از ۹۰ ثانیه وصل نمی‌شود. اگر همهٔ سرورها همین را نشان می‌دهند، ساعت سرور خود ربات غلط است.")
    cpu = d.get("cpu") or {}
    if cpu.get("steal", 0) >= 10:
        add("critical" if cpu["steal"] >= 25 else "warn", f"CPU steal برابر {cpu['steal']}٪ است",
            "دیتاسنتر CPU را بین مشتری‌ها بیش از حد فروخته؛ از داخل سرور رفع نمی‌شود. تیکت بزنید یا سرور را عوض کنید.")
    if cpu.get("iowait", 0) >= 20:
        add("warn", f"CPU {cpu['iowait']}٪ منتظر دیسک است", "دیسک کند یا زیر بار است؛ iotop -o را ببینید.")
    if cpu.get("busy", 0) >= 90:
        top = (d.get("top_cpu") or [{}])[0]
        add("warn", f"CPU {cpu['busy']}٪ مشغول است", f"پرمصرف‌ترین پردازش: {top.get('name', '?')} ({top.get('cpu', '?')}٪)")
    for disk in d.get("disks") or []:
        if disk["used"] >= 90:
            big = "، ".join(f"{b['path']} ({b['mb']}MB)" for b in (d.get("big_dirs") or [])[:3])
            add("critical" if disk["used"] >= 95 else "warn", f"دیسک {disk['mount']} {disk['used']}٪ پر است",
                f"بزرگ‌ترین پوشه‌ها: {big}" if big else "با du -xh --max-depth=2 / جای پرشده را پیدا کنید.")
    mem = d.get("mem") or {}
    if mem.get("total_mb") and mem["avail_mb"] < mem["total_mb"] * 0.1:
        top = (d.get("top_mem") or [{}])[0]
        add("warn", f"فقط {mem['avail_mb']}MB از {mem['total_mb']}MB رم آزاد است",
            f"پرمصرف‌ترین پردازش: {top.get('name', '?')} ({top.get('rss_mb', '?')}MB)")
    if mem.get("swap_total_mb") and mem["swap_used_mb"] > mem["swap_total_mb"] * 0.8:
        add("warn", f"swap تقریباً پر است ({mem['swap_used_mb']} از {mem['swap_total_mb']}MB)", "رم کم است؛ رم اضافه کنید یا مصرف را کم کنید.")
    tcp = d.get("tcp") or {}
    if tcp.get("sent", 0) >= 500:
        pct = 100 * tcp["retrans"] / tcp["sent"]
        if pct >= 5:
            add("critical" if pct >= 15 else "warn", f"{pct:.1f}٪ بسته‌های TCP دوباره ارسال می‌شوند",
                "مسیر شبکه افت بسته دارد؛ /net را بزنید تا مسیر خراب معلوم شود.")
    for n in d.get("net") or []:
        if n["errors"] > 0 or n["drops"] > 100:
            add("warn", f"کارت شبکه {n['iface']}: {n['errors']} خطا و {n['drops']} drop در ۳ ثانیه", f"ip -s link show {n['iface']}")
    files = d.get("files") or {}
    if files.get("max") and files["used"] > files["max"] * 0.8:
        add("critical", f"فایل‌های باز سیستم: {files['used']} از {files['max']}", "مقدار fs.file-max را بالا ببرید.")
    for u in d.get("units") or []:
        if u["state"] == "failed" or u["sub"] == "auto-restart":
            add("critical", f"سرویس {u['unit']} خراب است ({u['sub']})", f"journalctl -u {u['unit']} -n 80 --no-pager")
        elif u["restarts"] >= 3:
            add("warn", f"سرویس {u['unit']} {u['restarts']} بار خودکار ری‌استارت شده", f"کرش تکراری دارد: journalctl -u {u['unit']} -p err -n 80")
        if u.get("fds") and u.get("fd_limit") and u["fds"] > u["fd_limit"] * 0.8:
            add("critical", f"{u['unit']} به سقف فایل باز نزدیک است ({u['fds']} از {u['fd_limit']})",
                "LimitNOFILE را در سرویس بالا ببرید؛ در سقف، اتصال جدید قبول نمی‌شود.")
    known = {u["unit"] for u in d.get("units") or []}
    others = [u for u in d.get("failed_units") or [] if u not in known]
    if others:
        add("info", f"سرویس‌های failed دیگر: {', '.join(others[:5])}", "systemctl --failed")
    states = d.get("tcp_states") or {}
    if states.get("SYN-RECV", 0) > 200:
        add("warn", f"{states['SYN-RECV']} اتصال نیمه‌باز (SYN-RECV)", "احتمال SYN flood یا مسیر برگشت خراب.")
    reach = d.get("reach") or []
    if reach and any(not r["dns"] for r in reach):
        add("critical", "DNS سرور کار نمی‌کند", "/etc/resolv.conf و سرویس systemd-resolved را بررسی کنید.")
    elif d.get("role") != "iran":  # filtered destinations are normal on servers in Iran
        for r in reach:
            if not r["open"]:
                add("warn", f"سرور به {r['host']} نمی‌رسد", "خروجی اینترنت یا فایروال دیتاسنتر را بررسی کنید.")
    if d.get("uptime") and d["uptime"] < 1800:
        add("info", f"سرور {_span(d['uptime'])} پیش بوت شده", "اگر ری‌بوت را خودتان نزده‌اید: journalctl -b -1 -n 50")
    if d.get("ssh_failed", 0) >= 500:
        add("warn", f"{d['ssh_failed']} تلاش ناموفق ورود SSH در ۲۴ ساعت", "fail2ban نصب کنید یا پورت SSH را عوض کنید.")
    if (d.get("sysctl") or {}).get("net.ipv4.tcp_congestion_control") not in ("bbr", "", None):
        add("info", "BBR روشن نیست", "روی مسیرهای با افت بسته معمولاً سرعت را بهتر می‌کند.")
    if d.get("reboot_required"):
        add("info", "به‌روزرسانی سیستم منتظر ری‌بوت است", "در ساعت کم‌ترافیک ری‌بوت کنید.")
    order = {"critical": 0, "warn": 1, "info": 2}
    return sorted(out, key=lambda f: order[f[0]])


def _finding_lines(findings: list[tuple[str, str, str]]) -> list[str]:
    lines: list[str] = []
    for sev, title, hint in findings:
        lines.append(f"{_ICON[sev]} <b>{esc(title)}</b>")
        if hint:
            lines.append(f"   💡 {esc(hint)}")
    return lines or ["✅ مشکلی پیدا نشد."]


def format_server(d: dict[str, Any]) -> str:
    mem, cpu, tcp = d.get("mem") or {}, d.get("cpu") or {}, d.get("tcp") or {}
    lines = [f"🔬 <b>عیب‌یابی عمیق {esc(d['alias'])}</b>", f"{esc(d.get('os'))} · کرنل {esc(d.get('kernel'))} · روشن {_span(d.get('uptime'))}", ""]
    lines += _finding_lines(d["findings"])
    lines += ["", "📊 <b>اندازه‌گیری‌ها</b>"]
    lines.append(f"• CPU: {cpu.get('busy', '?')}٪ مشغول، iowait {cpu.get('iowait', '?')}٪، steal {cpu.get('steal', '?')}٪ ({d.get('cpus')} هسته، بار {(d.get('load') or [0])[0]:.2f})")
    lines.append(f"• رم آزاد: {mem.get('avail_mb', '?')} از {mem.get('total_mb', '?')}MB · swap مصرف‌شده {mem.get('swap_used_mb', 0)}MB")
    for disk in d.get("disks") or []:
        lines.append(f"• دیسک {esc(disk['mount'])}: {disk['used']}٪ پر، {disk['free_mb'] // 1024}GB آزاد")
    if tcp.get("sent"):
        lines.append(f"• ارسال دوبارهٔ TCP: {tcp['retrans']} از {tcp['sent']} بسته")
    for n in d.get("net") or []:
        if n["rx_mbit"] or n["tx_mbit"]:
            lines.append(f"• {esc(n['iface'])}: دریافت {n['rx_mbit']} و ارسال {n['tx_mbit']} مگابیت")
    st = d.get("tcp_states") or {}
    lines.append(f"• اتصال‌های TCP برقرار: {st.get('ESTAB', 0)}، TIME-WAIT: {st.get('TIME-WAIT', 0)}")
    for r in d.get("reach") or []:
        lines.append(f"• {esc(r['host'])}: " + (f"{r['ms']}ms" if r["open"] else "DNS ندارد" if not r["dns"] else "وصل نمی‌شود"))
    if d.get("units"):
        lines += ["", "⚙️ <b>سرویس‌ها</b>"]
        for u in d["units"]:
            mark = "✅" if u["state"] == "active" else "⚪️" if u["state"] == "inactive" else "🔴"
            lines.append(f"{mark} {esc(u['unit'])}: {esc(u['state'])}" + (
                f"، {_span(u['up_s'])}، {u['mem_mb']}MB، {u['restarts']} ری‌استارت خودکار" if u["state"] == "active" else ""))
    for title, key, fmt in (("بیشترین CPU", "top_cpu", lambda p: f"{p['cpu']}٪"), ("بیشترین رم", "top_mem", lambda p: f"{p['rss_mb']}MB")):
        if d.get(key):
            lines.append(f"\n🔝 <b>{title}</b>: " + "، ".join(f"{esc(p['name'])} {fmt(p)}" for p in d[key][:4]))
    if d.get("big_dirs"):
        lines.append("\n📁 <b>پوشه‌های بزرگ</b>: " + "، ".join(f"{esc(b['path'])} {b['mb']}MB" for b in d["big_dirs"][:5]))
    return "\n".join(lines)


# ---------------- panel ----------------

def panel_deep(cfg: dict[str, Any], ssh: Any, panel: Any) -> dict[str, Any]:
    srv = {**panel_server(cfg), "alias": "panel"}
    out: dict[str, Any] = {"findings": [], "latency": [], "users": [], "ops": [], "tables": [], "log_events": []}
    find = out["findings"]
    probe = probe_server(cfg, ssh, srv)
    env, ph = probe.get("panel_env") or {}, probe.get("panel_health") or {}
    out["env"], out["health"] = env, ph
    if not env:
        find.append(("warn", "فایل .env پنل در /opt پیدا نشد", "مسیر نصب پنل یا سروری که به‌عنوان پنل ثبت شده را بررسی کنید."))
    elif ph.get("status") == -1:
        find.append(("critical", f"سرویس پنل ({env.get('unit')}) خاموش است", f"journalctl -u {env.get('unit')} -n 80 --no-pager"))
    elif ph.get("status") == 0:
        find.append(("critical", "سرویس پنل روشن است ولی روی هیچ پورتی جواب نمی‌دهد", "بررسی‌شده: " + "، ".join(ph.get("tried") or [])))
    elif ph.get("status") != 200:
        find.append(("critical", f"سلامت‌سنج پنل HTTP {ph.get('status')} می‌دهد", str(ph.get("body", ""))[:150]))
    else:
        host = (ph.get("tried") or ["http://127.0.0.1:"])[-1].rsplit(":", 1)[0]
        url = f"{host}:{ph['port']}/__rebecca_api/healthz"
        out["latency"] = ssh.run_python_json(srv, LATENCY_SCRIPT.replace("__URL__", repr(url)), timeout=60)
        bad = [s for s in out["latency"] if s["code"] != 200]
        times = sorted(s["ms"] for s in out["latency"])
        if bad:
            find.append(("critical", f"پنل به {len(bad)} درخواست از {len(out['latency'])} جواب سالم نداد", "پنل ناپایدار است؛ لاگ پنل و دیتابیس را ببینید."))
        elif times and times[len(times) // 2] > 1000:
            find.append(("warn", f"پنل کند است (میانهٔ پاسخ {times[len(times) // 2]}ms)", "بار CPU و دیتابیس را ببینید: /server panel"))
    cert = probe.get("panel_cert")
    out["cert"] = cert
    if cert and cert["days_left"] < 14:
        find.append(("critical" if cert["days_left"] < 3 else "warn", f"گواهی TLS پنل {cert['days_left']} روز اعتبار دارد", cert["path"]))

    try:
        t = time.time()
        schema = panel.schema()
        out["db_ms"] = int((time.time() - t) * 1000)
        out["backend"] = panel.detect_backend()
        for table, key in (("users", "users"), ("node_operations", "ops")):
            if "status" in schema.get(table, set()):
                out[key] = [(r[0] or "?", int(r[1] or 0)) for r in panel.query(
                    f"SELECT status, COUNT(*) FROM {table} GROUP BY status ORDER BY COUNT(*) DESC") if len(r) > 1]
        if out["backend"] == "sqlite":
            size = env.get("db_bytes") or 0
            if size <= 500 * 1024 * 1024:  # the check reads the whole file
                res = [r[0] for r in panel.query("PRAGMA quick_check(5)") if r]
                out["integrity"] = res[0] if res else "?"
                if res and res[0] != "ok":
                    find.append(("critical", "فایل دیتابیس SQLite آسیب دیده است", "پیش از هر کاری از فایل دیتابیس کپی بگیرید. " + str(res[0])[:120]))
        else:
            out["tables"] = [(r[0], int(float(r[1] or 0))) for r in panel.query(
                "SELECT TABLE_NAME, ROUND((COALESCE(DATA_LENGTH,0)+COALESCE(INDEX_LENGTH,0))/1048576) FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA = DATABASE() ORDER BY 2 DESC LIMIT 5") if len(r) > 1]
            slow = int(panel.scalar("SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE COMMAND = 'Query' AND TIME > 10") or 0)
            if slow:
                find.append(("warn", f"{slow} کوئری دیتابیس بیش از ۱۰ ثانیه طول کشیده", "SHOW FULL PROCESSLIST را در MySQL ببینید."))
        failed = dict(out["ops"]).get("failed", 0)
        if failed >= 20:
            find.append(("warn", f"{failed} عملیات ناموفق نود در صف پنل ثبت شده", "علت هرکدام در /paneldiag آمده است."))
    except Exception as exc:  # noqa: BLE001 - the database failing is itself the finding
        find.append(("critical", "دیتابیس پنل جواب نداد", str(exc)[:200]))
    out["log_events"] = [e for e in errors.scan_errors({"panel": probe}) if not e.stale][:8]
    order = {"critical": 0, "warn": 1, "info": 2}
    find.sort(key=lambda f: order[f[0]])
    return out


def format_panel(d: dict[str, Any]) -> str:
    env, ph = d.get("env") or {}, d.get("health") or {}
    lines = ["🏛 <b>عیب‌یابی عمیق پنل Rebecca</b>", ""] + _finding_lines(d["findings"]) + ["", "📊 <b>اندازه‌گیری‌ها</b>"]
    if env:
        lines.append(f"• سرویس: {esc(env.get('unit'))} · پورت {esc(ph.get('port') or env.get('port'))} · {'https' if ph.get('scheme') == 'https' else 'http'}")
    if d.get("latency"):
        ms = [s["ms"] for s in d["latency"]]
        lines.append(f"• پاسخ پنل در {len(ms)} تست: کمترین {min(ms)}ms، بیشترین {max(ms)}ms")
    if d.get("backend"):
        size = f"، {env['db_bytes'] // 1048576}MB" if env.get("db_bytes") else ""
        lines.append(f"• دیتابیس: {esc(d['backend'])}{size}، پاسخ {d['db_ms']}ms (با رفت‌وبرگشت SSH)")
    if d.get("integrity"):
        lines.append(f"• سلامت فایل دیتابیس: {esc(d['integrity'])}")
    if d.get("tables"):
        lines.append("• بزرگ‌ترین جدول‌ها: " + "، ".join(f"{esc(n)} {mb}MB" for n, mb in d["tables"]))
    if d.get("users"):
        lines.append("• کاربران: " + "، ".join(f"{esc(s)} {n}" for s, n in d["users"]))
    if d.get("ops"):
        lines.append("• عملیات نود: " + "، ".join(f"{esc(s)} {n}" for s, n in d["ops"]))
    if d.get("cert"):
        lines.append(f"• گواهی TLS: {d['cert']['days_left']} روز مانده")
    if d.get("log_events"):
        lines += ["", "🧾 <b>خطاهای یک ساعت اخیر</b>"]
        lines += [f"{_ICON.get(e.severity, '•')} {esc(e.title)} ({e.count} بار)\n   <code>{esc(safecmd.redact(e.last_line)[:180])}</code>" for e in d["log_events"]]
    return "\n".join(lines)


# ---------------- one port, end to end ----------------

def _inbound_ports(inbound: dict[str, Any]) -> list[int]:
    try:
        return panel_checks._parse_ports(inbound.get("port"))
    except ValueError:
        return []


def known_ports(panel: Any) -> list[int]:
    """Ports of every inbound that an active node serves."""
    snap = panel.snapshot()
    ports: set[int] = set()
    for cfg in snap["configs"].values():
        for inb in cfg.get("inbounds") or []:
            if isinstance(inb, dict) and inb.get("tag") != "API_INBOUND" and str(inb.get("listen") or "") not in ("127.0.0.1", "::1"):
                ports.update(_inbound_ports(inb))
    return sorted(ports)


def _connect(ssh: Any, server: dict[str, Any], targets: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """TCP connects made from ``server``. Raises when the server itself cannot be reached."""
    if not targets:
        return {}
    script = CONNECT_SCRIPT.replace("__TARGETS__", repr(json.dumps(targets)))
    return {r["key"]: r for r in ssh.run_python_json(server, script, timeout=30 + 30 * len(targets))}


def trace_port(cfg: dict[str, Any], ssh: Any, panel: Any, port: int) -> dict[str, Any]:
    """Follow a port the way traffic does and stop at the first broken hop.

    Steps are (ok, text): True works, False is broken, None could not be tested.
    """
    port = int(port)
    snap = panel.snapshot()
    steps: list[tuple[bool | None, str]] = []
    result = {"port": port, "steps": steps, "verdict": ""}
    broken: list[str] = []

    def step(ok: bool | None, text: str, why: str = "") -> None:
        steps.append((ok, text))
        if ok is False:
            broken.append(why or text)

    serving = []
    for n in snap["nodes"]:
        if n["status"] == "deleted":
            continue
        for inb in (snap["configs"].get(n["id"]) or {}).get("inbounds") or []:
            if isinstance(inb, dict) and port in _inbound_ports(inb):
                serving.append((n, inb))
    if not serving:
        step(False, f"هیچ نود فعالی اینباندی روی پورت {port} ندارد", f"پورت {port} در کانفیگ Xray هیچ نودی تعریف نشده؛ اول اینباند را در پنل بسازید.")
    probes = probe_all(cfg, ssh)
    panel_srv = {**panel_server(cfg), "alias": "panel"}
    foreign: dict[str, bool] = {}  # alias -> is the inbound UDP only
    for n, inb in serving:
        tag, name = str(inb.get("tag") or "?"), f"نود {n['id']} ({n['name']})"
        network = str((inb.get("streamSettings") or {}).get("network") or "tcp").lower()
        proto = str(inb.get("protocol") or "").lower()
        udp = network in _UDP_NETWORKS or proto in _UDP_PROTOCOLS
        step(True, f"{name}: اینباند «{tag}» ({proto}/{network}) روی این پورت است")
        if n["status"] in ("disabled", "limited"):
            step(False, f"{name} در پنل {n['status']} است", f"{name} در پنل غیرفعال شده ({n['status']}).")
            continue
        up = n["status"] == "connected" and n["xray_status"] == "running"
        step(up, f"{name}: وضعیت پنل {n['status']}، Xray {n['xray_status']}", f"{name} در پنل وصل نیست یا Xray آن خاموش است؛ لاگ ایجنت نود را ببینید.")
        hosts = [h for h in snap["hosts"] if h["inbound_tag"] == tag]
        live = [h for h in hosts if not h["is_disabled"]]
        step(bool(live), f"هاست‌های فعال این اینباند: {len(live)} از {len(hosts)}", f"اینباند «{tag}» هاست فعال ندارد و در اشتراک کاربران نمی‌آید.")
        for h in live:
            if h["port"] not in (None, port):
                step(None, f"هاست {h['id']} ({h['remark']}) کاربر را به پورت {h['port']} می‌فرستد؛ آن پورت باید به {port} برسد")
        srv = rt.node_server(cfg, n)
        if not srv:
            step(None, f"{name}: سرور {n['address']} در ربات ثبت نشده؛ ادامهٔ مسیر تست نشد")
            continue
        alias, probe = srv["alias"], probes.get(srv["alias"]) or {}
        if probe.get("probe_error"):
            step(False, f"سرور {alias} از SSH در دسترس نیست", f"سرور {alias} در دسترس نیست.")
            continue
        foreign[alias] = foreign.get(alias, True) and udp
        if udp:
            step(None, f"{name}: این اینباند UDP است؛ باز بودن پورت با تست TCP معلوم نمی‌شود")
            continue
        owners = sorted({l["process"] for l in probe.get("listeners", []) if int(l["port"]) == port})
        step("xray" in owners, f"روی {alias} پورت {port} دست {'، '.join(owners) or 'هیچ‌کس'} است",
             f"پورت {port} روی {alias} را «{'، '.join(owners)}» گرفته، نه Xray." if owners else f"Xray روی {alias} پورت {port} را باز نکرده؛ کانفیگ به نود نرسیده یا Xray خطا داده (/errors).")
        if _HOST.match(str(n["address"])):
            try:
                r = _connect(ssh, panel_srv, [{"key": "p", "host": n["address"], "port": port}])["p"]
                step(r["open"], f"اتصال از سرور پنل به {n['address']}:{port}: " + (f"برقرار ({r['ms']}ms)" if r["open"] else r["err"]),
                     f"از بیرون به پورت {port} روی {alias} نمی‌رسیم؛ فایروال آن سرور یا دیتاسنتر را بررسی کنید.")
            except Exception as exc:  # noqa: BLE001
                step(None, f"تست اتصال از سرور پنل انجام نشد: {str(exc)[:100]}")

    for ir in iter_servers(cfg, "iran"):
        alias, pair = ir["alias"], ir.get("pair") or ""
        if pair not in foreign:
            continue
        probe = probes.get(alias) or {}
        if probe.get("probe_error"):
            step(False, f"سرور ایران {alias} از SSH در دسترس نیست", f"سرور ایران {alias} در دسترس نیست.")
            continue
        entry = next((b for b in probe.get("backpack_configs", []) if b.get("path") == ir.get("tunnel_config")), None)
        l3 = (entry or {}).get("l3") or {}
        ports = [str(p) for p in l3.get("ports") or (entry or {}).get("ports_regex") or []]
        if entry is None:
            step(None, f"کانفیگ تانل {alias} پیدا نشد؛ پورت در آن بررسی نشد")
        elif str(port) not in ports:
            step(False, f"پورت {port} در کانفیگ تانل {alias} نیست", f"تانل {alias} پورت {port} را فوروارد نمی‌کند؛ آن را به ports در {ir.get('tunnel_config')} اضافه و تانل را ری‌استارت کنید.")
            continue
        else:
            step(True, f"پورت {port} در کانفیگ تانل {alias} هست")
        if foreign[pair]:
            continue
        owners = sorted({l["process"] for l in probe.get("listeners", []) if int(l["port"]) == port})
        step("backpack" in owners, f"روی {alias} پورت {port} دست {'، '.join(owners) or 'هیچ‌کس'} است",
             f"پورت {port} روی {alias} را «{'، '.join(owners)}» گرفته، نه تانل." if owners else f"تانل {alias} پورت {port} را باز نکرده؛ بعد از تغییر کانفیگ باید ری‌استارت شود.")
        try:
            targets = [{"key": "direct", "host": resolve(cfg, pair)["host"], "port": port}]
            if l3.get("peer_ip"):
                targets.append({"key": "tunnel", "host": str(l3["peer_ip"]).split("/")[0], "port": port})
            res = _connect(ssh, ir, targets)
        except Exception as exc:  # noqa: BLE001
            step(None, f"تست اتصال از {alias} انجام نشد: {str(exc)[:100]}")
            continue
        if "tunnel" in res:
            r = res["tunnel"]
            step(r["open"], f"اتصال {alias} به {pair} از داخل تانل: " + (f"برقرار ({r['ms']}ms)" if r["open"] else r["err"]),
                 f"از داخل تانل {alias} به پورت {port} روی {pair} نمی‌رسیم؛ خود تانل قطع است یا سمت خارج جواب نمی‌دهد.")
        r = res["direct"]
        # Direct reachability is information only: the tunnel exists because this path is often filtered.
        steps.append((True if r["open"] else None, f"اتصال مستقیم {alias} به {pair} بدون تانل: " + (f"برقرار ({r['ms']}ms)" if r["open"] else "برقرار نیست (در ایران عادی است)")))
    untested = any(ok is None for ok, _ in steps)
    result["verdict"] = broken[0] if broken else (
        "جایی که تست شد قطعی نداشت؛ موارد ⚪️ تست نشدند." if untested else
        f"مسیر پورت {port} از سرور تا Xray سالم است؛ اگر کاربر وصل نمی‌شود، اشتراک، UUID/SNI یا فیلتر بودن آدرس را بررسی کنید.")
    result["ok"] = not broken
    return result


def format_trace(d: dict[str, Any]) -> str:
    lines = [f"🧵 <b>ردیابی پورت {d['port']}</b>", "", f"{'✅' if d['ok'] else '🔴'} <b>{esc(d['verdict'])}</b>", ""]
    lines += [f"{'✅' if ok else '⚪️' if ok is None else '❌'} {esc(text)}" for ok, text in d["steps"]]
    return "\n".join(lines)


# ---------------- network between servers ----------------

def net_matrix(cfg: dict[str, Any], ssh: Any) -> list[dict[str, Any]]:
    """Ping and SSH-port connect between each Iran server and its pair, and panel to every server."""
    jobs: list[tuple[dict[str, Any], str, list[tuple[str, dict[str, Any]]]]] = []
    servers = {s["alias"]: s for s in iter_servers(cfg)}
    pserver = panel_server(cfg)
    jobs.append((pserver, "panel", [(a, s) for a, s in servers.items() if s["host"] != pserver.get("host")]))
    for s in servers.values():
        if s["role"] == "iran" and s.get("pair") in servers:
            pair = servers[s["pair"]]
            jobs += [(s, s["alias"], [(pair["alias"], pair)]), (pair, pair["alias"], [(s["alias"], s)])]

    def work(job: tuple) -> list[dict[str, Any]]:
        src, alias, dests = job
        targets = [{"key": a, "host": s["host"], "port": int(s.get("port", 22)), "ping": 10} for a, s in dests if _HOST.match(str(s["host"]))]
        try:
            res = _connect(ssh, src, targets)
            return [{"src": alias, "dst": t["key"], **res[t["key"]]} for t in targets]
        except Exception as exc:  # noqa: BLE001
            return [{"src": alias, "dst": t["key"], "failed": str(exc)[:120]} for t in targets]

    with ThreadPoolExecutor(max_workers=4) as ex:
        return [row for rows in ex.map(work, jobs) for row in rows]


def link_state(r: dict[str, Any]) -> tuple[str, str]:
    if r.get("failed"):
        return "⚪️", "تست نشد: " + r["failed"]
    loss, parts = r.get("loss"), []
    if r.get("avg") is not None:
        parts.append(f"پینگ {r['avg']:.0f}ms، نوسان {r['jitter']:.0f}ms")
    if loss is not None and loss < 100:
        parts.append(f"افت بسته {loss:g}٪")
    parts.append(f"پورت SSH {'باز' if r.get('open') else 'بسته'}")
    if not r.get("open"):
        return "🔴", "، ".join(parts)
    if loss == 100:
        return "🟢", "، ".join(parts) + "، پینگ بسته است"  # ICMP blocked, TCP fine
    if loss is not None and loss >= 5:
        return "🔴" if loss >= 30 else "🟡", "، ".join(parts)
    return "🟢", "، ".join(parts)


def format_net(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "ℹ️ سروری برای تست ثبت نشده است."
    lines = ["🌐 <b>شبکهٔ بین سرورها</b>", "۱۰ پینگ و یک اتصال به پورت SSH برای هر مسیر", ""]
    for r in rows:
        icon, text = link_state(r)
        lines.append(f"{icon} <b>{esc(r['src'])} ← {esc(r['dst'])}</b>: {esc(text)}")
    if any(link_state(r)[0] in ("🔴", "🟡") for r in rows):
        lines += ["", "💡 برای پیدا کردن نقطهٔ خراب، روی سرور مبدأ بزنید: <code>mtr -rwc 50 IP</code>"]
    return "\n".join(lines)


# ---------------- logs and report ----------------

def service_logs(cfg: dict[str, Any], ssh: Any, alias: str, unit: str, lines: int = 60) -> str:
    if not UNIT_RE.match(unit) or unit.startswith("-"):
        raise ValueError("نام سرویس نامعتبر است")
    res = ssh.run(resolve(cfg, alias), f"journalctl -u {unit} -n {max(5, min(300, int(lines)))} --no-pager -o short-iso 2>&1", timeout=30)
    return safecmd.redact((res.stdout or res.stderr).strip()) or "(خالی)"


def _plain(text: str) -> str:
    import html

    return html.unescape(re.sub(r"</?(?:b|i|code|pre)>", "", text))


def build_report(cfg: dict[str, Any], ssh: Any, panel: Any) -> str:
    """Everything in one text file. A failing part is written down, never dropped."""
    parts = [f"Rebecca Ops Bot — گزارش عیب‌یابی\nUTC {time.strftime('%Y-%m-%d %H:%M', time.gmtime())}"]

    def section(title: str, func: Any) -> None:
        try:
            body = _plain(func())
        except Exception as exc:  # noqa: BLE001
            body = f"این بخش انجام نشد: {str(exc)[:300]}"
        parts.append(f"{'=' * 20} {title} {'=' * 20}\n{body}")

    section("بررسی کامل", lambda: fullcheck.format_result(fullcheck.run(cfg, ssh, panel)))
    section("پنل", lambda: format_panel(panel_deep(cfg, ssh, panel)))
    section("شبکه", lambda: format_net(net_matrix(cfg, ssh)))
    for alias in ["panel", *cfg.get("servers", {})]:
        section(f"سرور {alias}", lambda a=alias: format_server(server_deep(cfg, ssh, a)))
    return safecmd.redact("\n\n".join(parts)) + "\n"
