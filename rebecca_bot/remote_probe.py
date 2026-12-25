from __future__ import annotations

import json
from typing import Any

from .config import audit_settings
from .ssh import SSHManager

REMOTE_SCRIPT = r'''
import glob
import json
import os
import re
import socket
import subprocess
import time

LOOKBACK_MINUTES = __LOOKBACK__
LOG_LOOKBACK_HOURS = __LOGLOOKBACK__

def sh(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""

out = {"hostname": socket.gethostname(), "now": time.time(), "loadavg": None}
try:
    out["loadavg"] = list(os.getloadavg())
except Exception:
    pass

# Listening TCP sockets with owning process
listeners = []
ss_out = sh("ss -Htlnp")
for line in ss_out.splitlines():
    parts = line.split()
    if len(parts) < 5:
        continue
    local = parts[3]
    if ":" not in local:
        continue
    port_s = local.rsplit(":", 1)[-1]
    if not port_s.isdigit():
        continue
    port = int(port_s)
    procs = re.findall(r'\("([^"]+)",pid=(\d+)', line)
    if not procs:
        listeners.append({"port": port, "addr": local, "process": "?", "pid": 0})
    for name, pid in procs:
        listeners.append({"port": port, "addr": local, "process": name, "pid": int(pid)})

# Process table
procs = []
ps_out = sh("ps -eo pid=,ppid=,etime=,pcpu=,pmem=,args=")
for line in ps_out.splitlines():
    m = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s+([\d.]+)\s+([\d.]+)\s+(.*)", line)
    if not m:
        continue
    pid, ppid, etime, pcpu, pmem, args = m.groups()
    procs.append({
        "pid": int(pid), "ppid": int(ppid), "etime": etime,
        "pcpu": float(pcpu), "pmem": float(pmem), "args": args.strip(),
    })

interesting = []
for p in procs:
    a = p["args"]
    if not any(k in a for k in ("xray", "rebecca-node", "backpack")):
        continue
    pid = p["pid"]
    info = dict(p)
    try:
        cg = open(f"/proc/{pid}/cgroup").read().strip().splitlines()[-1]
    except Exception:
        cg = ""
    info["cgroup"] = cg
    m = re.search(r"system\.slice/([^/]+)\.service", cg)
    info["unit"] = m.group(1) if m else ""
    try:
        info["exe"] = os.readlink(f"/proc/{pid}/exe")
    except Exception:
        info["exe"] = ""
    info["ports"] = sorted({l["port"] for l in listeners if l["pid"] == pid})
    interesting.append(info)

# systemd unit details for units that own interesting processes
units = {}
for info in interesting:
    u = info.get("unit")
    if not u or u in units:
        continue
    raw = sh(f"systemctl show {u} --property=MainPID,ActiveState,UnitFileState,FragmentPath,Description --no-pager")
    d = {"unit": u}
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v
    units[u] = d

# Backpack config files
bconfigs = []
for path in sorted(glob.glob("/etc/backpack/*.toml")):
    try:
        raw = open(path, "r", encoding="utf-8", errors="replace").read()
    except Exception as e:
        bconfigs.append({"path": path, "error": str(e)})
        continue
    d = {"path": path}
    try:
        import tomllib
        c = tomllib.loads(raw)
        l3 = c.get("l3", {})
        d["l3"] = {k: l3.get(k) for k in (
            "mode", "addr", "carrier", "encap", "iface", "local_ip", "peer_ip",
            "mtu", "ports", "accept_udp", "preset", "token",
        )}
    except Exception as e:
        d["error"] = str(e)
        m = re.search(r"ports\s*=\s*\[([^\]]*)\]", raw)
        if m:
            d["ports_regex"] = re.findall(r'"([^"]+)"', m.group(1))
    bconfigs.append(d)

# Backpack logs summary
blogs = {}
since_epoch = int(time.time() - LOOKBACK_MINUTES * 60)
for u in units:
    if "backpack" not in u:
        continue
    logs = sh(f"journalctl -u {u} --since '@{since_epoch}' -o short-iso --no-pager 2>/dev/null", timeout=25)
    lines = []
    for l in logs.splitlines():
        if any(k in l for k in (
            "still not answering", "is answering again", "nothing is answering",
            "cannot bind", "address already in use", "handshake did not complete",
            "tunnel is not up yet", "no handshake has been answered",
            "layer-3 tunnel stopped", "did not answer in",
        )):
            lines.append(l)
    blogs[u] = {
        "bind_errors": sum(1 for l in lines if "cannot bind" in l or "address already in use" in l),
        "still_not_answering": sum(1 for l in lines if "still not answering" in l),
        "answering_again": sum(1 for l in lines if "is answering again" in l),
        "handshake_failures": sum(1 for l in lines if "handshake did not complete" in l or "did not answer in" in l),
        "not_up_warnings": sum(1 for l in lines if "tunnel is not up yet" in l),
        "last_lines": lines[-12:],
    }

out["listeners"] = listeners
out["interesting_procs"] = interesting
out["units"] = units
node_units = []
for l in sh("systemctl list-unit-files 'rebecca-node*' --type=service --no-legend 2>/dev/null").splitlines():
    p = l.split()
    if len(p) < 2 or not re.fullmatch(r"rebecca-node[A-Za-z0-9_.@-]*\.service", p[0]):
        continue
    info = dict(x.split("=", 1) for x in sh("systemctl show " + p[0] + " -p ActiveState -p FragmentPath 2>/dev/null").splitlines() if "=" in x)
    text = ""
    if info.get("FragmentPath", "").startswith("/"):
        try:
            text = open(info["FragmentPath"]).read(3000)
        except Exception:
            pass
    env_port = ""
    wd = re.search(r"(?m)^WorkingDirectory=(/\S+)", text)
    if wd:
        try:
            m = re.search(r"(?m)^SERVICE_PORT=[\"']?(\d{2,5})", open(wd.group(1) + "/.env").read())
            env_port = m.group(1) if m else ""
        except Exception:
            pass
    node_units.append({"unit": p[0], "enabled": p[1], "active": info.get("ActiveState", ""), "path": info.get("FragmentPath", ""), "text": text, "env_port": env_port})
out["node_units"] = node_units

# Rebecca master: facts from its own .env (no secrets leave this script) and a real liveness test.
# Mirrors the panel's own rules (internal/gateway/config.go): `export ` prefix allowed, the FIRST
# occurrence of a key wins, the process environment beats the file, REBECCA_GATEWAY_ADDR beats
# UVICORN_HOST/UVICORN_PORT.
def parse_env(path):
    kv = {}
    try:
        for line in open(path).read().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            if k.startswith("export "):
                k = k[7:].strip()
            if k and k not in kv:  # the panel reads its own .env: the FIRST assignment wins
                kv[k] = v.strip().strip('"').strip("'")
    except Exception:
        return None
    return kv

for envf in sorted(glob.glob("/opt/*/.env")):
    kv = parse_env(envf)
    url = (kv or {}).get("SQLALCHEMY_DATABASE_URL") or (kv or {}).get("DATABASE_URL")
    if not url:
        continue
    app_dir = os.path.dirname(envf)
    unit = os.path.basename(app_dir) + ".service"
    # What the running process actually sees (systemd Environment= overrides the file).
    pid = (sh("systemctl show " + unit + " -p MainPID --value 2>/dev/null").strip() or "0")
    penv = {}
    if pid.isdigit() and int(pid) > 0:
        try:
            for item in open("/proc/" + pid + "/environ", "rb").read().split(b"\0"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    penv[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
        except Exception:
            pass
    def lookup(key, default=""):
        return (penv.get(key) or "").strip() or (kv.get(key) or "").strip() or default
    gateway = lookup("REBECCA_GATEWAY_ADDR")
    if gateway:
        host, _, port = gateway.rpartition(":")
    else:
        host, port = lookup("UVICORN_HOST", "0.0.0.0"), lookup("UVICORN_PORT", "8000")
    tls = bool(lookup("UVICORN_SSL_CERTFILE"))
    target = host if host not in ("", "0.0.0.0", "::", "[::]", "localhost") else "127.0.0.1"
    env = {"app_dir": app_dir, "unit": unit, "port": port, "tls": tls,
           "backend": "sqlite" if url.startswith("sqlite") else "mysql"}
    if env["backend"] == "sqlite":
        path = url.split("sqlite:///", 1)[1] if url.startswith("sqlite:///") else url.split("sqlite://", 1)[-1]
        env["sqlite_path"] = path
        try:
            env["db_bytes"] = os.path.getsize(path)
        except OSError:
            env["db_bytes"] = None
        try:
            env["wal_bytes"] = os.path.getsize(path + "-wal")
        except OSError:
            env["wal_bytes"] = 0
    if env["backend"] == "mysql":
        # MySQL 8 enables binary logging by default; Rebecca's installer turns it off because it fills disks.
        logs = []
        for pat in ("/var/lib/mysql/binlog.[0-9]*", "/var/lib/mysql/*-bin.[0-9]*", "/var/lib/rebecca/mysql/binlog.[0-9]*", "/var/lib/rebecca/mysql/*-bin.[0-9]*"):
            logs += glob.glob(pat)
        env["binlog_mb"] = sum(os.path.getsize(x) for x in set(logs) if os.path.exists(x)) // (1024 * 1024)
    out["panel_env"] = env
    active = sh("systemctl is-active " + unit + " 2>/dev/null").strip()
    # Ports the panel process really listens on: configured port first, then whatever it owns.
    listening = []
    if pid.isdigit() and int(pid) > 0:
        for l in sh("ss -ltnpH 2>/dev/null").splitlines():
            m = re.search(r":(\d+)\s", l)
            if m and ("pid=" + pid + ",") in l and m.group(1) not in listening:
                listening.append(m.group(1))
    candidates = [port] + [p for p in listening if p != port]
    import ssl, urllib.error, urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    health = {"status": 0, "ms": 0, "body": "", "port": port, "scheme": "https" if tls else "http",
              "tried": [], "listening": listening, "active": active}
    if active != "active":
        health["status"] = -1  # the service is down; health_service reports that, not "not listening"
    else:
        found = False
        for cand in candidates[:4]:
            for scheme in (("https", "http") if tls else ("http", "https")):
                t0 = time.time()
                status, body = 0, ""
                try:
                    with urllib.request.urlopen(scheme + "://" + target + ":" + cand + "/__rebecca_api/healthz", timeout=6, context=ctx) as r:
                        status, body = r.status, r.read(200).decode("utf-8", "replace")
                except urllib.error.HTTPError as e:
                    status, body = e.code, e.read(200).decode("utf-8", "replace")
                except Exception as e:
                    body = str(e)[:150]
                health["tried"].append(scheme + "://" + target + ":" + cand)
                if status:  # something answered; a refusal/handshake failure moves on to the next try
                    health.update(status=status, ms=int((time.time() - t0) * 1000), body=body.strip()[:150], port=cand, scheme=scheme)
                    found = True
                    break
                health["body"] = body
            if found:
                break
    out["panel_health"] = health
    cert = lookup("UVICORN_SSL_CERTFILE")
    if cert and cert.startswith("/"):
        end = sh("openssl x509 -enddate -noout -in '" + cert.replace("'", "'\\''") + "' 2>/dev/null").strip()
        if end.startswith("notAfter="):
            try:
                import ssl as _s
                out["panel_cert"] = {"path": cert, "days_left": int((_s.cert_time_to_seconds(end[9:]) - time.time()) // 86400)}
            except Exception:
                pass
    break
out["backpack_configs"] = bconfigs
out["backpack_logs"] = blogs

# Recent error/warning lines for node agents, panel services and tunnels
running_units = sh("systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null | awk '{print $1}'")
log_units = set()
for u in list(units.keys()):
    u = u.replace(".service", "")
    if "backpack-monitor" in u or "backpack-webui" in u:
        continue
    log_units.add(u)
for u in running_units.split():
    u = u.replace(".service", "")
    if u.startswith("rebecca") or u.startswith("backpack-l3-"):
        log_units.add(u)
log_since = int(time.time() - LOG_LOOKBACK_HOURS * 3600)
unit_logs = {}
for u in sorted(log_units):
    raw = sh(f"journalctl -u {u} --since '@{log_since}' -n 5000 -o short-iso --no-pager 2>/dev/null", timeout=25)
    matched = []
    for l in raw.splitlines():
        low = l.lower()
        if not any(k in low for k in (
            "error", "fatal", "fail", "invalid", "panic", "exception", "traceback", "refused",
            "timeout", "deadline", "handler not found", "recovery gave up", "apply failed",
            "cannot bind", "handshake did not complete", "did not answer", "still not answering",
            "tunnel is not up", "no handshake",
        )) and not re.search(__PATTERNS__, l, re.I):
            continue
        if "failed=0" in low or "tls handshake error" in low:
            continue
        matched.append(l)
    unit_logs[u] = {"lines": matched[-120:], "total_matched": len(matched)}
out["unit_logs"] = unit_logs

dm = sh("dmesg -T 2>/dev/null | tail -400")
dlines = []
cutoff_ts = time.time() - LOG_LOOKBACK_HOURS * 3600
for l in dm.splitlines():
    low = l.lower()
    if not any(k in low for k in ("out of memory", "oom-kill", "killed process", "nf_conntrack: table full", "segfault", "general protection")):
        continue
    m = re.match(r"\[([A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d \d{4})\]", l)
    if m:
        try:
            import datetime
            ts = datetime.datetime.strptime(m.group(1), "%a %b %d %H:%M:%S %Y").timestamp()
            if ts < cutoff_ts:
                continue
        except Exception:
            pass
    dlines.append(l)
out["dmesg_errors"] = dlines[-20:]

# Read-only health snapshot
def usage(flag):
    rows = []
    for l in sh("df " + flag + " -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null").splitlines()[1:]:
        p = l.split()
        if len(p) >= 6 and p[4].rstrip("%").isdigit():
            row = {"mount": " ".join(p[5:]), "used": int(p[4].rstrip("%"))}
            try:
                row["free_mb"] = int(p[3]) // 1024
            except Exception:
                pass
            rows.append(row)
    return rows

def read(path):
    try:
        return open(path).read().strip()
    except Exception:
        return ""

mem = dict(re.findall(r"^(\w+):\s+(\d+)", read("/proc/meminfo"), re.M))
virt = sh("systemd-detect-virt --container 2>/dev/null").strip()
health = {"virt": virt if virt != "none" else "", "disks": usage("-P"), "inodes": usage("-Pi"), "cpus": os.cpu_count(),
          "mem_total_kb": int(mem.get("MemTotal", 0)),
          "mem_available_kb": int(mem["MemAvailable"]) if "MemAvailable" in mem else None,
          "ntp_synced": sh("timedatectl show -p NTPSynchronized --value 2>/dev/null").strip()}
for key in ("count", "max"):
    v = read("/proc/sys/net/netfilter/nf_conntrack_" + key)
    health["conntrack_" + key] = int(v) if v.isdigit() else 0
bad = {}
for l in sh("systemctl list-units --type=service --all --plain --no-legend 2>/dev/null").splitlines():
    p = l.split()
    if len(p) >= 4 and (p[2] == "failed" or p[3] == "auto-restart"):
        bad[p[0]] = p[3]
watched = ("rebecca", "mysql", "mariadb", "nginx", "docker.", "xray", "backpack-l3")
for l in sh("systemctl list-unit-files --type=service --state=enabled --plain --no-legend 2>/dev/null").splitlines():
    u = l.split()[0] if l.split() else ""
    if "@." in u or not u.startswith(watched):
        continue
    state = sh("systemctl show " + u + " -p ActiveState -p Type --value 2>/dev/null").split()
    # A stopped service is only a fault for units the panel depends on; others may be stopped on purpose.
    core = u.startswith(("rebecca", "mysql", "mariadb", "backpack-l3"))
    if ("failed" in state or ("inactive" in state and core)) and "oneshot" not in state:
        bad[u] = "down"
containers = []
for l in sh("docker ps -a --format '{{.Names}}|{{.Status}}' 2>/dev/null").splitlines():
    name, _, status = l.partition("|")
    low = status.lower()
    if "restarting" in low or "unhealthy" in low or (low.startswith("exited") and "exited (0)" not in low):
        containers.append({"name": name, "status": status})
health["bad_containers"] = containers
health["bad_services"] = [{"unit": u, "state": s} for u, s in sorted(bad.items())]
certs = []
paths = glob.glob("/etc/letsencrypt/live/*/cert.pem") + glob.glob("/var/lib/rebecca/certs/**/*.pem", recursive=True)
for path in paths[:20]:
    end = sh("openssl x509 -enddate -noout -in '" + path.replace("'", "'\\''") + "' 2>/dev/null").strip()
    if end.startswith("notAfter="):
        try:
            import ssl
            certs.append({"path": path, "days_left": int((ssl.cert_time_to_seconds(end[9:]) - time.time()) // 86400)})
        except Exception:
            pass
health["certs"] = certs
out["health"] = health

print(json.dumps(out, ensure_ascii=False))
'''


def probe_server(cfg: dict[str, Any], ssh: SSHManager, server: dict[str, Any]) -> dict[str, Any]:
    settings = audit_settings(cfg)
    from .errors import PATTERNS

    # The generic bucket is covered by the keyword list above.
    combined = "|".join(p[1] for p in PATTERNS if p[0] != "panel_generic_error")
    script = (
        REMOTE_SCRIPT.replace("__LOOKBACK__", str(int(settings["tunnel_log_lookback_minutes"])))
        .replace("__LOGLOOKBACK__", str(int(settings.get("log_lookback_hours", 24))))
    )
    script = script.replace("__PATTERNS__", repr(combined))
    return ssh.run_python_json(server, script, timeout=120)


def probe_all(cfg: dict[str, Any], ssh: SSHManager) -> dict[str, dict[str, Any]]:
    from concurrent.futures import ThreadPoolExecutor

    def one(item):
        alias, srv = item
        s = dict(srv)
        s["alias"] = alias
        try:
            return alias, probe_server(cfg, ssh, s)
        except Exception as exc:  # noqa: BLE001 - one dead server must not hide the others
            return alias, {"probe_error": str(exc)[:300]}

    out: dict[str, dict[str, Any]] = {}
    items = list(cfg["servers"].items())
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(items)))) as ex:
        for alias, data in ex.map(one, items):
            out[alias] = data
    return out


def probe_to_json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False)
