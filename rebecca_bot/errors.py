from __future__ import annotations

import datetime as dt
import re
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ErrorEvent:
    server: str
    unit: str
    code: str
    severity: str
    title: str
    detail: str
    fix_kind: str | None = None
    count: int = 0
    last_line: str = ""
    samples: list[str] = field(default_factory=list)
    stale: bool = False


# Order matters: specific patterns first.
PATTERNS: list[tuple[str, str, str, str, str | None]] = [
    ("invalid_wireguard_key", r"invalid WireGuard secret key|failed to deserialize key|illegal base64 data at input byte", "critical", "کلید WireGuard در کانفیگ Xray نامعتبر است", "wg_repair"),
    ("runtime_apply_failed", r"runtime topology apply failed", "critical", "اعمال کانفیگ Xray روی نود شکست خورد", "config_repair"),
    ("handler_not_found", r"handler not found|failed to get handler|failed to remove user", "warn", "خطای handler not found در عملیات نود", "stuck_ops"),
    ("xray_recovery", r"xray recovery gave up|xray is not running|xray exited", "critical", "Xray متوقف شده / بازیابی ناموفق", "restart_agent"),
    ("xray_panic", r"panic:", "critical", "پنیک در Xray یا ایجنت", "restart_agent"),
    ("tunnel_handshake", r"handshake did not complete|did not answer in \d+ attempts|no handshake has been answered|tunnel is not up yet|layer-3 tunnel stopped|carrier's flow stopped answering", "critical", "هندشیک تانل برقرار نمی‌شود", None),
    ("tunnel_bind", r"cannot bind|address already in use", "warn", "خطای bind پورت در تانل", "dedupe_tunnel"),
    ("tunnel_not_answering", r"still not answering|nothing is answering", "warn", "پورت سمت خارج تانل پاسخ نمی‌دهد", None),
    ("node_grpc", r"node gRPC dial failed|failed to dial node|rpc error: code = Unavailable", "critical", "ارتباط gRPC پنل با نود برقرار نیست", "restart_agent"),
    ("panel_telegram_network", r"telegram\.error\.NetworkError|httpx\.(ConnectError|ReadError)|httpcore\.(ConnectError|ReadError)", "warn", "خطای شبکه ربات تلگرام پنل (گذرا)", None),
    ("panel_db_error", r"sqlalchemy\.exc\.|database is locked|OperationalError|Access denied for user|Lost connection to MySQL|Can't connect to MySQL|MySQL server has gone away|Too many connections", "critical", "خطای دیتابیس پنل", None),
    ("oom", r"out of memory|oom-kill|killed process|too many orphaned|nf_conntrack: table full", "critical", "فشار حافظه/سوکت روی سرور", None),
    # ---- Rebecca (Go) panel and node: messages taken from the panel source, format "[Component] LEVEL text"
    ("panel_db_failure", r"\[Database\] (ERROR|WARN)|Error 10(45|49|53)\b|driver: bad connection|invalid connection|SQLITE_BUSY|unable to open database file|disk I/O error|database disk image is malformed", "critical", "خطای دیتابیس پنل (قفل/اتصال/فایل)", None),
    ("panel_node_health_sweep", r"node health sweep incomplete", "warn", "بررسی سلامت نودها ناقص ماند (برخی نودها پاسخ نمی‌دهند)", None),
    ("panel_node_gave_up", r"update service on node \d+ gave up|global .+ failed for node=\d+|node \d+ could not queue a full sync", "warn", "پنل از رساندن تغییر به یک نود ناامید شد", "stuck_ops"),
    ("panel_node_sync_failed", r"node sync (could not list open work|global fan-out failed|maintenance failed)|recovery worker failed|failed to replace startup operation queue", "warn", "همگام‌سازی نودها در پنل خطا دارد", None),
    ("panel_usage_failed", r"usage (collection|flush|history flush|history compaction|queue cleanup) failed", "warn", "ثبت مصرف کاربران خطا دارد (دیتابیس یا ارتباط نود)", None),
    ("panel_cert_renewal", r"certificate auto-renewal warning", "warn", "تمدید خودکار گواهی پنل هشدار داد", None),
    ("go_panic", r"goroutine \d+ \[(running|runnable)|fatal error: (concurrent map|all goroutines|out of memory|runtime)", "critical", "کرش پنل/نود (panic Go)", "restart_agent"),
    ("panel_generic_error", r"(?-i:\bERROR\b|\bFATAL\b)|level=error|\"level\":\s*\"error\"|\[error\]|Traceback \(most recent call last\)", "warn", "خطای ناشناخته در لاگ", None),
]

_COMPILED = [(code, re.compile(pat, re.I), sev, title, fix) for code, pat, sev, title, fix in PATTERNS]


def classify_line(line: str) -> tuple[str, str, str, str | None] | None:
    low = line.lower()
    if "failed=0" in low or "tls handshake error" in low:
        return None
    for code, rx, sev, title, fix in _COMPILED:
        if rx.search(line):
            return code, sev, title, fix
    return None


STALE_AFTER_SECONDS = 3600


def line_age(line: str) -> float | None:
    """Age in seconds of a `journalctl -o short-iso` line, or None if unknown."""
    try:
        stamp = dt.datetime.strptime(line.split(None, 1)[0], "%Y-%m-%dT%H:%M:%S%z")
    except (ValueError, IndexError):
        return None
    return time.time() - stamp.timestamp()


def scan_errors(probes: dict[str, dict[str, Any]], panel: Any | None = None, ops: list[dict[str, Any]] | None = None) -> list[ErrorEvent]:
    grouped: dict[tuple[str, str, str], ErrorEvent] = {}

    def add(server: str, unit: str, line: str, code: str, sev: str, title: str, fix: str | None) -> None:
        if code == "tunnel_bind" and not unit.startswith("backpack") and unit != "dmesg":
            # A busy port in the panel or a node is not a tunnel problem; never "fix" it as one.
            code, sev, title, fix = "port_in_use", "warn", "پورت قبلاً توسط پردازش دیگری گرفته شده", None
        key = (server, unit, code)
        ev = grouped.get(key)
        if ev is None:
            ev = ErrorEvent(server=server, unit=unit, code=code, severity=sev, title=title, detail="", fix_kind=fix)
            grouped[key] = ev
        ev.count += 1
        ev.last_line = line.strip()[:400]
        if len(ev.samples) < 4:
            sample = line.strip()[:300]
            if sample not in ev.samples:
                ev.samples.append(sample)

    for alias, probe in probes.items():
        for unit, info in (probe.get("unit_logs") or {}).items():
            for line in info.get("lines") or []:
                res = classify_line(line)
                if res:
                    add(alias, unit, line, *res)
        for line in probe.get("dmesg_errors") or []:
            res = classify_line(line)
            if res:
                add(alias, "dmesg", line, *res)

    if panel is not None:
        if ops is None:
            try:
                ops = panel.node_operations(120)
            except Exception:  # noqa: BLE001
                ops = []
        for op in ops or []:
            if op.get("status") != "failed" or not op.get("last_error"):
                continue
            err = op["last_error"]
            res = classify_line(err)
            if res:
                code, sev, title, fix = res
            else:
                code, sev, title, fix = "panel_operation_failed", "warn", "عملیات پنل ناموفق بود", None
            add("panel", f"node_operations#{op['node_id']}", f"op#{op['id']} {op['operation_type']}: {err}", code, sev, title, fix)

    # If a unit's tracebacks were already classified as Telegram network errors,
    # drop the generic duplicate bucket for the same unit.
    units_with_network = {(e.server, e.unit) for e in grouped.values() if e.code == "panel_telegram_network"}
    for key in list(grouped.keys()):
        server, unit, code = key
        if code == "panel_generic_error" and (server, unit) in units_with_network:
            grouped.pop(key, None)

    out = list(grouped.values())
    for ev in out:
        age = line_age(ev.last_line)
        if age is not None and age > STALE_AFTER_SECONDS:
            ev.stale, ev.fix_kind, ev.severity = True, None, "warn" if ev.severity == "critical" else "info"
    order = {"critical": 0, "warn": 1, "info": 2}
    out.sort(key=lambda e: (order.get(e.severity, 9), e.server, e.unit, e.code))
    for ev in out:
        ev.detail = f"count={ev.count} last={ev.last_line[:220]}"
    return out


def summarize(events: list[ErrorEvent]) -> dict[str, Any]:
    counts = {"critical": 0, "warn": 0, "info": 0}
    for e in events:
        counts[e.severity] = counts.get(e.severity, 0) + 1
    return {"counts": counts, "total_events": sum(e.count for e in events), "groups": len(events)}
