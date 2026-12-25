"""Incident history: when each problem started and ended."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .config import config_path

MAX_ENTRIES = 300


def _file(cfg: dict[str, Any]) -> Path:
    return Path(cfg.get("_path") or config_path()).with_name("incidents.json")


def load(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    try:
        return json.loads(_file(cfg).read_text())
    except (OSError, ValueError):
        return []


def record(cfg: dict[str, Any], issues: list[dict[str, Any]], now: float | None = None,
           unseen: Any = None) -> tuple[list[dict], list[dict]]:
    """Update history from the current issues. Returns (newly opened, newly resolved).

    ``unseen(entry)`` says an entry could not be measured this round; it then stays open,
    because "not seen" is only "fixed" when we were able to look.
    """
    now = now or time.time()
    entries = load(cfg)
    current = {i["key"]: i for i in issues}
    opened, resolved = [], []
    for e in entries:
        if e["resolved"] is None:
            if e["key"] in current:
                e["last_seen"] = now
                current.pop(e["key"])
            elif unseen is not None and unseen(e):
                continue
            else:
                e["resolved"] = now
                resolved.append(e)
    for key, i in current.items():
        e = {"key": key, "title": i["title"], "severity": i["severity"], "server": i["server"], "code": i.get("code", ""),
             "opened": now, "last_seen": now, "resolved": None}
        entries.append(e)
        opened.append(e)
    path = _file(cfg)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries[-MAX_ENTRIES:], ensure_ascii=False))
    os.replace(tmp, path)
    return opened, resolved


def duration(seconds: float) -> str:
    m = int(seconds // 60)
    return f"{m // 60} ساعت و {m % 60} دقیقه" if m >= 60 else f"{max(m, 1)} دقیقه"


def format_history(entries: list[dict[str, Any]], limit: int = 15) -> str:
    from .formatting import esc

    if not entries:
        return "📜 هنوز ایرادی ثبت نشده است. (ثبت با پایش خودکار انجام می‌شود.)"
    lines = ["📜 <b>تاریخچهٔ ایرادها</b>", ""]
    for e in sorted(entries, key=lambda x: x["opened"], reverse=True)[:limit]:
        when = time.strftime("%m/%d %H:%M", time.localtime(e["opened"]))
        if e["resolved"] is None:
            status = "🔴 باز"
        else:
            status = f"✅ {duration(e['resolved'] - e['opened'])}"
        lines.append(f"{status} · {when} · {esc(e['title'])}")
    return "\n".join(lines)


def _ignored_file(cfg: dict[str, Any]) -> Path:
    return Path(cfg.get("_path") or config_path()).with_name("ignored.json")


def load_ignored(cfg: dict[str, Any]) -> dict[str, str]:
    try:
        return json.loads(_ignored_file(cfg).read_text())
    except (OSError, ValueError):
        return {}


def set_ignored(cfg: dict[str, Any], key: str, title: str | None) -> None:
    data = load_ignored(cfg)
    if title is None:
        data.pop(key, None)
    else:
        data[key] = title
    path = _ignored_file(cfg)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False))
    os.replace(tmp, path)
