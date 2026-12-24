"""Timestamp parsing shared by the checks."""
from __future__ import annotations

import datetime as dt
import re
from typing import Any

_RX = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?")


def parse_utc(value: Any) -> dt.datetime | None:
    """Naive UTC datetime from MySQL ("2026-01-02 03:04:05") or Go/SQLite
    ("2026-01-02 03:04:05.123456789+03:30") text. Offsets are converted, never dropped."""
    if not value:
        return None
    m = _RX.match(str(value).strip())
    if not m:
        return None
    try:
        t = dt.datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    off = m.group(3)
    if off and off != "Z":
        sign = -1 if off[0] == "-" else 1
        digits = off[1:].replace(":", "")
        t -= sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
    return t
