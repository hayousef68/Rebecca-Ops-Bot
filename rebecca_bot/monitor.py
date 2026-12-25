"""Periodic full check that alerts on new critical issues. It never fixes anything itself."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from telegram import InlineKeyboardMarkup

from . import formatting, fullcheck, fullcheck_ui, history, ops
from .config import is_panel_configured

log = logging.getLogger(__name__)


def new_critical(seen: set[str], issues: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], set[str]]:
    current = {i["key"]: i for i in issues if i["severity"] == "critical"}
    return [i for k, i in current.items() if k not in seen], set(current)


def unmeasured(issues: list[dict[str, Any]]) -> Any:
    """Predicate for history.record: which open entries could not be looked at this round."""
    codes = {i.get("code") for i in issues}
    panel_down = "panel_unreachable" in codes
    blind = {i.get("server") for i in issues if i.get("code") == "server_unreachable"}

    def check(entry: dict[str, Any]) -> bool:
        if entry.get("code") in ("server_unreachable", "servers_unreachable", "panel_unreachable"):
            return False
        server = entry.get("server")
        return server in blind or "servers_unreachable" in codes or (
            (panel_down or bool(blind)) and server in (None, "panel"))

    return check


def _check(cfg: dict[str, Any]) -> dict[str, Any]:
    ssh = ops.make_ssh(cfg)
    try:
        return fullcheck.run(cfg, ssh, ops.make_panel(cfg, ssh))
    finally:
        ssh.close()


async def loop(app: Any) -> None:
    seen: set[str] = set()
    await asyncio.sleep(30)
    while True:
        cfg = app.bot_data["cfg"]
        minutes = int((cfg.get("audit") or {}).get("monitor_minutes", 10))
        try:
            if minutes > 0 and is_panel_configured(cfg):
                result = await asyncio.to_thread(_check, cfg)
                new, current = new_critical(seen, result["issues"])
                if new:
                    # Re-check before alerting so a brief SSH blip does not page you.
                    await asyncio.sleep(60)
                    result = await asyncio.to_thread(_check, cfg)
                    new, current = new_critical(seen, result["issues"])
                    confirmed = {i["key"] for i in new}
                    if new:
                        await _alert(app, cfg, new)
                    current = {k for k in current if k in confirmed or k in seen}
                _, resolved = await asyncio.to_thread(history.record, cfg, result["issues"], None, unmeasured(result["issues"]))
                for e in resolved:
                    if e["severity"] == "critical":
                        await _notify(app, cfg, f"✅ <b>برطرف شد:</b> {formatting.esc(e['title'])}\n"
                                                f"مدت: {history.duration(e['resolved'] - e['opened'])}")
                seen = current
        except Exception:  # noqa: BLE001 - monitoring must survive any single failure
            log.exception("monitor round failed")
        await asyncio.sleep(max(minutes, 2) * 60)


async def _alert(app: Any, cfg: dict[str, Any], issues: list[dict[str, Any]]) -> None:
    shown = issues[:8]
    rows = fullcheck_ui.issue_rows(app.bot_data, shown)
    text = "\n".join(["🚨 <b>ایراد بحرانی جدید</b>"] + [
        f"<b>{n}.</b> {formatting.esc(i['title'])}"
        + (f" (+{len(i['symptoms'])} علامت وابسته)" if i.get("symptoms") else "")
        for n, i in enumerate(shown, 1)
    ])
    if len(issues) > len(shown):
        text += f"\n… و {len(issues) - len(shown)} مورد دیگر؛ /check را بزنید."
    if not await _notify(app, cfg, text, InlineKeyboardMarkup(rows)):
        raise RuntimeError("alert not delivered; will retry next round")


async def _notify(app: Any, cfg: dict[str, Any], text: str, markup: Any = None) -> bool:
    tg = cfg["telegram"]
    delivered = 0
    for chat_id in tg.get("admin_chat_ids") or tg.get("allowed_user_ids") or []:
        try:
            await app.bot.send_message(chat_id, text, parse_mode="HTML", reply_markup=markup)
            delivered += 1
        except Exception:  # noqa: BLE001
            log.exception("alert to %s failed", chat_id)
    return bool(delivered)
