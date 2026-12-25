"""Telegram screens for deepdiag. Callers must already be authorized."""
from __future__ import annotations

import asyncio
import io
import time
from typing import Any

from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from telegram.constants import ParseMode

from . import deepdiag, formatting

_BACK = [InlineKeyboardButton("🩺 عیب‌یابی", callback_data="m:diag"), InlineKeyboardButton("🏠 منو", callback_data="menu:home")]
MAX_PORT_BUTTONS = 24


def _again(data: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton("🔄 دوباره", callback_data=data)], _BACK])


async def _run(message: Any, wait: str, again: str, func: Any, *args: Any) -> None:
    note = await message.reply_text(wait)
    try:
        text = await asyncio.to_thread(func, *args)
    except Exception as exc:  # noqa: BLE001 - show the reason instead of leaving "please wait" on screen
        await note.edit_text(f"❌ انجام نشد: {formatting.esc(str(exc))[:900]}", parse_mode=ParseMode.HTML, reply_markup=_again(again))
        return
    chunks = formatting.split_text(text)
    for i, chunk in enumerate(chunks):
        send = note.edit_text if i == 0 else message.reply_text
        await send(chunk, parse_mode=ParseMode.HTML, disable_web_page_preview=True,
                   reply_markup=_again(again) if i == len(chunks) - 1 else None)


async def pick_server(message: Any, cfg: dict[str, Any]) -> None:
    rows = [[InlineKeyboardButton("🏛 سرور پنل", callback_data="dd:srv:panel")]]
    for alias, srv in (cfg.get("servers") or {}).items():
        icon = "🌍" if srv.get("role") == "foreign" else "🇮🇷"
        rows.append([InlineKeyboardButton(f"{icon} {alias} ({srv.get('label') or alias})"[:60], callback_data=f"dd:srv:{alias}")])
    await message.reply_text("🔬 کدام سرور؟", reply_markup=InlineKeyboardMarkup([*rows, _BACK]))


async def pick_port(message: Any, panel: Any) -> None:
    ports = await asyncio.to_thread(deepdiag.known_ports, panel)
    buttons = [InlineKeyboardButton(str(p), callback_data=f"dd:port:{p}") for p in ports[:MAX_PORT_BUTTONS]]
    rows = [buttons[i:i + 4] for i in range(0, len(buttons), 4)]
    await message.reply_text("🧵 کدام پورت ردیابی شود؟\nهر پورت دیگری: <code>/port 443</code>",
                             parse_mode=ParseMode.HTML, reply_markup=InlineKeyboardMarkup([*rows, _BACK]))


async def server(message: Any, cfg: dict[str, Any], ssh: Any, alias: str) -> None:
    await _run(message, f"⏳ عیب‌یابی عمیق {alias} (حدود ۱۰ تا ۳۰ ثانیه)...", f"dd:srv:{alias}",
               lambda: deepdiag.format_server(deepdiag.server_deep(cfg, ssh, alias)))


async def panel_screen(message: Any, cfg: dict[str, Any], ssh: Any, panel: Any) -> None:
    await _run(message, "⏳ عیب‌یابی عمیق پنل...", "dd:panel", lambda: deepdiag.format_panel(deepdiag.panel_deep(cfg, ssh, panel)))


async def port_screen(message: Any, cfg: dict[str, Any], ssh: Any, panel: Any, port: int) -> None:
    await _run(message, f"⏳ ردیابی پورت {port} از پنل تا نود و تانل...", f"dd:port:{port}",
               lambda: deepdiag.format_trace(deepdiag.trace_port(cfg, ssh, panel, port)))


async def net(message: Any, cfg: dict[str, Any], ssh: Any) -> None:
    await _run(message, "⏳ تست شبکهٔ بین سرورها...", "dd:net", lambda: deepdiag.format_net(deepdiag.net_matrix(cfg, ssh)))


async def logs(message: Any, cfg: dict[str, Any], ssh: Any, alias: str, unit: str, lines: int) -> None:
    text = await asyncio.to_thread(deepdiag.service_logs, cfg, ssh, alias, unit, lines)
    if len(text) <= 3500:
        await message.reply_text(f"<pre>{formatting.esc(text)[:3900]}</pre>" if len(formatting.esc(text)) <= 3900 else text,
                                 parse_mode=ParseMode.HTML if len(formatting.esc(text)) <= 3900 else None)
        return
    await message.reply_document(io.BytesIO(text.encode("utf-8")), filename=f"{alias}-{unit}.log")


async def report(message: Any, cfg: dict[str, Any], ssh: Any, panel: Any) -> None:
    note = await message.reply_text("⏳ ساخت گزارش کامل (ممکن است چند دقیقه طول بکشد)...")
    text = await asyncio.to_thread(deepdiag.build_report, cfg, ssh, panel)
    await message.reply_document(
        io.BytesIO(text.encode("utf-8")), filename=time.strftime("rebecca-report-%Y%m%d-%H%M.txt", time.gmtime()),
        caption="📄 گزارش کامل. رمز و توکن‌ها پوشانده شده‌اند، ولی آی‌پی سرورها داخل آن هست؛ فقط به فرد مطمئن بدهید.",
        reply_markup=InlineKeyboardMarkup([_BACK]))
    await note.delete()


async def handle(query: Any, cfg: dict[str, Any], ssh: Any, panel: Any) -> None:
    data, message = query.data, query.message
    if data == "dd:srv":
        await pick_server(message, cfg)
    elif data.startswith("dd:srv:"):
        await server(message, cfg, ssh, data.split(":", 2)[2])
    elif data == "dd:panel":
        await panel_screen(message, cfg, ssh, panel)
    elif data == "dd:port":
        await pick_port(message, panel)
    elif data.startswith("dd:port:"):
        await port_screen(message, cfg, ssh, panel, int(data.split(":", 2)[2]))
    elif data == "dd:net":
        await net(message, cfg, ssh)
    elif data == "dd:report":
        await report(message, cfg, ssh, panel)
