"""Telegram buttons for the full check. Callers must already be authorized."""
from __future__ import annotations

import asyncio
from typing import Any

from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from telegram.constants import ParseMode

from . import formatting, fullcheck, history

_HOME = [InlineKeyboardButton("🏠 منوی اصلی", callback_data="menu:home")]
_RERUN = [InlineKeyboardButton("🔄 بررسی دوباره", callback_data="fc:run")]
_ORPH = [InlineKeyboardButton("🧹 یتیم‌ها", callback_data="fc:orph")]


MAX_BUTTONS = 8  # more rows than this is unreadable on a phone; the text above lists everything


def _short(text: str, limit: int = 38) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _footer(with_ignore: bool) -> list:
    row = [InlineKeyboardButton("🔄 دوباره", callback_data="fc:run")]
    if with_ignore:
        row.append(InlineKeyboardButton("🙈 نادیده", callback_data="fc:ignmenu"))
    return [*row, InlineKeyboardButton("🏠 منو", callback_data="menu:home")]


def issue_rows(bot_data: dict, issues: list, numbers: bool = True) -> list:
    """One button per issue: direct fix when known, otherwise AI analysis."""
    rows = []
    for num, issue in enumerate(issues, 1):
        bot_data.setdefault("fc_issues", {})[issue["key"]] = issue
        if issue["fix"]:
            bot_data.setdefault("fc_alert_fixes", {})[issue["key"]] = issue["fix"]
            text, data = f"🔧 {num}. {_short(issue['fix'])}", f"fc:ask:{issue['key']}"
        else:
            text, data = f"🤖 {num}. تحلیل با AI", f"fc:ai:{issue['key']}"
        rows.append([InlineKeyboardButton(text, callback_data=data)])
    return rows


async def scan(message: Any, context: Any, cfg: dict[str, Any], ssh: Any, panel: Any, orphans: bool = False) -> None:
    await message.reply_text("⏳ در حال بررسی کامل پنل و همه سرورها...")
    result = await asyncio.to_thread(fullcheck.run, cfg, ssh, panel)
    if orphans:
        result = {**result, "issues": [i for i in result["issues"] if i["code"].startswith(fullcheck.ORPHAN_CODES)]}
    shown = result["issues"][:30]
    all_rows = issue_rows(context.bot_data, shown)
    rows = all_rows[:MAX_BUTTONS]
    fixes = {i["key"]: i["fix"] for i in shown if i["fix"]}
    context.user_data["fc_fixes"] = fixes
    context.user_data.pop("fc_pending", None)
    if len(fixes) > 1:
        rows.append([InlineKeyboardButton(f"🩹 رفع همه ({len(fixes)})", callback_data="fc:ask:all")])
    for chunk in formatting.split_text((fullcheck.format_orphans if orphans else fullcheck.format_result)(result)):
        await message.reply_text(chunk, parse_mode=ParseMode.HTML)
    more = f"\n({len(all_rows) - len(rows)} مورد دیگر فقط در متن بالا است)" if len(all_rows) > len(rows) else ""
    await message.reply_text(("کدام را رسیدگی کنم؟" + more) if rows else "ایرادی برای رسیدگی نیست.",
                             reply_markup=InlineKeyboardMarkup([*rows, _footer(bool(result["issues"]))]))


async def handle(query: Any, context: Any, cfg: dict[str, Any], ssh: Any, panel: Any) -> None:
    data = query.data
    fixes = context.user_data.get("fc_fixes") or {}
    if data == "fc:run":
        await scan(query.message, context, cfg, ssh, panel)
    elif data == "fc:orph":
        await scan(query.message, context, cfg, ssh, panel, orphans=True)
    elif data == "fc:ignmenu":
        issues = list(context.bot_data.get("fc_issues", {}).values())[-15:]
        rows = [[InlineKeyboardButton(f"🙈 {i['title']}"[:60], callback_data=f"fc:ign:{i['key']}")] for i in issues]
        await query.message.reply_text("کدام مورد را نادیده بگیرم؟ (بعداً با /ignored برمی‌گردد)",
                                       reply_markup=InlineKeyboardMarkup([*rows, _HOME]))
    elif data.startswith("fc:ign:"):
        key = data.split(":", 2)[2]
        issue = context.bot_data.get("fc_issues", {}).get(key)
        if issue:
            await asyncio.to_thread(history.set_ignored, cfg, key, issue["title"])
            await query.message.reply_text(f"🙈 نادیده گرفته شد: {issue['title']}")
    elif data.startswith("fc:unign:"):
        await asyncio.to_thread(history.set_ignored, cfg, data.split(":", 2)[2], None)
        await query.message.reply_text("↩️ دوباره بررسی می‌شود.")
    elif data.startswith("fc:ask:"):
        key = data.split(":", 2)[2]
        known = {**context.bot_data.get("fc_alert_fixes", {}), **fixes}
        keys = list(fixes) if key == "all" else [k for k in known if k == key]
        if not keys:
            await query.message.reply_text("این گزینه منقضی شده است.", reply_markup=InlineKeyboardMarkup([[_RERUN[0]]]))
            return
        context.user_data["fc_pending"] = keys
        plan = "\n".join(f"• {formatting.esc(known[k])}" for k in keys)
        await query.message.reply_text(
            f"📋 <b>این کارها انجام می‌شود:</b>\n{plan}", parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton("✅ تأیید", callback_data="fc:yes"),
                InlineKeyboardButton("❌ لغو", callback_data="fc:no"),
            ]]))
    elif data == "fc:yes":
        keys = context.user_data.pop("fc_pending", None)  # single use
        if not keys:
            return
        await query.message.reply_text("⏳ در حال رفع و بررسی مجدد...")
        lines = await asyncio.to_thread(fullcheck.apply, cfg, ssh, panel, keys)
        for chunk in formatting.split_text(formatting.esc("\n".join(lines))):
            await query.message.reply_text(chunk, parse_mode=ParseMode.HTML)
        await query.message.reply_text("تمام شد.", reply_markup=InlineKeyboardMarkup([[_RERUN[0], _HOME[0]]]))
    else:
        context.user_data.pop("fc_pending", None)
        await query.message.reply_text("لغو شد.", reply_markup=InlineKeyboardMarkup([_HOME]))
