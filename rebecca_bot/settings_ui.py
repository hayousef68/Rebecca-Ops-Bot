from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Callable

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import ContextTypes

from . import ai_agent, formatting, ops
from .config import (
    ConfigError,
    ai_settings,
    audit_settings,
    is_ai_configured,
    is_panel_configured,
    is_server_configured,
    mask_secret,
    panel_server,
    save_config,
    validate_alias,
)

_TOKEN_RE = re.compile(r"^[0-9]{6,}:[A-Za-z0-9_-]{20,}$")


async def _edit_or_reply(update: Update, text: str, reply_markup: InlineKeyboardMarkup | None = None) -> None:
    query = update.callback_query
    if query and query.message:
        try:
            await query.edit_message_text(
                text,
                parse_mode=ParseMode.HTML,
                reply_markup=reply_markup,
                disable_web_page_preview=True,
            )
            return
        except BadRequest as exc:
            if "Message is not modified" in str(exc):
                return
    msg = update.effective_message
    if msg:
        await msg.reply_text(
            text,
            parse_mode=ParseMode.HTML,
            reply_markup=reply_markup,
            disable_web_page_preview=True,
        )


def _clear_step(context: ContextTypes.DEFAULT_TYPE) -> None:
    context.user_data.pop("cfg_step", None)


def _save_and_reset(
    cfg: dict[str, Any],
    context: ContextTypes.DEFAULT_TYPE,
    reset_cache: Callable[[ContextTypes.DEFAULT_TYPE], None],
) -> None:
    save_config(cfg)
    reset_cache(context)


def _cancel_kb(back_cb: str = "cfg:menu", skip_label: str | None = None, skip_cb: str = "cfg:wiz:skip") -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    if skip_label:
        rows.append([InlineKeyboardButton(skip_label, callback_data=skip_cb)])
    rows.append([InlineKeyboardButton("❌ لغو و بازگشت", callback_data=back_cb)])
    return InlineKeyboardMarkup(rows)


def _suggest_alias(cfg: dict[str, Any], role: str) -> str:
    prefix = "de" if role == "foreign" else "ir"
    servers = cfg.get("servers") or {}
    idx = 1
    while f"{prefix}{idx}" in servers:
        idx += 1
    return f"{prefix}{idx}"


# ---------------- Renderers ----------------

def render_settings_home(cfg: dict[str, Any]) -> tuple[str, InlineKeyboardMarkup]:
    panel = cfg.get("panel") or {}
    pssh = panel.get("ssh") or {}
    if is_panel_configured(cfg):
        panel_line = (
            f"✅ <code>{formatting.esc(str(pssh.get('host')))}:{pssh.get('port', 22)}</code> "
            f"(یوزر: <code>{formatting.esc(str(pssh.get('user', 'root')))}</code> | "
            f"دیتابیس: <code>{formatting.esc(str(panel.get('database', 'rebecca')))}</code>)"
        )
    else:
        panel_line = "⚠️ <b>تنظیم نشده</b>"

    servers = cfg.get("servers") or {}
    n_foreign = sum(1 for s in servers.values() if s.get("role") == "foreign")
    n_iran = sum(1 for s in servers.values() if s.get("role") == "iran")
    admins = cfg.get("telegram", {}).get("allowed_user_ids") or []
    ssh_cfg = cfg.get("ssh") or {}
    ai_cfg = ai_settings(cfg)
    ai_line = f"✅ {ai_cfg['provider']} (<code>{formatting.esc(ai_cfg['model'])}</code>)" if is_ai_configured(cfg) else "⚠️ تنظیم نشده"

    text = (
        "⚙️ <b>تنظیمات ربات، پنل و سرورها</b>\n\n"
        f"🏛 <b>پنل Rebecca:</b> {panel_line}\n"
        f"🖥 <b>سرورها:</b> {len(servers)} عدد ({n_foreign} خارج 🌍 | {n_iran} ایران 🇮🇷)\n"
        f"🤖 <b>چت‌بات هوش مصنوعی:</b> {ai_line}\n"
        f"👥 <b>ادمین‌های مجاز:</b> {len(admins)} نفر\n"
        f"⏱ <b>SSH:</b> Timeout {ssh_cfg.get('timeout', 20)}s | Retries {ssh_cfg.get('retries', 3)}\n\n"
        "بخش مورد نظر را انتخاب کنید:"
    )
    kb = InlineKeyboardMarkup([
        [InlineKeyboardButton("🏛 تنظیمات پنل (اتصال، رمز و دیتابیس)", callback_data="cfg:panel")],
        [InlineKeyboardButton("🖥 مدیریت سرورها (خارج و ایران / تانل)", callback_data="cfg:servers")],
        [InlineKeyboardButton("🤖 تنظیمات چت‌بات هوش مصنوعی (AI)", callback_data="cfg:ai")],
        [
            InlineKeyboardButton("👥 ادمین‌ها", callback_data="cfg:admins"),
            InlineKeyboardButton("⚙️ تنظیمات پیشرفته", callback_data="cfg:adv"),
        ],
        [InlineKeyboardButton("🔑 تغییر توکن ربات", callback_data="cfg:token")],
        [InlineKeyboardButton("🏠 بازگشت به منوی اصلی", callback_data="menu:home")],
    ])
    return text, kb


def render_panel_menu(cfg: dict[str, Any]) -> tuple[str, InlineKeyboardMarkup]:
    panel = cfg.get("panel") or {}
    pssh = panel.get("ssh") or {}
    host = str(pssh.get("host") or "").strip()
    status = "✅ تنظیم‌شده" if is_panel_configured(cfg) else "⚠️ تنظیم نشده"

    text = (
        "🏛 <b>تنظیمات اتصال پنل Rebecca</b>\n"
        f"وضعیت: {status}\n\n"
        f"• 🌐 آی‌پی / هاست: <code>{formatting.esc(host or 'تنظیم نشده')}</code>\n"
        f"• 🔢 پورت SSH: <code>{pssh.get('port', 22)}</code>\n"
        f"• 👤 یوزر SSH: <code>{formatting.esc(str(pssh.get('user', 'root')))}</code>\n"
        f"• 🔑 رمز SSH: <code>{formatting.esc(mask_secret(pssh.get('password')))}</code>\n"
        f"• 🗄 دیتابیس: <code>{formatting.esc(str(panel.get('database', 'rebecca')))}</code>\n"
        f"• 🧰 مسیر MySQL: <code>{formatting.esc(str(panel.get('mysql_bin', 'mysql')))}</code>\n"
    )
    kb = InlineKeyboardMarkup([
        [InlineKeyboardButton("⚡ راه‌اندازی مرحله‌به‌مرحله پنل (ویزارد)", callback_data="cfg:panel:wizard")],
        [InlineKeyboardButton("🔌 تست اتصال پنل (SSH + MySQL)", callback_data="cfg:panel:test")],
        [
            InlineKeyboardButton("🌐 آی‌پی / هاست", callback_data="cfg:panel:edit:host"),
            InlineKeyboardButton("🔢 پورت SSH", callback_data="cfg:panel:edit:port"),
        ],
        [
            InlineKeyboardButton("👤 یوزر SSH", callback_data="cfg:panel:edit:user"),
            InlineKeyboardButton("🔑 رمز SSH", callback_data="cfg:panel:edit:password"),
        ],
        [
            InlineKeyboardButton("🗄 نام دیتابیس", callback_data="cfg:panel:edit:database"),
            InlineKeyboardButton("🧰 مسیر MySQL", callback_data="cfg:panel:edit:mysql_bin"),
        ],
        [InlineKeyboardButton("🔙 بازگشت به تنظیمات", callback_data="cfg:menu")],
    ])
    return text, kb


def render_servers_menu(cfg: dict[str, Any]) -> tuple[str, InlineKeyboardMarkup]:
    servers = cfg.get("servers") or {}
    lines = ["🖥 <b>مدیریت سرورها (خارج و ایران / تانل)</b>\n"]
    rows: list[list[InlineKeyboardButton]] = []

    if not servers:
        lines.append("هنوز هیچ سروری ثبت نشده است.\nروی دکمه «➕ افزودن سرور جدید» بزنید.")
    else:
        for alias, srv in servers.items():
            role = srv.get("role", "foreign")
            icon = "🌍" if role == "foreign" else "🇮🇷"
            label = srv.get("label") or alias
            host = srv.get("host") or "—"
            port = srv.get("port", 22)
            pair_txt = f" → {srv.get('pair')}" if role == "iran" and srv.get("pair") else ""
            lines.append(
                f"{icon} <b>{formatting.esc(alias)}</b> ({formatting.esc(str(label))}) — "
                f"<code>{formatting.esc(str(host))}:{port}</code>{formatting.esc(pair_txt)}"
            )
            btn_label = f"{icon} {alias} — {label} ({host})"
            rows.append([InlineKeyboardButton(btn_label[:60], callback_data=f"cfg:srv:view:{alias}")])

    rows.append([InlineKeyboardButton("➕ افزودن سرور جدید", callback_data="cfg:srv:add")])
    rows.append([InlineKeyboardButton("🔙 بازگشت به تنظیمات", callback_data="cfg:menu")])
    return "\n".join(lines), InlineKeyboardMarkup(rows)


def render_server_detail(cfg: dict[str, Any], alias: str) -> tuple[str, InlineKeyboardMarkup]:
    srv = (cfg.get("servers") or {}).get(alias)
    if not srv:
        return render_servers_menu(cfg)

    role = srv.get("role", "foreign")
    role_fa = "🌍 خارج (Foreign / Node)" if role == "foreign" else "🇮🇷 ایران (Iran / Tunnel)"
    lines = [
        f"🖥 <b>مشخصات سرور: {formatting.esc(alias)}</b>\n",
        f"• 🏷 برچسب: <b>{formatting.esc(str(srv.get('label') or alias))}</b>",
        f"• 🎭 نقش: {role_fa}",
        f"• 🌐 آی‌پی / هاست: <code>{formatting.esc(str(srv.get('host') or '—'))}</code>",
        f"• 🔢 پورت SSH: <code>{srv.get('port', 22)}</code>",
        f"• 👤 یوزر SSH: <code>{formatting.esc(str(srv.get('user', 'root')))}</code>",
        f"• 🔑 رمز SSH: <code>{formatting.esc(mask_secret(srv.get('password')))}</code>",
    ]
    rows: list[list[InlineKeyboardButton]] = [
        [InlineKeyboardButton("🔌 تست اتصال SSH", callback_data=f"cfg:srv:test:{alias}")],
        [
            InlineKeyboardButton("🌐 آی‌پی / هاست", callback_data=f"cfg:srv:edit:{alias}:host"),
            InlineKeyboardButton("🔢 پورت SSH", callback_data=f"cfg:srv:edit:{alias}:port"),
        ],
        [
            InlineKeyboardButton("👤 یوزر SSH", callback_data=f"cfg:srv:edit:{alias}:user"),
            InlineKeyboardButton("🔑 رمز SSH", callback_data=f"cfg:srv:edit:{alias}:password"),
        ],
        [
            InlineKeyboardButton("🏷 برچسب", callback_data=f"cfg:srv:edit:{alias}:label"),
            InlineKeyboardButton("🔄 تغییر نقش", callback_data=f"cfg:srv:toggle_role:{alias}"),
        ],
    ]
    if role == "iran":
        lines.append(f"• 🔗 سرور جفت (Pair): <code>{formatting.esc(str(srv.get('pair') or 'تنظیم نشده'))}</code>")
        lines.append(f"• 🚇 سرویس تانل: <code>{formatting.esc(str(srv.get('tunnel_unit') or 'تنظیم نشده'))}</code>")
        lines.append(f"• 📄 کانفیگ تانل: <code>{formatting.esc(str(srv.get('tunnel_config') or 'تنظیم نشده'))}</code>")
        rows.append([
            InlineKeyboardButton("🔗 انتخاب جفت (Pair)", callback_data=f"cfg:srv:pickpair:{alias}"),
            InlineKeyboardButton("🚇 سرویس تانل", callback_data=f"cfg:srv:edit:{alias}:tunnel_unit"),
        ])
        rows.append([
            InlineKeyboardButton("📄 مسیر کانفیگ تانل", callback_data=f"cfg:srv:edit:{alias}:tunnel_config"),
        ])

    rows.append([InlineKeyboardButton("🗑 حذف این سرور", callback_data=f"cfg:srv:delask:{alias}")])
    rows.append([InlineKeyboardButton("🔙 لیست سرورها", callback_data="cfg:servers")])
    return "\n".join(lines), InlineKeyboardMarkup(rows)


def render_admins_menu(cfg: dict[str, Any], current_user_id: int) -> tuple[str, InlineKeyboardMarkup]:
    admins = [int(x) for x in (cfg.get("telegram", {}).get("allowed_user_ids") or [])]
    lines = ["👥 <b>مدیریت ادمین‌های مجاز ربات</b>\n"]
    rows: list[list[InlineKeyboardButton]] = []
    for uid in admins:
        tag = " (شما)" if uid == current_user_id else ""
        lines.append(f"• <code>{uid}</code>{tag}")
        if uid != current_user_id:
            rows.append([InlineKeyboardButton(f"➖ حذف ادمین {uid}", callback_data=f"cfg:admins:del:{uid}")])
    rows.append([InlineKeyboardButton("➕ افزودن آیدی ادمین جدید", callback_data="cfg:admins:add")])
    rows.append([InlineKeyboardButton("🔙 بازگشت به تنظیمات", callback_data="cfg:menu")])
    return "\n".join(lines), InlineKeyboardMarkup(rows)


def render_advanced_menu(cfg: dict[str, Any]) -> tuple[str, InlineKeyboardMarkup]:
    ssh_cfg = cfg.get("ssh") or {}
    aud = audit_settings(cfg)
    ignored = ", ".join(str(p) for p in sorted(aud["ignored_forward_ports"])) or "ندارد"
    text = (
        "⚙️ <b>تنظیمات پیشرفته (SSH و Audit)</b>\n\n"
        f"• ⏱ SSH Timeout: <code>{ssh_cfg.get('timeout', 20)}</code> ثانیه\n"
        f"• 🔁 SSH Retries: <code>{ssh_cfg.get('retries', 3)}</code> بار\n"
        f"• 🗂 مسیر بکاپ روی سرور: <code>{formatting.esc(str(aud['backup_dir']))}</code>\n"
        f"• 🚫 پورت‌های نادیده‌گرفته‌شده: <code>{formatting.esc(ignored)}</code>\n"
        f"• 🕒 بازه بررسی لاگ (ساعت): <code>{aud['log_lookback_hours']}</code>\n"
        f"• ⏳ زمان عملیات گیرکرده (دقیقه): <code>{aud['stuck_op_minutes']}</code>\n"
    )
    kb = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("⏱ SSH Timeout", callback_data="cfg:adv:edit:ssh_timeout"),
            InlineKeyboardButton("🔁 SSH Retries", callback_data="cfg:adv:edit:ssh_retries"),
        ],
        [
            InlineKeyboardButton("🗂 مسیر بکاپ", callback_data="cfg:adv:edit:backup_dir"),
            InlineKeyboardButton("🚫 پورت‌های نادیده", callback_data="cfg:adv:edit:ignored_ports"),
        ],
        [
            InlineKeyboardButton("🕒 ساعت لاگ", callback_data="cfg:adv:edit:log_hours"),
            InlineKeyboardButton("⏳ دقیقه Stuck", callback_data="cfg:adv:edit:stuck_min"),
        ],
        [InlineKeyboardButton("🔙 بازگشت به تنظیمات", callback_data="cfg:menu")],
    ])
    return text, kb



def render_ai_menu(cfg: dict[str, Any]) -> tuple[str, InlineKeyboardMarkup]:
    ai = ai_settings(cfg)
    status = "✅ فعال و آماده" if is_ai_configured(cfg) else "⚠️ تنظیم نشده (API Key را وارد کنید)"
    ssh_flag = "✅ مجاز (با تأیید دکمه‌ای)" if ai["allow_ssh_exec"] else "⛔️ غیرفعال"
    base_url = ai["base_url"] or ("پیش‌فرض Google Gemini" if ai["provider"] == "gemini" else "https://api.openai.com/v1")

    text = (
        "🤖 <b>تنظیمات چت‌بات هوش مصنوعی (AI Ops)</b>\n"
        f"وضعیت: {status}\n\n"
        f"• 🔌 سرویس‌دهنده: <code>{formatting.esc(ai['provider'])}</code>\n"
        f"• 🧠 مدل: <code>{formatting.esc(ai['model'])}</code>\n"
        f"• 🔑 API Key: <code>{formatting.esc(mask_secret(ai['api_key'], show_prefix=4))}</code>\n"
        f"• 🌐 Base URL: <code>{formatting.esc(base_url)}</code>\n"
        f"• 💻 پیشنهاد دستور SSH: {ssh_flag}\n\n"
        "<i>یکی از سرویس‌های آماده را انتخاب کنید یا فیلدها را دستی تنظیم کنید:</i>"
    )
    kb = InlineKeyboardMarkup([
        [InlineKeyboardButton("🔌 تست اتصال هوش مصنوعی", callback_data="cfg:ai:test")],
        [
            InlineKeyboardButton("✨ Google Gemini", callback_data="cfg:ai:preset:gemini"),
            InlineKeyboardButton("🇮🇷 AvalAI", callback_data="cfg:ai:preset:avalai"),
        ],
        [
            InlineKeyboardButton("🌐 OpenAI", callback_data="cfg:ai:preset:openai"),
            InlineKeyboardButton("🔀 OpenRouter", callback_data="cfg:ai:preset:openrouter"),
        ],
        [
            InlineKeyboardButton("🔑 وارد کردن API Key", callback_data="cfg:ai:edit:api_key"),
            InlineKeyboardButton("🧠 تغییر مدل", callback_data="cfg:ai:edit:model"),
        ],
        [
            InlineKeyboardButton("🌐 تغییر Base URL", callback_data="cfg:ai:edit:base_url"),
            InlineKeyboardButton("💻 SSH با تأیید", callback_data="cfg:ai:toggle_ssh"),
        ],
        [InlineKeyboardButton("💬 باز کردن چت‌بات AI", callback_data="menu:ai")],
        [InlineKeyboardButton("🔙 بازگشت به تنظیمات", callback_data="cfg:menu")],
    ])
    return text, kb


# ---------------- Live Connection Tests ----------------

def _test_panel_sync(cfg: dict[str, Any]) -> str:
    if not is_panel_configured(cfg):
        return "⚠️ ابتدا آی‌پی/هاست و رمز SSH پنل را تنظیم کنید."
    ssh = ops.make_ssh(cfg)
    try:
        t0 = time.monotonic()
        srv = panel_server(cfg)
        host_out = ssh.run_checked(srv, "hostname; uptime -p 2>/dev/null || uptime", timeout=15).strip()
        ssh_ms = int((time.monotonic() - t0) * 1000)

        t1 = time.monotonic()
        panel = ops.make_panel(cfg, ssh)
        ok = panel.ping()
        nodes = panel.active_nodes() if ok else []
        db_ms = int((time.monotonic() - t1) * 1000)
        return (
            "✅ <b>اتصال پنل برقرار است!</b>\n\n"
            f"• 🖥 SSH: <b>موفق</b> ({ssh_ms}ms)\n"
            f"  <code>{formatting.esc(host_out[:200])}</code>\n"
            f"• 🗄 MySQL ({formatting.esc(str(cfg['panel'].get('database', 'rebecca')))}): "
            f"<b>{'موفق' if ok else 'ناموفق'}</b> ({db_ms}ms)\n"
            f"• 📡 تعداد نودهای فعال در پنل: <b>{len(nodes)}</b>"
        )
    except Exception as exc:  # noqa: BLE001
        return f"❌ <b>اتصال پنل ناموفق بود:</b>\n<code>{formatting.esc(str(exc))[:1200]}</code>"
    finally:
        ssh.close()


def _test_server_sync(cfg: dict[str, Any], alias: str) -> str:
    srv = (cfg.get("servers") or {}).get(alias)
    if not srv or not is_server_configured(srv):
        return "⚠️ مشخصات این سرور کامل نیست."
    ssh = ops.make_ssh(cfg)
    try:
        t0 = time.monotonic()
        info = dict(srv)
        info["alias"] = alias
        out = ssh.run_checked(info, "hostname; uname -r; uptime -p 2>/dev/null || uptime", timeout=15).strip()
        ms = int((time.monotonic() - t0) * 1000)
        return (
            f"✅ <b>اتصال SSH به سرور {formatting.esc(alias)} برقرار است!</b> ({ms}ms)\n\n"
            f"<code>{formatting.esc(out[:400])}</code>"
        )
    except Exception as exc:  # noqa: BLE001
        return f"❌ <b>اتصال SSH به {formatting.esc(alias)} ناموفق بود:</b>\n<code>{formatting.esc(str(exc))[:1200]}</code>"
    finally:
        ssh.close()


# ---------------- Callback Router ----------------

async def handle_settings_callback(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    reset_cache: Callable[[ContextTypes.DEFAULT_TYPE], None],
) -> bool:
    query = update.callback_query
    if not query:
        return False
    data = query.data or ""
    if not data.startswith("cfg:"):
        return False

    cfg = context.application.bot_data["cfg"]
    user_id = update.effective_user.id if update.effective_user else 0

    if data == "cfg:menu":
        _clear_step(context)
        text, kb = render_settings_home(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:panel":
        _clear_step(context)
        text, kb = render_panel_menu(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:panel:test":
        _clear_step(context)
        await _edit_or_reply(update, "⏳ در حال تست اتصال SSH و MySQL پنل...")
        res = await asyncio.to_thread(_test_panel_sync, cfg)
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("🔄 تست مجدد", callback_data="cfg:panel:test")],
            [InlineKeyboardButton("🔙 تنظیمات پنل", callback_data="cfg:panel")],
        ])
        await _edit_or_reply(update, res, kb)
        return True

    if data == "cfg:panel:wizard":
        context.user_data["cfg_step"] = {"kind": "panel_wizard", "stage": "host", "draft": {}}
        await _edit_or_reply(
            update,
            "⚡ <b>راه‌اندازی مرحله‌به‌مرحله پنل (مرحله ۱ از ۵)</b>\n\n"
            "🌐 آی‌پی یا دامنه سرور پنل Rebecca را بفرستید:\n"
            "<i>مثال: 185.10.20.30</i>",
            _cancel_kb("cfg:panel"),
        )
        return True

    if data.startswith("cfg:panel:edit:"):
        field = data.split(":", 3)[3]
        prompts = {
            "host": "🌐 آی‌پی یا هاست سرور پنل را بفرستید:",
            "port": "🔢 پورت SSH سرور پنل را بفرستید (مثلاً <code>22</code>):",
            "user": "👤 نام کاربری SSH سرور پنل را بفرستید (مثلاً <code>root</code>):",
            "password": "🔑 رمز عبور SSH سرور پنل را بفرستید:\n<i>(پیام رمز شما پس از ثبت، برای امنیت حذف می‌شود)</i>",
            "database": "🗄 نام دیتابیس پنل Rebecca را بفرستید (پیش‌فرض: <code>rebecca</code>):",
            "mysql_bin": "🧰 دستور یا مسیر اجرای MySQL را بفرستید (پیش‌فرض: <code>mysql</code>):",
        }
        if field not in prompts:
            return True
        context.user_data["cfg_step"] = {"kind": "panel_edit", "field": field}
        await _edit_or_reply(update, prompts[field], _cancel_kb("cfg:panel"))
        return True

    if data == "cfg:servers":
        _clear_step(context)
        text, kb = render_servers_menu(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:srv:add":
        _clear_step(context)
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("🌍 سرور خارج (Foreign / Node)", callback_data="cfg:srv:addrole:foreign")],
            [InlineKeyboardButton("🇮🇷 سرور ایران (Iran / Tunnel)", callback_data="cfg:srv:addrole:iran")],
            [InlineKeyboardButton("❌ لغو", callback_data="cfg:servers")],
        ])
        await _edit_or_reply(update, "➕ <b>افزودن سرور جدید</b>\n\nنقش این سرور چیست؟", kb)
        return True

    if data.startswith("cfg:srv:addrole:"):
        role = data.split(":", 3)[3]
        if role not in ("foreign", "iran"):
            return True
        suggested = _suggest_alias(cfg, role)
        context.user_data["cfg_step"] = {
            "kind": "srv_wizard",
            "stage": "alias",
            "draft": {"role": role},
            "default": suggested,
        }
        await _edit_or_reply(
            update,
            f"➕ <b>افزودن سرور ({'خارج 🌍' if role == 'foreign' else 'ایران 🇮🇷'})</b>\n\n"
            f"یک نام کوتاه انگلیسی (Alias) وارد کنید (مثلاً <code>{suggested}</code>):",
            _cancel_kb("cfg:servers", f"استفاده از پیش‌فرض ({suggested})"),
        )
        return True

    if data.startswith("cfg:srv:view:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        text, kb = render_server_detail(cfg, alias)
        await _edit_or_reply(update, text, kb)
        return True

    if data.startswith("cfg:srv:test:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        await _edit_or_reply(update, f"⏳ در حال تست اتصال SSH به <b>{formatting.esc(alias)}</b>...")
        res = await asyncio.to_thread(_test_server_sync, cfg, alias)
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("🔄 تست مجدد", callback_data=f"cfg:srv:test:{alias}")],
            [InlineKeyboardButton("🔙 بازگشت به سرور", callback_data=f"cfg:srv:view:{alias}")],
        ])
        await _edit_or_reply(update, res, kb)
        return True

    if data.startswith("cfg:srv:toggle_role:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        srv = (cfg.get("servers") or {}).get(alias)
        if srv:
            if srv.get("role") == "foreign":
                srv["role"] = "iran"
                srv.setdefault("pair", "")
            else:
                srv["role"] = "foreign"
                srv.pop("pair", None)
                srv.pop("tunnel_unit", None)
                srv.pop("tunnel_config", None)
            _save_and_reset(cfg, context, reset_cache)
        text, kb = render_server_detail(cfg, alias)
        await _edit_or_reply(update, text, kb)
        return True

    if data.startswith("cfg:srv:pickpair:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        foreigns = [a for a, s in (cfg.get("servers") or {}).items() if s.get("role") == "foreign"]
        rows = [
            [InlineKeyboardButton(f"🌍 {a} — {cfg['servers'][a].get('label', a)}", callback_data=f"cfg:srv:setpair:{alias}:{a}")]
            for a in foreigns
        ]
        rows.append([InlineKeyboardButton("✏️ وارد کردن دستی نام سرور جفت", callback_data=f"cfg:srv:edit:{alias}:pair")])
        rows.append([InlineKeyboardButton("🔙 بازگشت", callback_data=f"cfg:srv:view:{alias}")])
        await _edit_or_reply(
            update,
            f"🔗 سرور خارج جفت (Pair) برای <b>{formatting.esc(alias)}</b> را انتخاب کنید:",
            InlineKeyboardMarkup(rows),
        )
        return True

    if data.startswith("cfg:srv:setpair:"):
        parts = data.split(":", 4)
        if len(parts) == 5:
            alias, pair_alias = parts[3], parts[4]
            srv = (cfg.get("servers") or {}).get(alias)
            if srv:
                srv["pair"] = pair_alias
                _save_and_reset(cfg, context, reset_cache)
            text, kb = render_server_detail(cfg, alias)
            await _edit_or_reply(update, text, kb)
        return True

    if data.startswith("cfg:srv:edit:"):
        parts = data.split(":", 4)
        if len(parts) != 5:
            return True
        alias, field = parts[3], parts[4]
        if alias not in (cfg.get("servers") or {}):
            text, kb = render_servers_menu(cfg)
            await _edit_or_reply(update, text, kb)
            return True
        prompts = {
            "host": f"🌐 آی‌پی یا هاست جدید برای <b>{formatting.esc(alias)}</b> را بفرستید:",
            "port": f"🔢 پورت SSH جدید برای <b>{formatting.esc(alias)}</b> را بفرستید (مثلاً <code>22</code>):",
            "user": f"👤 نام کاربری SSH جدید برای <b>{formatting.esc(alias)}</b> را بفرستید:",
            "password": f"🔑 رمز عبور SSH جدید برای <b>{formatting.esc(alias)}</b> را بفرستید:\n<i>(پیام رمز شما پس از ثبت حذف می‌شود)</i>",
            "label": f"🏷 برچسب نمایشی جدید برای <b>{formatting.esc(alias)}</b> را بفرستید:",
            "pair": f"🔗 نام کوتاه (Alias) سرور خارج جفت برای <b>{formatting.esc(alias)}</b> را بفرستید:",
            "tunnel_unit": f"🚇 نام سرویس systemd تانل برای <b>{formatting.esc(alias)}</b> را بفرستید:\n<i>مثال: backpack-l3-iran-6547 (برای پاک کردن کلمه none بفرستید)</i>",
            "tunnel_config": f"📄 مسیر فایل کانفیگ تانل برای <b>{formatting.esc(alias)}</b> را بفرستید:\n<i>مثال: /etc/backpack/l3-iran-6547.toml (برای پاک کردن کلمه none بفرستید)</i>",
        }
        if field not in prompts:
            return True
        context.user_data["cfg_step"] = {"kind": "srv_edit", "alias": alias, "field": field}
        await _edit_or_reply(update, prompts[field], _cancel_kb(f"cfg:srv:view:{alias}"))
        return True

    if data.startswith("cfg:srv:delask:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        kb = InlineKeyboardMarkup([[
            InlineKeyboardButton("🗑 بله، حذف شود", callback_data=f"cfg:srv:del:{alias}"),
            InlineKeyboardButton("❌ لغو", callback_data=f"cfg:srv:view:{alias}"),
        ]])
        await _edit_or_reply(
            update,
            f"⚠️ آیا مطمئن هستید که می‌خواهید سرور <b>{formatting.esc(alias)}</b> را از تنظیمات حذف کنید؟",
            kb,
        )
        return True

    if data.startswith("cfg:srv:del:"):
        _clear_step(context)
        alias = data.split(":", 3)[3]
        if alias in (cfg.get("servers") or {}):
            cfg["servers"].pop(alias, None)
            _save_and_reset(cfg, context, reset_cache)
        text, kb = render_servers_menu(cfg)
        await _edit_or_reply(update, f"✅ سرور <b>{formatting.esc(alias)}</b> حذف شد.\n\n" + text, kb)
        return True

    if data == "cfg:wiz:skip":
        step = context.user_data.get("cfg_step")
        if not step:
            text, kb = render_settings_home(cfg)
            await _edit_or_reply(update, text, kb)
            return True
        default_val = str(step.get("default", ""))
        await _advance_wizard(update, context, cfg, reset_cache, default_val, via_callback=True)
        return True

    if data.startswith("cfg:wiz:pair:"):
        pair_val = data.split(":", 3)[3]
        step = context.user_data.get("cfg_step")
        if step and step.get("kind") == "srv_wizard" and step.get("stage") == "pair":
            await _advance_wizard(update, context, cfg, reset_cache, pair_val, via_callback=True)
        return True

    if data == "cfg:admins":
        _clear_step(context)
        text, kb = render_admins_menu(cfg, user_id)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:admins:add":
        context.user_data["cfg_step"] = {"kind": "admin_add"}
        await _edit_or_reply(
            update,
            "➕ آیدی عددی تلگرام ادمین جدید را بفرستید:\n<i>مثال: 123456789</i>",
            _cancel_kb("cfg:admins"),
        )
        return True

    if data.startswith("cfg:admins:del:"):
        _clear_step(context)
        try:
            target_id = int(data.split(":", 3)[3])
        except ValueError:
            return True
        if target_id == user_id:
            await query.answer("نمی‌توانید آیدی خودتان را حذف کنید!", show_alert=True)
            return True
        admins = [int(x) for x in (cfg.get("telegram", {}).get("allowed_user_ids") or []) if int(x) != target_id]
        if admins:
            cfg["telegram"]["allowed_user_ids"] = admins
            _save_and_reset(cfg, context, reset_cache)
        text, kb = render_admins_menu(cfg, user_id)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:adv":
        _clear_step(context)
        text, kb = render_advanced_menu(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data.startswith("cfg:adv:edit:"):
        field = data.split(":", 3)[3]
        prompts = {
            "ssh_timeout": "⏱ مقدار SSH Timeout (بر حسب ثانیه، مثلاً <code>20</code>) را بفرستید:",
            "ssh_retries": "🔁 تعداد تلاش مجدد SSH (مثلاً <code>3</code>) را بفرستید:",
            "backup_dir": "🗂 مسیر ذخیره بکاپ روی سرورها را بفرستید (مثلاً <code>/root/backups/opsbot</code>):",
            "ignored_ports": "🚫 لیست پورت‌های نادیده‌گرفته‌شده در ماتریس (با ویرگول جدا کنید، مثلاً <code>6644, 7790</code> یا <code>none</code>):",
            "log_hours": "🕒 بازه بررسی لاگ‌ها بر حسب ساعت (مثلاً <code>24</code>):",
            "stuck_min": "⏳ حداکثر زمان مجاز عملیات نود بر حسب دقیقه (مثلاً <code>10</code>):",
        }
        if field not in prompts:
            return True
        context.user_data["cfg_step"] = {"kind": "adv_edit", "field": field}
        await _edit_or_reply(update, prompts[field], _cancel_kb("cfg:adv"))
        return True

    if data == "cfg:ai":
        _clear_step(context)
        text, kb = render_ai_menu(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data == "cfg:ai:test":
        _clear_step(context)
        await _edit_or_reply(update, "⏳ در حال تست اتصال به سرویس هوش مصنوعی...")
        res = await asyncio.to_thread(ai_agent.test_ai_connection, cfg)
        kb = InlineKeyboardMarkup([
            [InlineKeyboardButton("🔄 تست مجدد", callback_data="cfg:ai:test")],
            [InlineKeyboardButton("💬 شروع گفتگو با AI", callback_data="menu:ai")],
            [InlineKeyboardButton("🔙 تنظیمات AI", callback_data="cfg:ai")],
        ])
        await _edit_or_reply(update, res, kb)
        return True

    if data.startswith("cfg:ai:preset:"):
        preset = data.split(":", 3)[3]
        presets_meta = {
            "gemini": {
                "title": "✨ Google Gemini",
                "provider": "gemini",
                "base_url": "",
                "model": "gemini-3.5-flash-lite",
                "key_hint": "کلید دریافتی از aistudio.google.com/apikey (با AQ. یا AIza شروع می‌شود)",
            },
            "avalai": {
                "title": "🇮🇷 AvalAI",
                "provider": "openai",
                "base_url": "https://api.avalai.ir/v1",
                "model": "gpt-4o-mini",
                "key_hint": "کلید دریافتی از پنل avalai.ir (با sk- شروع می‌شود)",
            },
            "openai": {
                "title": "🌐 OpenAI",
                "provider": "openai",
                "base_url": "https://api.openai.com/v1",
                "model": "gpt-4o-mini",
                "key_hint": "کلید دریافتی از platform.openai.com (با sk- شروع می‌شود)",
            },
            "openrouter": {
                "title": "🔀 OpenRouter",
                "provider": "openai",
                "base_url": "https://openrouter.ai/api/v1",
                "model": "google/gemini-3.5-flash-lite",
                "key_hint": "کلید دریافتی از openrouter.ai/keys (با sk-or- شروع می‌شود)",
            },
        }
        meta = presets_meta.get(preset)
        if not meta:
            return True
        total_steps = 2 if meta["provider"] == "gemini" else 3
        context.user_data["cfg_step"] = {
            "kind": "ai_wizard",
            "stage": "api_key",
            "draft": {
                "preset": preset,
                "title": meta["title"],
                "provider": meta["provider"],
                "default_model": meta["model"],
                "default_base_url": meta["base_url"],
                "total_steps": total_steps,
            },
        }
        await _edit_or_reply(
            update,
            f"⚡ <b>راه‌اندازی {meta['title']} (مرحله ۱ از {total_steps})</b>\n\n"
            f"🔑 لطفاً <b>API Key</b> مربوط به {meta['title']} را بفرستید:\n"
            f"<i>{meta['key_hint']}</i>\n"
            "<i>(پیام کلید شما پس از ثبت برای امنیت خودکار حذف می‌شود؛ تا پایان مراحل، تنظیمات قبلی تغییر نمی‌کند)</i>",
            _cancel_kb("cfg:ai"),
        )
        return True

    if data == "cfg:ai:toggle_ssh":
        _clear_step(context)
        ai = cfg.setdefault("ai", {})
        ai["allow_ssh_exec"] = not bool(ai.get("allow_ssh_exec", True))
        _save_and_reset(cfg, context, reset_cache)
        text, kb = render_ai_menu(cfg)
        await _edit_or_reply(update, text, kb)
        return True

    if data.startswith("cfg:ai:edit:"):
        field = data.split(":", 3)[3]
        prompts = {
            "api_key": "🔑 <b>API Key</b> سرویس هوش مصنوعی را بفرستید:\n<i>(پیام کلید شما پس از ثبت، برای امنیت خودکار حذف می‌شود)</i>",
            "model": "🧠 نام مدل را بفرستید:\n<i>مثال برای Gemini:</i> <code>gemini-3.5-flash-lite</code> یا <code>gemini-2.5-pro</code>\n<i>مثال برای OpenAI/AvalAI:</i> <code>gpt-4o-mini</code> یا <code>gpt-4o</code>",
            "base_url": "🌐 آدرس Base URL را بفرستید (یا کلمه <code>default</code> برای پیش‌فرض):\n<i>مثال AvalAI:</i> <code>https://api.avalai.ir/v1</code>",
        }
        if field not in prompts:
            return True
        context.user_data["cfg_step"] = {"kind": "ai_edit", "field": field}
        await _edit_or_reply(update, prompts[field], _cancel_kb("cfg:ai"))
        return True

    if data == "cfg:token":
        cur = mask_secret(cfg.get("telegram", {}).get("token"), show_prefix=6)
        context.user_data["cfg_step"] = {"kind": "bot_token"}
        await _edit_or_reply(
            update,
            f"🔑 <b>تغییر توکن ربات تلگرام</b>\n\n"
            f"توکن فعلی: <code>{formatting.esc(cur)}</code>\n\n"
            "توکن جدید دریافتی از @BotFather را بفرستید:\n"
            "<i>⚠️ پس از تغییر توکن، برای اعمال باید ربات را روی سرور ری‌استارت کنید (<code>rebecca-ops-bot restart</code>).</i>",
            _cancel_kb("cfg:menu"),
        )
        return True

    return True


# ---------------- Wizard Step Machine ----------------

async def _advance_wizard(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    cfg: dict[str, Any],
    reset_cache: Callable[[ContextTypes.DEFAULT_TYPE], None],
    value: str,
    via_callback: bool = False,
) -> None:
    step = context.user_data.get("cfg_step") or {}
    kind = step.get("kind")
    stage = step.get("stage")
    draft = step.setdefault("draft", {})

    async def send(text: str, kb: InlineKeyboardMarkup | None = None) -> None:
        if via_callback:
            await _edit_or_reply(update, text, kb)
        else:
            await update.effective_message.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)

    if kind == "ai_wizard":
        title = draft.get("title", "AI")
        total = int(draft.get("total_steps", 2))
        if stage == "api_key":
            if len(value) < 8:
                await send("❌ کلید API معتبر نیست (خیلی کوتاه است). دوباره بفرستید:", _cancel_kb("cfg:ai"))
                return
            draft["api_key"] = value
            default_model = draft.get("default_model", "gpt-4o-mini")
            step["stage"] = "model"
            step["default"] = default_model
            await send(
                f"⚡ <b>راه‌اندازی {title} (مرحله ۲ از {total})</b>\n\n"
                f"🧠 نام مدل مورد نظر را بفرستید (یا از پیش‌فرض استفاده کنید):\n"
                f"<i>پیش‌فرض پیشنهادی:</i> <code>{formatting.esc(default_model)}</code>",
                _cancel_kb("cfg:ai", f"استفاده از پیش‌فرض ({default_model})"),
            )
            return
        if stage == "model":
            model_val = value or draft.get("default_model", "gpt-4o-mini")
            draft["model"] = model_val
            if draft.get("provider") == "gemini":
                ai = cfg.setdefault("ai", {})
                ai["enabled"] = True
                ai["provider"] = "gemini"
                ai["api_key"] = draft["api_key"]
                ai["model"] = model_val
                ai["base_url"] = ""
                _save_and_reset(cfg, context, reset_cache)
                _clear_step(context)
                text, kb = render_ai_menu(cfg)
                await send(
                    f"✅ <b>تنظیمات {title} با موفقیت ذخیره شد!</b>\n"
                    "حالا روی دکمه «🔌 تست اتصال هوش مصنوعی» بزنید.\n\n" + text,
                    kb,
                )
                return
            default_url = draft.get("default_base_url", "https://api.openai.com/v1")
            step["stage"] = "base_url"
            step["default"] = default_url
            await send(
                f"⚡ <b>راه‌اندازی {title} (مرحله ۳ از {total})</b>\n\n"
                f"🌐 آدرس <b>Base URL</b> را بفرستید (یا از پیش‌فرض استفاده کنید):\n"
                f"<i>پیش‌فرض:</i> <code>{formatting.esc(default_url)}</code>",
                _cancel_kb("cfg:ai", f"استفاده از پیش‌فرض ({default_url})"),
            )
            return
        if stage == "base_url":
            url_val = draft.get("default_base_url", "") if value.lower() in ("", "default", "none", "-") else value.rstrip("/")
            ai = cfg.setdefault("ai", {})
            ai["enabled"] = True
            ai["provider"] = draft.get("provider", "openai")
            ai["api_key"] = draft["api_key"]
            ai["model"] = draft["model"]
            ai["base_url"] = url_val
            _save_and_reset(cfg, context, reset_cache)
            _clear_step(context)
            text, kb = render_ai_menu(cfg)
            await send(
                f"✅ <b>تنظیمات {title} با موفقیت ذخیره شد!</b>\n"
                "حالا روی دکمه «🔌 تست اتصال هوش مصنوعی» بزنید.\n\n" + text,
                kb,
            )
            return

    if kind == "panel_wizard":
        if stage == "host":
            if not value:
                await send("❌ آی‌پی یا هاست نمی‌تواند خالی باشد. دوباره بفرستید:", _cancel_kb("cfg:panel"))
                return
            draft["host"] = value
            step["stage"] = "port"
            step["default"] = "22"
            await send(
                "⚡ <b>راه‌اندازی پنل (مرحله ۲ از ۵)</b>\n\n🔢 پورت SSH سرور پنل را بفرستید:",
                _cancel_kb("cfg:panel", "استفاده از پیش‌فرض (22)"),
            )
            return
        if stage == "port":
            try:
                port = int(value)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                await send("❌ پورت نامعتبر است (عددی بین ۱ تا ۶۵۵۳۵ وارد کنید):", _cancel_kb("cfg:panel", "استفاده از پیش‌فرض (22)"))
                return
            draft["port"] = port
            step["stage"] = "user"
            step["default"] = "root"
            await send(
                "⚡ <b>راه‌اندازی پنل (مرحله ۳ از ۵)</b>\n\n👤 نام کاربری SSH پنل را بفرستید:",
                _cancel_kb("cfg:panel", "استفاده از پیش‌فرض (root)"),
            )
            return
        if stage == "user":
            draft["user"] = value or "root"
            step["stage"] = "password"
            step.pop("default", None)
            await send(
                "⚡ <b>راه‌اندازی پنل (مرحله ۴ از ۵)</b>\n\n"
                "🔑 رمز عبور SSH سرور پنل را بفرستید:\n"
                "<i>(پیام رمز پس از ثبت برای امنیت حذف می‌شود)</i>",
                _cancel_kb("cfg:panel"),
            )
            return
        if stage == "password":
            draft["password"] = value
            step["stage"] = "database"
            step["default"] = "rebecca"
            await send(
                "⚡ <b>راه‌اندازی پنل (مرحله ۵ از ۵)</b>\n\n🗄 نام دیتابیس پنل Rebecca را بفرستید:",
                _cancel_kb("cfg:panel", "استفاده از پیش‌فرض (rebecca)"),
            )
            return
        if stage == "database":
            db_name = value or "rebecca"
            cfg["panel"]["ssh"]["host"] = draft["host"]
            cfg["panel"]["ssh"]["port"] = draft["port"]
            cfg["panel"]["ssh"]["user"] = draft["user"]
            cfg["panel"]["ssh"]["password"] = draft["password"]
            cfg["panel"]["database"] = db_name
            _save_and_reset(cfg, context, reset_cache)
            _clear_step(context)
            text, kb = render_panel_menu(cfg)
            await send("✅ <b>مشخصات پنل ذخیره شد!</b>\nمی‌توانید همین الان روی «🔌 تست اتصال پنل» بزنید.\n\n" + text, kb)
            return

    if kind == "srv_wizard":
        role = draft.get("role", "foreign")
        if stage == "alias":
            try:
                alias = validate_alias(value)
            except ConfigError as exc:
                await send(f"❌ {formatting.esc(str(exc))}\nدوباره وارد کنید:", _cancel_kb("cfg:servers"))
                return
            if alias in (cfg.get("servers") or {}):
                await send(f"❌ سروری با نام <code>{formatting.esc(alias)}</code> قبلاً وجود دارد. نام دیگری وارد کنید:", _cancel_kb("cfg:servers"))
                return
            draft["alias"] = alias
            default_label = f"خارج {alias}" if role == "foreign" else f"ایران {alias}"
            step["stage"] = "label"
            step["default"] = default_label
            await send(
                f"🏷 برچسب نمایشی سرور <b>{formatting.esc(alias)}</b> را بفرستید:",
                _cancel_kb("cfg:servers", f"استفاده از پیش‌فرض ({default_label})"),
            )
            return
        if stage == "label":
            draft["label"] = value or draft["alias"]
            step["stage"] = "host"
            step.pop("default", None)
            await send(
                f"🌐 آی‌پی یا دامنه سرور <b>{formatting.esc(draft['alias'])}</b> را بفرستید:",
                _cancel_kb("cfg:servers"),
            )
            return
        if stage == "host":
            if not value:
                await send("❌ آی‌پی یا هاست نمی‌تواند خالی باشد. دوباره بفرستید:", _cancel_kb("cfg:servers"))
                return
            draft["host"] = value
            step["stage"] = "port"
            step["default"] = "22"
            await send(
                "🔢 پورت SSH سرور را بفرستید:",
                _cancel_kb("cfg:servers", "استفاده از پیش‌فرض (22)"),
            )
            return
        if stage == "port":
            try:
                port = int(value)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                await send("❌ پورت نامعتبر است (۱ تا ۶۵۵۳۵):", _cancel_kb("cfg:servers", "استفاده از پیش‌فرض (22)"))
                return
            draft["port"] = port
            step["stage"] = "user"
            step["default"] = "root"
            await send(
                "👤 نام کاربری SSH سرور را بفرستید:",
                _cancel_kb("cfg:servers", "استفاده از پیش‌فرض (root)"),
            )
            return
        if stage == "user":
            draft["user"] = value or "root"
            step["stage"] = "password"
            step.pop("default", None)
            await send(
                "🔑 رمز عبور SSH سرور را بفرستید:\n<i>(پیام رمز پس از ثبت حذف می‌شود)</i>",
                _cancel_kb("cfg:servers"),
            )
            return
        if stage == "password":
            draft["password"] = value
            if role == "foreign":
                alias = draft.pop("alias")
                cfg.setdefault("servers", {})[alias] = draft
                _save_and_reset(cfg, context, reset_cache)
                _clear_step(context)
                text, kb = render_server_detail(cfg, alias)
                await send(f"✅ سرور <b>{formatting.esc(alias)}</b> با موفقیت اضافه شد!\n\n" + text, kb)
                return
            step["stage"] = "pair"
            step["default"] = ""
            foreigns = [a for a, s in (cfg.get("servers") or {}).items() if s.get("role") == "foreign"]
            rows = [
                [InlineKeyboardButton(f"🌍 {a} — {cfg['servers'][a].get('label', a)}", callback_data=f"cfg:wiz:pair:{a}")]
                for a in foreigns
            ]
            rows.append([InlineKeyboardButton("⏭ رد کردن (فعلاً بدون جفت)", callback_data="cfg:wiz:skip")])
            rows.append([InlineKeyboardButton("❌ لغو", callback_data="cfg:servers")])
            await send(
                "🔗 این سرور ایران به کدام سرور خارج (Pair) تانل زده است؟\n"
                "از دکمه‌های زیر انتخاب کنید یا نام کوتاه (Alias) آن را بفرستید:",
                InlineKeyboardMarkup(rows),
            )
            return
        if stage == "pair":
            draft["pair"] = value
            step["stage"] = "tunnel_unit"
            step["default"] = ""
            await send(
                "🚇 نام سرویس systemd تانل روی این سرور ایران را بفرستید (اختیاری):\n"
                "<i>مثال: backpack-l3-iran-6547</i>",
                _cancel_kb("cfg:servers", "⏭ رد کردن (تنظیم بعدی)"),
            )
            return
        if stage == "tunnel_unit":
            if value and value.lower() != "none":
                draft["tunnel_unit"] = value
            step["stage"] = "tunnel_config"
            step["default"] = ""
            await send(
                "📄 مسیر فایل کانفیگ تانل روی این سرور ایران را بفرستید (اختیاری):\n"
                "<i>مثال: /etc/backpack/l3-iran-6547.toml</i>",
                _cancel_kb("cfg:servers", "⏭ رد کردن و ذخیره سرور"),
            )
            return
        if stage == "tunnel_config":
            if value and value.lower() != "none":
                draft["tunnel_config"] = value
            alias = draft.pop("alias")
            cfg.setdefault("servers", {})[alias] = draft
            _save_and_reset(cfg, context, reset_cache)
            _clear_step(context)
            text, kb = render_server_detail(cfg, alias)
            await send(f"✅ سرور ایران <b>{formatting.esc(alias)}</b> با موفقیت اضافه شد!\n\n" + text, kb)
            return


# ---------------- Text Input Handler ----------------

async def handle_settings_text(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    reset_cache: Callable[[ContextTypes.DEFAULT_TYPE], None],
) -> bool:
    step = context.user_data.get("cfg_step")
    if not step:
        return False

    msg = update.effective_message
    if not msg or not msg.text:
        return False

    cfg = context.application.bot_data["cfg"]
    user_id = update.effective_user.id if update.effective_user else 0
    raw = msg.text.strip()
    kind = step.get("kind")

    is_secret = (
        kind == "bot_token"
        or (kind == "ai_edit" and step.get("field") == "api_key")
        or (kind == "ai_wizard" and step.get("stage") == "api_key")
        or (kind in ("panel_edit", "srv_edit") and step.get("field") == "password")
        or (kind in ("panel_wizard", "srv_wizard") and step.get("stage") == "password")
    )
    if is_secret:
        try:
            await msg.delete()
        except Exception:  # noqa: BLE001
            pass

    if kind in ("panel_wizard", "srv_wizard", "ai_wizard"):
        await _advance_wizard(update, context, cfg, reset_cache, raw, via_callback=False)
        return True

    if kind == "panel_edit":
        field = step["field"]
        if field == "port":
            try:
                val = int(raw)
                if not (1 <= val <= 65535):
                    raise ValueError
            except ValueError:
                await msg.reply_text("❌ پورت باید عددی بین ۱ تا ۶۵۵۳۵ باشد:", reply_markup=_cancel_kb("cfg:panel"))
                return True
            cfg["panel"]["ssh"]["port"] = val
        elif field in ("host", "user", "password"):
            if field == "host" and not raw:
                await msg.reply_text("❌ آی‌پی/هاست نمی‌تواند خالی باشد:", reply_markup=_cancel_kb("cfg:panel"))
                return True
            cfg["panel"]["ssh"][field] = raw
        elif field in ("database", "mysql_bin"):
            cfg["panel"][field] = raw
        _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_panel_menu(cfg)
        await msg.reply_text("✅ ذخیره شد.\n\n" + text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return True

    if kind == "srv_edit":
        alias = step["alias"]
        field = step["field"]
        srv = (cfg.get("servers") or {}).get(alias)
        if not srv:
            _clear_step(context)
            text, kb = render_servers_menu(cfg)
            await msg.reply_text(text, parse_mode=ParseMode.HTML, reply_markup=kb)
            return True
        if field == "port":
            try:
                val = int(raw)
                if not (1 <= val <= 65535):
                    raise ValueError
            except ValueError:
                await msg.reply_text("❌ پورت نامعتبر است (۱ تا ۶۵۵۳۵):", reply_markup=_cancel_kb(f"cfg:srv:view:{alias}"))
                return True
            srv["port"] = val
        elif field in ("tunnel_unit", "tunnel_config"):
            if raw.lower() in ("none", "-", "پاک"):
                srv.pop(field, None)
            else:
                srv[field] = raw
        else:
            srv[field] = raw
        _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_server_detail(cfg, alias)
        await msg.reply_text("✅ ذخیره شد.\n\n" + text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return True

    if kind == "admin_add":
        if not raw.isdigit():
            await msg.reply_text("❌ آیدی تلگرام باید فقط شامل عدد باشد:", reply_markup=_cancel_kb("cfg:admins"))
            return True
        new_id = int(raw)
        admins = [int(x) for x in (cfg.get("telegram", {}).get("allowed_user_ids") or [])]
        if new_id not in admins:
            admins.append(new_id)
            cfg["telegram"]["allowed_user_ids"] = admins
            _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_admins_menu(cfg, user_id)
        await msg.reply_text(f"✅ ادمین <code>{new_id}</code> اضافه شد.\n\n" + text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return True

    if kind == "adv_edit":
        field = step["field"]
        try:
            if field == "ssh_timeout":
                val = int(raw)
                if not (3 <= val <= 300):
                    raise ValueError("مقدار باید بین ۳ تا ۳۰۰ ثانیه باشد")
                cfg.setdefault("ssh", {})["timeout"] = val
            elif field == "ssh_retries":
                val = int(raw)
                if not (1 <= val <= 10):
                    raise ValueError("مقدار باید بین ۱ تا ۱۰ باشد")
                cfg.setdefault("ssh", {})["retries"] = val
            elif field == "backup_dir":
                if not raw.startswith("/"):
                    raise ValueError("مسیر باید با / شروع شود")
                cfg.setdefault("audit", {})["backup_dir"] = raw
            elif field == "ignored_ports":
                if raw.lower() in ("none", "-", "ندارد"):
                    ports: list[int] = []
                else:
                    ports = [int(p.strip()) for p in re.split(r"[\s,]+", raw) if p.strip()]
                    if any(not (1 <= p <= 65535) for p in ports):
                        raise ValueError("شماره پورت باید بین ۱ تا ۶۵۵۳۵ باشد")
                cfg.setdefault("audit", {})["ignored_forward_ports"] = ports
            elif field == "log_hours":
                val = int(raw)
                if not (1 <= val <= 720):
                    raise ValueError("مقدار باید بین ۱ تا ۷۲۰ ساعت باشد")
                cfg.setdefault("audit", {})["log_lookback_hours"] = val
            elif field == "stuck_min":
                val = int(raw)
                if not (1 <= val <= 1440):
                    raise ValueError("مقدار باید بین ۱ تا ۱۴۴۰ دقیقه باشد")
                cfg.setdefault("audit", {})["stuck_op_minutes"] = val
        except ValueError as exc:
            await msg.reply_text(f"❌ مقدار نامعتبر: {formatting.esc(str(exc))}", parse_mode=ParseMode.HTML, reply_markup=_cancel_kb("cfg:adv"))
            return True
        _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_advanced_menu(cfg)
        await msg.reply_text("✅ ذخیره شد.\n\n" + text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return True

    if kind == "ai_edit":
        field = step["field"]
        ai = cfg.setdefault("ai", {})
        if field == "api_key":
            if len(raw) < 8:
                await msg.reply_text("❌ کلید API خیلی کوتاه به نظر می‌رسد. دوباره بفرستید:", reply_markup=_cancel_kb("cfg:ai"))
                return True
            ai["api_key"] = raw
        elif field == "model":
            if not raw:
                await msg.reply_text("❌ نام مدل نمی‌تواند خالی باشد:", reply_markup=_cancel_kb("cfg:ai"))
                return True
            ai["model"] = raw
        elif field == "base_url":
            ai["base_url"] = "" if raw.lower() in ("default", "none", "-") else raw.rstrip("/")
        _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_ai_menu(cfg)
        await msg.reply_text("✅ ذخیره شد.\n\n" + text, parse_mode=ParseMode.HTML, reply_markup=kb)
        return True

    if kind == "bot_token":
        if not _TOKEN_RE.match(raw):
            await msg.reply_text(
                "❌ فرمت توکن نامعتبر است. نمونه صحیح:\n<code>123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxx</code>",
                parse_mode=ParseMode.HTML,
                reply_markup=_cancel_kb("cfg:menu"),
            )
            return True
        cfg["telegram"]["token"] = raw
        _save_and_reset(cfg, context, reset_cache)
        _clear_step(context)
        text, kb = render_settings_home(cfg)
        await msg.reply_text(
            "✅ <b>توکن جدید ذخیره شد!</b>\n"
            "برای فعال شدن توکن جدید، روی سرور دستور زیر را اجرا کنید:\n"
            "<code>rebecca-ops-bot restart</code>\n\n" + text,
            parse_mode=ParseMode.HTML,
            reply_markup=kb,
        )
        return True

    return False
