"""Menu layout. One place decides what each screen offers; handlers live in bot.py."""
from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

HOME_CB = "menu:home"

# key -> (header + one line per button, rows of (label, callback)); at most two buttons per row.
SUBMENUS: dict[str, tuple[str, list[list[tuple[str, str]]]]] = {
    "diag": (
        "🩺 <b>عیب‌یابی</b>\n\n"
        "🧭 بررسی کامل: همه‌چیز را می‌سنجد و برای هر ایراد دکمهٔ رفع می‌دهد\n"
        "🧹 یتیم‌ها: نود، Xray و هاست‌های باقی‌مانده از موارد حذف‌شده\n"
        "🚨 خطاهای لاگ: خطاهای پنل و سرورها\n"
        "🔍 Audit: گزارش تفصیلی ساختار\n"
        "📊 وضعیت: خلاصهٔ سریع\n"
        "🔬 سرور / 🏛 پنل: اندازه‌گیری عمیق یک سرور یا خود پنل\n"
        "🧵 ردیابی پورت: نشان می‌دهد مسیر یک پورت کجا قطع است\n"
        "🌐 شبکه: پینگ و افت بسته بین سرورها",
        [
            [("🧭 بررسی کامل (صفر تا صد)", "fc:run")],
            [("🧹 یتیم‌ها", "fc:orph"), ("🚨 خطاهای لاگ", "menu:errors")],
            [("🔍 Audit کامل", "menu:audit"), ("📊 وضعیت سریع", "menu:status")],
            [("🔬 عمیق سرور", "dd:srv"), ("🏛 عمیق پنل", "dd:panel")],
            [("🧵 ردیابی پورت", "dd:port"), ("🌐 شبکهٔ سرورها", "dd:net")],
            [("📄 گزارش کامل (فایل)", "dd:report")],
            [("📜 تاریخچه ایرادها", "menu:history"), ("🙈 نادیده‌ها", "menu:ignored")],
        ],
    ),
    "fix": (
        "🛠 <b>رفع مشکل</b>\n\nقبل از اجرا، لیست دقیق تغییرات نشان داده می‌شود و فقط با تأیید شما انجام می‌شود.",
        [
            [("🩹 رفع همهٔ ایرادهای قابل رفع", "heal:ask")],
            [("🔧 فقط موارد ایمن", "fix:ask:safe")],
            [("🧹 سرویس/Xray یتیم", "fix:ask:orphans"), ("⏳ عملیات گیرکرده", "fix:ask:stuck")],
            [("🔢 پورت تکراری تانل", "fix:ask:dedupe")],
        ],
    ),
    "nodes": (
        "🖥 <b>نودها و سرورها</b>",
        [
            [("🖥 نودها", "menu:nodes"), ("🔌 پورت‌ها", "menu:ports")],
            [("📥 اینباندها", "menu:inbounds"), ("📤 اوتباند نودها", "menu:outbounds")],
        ],
    ),
    "tools": (
        "🧰 <b>ابزارها</b>",
        [[("🌐 افزودن WireGuard", "menu:wg"), ("🗄 phpMyAdmin", "menu:phpmyadmin")]],
    ),
}

MAIN_ROWS: list[list[tuple[str, str]]] = [
    [("🧭 بررسی کامل و رفع ایراد", "fc:run")],
    [("🩺 عیب‌یابی", "m:diag"), ("🛠 رفع مشکل", "m:fix")],
    [("🖥 نودها و سرورها", "m:nodes"), ("🧰 ابزارها", "m:tools")],
    [("🤖 دستیار AI", "menu:ai"), ("⚙️ تنظیمات", "cfg:menu")],
]


def _kb(rows: list[list[tuple[str, str]]], footer: list[tuple[str, str]] | None = None) -> InlineKeyboardMarkup:
    out = [[InlineKeyboardButton(text, callback_data=cb) for text, cb in row] for row in rows]
    if footer:
        out.append([InlineKeyboardButton(text, callback_data=cb) for text, cb in footer])
    return InlineKeyboardMarkup(out)


def main_kb() -> InlineKeyboardMarkup:
    return _kb(MAIN_ROWS)


def render(key: str) -> tuple[str, InlineKeyboardMarkup]:
    text, rows = SUBMENUS[key]
    return text, _kb(rows, footer=[("🏠 منوی اصلی", HOME_CB)])


def all_callbacks() -> list[str]:
    cbs = [cb for row in MAIN_ROWS for _, cb in row]
    for _, rows in SUBMENUS.values():
        cbs += [cb for row in rows for _, cb in row]
    return cbs
