import re
import unittest
from pathlib import Path

from rebecca_bot import fullcheck_ui, menus

ROOT = Path(__file__).resolve().parent.parent


def routed():
    """Callback ids that some handler in the project actually answers."""
    src = "".join((ROOT / f).read_text() for f in ("bot.py", "rebecca_bot/settings_ui.py", "rebecca_bot/fullcheck_ui.py"))
    exact = set(re.findall(r'data == "([^"]+)"', src))
    prefixes = set(re.findall(r'startswith\("([^"]+)"', src))
    patterns = re.findall(r'pattern=r?"\^?([^"$]+)\$?"', src)
    return exact, prefixes, patterns


class MenuTests(unittest.TestCase):
    def test_every_button_has_a_handler(self):
        exact, prefixes, patterns = routed()
        for cb in menus.all_callbacks():
            ok = cb in exact or any(cb.startswith(p) for p in prefixes) or any(re.match(p, cb) for p in patterns)
            self.assertTrue(ok, f"button {cb!r} has no handler")

    def test_submenu_keys_are_all_reachable_from_the_main_menu(self):
        main = {cb for row in menus.MAIN_ROWS for _, cb in row}
        for key in menus.SUBMENUS:
            self.assertIn(f"m:{key}", main)

    def test_no_feature_was_lost_in_the_redesign(self):
        old_main = {"fc:run", "fc:orph", "menu:history", "menu:ignored", "menu:ai", "menu:audit", "menu:status",
                    "menu:errors", "menu:nodes", "menu:ports", "menu:inbounds", "menu:outbounds", "menu:phpmyadmin",
                    "menu:wg", "cfg:menu", "heal:ask", "fix:ask:safe", "fix:ask:orphans", "fix:ask:stuck", "fix:ask:dedupe"}
        self.assertLessEqual(old_main, set(menus.all_callbacks()))

    def test_layout_is_compact_and_readable(self):
        self.assertLessEqual(len(menus.MAIN_ROWS), 4)
        for rows in [menus.MAIN_ROWS] + [r for _, r in menus.SUBMENUS.values()]:
            for row in rows:
                self.assertLessEqual(len(row), 2)
                for label, _ in row:
                    self.assertLessEqual(len(label), 30, label)
        for _, rows in menus.SUBMENUS.values():
            cbs = [cb for row in rows for _, cb in row]
            self.assertEqual(len(cbs), len(set(cbs)))

    def test_every_submenu_leads_back_home(self):
        for key in menus.SUBMENUS:
            _, kb = menus.render(key)
            self.assertEqual(kb.inline_keyboard[-1][0].callback_data, menus.HOME_CB)

    def test_callback_data_fits_telegram_limit(self):
        for cb in menus.all_callbacks():
            self.assertLessEqual(len(cb.encode()), 64)

    def test_issue_buttons_stay_short_even_for_long_fix_descriptions(self):
        issues = [{"key": f"k{i}", "fix": "ری‌استارت سرویس " + "x" * 80, "title": "t", "server": "s", "detail": "", "code": "c"}
                  for i in range(1, 13)]
        rows = fullcheck_ui.issue_rows({}, issues)
        self.assertTrue(all(len(r[0].text) <= 48 for r in rows))
        self.assertLessEqual(len(rows[: fullcheck_ui.MAX_BUTTONS]), 8)


if __name__ == "__main__":
    unittest.main()
