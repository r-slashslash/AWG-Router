"""Значок версии в шапке панели (1.27.0, issue #90): установленная версия видна на любой вкладке, нажатие
открывает выпуск на GitHub, доступное обновление — подсветкой и обеими версиями (в самом значке: у телефона
нет наведения — и в подсказке). Ссылка собирается из repo состояния (имя репозитория из AWGR_REPO).
Тесты написаны до кода.

python3 -m unittest discover tests
"""
import os
import re
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import updates  # noqa: E402
from app.api import state  # noqa: E402
from tests.test_rules import LANGS, i18n  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/panel_js.py
import panel_js  # noqa: E402


def read(*path) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def fn_body(js: str, name: str) -> str:
    """Тело функции верхнего уровня: от объявления до первой «}» в начале строки (так же режет test_v113)."""
    body = js[js.index(f"function {name}()"):]
    return body[:body.index("\n}\n")]


class BadgeTextsTest(unittest.TestCase):
    """Подсказки значка — на всех четырёх языках, с одинаковыми плейсхолдерами."""

    def test_keys_in_four_languages(self):
        d = i18n()
        for key, ph in (("top.ver", {"version"}), ("top.ver_new", {"current", "latest"})):
            for lang in LANGS:
                self.assertIsInstance(d[lang].get(key), str, (key, lang))
                self.assertEqual(set(re.findall(r"\{(\w+)\}", d[lang][key])), ph, (key, lang))


class BadgeMarkupTest(unittest.TestCase):
    """Значок — ссылка, открывающаяся в новой вкладке, последняя в правой группе шапки панели."""

    def test_anchor_after_theme_button(self):
        html = read("app", "static", "index.html")
        head = html[html.index('id="theme-btn"'):]
        head = head[:head.index("</div>")]
        self.assertIn('id="ver"', head)
        self.assertIn('target="_blank"', head)
        self.assertIn('rel="noopener noreferrer"', head)
        self.assertIn('<bdi dir="ltr" class="nowrap">', head)

    def test_badge_inside_the_panel_not_the_login(self):
        html = read("app", "static", "index.html")
        app = html[html.index('<div id="app"'):]
        self.assertIn('id="ver"', app[:app.index("</header>")])
        self.assertNotIn('id="ver"', html[:html.index('<div id="app"')])


class BadgeScriptTest(unittest.TestCase):
    def setUp(self):
        self.js = panel_js.source()

    def test_drawn_from_render_status(self):
        """Шапка рисует значок на каждом опросе: он вне #status и переживает её перерисовку."""
        self.assertIn("drawVersionBadge()", fn_body(self.js, "renderStatus"))

    def test_updates_in_place(self):
        """Значок меняется на месте и только по изменению: правка элемента под курсором закрыла бы подсказку."""
        body = fn_body(self.js, "drawVersionBadge")
        self.assertIn("verDrawn", body)
        self.assertIn("classList.toggle", body)
        self.assertIn('setAttribute("aria-label"', body)
        for rebuild in ("innerHTML", "outerHTML", "replaceChildren", "insertAdjacentHTML"):
            self.assertNotIn(rebuild, body, rebuild)

    def test_highlight_rule_matches_tab_dot(self):
        """Подсветка — по тому же правилу, что точка на «Системе»: во время обновления говорит сам статус."""
        self.assertIn("!updatingTo", fn_body(self.js, "drawVersionBadge"))
        rs = fn_body(self.js, "renderStatus")
        self.assertIn("has-news", rs)
        self.assertIn("!updatingTo", rs)

    def test_old_chip_gone(self):
        """Метка «доступна …» в строке состояния заменена значком: кода, стиля и переводов быть не должно."""
        self.assertNotIn("upd-chip", self.js)
        self.assertNotIn("upd-chip", read("app", "static", "app.css"))
        self.assertNotIn('"status.update":', read("app", "static", "i18n.js"))

    def test_manual_check_redraws_header(self):
        """«Проверить обновления» меняет значок сразу, а не следующим опросом."""
        self.assertRegex(read("app", "static", "js", "system.js"),
                         r'S\.version = \{ \.\.\.S\.version, \.\.\.r \};\s*\n\s*renderStatus\(\);')

    def test_link_follows_the_repo_from_state(self):
        body = fn_body(self.js, "drawVersionBadge")
        self.assertNotIn("github.com/r-slashslash", body)      # адрес собирается из repo состояния
        self.assertIn("releases/tag/", body)


class RepoTest(unittest.TestCase):
    """Имя репозитория из AWGR_REPO доезжает до браузера — и через статус проверки, и через /api/state."""

    def test_status_has_repo(self):
        self.assertEqual(updates.UpdateChecker().status()["repo"], updates.REPO)

    def test_state_has_repo(self):
        self.assertEqual(state.get_state(None)["version"]["repo"], updates.REPO)


if __name__ == "__main__":
    unittest.main()
