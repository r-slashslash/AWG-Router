"""1.27.0: «Сервер › Состояние» бота — ядра CPU и средняя нагрузка за 1, 5 и 15 минут (app/tgbot.py — текст,
app/tgcard.py — картинка; в вебе то же — подсказка строки состояния, app/static/js/core.js)."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import tgbot, tgcard  # noqa: E402
from tests.test_v124 import STATUS, count, decode, ink, row_box  # noqa: E402

TOP = tgcard.PAD_Y + tgcard.HEAD          # первая строка «Состояния»
CARD = {**STATUS, "cores": 2, "load": "0.14 · 0.11 · 0.09"}   # нагрузку боту показывает tgbot.fmt_load


class BotStatusTextTest(unittest.TestCase):
    """Текст «Состояния» (картинка не собралась): две строки до RAM — ядра и нагрузка 1, 5, 15."""

    def screen(self, lang="ru", **host):
        b = tgbot.Bot.__new__(tgbot.Bot)
        b.ops = mock.Mock(version="1.27.0")
        b.ops.status.return_value = {"host": "203.0.113.5", "server_ok": True, "version": {}}
        b.ops.host_info.return_value = {"servers": {"awg": {"state": "on", "version": "3.1"}}, "uptime": 60, "memory": None, **host}
        b.ops.clients.return_value, b.ops.snapshot.return_value = [], {}
        b._show = mock.Mock()
        b._back_server = lambda c: []
        with mock.patch.object(tgcard, "status", side_effect=tgcard.CardError("test")):
            b.show_status({"lang": lang}, None)
        return b._show.call_args.args[1]

    def test_cores_and_load(self):
        t = self.screen(cores=2, load=[0.14, 0.11, 0.09])
        self.assertIn("Ядер CPU: 2", t)
        self.assertIn("0,14 · 0,11 · 0,09", t)      # в ru запятая, как у размеров (size_parts)
        t = self.screen(lang="en", cores=16, load=[1.006, 0.75, 0.5])
        self.assertIn("CPU cores: 16", t)
        self.assertIn("1.01 · 0.75 · 0.50", t)      # не-ru: точка; два знака после неё, как в вебе

    def test_missing_is_dash(self):
        """Сервер не сообщил (контейнер без /proc/loadavg) — прочерк, а не ошибка."""
        t = self.screen(cores=None, load=None)
        self.assertIn("Ядер CPU: —", t)
        self.assertIn("Нагрузка CPU: —", t)


class StatusCardTest(unittest.TestCase):
    def card(self, lang="en", **kw):
        return decode(tgcard.status(tgbot.TEXTS[lang], lang, {**CARD, **kw}))

    def test_sizes_in_every_language(self):
        for lang in tgcard.LANGS:
            self.assertEqual(self.card(lang)[:2], (1280, 1426), lang)

    def test_rows_before_ram(self):
        """Ядра и нагрузка — до RAM (как uptime и RAM: значки синие, значение у правого края)."""
        _, _, rows = self.card()
        icon = lambda i: row_box(i, tgcard.PAD_X, tgcard.PAD_X + 40, TOP)
        self.assertGreater(count(rows, tgcard.BLUE, icon(8)), 30)   # ядра — строка 8, до RAM (10)
        self.assertGreater(count(rows, tgcard.BLUE, icon(9)), 30)
        self.assertGreater(ink(rows, row_box(8, tgcard.W - 200, tgcard.W - tgcard.PAD_X, TOP)), 20)   # «2»
        self.assertGreater(ink(rows, row_box(9, tgcard.W - 700, tgcard.W - tgcard.PAD_X, TOP)), 150)  # «0.14 · 0.11 · 0.09»

    def test_missing_values(self):
        self.card(cores=None, load=None)            # «—», не ошибка
        self.card(lang="fa", load="—")
        self.card(lang="zh", cores=None)


class OwnLookTest(unittest.TestCase):
    """Доработка PR #72: у «Ядер CPU» свой значок (не как у строк серверов), подпись нагрузки — без пояснения в скобках
    (владелец 2026-12-26), три числа справа налево (fa) идут, как в тексте бота и в подсказке веб-панели — 1 мин с правого края."""

    def test_cores_icon_is_not_the_servers_one(self):
        _, _, rows = decode(tgcard.status(tgbot.TEXTS["en"], "en", CARD))
        box = lambda i: row_box(i, tgcard.PAD_X, tgcard.PAD_X + 44, TOP)
        pix = lambda b: [rows[y][b[0] * 3:b[2] * 3] for y in range(b[1], b[3])]
        self.assertEqual(len({b"".join(pix(box(i))) for i in (1, 2, 3, 8)}), 4)     # AmneziaWG, WireGuard, SOCKS5 и «Ядра CPU»

    def test_text_lines_have_their_own_emoji(self):
        for lang in tgcard.LANGS:
            tx = tgbot.TEXTS[lang]
            server = tx["st_srv"].split()[0]
            heads = {tx["st_cores"].split()[0], tx["st_load"].split()[0]}
            self.assertNotIn(server, heads, lang)
            self.assertEqual(len(heads), 2, lang)

    def test_label_has_no_explanation(self):
        """«Нагрузка CPU» — и на картинке, и в тексте; что за три числа, говорит подсказка в шапке панели."""
        for lang in tgcard.LANGS:
            tx = tgbot.TEXTS[lang]
            self.assertNotRegex(tx["ps_load"] + tx["st_load"].replace("{load}", ""), r"[()（）\d۰-۹]", lang)
            self.assertIn(tx["ps_load"], tx["st_load"], lang)

    def test_load_numbers_are_pieces(self):
        """Каждое число и разделитель — свой кусок: справа налево Painter ставит куски от правого края (как у DNS)."""
        seen = {}
        real = tgcard.Painter.row

        def row(painter, y, icon, label, value, *a, **kw):
            seen[icon] = [pc for s in value for pc in s.pieces]
            return real(painter, y, icon, label, value, *a, **kw)
        with mock.patch.object(tgcard.Painter, "row", row):
            tgcard.status(tgbot.TEXTS["fa"], "fa", {**CARD, "load": "0.14 · 0.11 · 0.09"})
        self.assertEqual(seen["pulse"], [("a", "0.14"), ("a", " · "), ("a", "0.11"), ("a", " · "), ("a", "0.09")])
        with mock.patch.object(tgcard.Painter, "row", row):
            tgcard.status(tgbot.TEXTS["fa"], "fa", {**CARD, "load": "—"})
        self.assertEqual(seen["pulse"], [("a", "—")])


if __name__ == "__main__":
    unittest.main()
