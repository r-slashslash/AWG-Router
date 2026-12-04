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
    """Текст «Состояния» (картинка не собралась): две строки после RAM — ядра и нагрузка 1, 5, 15."""

    def screen(self, lang="ru", **host):
        b = tgbot.Bot.__new__(tgbot.Bot)
        b.ops = mock.Mock(version="1.27.0")
        b.ops.status.return_value = {"host": "203.0.113.5", "server_ok": True, "version": {}}
        b.ops.host_info.return_value = {"awg": "3.1", "uptime": 60, "memory": None, **host}
        b.ops.clients.return_value = []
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
        self.assertIn("(1, 5, 15 мин): —", t)


class StatusCardTest(unittest.TestCase):
    def card(self, lang="en", **kw):
        return decode(tgcard.status(tgbot.TEXTS[lang], lang, {**CARD, **kw}))

    def test_sizes_in_every_language(self):
        for lang in tgcard.LANGS:
            self.assertEqual(self.card(lang)[:2], (1280, 1334), lang)

    def test_rows_before_ram(self):
        """Ядра и нагрузка — до RAM (как uptime и RAM: значки синие, значение у правого края)."""
        _, _, rows = self.card()
        icon = lambda i: row_box(i, tgcard.PAD_X, tgcard.PAD_X + 40, TOP)
        self.assertGreater(count(rows, tgcard.BLUE, icon(7)), 30)   # ядра — строка 7, до RAM (8)
        self.assertGreater(count(rows, tgcard.BLUE, icon(8)), 30)
        self.assertGreater(ink(rows, row_box(7, tgcard.W - 200, tgcard.W - tgcard.PAD_X, TOP)), 20)   # «2»
        self.assertGreater(ink(rows, row_box(8, tgcard.W - 700, tgcard.W - tgcard.PAD_X, TOP)), 150)  # «0.14 · 0.11 · 0.09»

    def test_missing_values(self):
        self.card(cores=None, load=None)            # «—», не ошибка
        self.card(lang="fa", load="—")
        self.card(lang="zh", cores=None)


if __name__ == "__main__":
    unittest.main()
