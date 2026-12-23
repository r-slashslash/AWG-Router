"""1.27.0, этап 2.4, часть 2д2: стенды путей без программы DNS через настоящий установщик (ветка audit-tmp-24e2) нашли две вещи.

1. Режим контейнера, остановка панели с «Вернуть всё напрямую»: таблица панели в маршрутизаторе уходила отдельной командой
   раньше, чем вставала таблица «напрямую», — в этот миг маршрутизатор пропускал клиентов без подмены адреса. Соединение, начатое
   в нём (и поток к адресу, который до остановки был в блоке), получало запись conntrack «без подмены» и после этого шло с
   адресом клиента: таблица хоста awgr_out его отбрасывала (мимо — ничего), а поток UDP висел, пока шлёт, TCP — до 2 минут.
   Теперь таблица «напрямую» заменяет таблицу панели одной транзакцией (её текст начинается с delete table) и раньше остальных.
2. Строки удаления шли через str.capitalize(): «Dns queries … first dns server», «The wireguard input …».
Каждая защита проверена ломкой (скрипт вне репозитория)."""
import ast
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, system, uninstall  # noqa: E402
from app.engine import common as engine_common  # noqa: E402

import test_v127_away as ta  # noqa: E402
import test_v127_router as tr  # noqa: E402

TABLE = ["nft", "delete", "table", "ip", config.NFT_TABLE]


class FailingRouter(tr.FakeRouter):
    """Маршрутизатор, у которого `nft -f` не прошёл (ядро отказало)."""

    def ns(self, cmd, **kw):
        got = super().ns(cmd, **kw)
        return ta.cp(rc=1) if cmd[:2] == ["nft", "-f"] else got


class RestoreSwapTest(unittest.TestCase):
    bare = ta.StopTest.bare
    host_teardown = ta.StopTest.host_teardown

    def setUp(self):
        os.makedirs(engine_common.RUN_DIR, exist_ok=True)
        for p in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(system, "gate_open"),
                  mock.patch.object(system, "app_autostart_back")):
            p.start()
            self.addCleanup(p.stop)

    def stop(self, t, **kw):
        t.write_file = lambda p, text, mode=0o600: t.files.__setitem__(p, text)
        e = self.bare(t)
        e._save_router_hold = mock.Mock()
        e.teardown(**kw)
        return t.calls

    def test_router_table_swapped_in_one_transaction(self):
        """Таблица панели — ни мига без подмены адреса: её сменяет таблица «напрямую» одной транзакцией (delete table внутри
        файла), отдельной команды delete нет; и это первое, что трогает таблицы маршрутизатора."""
        calls = self.stop(tr.FakeRouter(tr.FakeSrv()), away=ta.st())
        self.assertNotIn(TABLE, calls)
        nft = [c for c in calls if c[:1] == ["nft"]]
        self.assertEqual(nft[0][:2], ["nft", "-f"], nft)
        text = nft[0][-1]
        self.assertTrue(text.startswith(f"table ip {config.NFT_TABLE}\ndelete table ip {config.NFT_TABLE}\n"), text[:80])
        self.assertIn("masquerade", text)

    def test_without_dns_the_same(self):
        """И без «DNS на сервере» (таблица без перенаправления DNS) — то же: одна транзакция."""
        calls = self.stop(tr.FakeRouter(tr.FakeSrv()), away=ta.st(dns=False))
        self.assertNotIn(TABLE, calls)
        self.assertEqual([c for c in calls if c[:1] == ["nft"]][0][:2], ["nft", "-f"])

    def test_failed_swap_still_takes_the_panel_table(self):
        """Таблица «напрямую» не встала — таблица панели всё равно уходит, как до части 2д2 (панели больше нет)."""
        calls = self.stop(FailingRouter(tr.FakeSrv()), away=ta.st())
        self.assertIn(TABLE, calls)
        self.assertLess(next(i for i, c in enumerate(calls) if c[:2] == ["nft", "-f"]), calls.index(TABLE))

    def test_host_unchanged(self):
        """Режим хоста — таблица панели уходит, как была (там подмена адреса — PostUp сервера, не таблица панели)."""
        calls, away = self.host_teardown(away=ta.st())
        self.assertTrue([c for c in calls if c[:5] == TABLE], calls)


class UninstallLinesTest(unittest.TestCase):
    def test_first_letter_only(self):
        self.assertEqual(uninstall.sentence("the WireGuard input awg-router-wg is removed"),
                         "The WireGuard input awg-router-wg is removed")
        self.assertEqual(uninstall.sentence("DNS queries of the clients of amnezia-awg2 go to the first DNS server"),
                         "DNS queries of the clients of amnezia-awg2 go to the first DNS server")
        self.assertEqual(uninstall.sentence(""), "")

    def test_no_capitalize_in_uninstall(self):
        """Ни одна строка удаления не идёт через str.capitalize() (делает остальные буквы строчными)."""
        with open(os.path.join(ROOT, "app", "uninstall.py")) as f:
            tree = ast.parse(f.read())
        bad = [n.lineno for n in ast.walk(tree)
               if isinstance(n, ast.Attribute) and n.attr == "capitalize"]
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
