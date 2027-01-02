"""1.27.0, этап 5.1: «Выход снова работает» — только если было сказано, что он лёг (владелец 2026-12-26). До того первое соединение нового
выхода, перезапуск панели, «выключить и включить» и правка конфига приходили в журнал и Telegram как «снова работает».
python3 -m unittest tests.test_v127_s51"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import config, engine  # noqa: E402
from app.engine import common, tunnels  # noqa: E402

FAILED, ERROR, NO_CALL, OK = "ev.upstream_failed", "ev.upstream_error", "ev.exit_no_call", "ev.upstream_ok"


class AgainTest(unittest.TestCase):
    """Проходы живости по часам: self.at — сколько прошло, hs — когда было рукопожатие (None — не было)."""
    kind = "awg"
    rev = False

    def setUp(self):
        self.dd = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dd, True)
        self.path = os.path.join(self.dd, "exits-down.json")
        self.now = 1_000_000.0
        for p in (mock.patch.object(tunnels, "DOWN_TOLD", self.path), mock.patch.object(tunnels, "REV_SEEN", os.path.join(self.dd, "rev.json")),
                  mock.patch.object(tunnels, "UP_SEEN", os.path.join(self.dd, "up.json")),
                  mock.patch.object(tunnels, "BEYOND_SEEN", os.path.join(self.dd, "beyond.json")),
                  mock.patch.object(config, "DRY_RUN", False), mock.patch.object(tunnels.time, "time", lambda: self.now),
                  mock.patch.object(common.time, "time", lambda: self.now)):
            p.start()
            self.addCleanup(p.stop)
        self.u = {"id": "u1", "name": "NL", "num": 1, "enabled": True, "config": "C1", "fallback": "block"}
        self.st = {"upstreams": [self.u]}
        self.said = []
        self.panel()

    def panel(self):
        """Панель запущена (заново): память — только на диске."""
        e = self.e = engine.Engine.__new__(engine.Engine)
        e.health, e.rt, e._parsed, e._fake, e._rr_busy, e._up_fail = {}, {}, {}, None, set(), {}
        e._socks_res, e._socks_busy = {}, {"u1"}                 # ответ прокси ставит тест
        e.store = mock.Mock(snapshot=lambda: self.st)
        e.event = lambda level, m: self.said.append(m.key)
        e.parsed = lambda u: mock.Mock(kind=self.kind, rekey_after=120, socks={"port": 1080})
        e._beyond, e._fresh_port, e._reresolve, e.on_spare = (mock.Mock(return_value=v) for v in (0, None, None, False))
        e.sox_alive, e._socks_udp, e.sox_error = mock.Mock(return_value=True), mock.Mock(return_value=True), None

    def start(self):
        """Туннель запущен (заново): рукопожатий ещё не было."""
        r = self.e.rt["u1"] = common.UpRT(1, "h", "k", self.kind)
        r.rev, r.engine, r.socks_ip = self.rev, "wg", "198.51.100.9"
        self.e._socks_res.pop("u1", None)
        self.hs = 0

    def step(self, dt=10, ok=None):
        """Прошло dt секунд; ok — выход ответил (True) или молчит (False), None — ещё ничего."""
        self.now += dt
        if self.kind == "socks5":
            if ok is not None:
                self.e._socks_res["u1"] = {"ok": ok, "ms": 5, "at": self.now, "error": None if ok else "x"}
        elif ok:
            self.hs = self.now
        peer = {"handshake": self.hs, "endpoint": "198.51.100.9:1", "rx": 0, "tx": 0} if self.e.rt else {}
        with mock.patch.object(self.e, "_pass_dumps", return_value=({"awgr1": {"pk": peer}}, {"exits": {"u1": {}}})):
            self.e._update_health(mock.Mock(), self.st)
        got, self.said = self.said, []
        return got

    def down(self):
        """Работал и лёг: сказано один раз."""
        self.assertEqual(self.step(300, False), [NO_CALL if self.rev else FAILED])
        self.assertEqual(self.step(30, False), [])

    def works(self):
        self.start()
        self.assertEqual(self.step(1), [])
        self.assertEqual(self.step(5, True), [])

    def test_a_new_exit(self):
        """Добавили — подключился через секунду, через двадцать: ни «не отвечает», ни «снова работает»."""
        self.works()
        self.start()
        for _ in range(3):
            self.assertEqual(self.step(6), [])
        self.assertEqual(self.step(2, True), [])
        self.assertFalse(os.path.exists(self.path))

    def test_fell_and_back(self):
        self.works()
        self.down()
        self.assertEqual(self.step(10, True), [OK])
        self.assertEqual(self.step(10, True), [])
        self.down()                                               # новый простой — всё снова
        self.assertEqual(self.step(10, True), [OK])

    def test_the_panel_restarted(self):
        """Выход работал — ничего; лёг до перезапуска — «снова работает» приходит и после него, один раз."""
        self.works()
        self.panel()
        self.start()
        self.assertEqual(self.step(1) + self.step(5, True), [])
        self.down()
        self.panel()
        self.start()
        self.assertEqual(self.step(1), [])
        self.assertEqual(self.step(5, True), [OK])
        self.panel()
        self.start()
        self.assertEqual(self.step(5, True), [])

    def test_did_not_come_back_after_a_restart(self):
        """Сервер перезагрузился, а выход не вернулся (Я13а.07): сказано — через полминуты, своё время на подключение он получил, — один
        раз; вернулся — «снова работает»."""
        self.works()
        self.panel()
        self.start()
        self.assertEqual(self.step(1) + self.step(20, False) + self.step(8), [])
        self.assertEqual(self.step(300 if self.rev else 2, False), [NO_CALL if self.rev else FAILED])
        self.assertEqual(self.step(30, False) + self.step(600, False), [])
        self.panel()                                              # и после ещё одного перезапуска — не снова (Я13а.13)
        self.start()
        self.assertEqual(self.step(1) + self.step(300, False) + self.step(300, False), [])
        self.assertEqual(self.step(10, True), [OK])

    def test_never_worked_is_still_silent(self):
        """Новый выход не подключился: о нём, как решено, молчим (владелец 2026-12-26), — и после перезапуска панели. Обратный — скажет."""
        for _ in range(2):
            self.start()
            self.assertEqual(self.step(1) + self.step(300, False), [NO_CALL] if self.rev and _ == 0 else [])
            self.panel()
        self.assertFalse(os.path.exists(tunnels.UP_SEEN))

    def test_worked_with_another_config(self):
        """Конфиг поменяли, пока панель стояла (копия), или выход выключали: прежнее «работал» — не о нём."""
        if self.rev:
            return
        self.works()
        self.u["config"] = "C2"
        self.panel()
        self.start()
        self.assertEqual(self.step(1) + self.step(300, False), [])
        self.u["config"] = "C1"
        self.panel()
        self.u["enabled"] = False
        self.assertEqual(self.step(1), [])
        self.u["enabled"] = True
        self.start()
        self.assertEqual(self.step(1) + self.step(300, False), [])

    def test_proxy_not_checked_yet(self):
        """Проход после запуска панели затянулся, прокси ещё не проверен: «лёг» не говорим, пока не проверили."""
        if self.kind != "socks5":
            return
        self.works()
        self.panel()
        self.start()
        self.assertEqual(self.step(1) + self.step(50) + self.step(5, True), [])
        self.assertEqual(self.step(60, False), [FAILED])

    def test_falls_right_after_the_restart(self):
        """Туннель после перезапуска панели падает сразу после запуска: клиенты на резерве — сказано и об этом, один раз."""
        self.works()
        self.panel()
        for _ in range(3):
            self.e._failed_up("u1", "sig", "boom", self.u, quiet=True)
        self.assertEqual(self.said, [FAILED])

    def test_memory_of_the_previous_release(self):
        """1.26.0 помнит только, за кем отвечал интернет (beyond-seen): её хватает — первое же обновление, выход не вернулся, сказано."""
        if self.kind == "socks5" or self.rev:
            return
        with open(tunnels.BEYOND_SEEN, "w") as f:
            json.dump({"u1": tunnels._sha("C1")}, f)
        self.start()
        self.assertEqual(self.step(1) + self.step(300, False), [FAILED])

    def test_came_back_while_the_panel_was_down(self):
        """Первая же проверка новой панели видит его рабочим."""
        self.works()
        self.down()
        self.panel()
        self.start()
        self.assertEqual(self.step(1, True), [OK])

    def test_off_and_on(self):
        self.works()
        self.u["enabled"] = False
        self.e.rt.clear()
        self.assertEqual(self.step(60), [])
        self.assertEqual(self.e.health["u1"], {"state": "disabled"})
        self.u["enabled"] = True
        self.works()

    def test_the_config_was_edited(self):
        """Туннель запущен заново: пока подключается — ничего; не подключился — «лёг», и тогда «снова работает»."""
        self.works()
        self.start()
        self.assertEqual(self.step(1) + self.step(20), [])
        self.assertEqual(self.step(1, True), [])
        self.start()
        self.assertEqual(self.step(1), [])
        self.assertEqual(self.e.health["u1"]["state"], "connecting")
        self.assertEqual(self.step(300, False), [NO_CALL if self.rev else FAILED])
        self.start()                                              # поправили ещё раз — и заработал
        self.assertEqual(self.step(1) + self.step(5, True), [OK])

    def test_waiting_for_the_server(self):
        """Перезапуск контейнера сервера: выход ждёт его и не поднялся — «лёг» говорится, хотя между «работал» и «лежит» было «ждёт»."""
        if self.kind == "socks5" or self.rev:
            return
        self.works()
        self.e.rt.clear()
        self.e._waiting = {"u1"}
        self.assertEqual(self.step(5), [])
        self.e._waiting = set()
        self.start()
        self.assertEqual(self.step(5) + self.step(60, False), [FAILED])

    def test_does_not_start(self):
        """«Не запускается» — тоже сказано: поднялся — «снова работает»."""
        self.e._failed_up("u1", "sig", "boom", self.u)
        self.assertEqual(self.said, [ERROR])
        self.said = []
        self.start()
        self.assertEqual(self.step(1) + self.step(5, True), [OK])

    def test_a_deleted_exit_is_forgotten(self):
        self.works()
        self.down()
        with open(self.path) as f:
            self.assertEqual(json.load(f), ["u1"])
        self.st = {"upstreams": [{**self.u, "id": "u2"}]}
        self.panel()
        self.assertEqual(self.e._down_told(), set())

    def test_a_broken_file(self):
        for text in ("", "{", "7", "null", '{"a": 1}'):
            with open(self.path, "w") as f:
                f.write(text)
            self.panel()
            self.assertEqual(self.e._down_told(), set(), text)


class SocksAgainTest(AgainTest):
    kind = "socks5"


class ReverseAgainTest(AgainTest):
    """Обратный выход: о простое говорит «выходной сервер не подключается»."""
    rev = True

    def test_never_called_then_did(self):
        self.start()
        self.assertEqual(self.step(10) + self.step(100), [])
        self.assertEqual(self.step(100), [NO_CALL])
        self.assertEqual(self.step(60) + self.step(5, True), [OK])


if __name__ == "__main__":
    unittest.main()
