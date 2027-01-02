"""1.27.0, этап 3.1, часть 5 — «Запасной адрес сервера» у выхода AmneziaWG и WireGuard (#70): один туннель, две дороги к одному серверу.
Решения — Road на числах, движок — на подделках, настоящая сеть — tests/exit_srv.py (spare_address). Каждая защита проверена ломкой (скрипт
вне репозитория).
python3 -m unittest tests.test_v127_s31k"""
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_v127_s31f as f31  # noqa: E402
import test_v127_s31j as j31  # noqa: E402

from app import awgconf, checks, config, nftgen, notify, system  # noqa: E402
from app.engine import common, roads, spare  # noqa: E402

MAIN, SPARE, ADDR = "10.0.0.3:51820", "203.0.113.7:51820", "198.51.100.7"


class RoadTest(unittest.TestCase):
    """Когда дорога молчит и когда об этом говорить — на числах."""

    def setUp(self):
        self.r = spare.Road(0.0)

    def run_to(self, end, rx=0, tx=10, start=0.0, answered=False):
        """Взгляды раз в TICK до end; rx и tx — прирост за взгляд. → когда дорога признана молчащей или None."""
        now, r = start, self.r
        a, b = max(r.rx, 0), max(r.tx, 0)
        while now < end:
            now += spare.TICK
            a, b = a + rx, b + tx
            r.look(now, a, b, answered)
            if r.silent(now):
                return now
            if r.ask_due(now):
                r.asks, r.said, r.asked = r.asks + 1, now, now if r.asked is None else r.asked
        return None

    def settled(self, known=True):
        self.run_to(1, rx=5)
        self.r.settled(1.0)
        self.r.known = known

    def test_silent_under_load(self):
        self.settled()
        self.assertIsNone(self.run_to(20, rx=5, start=1))
        self.assertLessEqual(self.run_to(40, start=20), 20 + spare.TICK + spare.SILENT + spare.TICK)

    def test_quiet_exit_is_asked(self):
        self.settled()
        self.assertFalse(self.r.ask_due(1 + spare.QUIET - 0.1))
        self.assertTrue(self.r.ask_due(1 + spare.QUIET))
        at = self.run_to(40, tx=0, start=1)         # клиентов нет: три своих вопроса без ответа
        self.assertTrue(spare.QUIET + spare.SILENT <= at - 1 <= spare.QUIET + spare.SILENT + 3 * spare.TICK, at)

    def test_answer_is_life(self):
        self.settled()
        self.assertIsNone(self.run_to(60, tx=0, start=1, answered=True))

    def test_exit_that_never_answers_questions(self):
        """DNS за выходом закрыт: судить по своим вопросам нельзя, ждать ответа самого WireGuard (до 10 с)."""
        self.settled(known=False)
        self.assertTrue(spare.SLOW <= self.run_to(60, start=1) - 1 <= spare.SLOW + 2 * spare.TICK)

    def test_is_it_answered_there(self):
        """Под нагрузкой спрашивать незачем — но один раз узнать, отвечают ли за выходом, надо: от этого срок — 2 с или 15."""
        self.settled(known=False)
        self.r.look(9, 999, 999)
        self.assertTrue(self.r.ask_due(9))
        self.r.look(9.5, 1999, 1999, answered=True)
        self.assertFalse(self.r.ask_due(9.5 + spare.QUIET - 0.1))

    def test_one_burst_is_not_enough(self):
        self.settled()
        self.r.look(2, self.r.rx, 999)
        self.assertEqual((self.r.asked, self.r.silent(2 + spare.SILENT)), (2, False))           # своих вопросов ещё не было
        self.r.asks = spare.ASKS
        self.assertTrue(self.r.silent(2 + spare.SILENT))

    def test_new_road_gets_its_time(self):
        self.assertTrue(spare.TRY <= self.run_to(60) <= spare.TRY + spare.TICK)         # запуск: сразу две попытки рукопожатия
        self.r.moved(100, True, SPARE)
        self.assertTrue(spare.TRY <= self.run_to(160, start=100) - 100 <= spare.TRY + spare.TICK)
        self.r.settled(161)
        self.r.moved(200, False, MAIN, trial=True)
        self.assertTrue(spare.BACK_TRY <= self.run_to(260, start=200) - 200 <= spare.BACK_TRY + spare.TICK)

    def test_long_silence_asks_rarely(self):
        self.r.asks = 2 * spare.TRY
        self.r.said = 100
        self.assertFalse(self.r.ask_due(100 + spare.QUIET - 0.5))
        self.assertTrue(self.r.ask_due(100 + spare.QUIET))

    def test_main_that_falls_again_is_asked_rarely(self):
        r = self.r
        self.settled()
        r.moved(10, True, SPARE)                    # первый раз — обычный срок
        r.settled(12)
        self.assertEqual((r.wait, r.back_at, r.tried_at), (spare.BACK, 10, 10))
        r.moved(200, False, MAIN, trial=True)
        self.assertEqual(r.tried_at, 200)
        r.moved(202, True, SPARE)                   # проба не удалась
        self.assertEqual((r.wait, r.back_at), (2 * spare.BACK, 202))
        r.settled(203)
        r.moved(600, False, MAIN, trial=True)
        r.settled(601)
        r.moved(700, True, SPARE)                   # вернулся, а через полторы минуты основная снова молчит
        self.assertEqual(r.wait, 4 * spare.BACK)
        r.settled(701)
        r.moved(2000, False, MAIN, trial=True)
        r.settled(2001)
        r.moved(2001 + spare.HELD, True, SPARE)     # продержалась долго — сначала
        self.assertEqual(r.wait, spare.BACK)
        for i in range(9):
            r.settled(9000 + 10 * i)
            r.moved(9001 + 10 * i, False, MAIN, trial=True)
            r.moved(9004 + 10 * i, True, SPARE)
        self.assertEqual(r.wait, spare.BACK_MAX)

    def test_what_is_told(self):
        r = self.r
        self.settled()
        self.assertFalse(r.tell(1))                 # на основной — как и было
        r.moved(10, True, SPARE)
        self.assertFalse(r.tell(10))
        r.settled(12)
        self.assertEqual((r.tell(12), r.told, r.tell(13)), (True, True, False))
        r.moved(200, False, MAIN, trial=True)
        r.moved(202, True, SPARE)
        r.settled(203)
        self.assertFalse(r.tell(260))               # неудачная проба — не новость
        r.moved(600, False, MAIN, trial=True)
        r.settled(601)
        self.assertEqual((r.tell(601), r.told), (True, False))

    def test_server_was_restarted(self):
        """Молчали обе, первой ответила запасная: сначала спросить основную — «перешёл на запасной» и «вернулся» подряд не нужны."""
        r = self.r
        self.settled()
        r.moved(10, True, SPARE)
        r.moved(20, False, MAIN)
        r.moved(30, True, SPARE)
        r.moved(40, False, MAIN)
        r.moved(50, True, SPARE)
        r.settled(51)
        self.assertFalse(r.tell(51 + spare.LATE - 1))
        self.assertLessEqual(r.back_at + r.wait, 51 + spare.LATE / 2)
        r.moved(62, False, MAIN, trial=True)
        r.settled(63)
        self.assertFalse(r.tell(200))
        r.moved(210, True, SPARE)
        r.settled(211)
        self.assertTrue(r.tell(211))


class WatchTest(f31.UnitCase):
    """_spare_look: что делается с туннелем."""

    def setUp(self):
        super().setUp()
        for x in (mock.patch.object(config, "DRY_RUN", False), mock.patch.object(spare, "sock_in", self.sock_in)):
            x.start()
            self.addCleanup(x.stop)
        e = self.e
        e._addr_live, e.addr_ok, e.addr_slot = {1: {"ip": ADDR, "dev": "eth0"}}, lambda ip: True, lambda ip: 1
        self.st = f31.state([j31.up(1, host="10.0.0.3", spare="203.0.113.7")], out_hosts=[ADDR], out_main=ADDR)
        self.u = self.st["upstreams"][0]
        self.r = e.rt["u1"] = common.UpRT(1, e.up_hash(e.parsed(self.u), 0), self.t.key)
        self.r.engine = "wg"
        self.at, self.peer_rx, self.socks, self.mails = MAIN, 0, [], []
        self.now, self.rx, self.tx = 1000.0, 0, 0
        self.alive = {MAIN}                     # какие дороги отвечают
        self.roam = []                          # адреса, на которые туннель «уйдёт сам» при следующем вопросе о нём

        def ns(cmd, **kw):
            if "endpoint" in cmd:
                self.at = cmd[cmd.index("endpoint") + 1]
                self.moves.append((self.at, cmd[cmd.index("fwmark") + 1] if "fwmark" in cmd else None))
            if "dump" in cmd:
                self.at = self.roam.pop(0) if self.roam else self.at
                return mock.Mock(returncode=0, stdout=f"a\tb\t1\toff\nP\t(none)\t{self.at}\t0.0.0.0/0\t1\t{self.peer_rx}\t1\t5\n")
            return mock.Mock(returncode=0, stdout="", stderr="")
        self.moves, self.t.ns = [], ns
        e._spare_note(self.st)

    def sock_in(self, pid, kind, proto, mark):
        s = mock.Mock(kind=kind, mark=mark)
        s.inbox = []
        s.recvfrom.side_effect = lambda n: s.inbox.pop(0) if s.inbox else (_ for _ in ()).throw(BlockingIOError())

        def sendto(data, who):
            self.mails.append((kind, who[0]))
            if kind == socket.SOCK_RAW and "ping" in self.alive:
                s.inbox.append((b"E" + b"\0" * 19 + struct.pack("!HHHH", 0, 1, 0x5370, 1), who))
            if kind == socket.SOCK_RAW and "noise" in self.alive:           # чужой ответ и отказ узла по дороге
                s.inbox += [(b"E" + b"\0" * 19 + struct.pack("!HHHH", 0, 1, 0x5370, 1), ("10.0.0.99", 0)),
                            (b"E" + b"\0" * 19 + struct.pack("!HHHH", 0x0301, 1, 0x5370, 1), who),
                            (b"E" + b"\0" * 19 + struct.pack("!HHHH", 0, 1, 0x1111, 1), who)]
            if kind == socket.SOCK_DGRAM and self.at in self.alive and self.dns in (True, who[0]):
                s.inbox.append((b"answer", who))
        s.sendto.side_effect = sendto
        self.socks.append(s)
        return s
    dns, leak = True, False             # отвечают ли за выходом на вопросы; шлёт ли сервер по запасной, что бы туннель ни делал

    def live(self, secs, load=True):
        """Прошло secs секунд; load — клиенты шлют и получают."""
        end = self.now + secs
        while self.now < end:
            self.now += spare.TICK
            if load:
                self.tx += 100
                self.rx += 100 if self.at in self.alive or self.leak else 0
            with mock.patch.object(spare, "net_dev", return_value={"awgr1": (self.rx, self.tx)}):
                self.assertTrue(self.e._spare_tick(self.now))
        return self.at

    def said(self):
        out, self.e.events[:] = [k for _, k, _ in self.e.events], []
        return out

    def test_main_falls_and_comes_back(self):
        self.assertEqual((self.live(30), self.moves, self.said()), (MAIN, [], []))
        self.alive = {SPARE}
        self.assertEqual(self.live(3.5), SPARE)
        self.assertEqual(self.moves, [(SPARE, "0x2101")])               # во внешнюю сеть — с исходящего адреса
        self.live(1)
        self.assertEqual((self.said(), self.e.on_spare(self.u), self.r.mark), (["ev.exit_spare"], True, 0x2101))
        self.live(spare.BACK - 10)
        self.assertEqual(len(self.moves), 1)
        self.alive = {MAIN, SPARE, "ping"}
        self.live(20)
        self.assertEqual(self.moves[1:], [(MAIN, "0x0")])
        self.assertEqual((self.said(), self.e.on_spare(self.u), self.r.mark), (["ev.exit_main"], False, 0))
        self.assertEqual(self.r.conf_hash, self.e.up_hash(self.e.parsed(self.u), self.e.exit_mark(self.st, self.u)))   # проход его не перезапустит
        self.live(100)
        self.assertEqual(len(self.moves), 2)

    def test_hash_is_of_the_main_road(self):
        h = self.r.conf_hash
        self.live(5)
        self.alive = {SPARE}
        self.live(10)
        self.assertEqual((self.at, self.r.conf_hash), (SPARE, h))
        self.assertEqual(self.e.exit_mark(self.st, self.u), 0)
        dump = {"awgr1": {"P": {"handshake": time.time(), "rx": 1, "tx": 1, "endpoint": SPARE}}}
        with mock.patch.object(self.e, "_pass_dumps", return_value=(dump, None)), mock.patch.object(self.e, "_beyond", return_value=0):
            self.e._update_health(self.t, self.st)
        self.assertEqual([self.e.health["u1"][k] for k in ("spare", "endpoint")], [True, SPARE])          # карточка покажет его

    def test_quiet_exit(self):
        self.live(20, load=False)
        self.assertEqual({k for k, _ in self.mails}, {socket.SOCK_DGRAM})
        self.assertLessEqual(len(self.mails), 6)                    # тихому выходу — вопрос раз в QUIET
        self.assertEqual(self.socks[0].mark, nftgen.mark_for(1))
        self.alive = {SPARE}
        self.assertEqual(self.live(spare.QUIET + spare.SILENT + 1, load=False), SPARE)
        self.live(1, load=False)
        self.assertEqual(self.said(), ["ev.exit_spare"])

    def test_both_silent(self):
        self.live(5)
        self.alive = set()
        self.live(60)
        self.assertEqual([a for a, _ in self.moves[:4]], [SPARE, MAIN, SPARE, MAIN])
        self.assertTrue(4 <= len(self.moves) <= 6, self.moves)
        self.assertEqual(self.said(), [])                           # об этом скажет «выход не отвечает»
        self.alive = {MAIN}
        self.live(40)
        self.assertEqual((self.at, self.said()), (MAIN, []))

    def test_ping_answers_but_the_port_is_closed(self):
        self.live(5)
        self.alive = {SPARE, "ping"}
        self.live(10)
        self.said()
        n = len(self.moves)
        self.live(spare.BACK + 5)
        self.assertEqual([a for a, _ in self.moves[n:]], [MAIN, SPARE])
        self.live(spare.BACK)                                       # следующая проба — не раньше двойного срока
        self.assertEqual((len(self.moves), self.said()), (n + 2, []))
        self.live(spare.BACK)
        self.assertEqual(len(self.moves), n + 4)

    def test_ping_is_closed(self):
        self.live(5)
        self.alive = {SPARE}
        self.live(10)
        self.alive = {SPARE, MAIN, "noise"}
        n = len(self.moves)
        self.live(spare.BACK_MAX - 60)
        self.assertEqual(len(self.moves), n)
        self.live(spare.BACK + 60)
        self.assertEqual([a for a, _ in self.moves[n:]], [MAIN])

    def test_the_tunnel_goes_back_by_itself(self):
        """Пакет сервера, шедший по прежней дороге, увёл туннель обратно: адрес ставится снова; «перешёл» — только когда держится."""
        self.live(5)
        self.alive = {SPARE}
        self.roam = [MAIN]
        while not self.moves:
            self.live(spare.TICK)
        self.live(spare.TICK)                                       # первый же ответ — а туннель уже не там
        self.assertEqual(([a for a, _ in self.moves], self.r.road.trying, self.said()), ([SPARE, SPARE], True, []))
        self.live(2)
        self.assertEqual([a for a, _ in self.moves], [SPARE, SPARE])
        self.assertEqual((self.at, self.said()), (SPARE, ["ev.exit_spare"]))
        self.roam = [MAIN]                                          # и после ответа — один взгляд спустя HOLDS
        self.r.road.holds_at = self.now
        self.live(1)
        self.assertEqual((self.at, len(self.moves)), (SPARE, 3))

    def test_main_that_does_not_hear(self):
        self.live(5)
        self.alive = {SPARE, "ping"}
        self.live(10)
        self.said()
        self.roam, self.leak, n = [SPARE] * 500, True, len(self.moves)          # сервер всё время шлёт по запасной
        self.live(spare.BACK)
        self.assertEqual(([a for a, _ in self.moves[n:]], self.said(), self.e.on_spare(self.u)), ([MAIN] * (1 + spare.FLIPS) + [SPARE], [], True))

    def test_exit_without_dns(self):
        """На вопросы не отвечают, а сам WireGuard отвечает: дорога жива. Замолчал и он — уйти."""
        self.dns, self.r.engine = False, "go"
        self.alive = {MAIN}
        for _ in range(24):
            self.peer_rx += 32                                      # раз в 10 с, как у самого WireGuard
            self.live(10, load=False)
        self.assertEqual(self.moves, [])
        looks = []
        with mock.patch.object(self.e, "_spare_show", side_effect=lambda t, r: looks.append(self.now) or (self.at, self.peer_rx)):
            for _ in range(6):
                self.peer_rx += 32
                self.live(10, load=False)
        self.assertEqual({b - a for a, b in zip(looks, looks[1:])}, {spare.WG_ANSWER})           # взгляд раз в столько, а не раз в SLOW
        self.alive, at = {SPARE}, self.now
        while not self.moves and self.now < at + 60:
            self.live(spare.TICK, load=False)
        self.assertEqual(self.at, SPARE)
        self.assertLessEqual(self.now - at, 2 * spare.WG_ANSWER + 1)
        self.peer_rx += 92                                          # рукопожатие по запасной — она и есть ответ
        self.live(spare.TRY + 2, load=False)
        self.assertEqual((self.at, self.said()), (SPARE, ["ev.exit_spare"]))

    def test_exit_without_dns_in_the_kernel(self):
        """У туннеля в ядре ответы WireGuard видны в счётчике интерфейса: лишних вопросов туннелю нет."""
        self.dns = False
        self.live(5)
        self.rx += 32
        with mock.patch.object(self.e, "_spare_show", side_effect=AssertionError("не спрашивать")):
            self.live(spare.SLOW - 1, load=False)
        self.assertEqual(self.moves, [])
        self.alive, self.peer_rx = {SPARE}, 10 ** 6                  # счёт самого WireGuard вырос и раньше: судить не по нему
        self.live(3, load=False)
        self.assertEqual(self.at, SPARE)

    def test_known_exit_on_amneziawg_go(self):
        """На вопросы отвечали — счёт самого WireGuard ни при чём: уйти за две секунды."""
        self.r.engine = "go"
        self.live(10)
        self.alive, self.peer_rx, at = {SPARE}, 10 ** 6, self.now
        with mock.patch.object(self.e, "_spare_show", side_effect=AssertionError("не спрашивать")):
            while not self.moves and self.now < at + 4:
                self.live(spare.TICK)
        self.assertEqual(self.at, SPARE)

    def test_questions_go_around(self):
        """Под нагрузкой счёт вопросов без ответа всё время сбрасывается, а спрашивать надо всех по очереди: кого-то там и закроют."""
        self.dns = False
        self.live(30)
        self.assertEqual({who for _, who in self.mails}, set(spare.probe.BEYOND))

    def test_the_one_that_answers_is_asked(self):
        """За выходом открыт один сервер из четырёх: спрашивать его, а не терять на остальных две секунды."""
        self.dns = "223.5.5.5"
        self.live(20)
        self.mails.clear()
        self.live(30, load=False)
        self.assertEqual({who for _, who in self.mails}, {"223.5.5.5"})
        self.assertEqual(self.moves, [])
        self.dns = "77.88.8.8"                                      # его закрыли, открыт другой: найдётся и он
        self.live(40, load=False)
        self.mails.clear()
        self.live(30, load=False)
        self.assertEqual((self.at, {who for _, who in self.mails}), (MAIN, {"77.88.8.8"}))

    def test_the_field_is_changed(self):
        self.live(5)
        self.alive = {SPARE}
        self.live(10)
        self.u["spare"] = "203.0.113.8:99"
        self.live(1)
        self.assertEqual(self.at, "203.0.113.8:99")
        self.u["spare"] = ""
        self.e._spare_note(self.st)
        self.live(1)
        self.assertEqual((self.at, self.r.mark), (MAIN, 0))
        self.e._spare_note(self.st)
        self.assertFalse(self.e._spare_tick(self.now))              # больше смотреть не за кем

    def test_address_to_connect_from(self):
        """Основная — во внутренней сети, запасная — с исходящего адреса: он не работает — по запасной не уйти, а с неё — вернуться."""
        self.live(5)
        self.e.addr_ok = lambda ip: False
        self.assertTrue(self.e.bind_ok(self.st, self.u))
        self.alive = {SPARE}
        self.live(20)
        self.assertEqual({a for a, _ in self.moves}, {MAIN})
        self.e.addr_ok = lambda ip: True
        self.live(20)
        self.assertEqual((self.at, self.e.bind_ok(self.st, self.u)), (SPARE, True))
        self.e.addr_ok = lambda ip: False
        self.assertFalse(self.e.bind_ok(self.st, self.u))           # клиентов ведёт резерв
        self.live(1)
        self.assertEqual((self.at, self.e.bind_ok(self.st, self.u)), (MAIN, True))

    def test_no_way_to_the_spare(self):
        """До запасного нет пути (IPv6 без маршрута, тот же адрес, зависший туннель): не спрашивать об этом каждый взгляд."""
        with mock.patch.object(self.e, "_v6_route", side_effect=lambda t, ip: (_ for _ in ()).throw(system.SysError("no ipv6")) if ":" in ip else None) as f:
            self.u["spare"] = "2001:db8::7"
            self.live(5)
            self.alive = set()
            self.live(40)
            self.assertEqual({a for a, _ in self.moves}, {MAIN})
            self.assertLessEqual(f.call_count, 10)
        self.moves.clear()
        self.u["spare"] = MAIN
        self.assertEqual((self.e.road_addr(self.u, True), self.e.road_addr(self.u, False)), ("", MAIN))
        self.live(40)
        self.assertEqual({a for a, _ in self.moves}, {MAIN})
        self.assertEqual((self.e.on_spare(self.u), self.said()), (False, []))
        self.moves.clear()
        with mock.patch.object(self.e, "_move_road", side_effect=subprocess.TimeoutExpired("awg", 10)) as f:
            self.live(40)
        self.assertLessEqual(f.call_count, 10)

    def test_no_spare_no_watch(self):
        self.u.pop("spare")
        self.e._spare_note(self.st)
        self.assertFalse(self.e._spare_tick(1.0))
        self.st["upstreams"].append({**f31.up(2), "spare": "203.0.113.7"})
        self.run_exit(2)
        self.e._spare_note(self.st)
        self.assertEqual(self.e._spares[1], {})                     # у SOCKS5 его нет

    def test_restarted_tunnel_starts_anew(self):
        self.live(5)
        self.alive = {SPARE}
        self.live(10)
        road = self.r.road
        with mock.patch.object(type(self.e), "target", self.t, create=True):
            self.e._stop_up("u1")
        self.assertIsNone(road.sock)
        self.assertFalse(self.e.on_spare(self.u))

    def test_the_old_check_of_names_stays_away(self):
        self.e._rr_busy = set()
        self.u["config"] = self.u["config"].replace("10.0.0.3", "exit.lan")
        with mock.patch.object(awgconf, "resolve_host") as f:
            self.e._reresolve(self.t, self.u, self.r, {"endpoint": SPARE}, 1e9)
        f.assert_not_called()

    def test_names(self):
        got = {"exit.lan": "10.0.0.9", "exit.example.com": "203.0.113.50"}
        u = {**j31.up(1, host="exit.lan"), "spare": "exit.example.com:99"}
        with mock.patch.object(awgconf, "resolve_host", side_effect=got.get), \
                mock.patch.object(roads.threading, "Thread", lambda target, **kw: mock.Mock(start=target)):
            self.assertEqual(self.e.road_addr(u, True), "203.0.113.50:99")
            got["exit.example.com"] = "203.0.113.51"
            self.assertEqual(self.e.road_addr(u, True), "203.0.113.50:99")                  # не чаще раза в минуту
            self.e._ep_asked.clear()
            self.assertEqual(self.e.road_addr(u, True), "203.0.113.51:99")
            self.assertEqual(self.e.road_addr(u, False), "10.0.0.9:51820")
        self.assertEqual((self.e.road_mark(self.st, u, False), self.e.road_mark(self.st, u, True)), (0, 0x2101))
        self.assertEqual(self.e.road_addr({**u, "spare": ""}, True), "")

    def test_main_is_found_at_a_new_address(self):
        """Имя основной стало указывать во внешнюю сеть: адрес, метка и отпечаток — вместе, проход туннель не перезапустит."""
        self.u["config"] = self.u["config"].replace("10.0.0.3", "exit.lan")
        self.e._ep_ip, self.e._ep_asked = {"exit.lan": "10.0.0.3"}, {"exit.lan": float("inf")}
        self.r.conf_hash = self.e.up_hash(self.e.parsed(self.u), 0)
        self.live(5)
        self.alive = {SPARE}
        self.live(10)
        self.e._ep_ip["exit.lan"] = "203.0.113.20"
        self.alive = {"203.0.113.20:51820", "ping"}
        self.live(60)
        self.assertEqual((self.at, self.r.mark), ("203.0.113.20:51820", 0x2101))
        self.assertEqual(self.r.conf_hash, self.e.up_hash(self.e.parsed(self.u), self.e.exit_mark(self.st, self.u)))

    def test_the_pass(self):
        import inspect
        from app import engine
        src = inspect.getsource(engine.Engine.reconcile)
        self.assertLess(src.index("self._update_health(t, st)"), src.index("self._spare_note(st)"))
        self.assertIn("self._watch_spare", inspect.getsource(engine.Engine.start))


class PacketTest(unittest.TestCase):
    def test_echo(self):
        p = spare.echo(7)
        self.assertEqual(sum(struct.unpack("!4H", p)) % 0xFFFF, 0)
        self.assertEqual((p[0], p[1], p[-2:]), (8, 0, b"\0\7"))

    def test_counters(self):
        got = spare.net_dev(os.getpid())
        self.assertIn("lo", got)
        self.assertEqual(spare.net_dev(2 ** 30), {})

    @unittest.skipUnless(os.geteuid() == 0, "нужен root")
    def test_socket_in_the_network(self):
        s = spare.sock_in(os.getpid(), socket.SOCK_DGRAM, 0, 0x2001)
        self.addCleanup(s.close)
        self.assertEqual(s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), 0x2001)
        self.assertEqual(spare.received(s), [])
        self.assertIsNone(spare.sock_in(2 ** 30, socket.SOCK_DGRAM, 0, 0))


class ApiTest(unittest.TestCase):
    """Поле в API выходов; копия — test_rules.RestoreKeepsFieldsTest и здесь (неверное — отказ)."""

    def test_add_edit_and_restore(self):
        from app import panel
        from app.api import backup, exits
        from app.store import Store
        R = lambda b: type("R", (), {"json": lambda self: b})()  # noqa: E731
        get = lambda: Store.upstream(panel.store.snapshot(), uid).get("spare")  # noqa: E731
        conf = j31.up(1, host="10.0.0.3")["config"]
        with self.assertRaises(checks.HTTPError) as e:
            exits.add_upstream(R({"name": "S", "config": conf, "spare": "x y"}))
        self.assertEqual((e.exception.field, e.exception.detail.key), ("spare", "ex.bad_spare"))
        uid = exits.add_upstream(R({"name": "S", "config": conf, "spare": " 203.0.113.7 "}))["id"]
        try:
            self.assertEqual(get(), "203.0.113.7")
            exits.edit_upstream(R({"name": "S2"}), uid)
            self.assertEqual(get(), "203.0.113.7")                      # не в запросе — не тронуто
            exits.edit_upstream(R({"spare": "exit.example.com:5"}), uid)
            self.assertEqual(get(), "exit.example.com:5")
            st = panel.store.snapshot(texts=True)
            for v in ("a b", 7):
                Store.upstream(st, uid)["spare"] = v
                with self.assertRaises(checks.HTTPError):
                    backup.clean_backup_state(st)
            exits.edit_upstream(R({"spare": ""}), uid)
            self.assertIsNone(get())
        finally:
            exits.del_upstream(R({"replace": "direct"}), uid)


class FieldTest(unittest.TestCase):
    """Поле «Запасной адрес сервера»: проверка одна — для API и копии."""

    def test_parser(self):
        ok = {"203.0.113.7": ("203.0.113.7", "51820"), "203.0.113.7:99": ("203.0.113.7", "99"), "Exit.example.com": ("Exit.example.com", "51820"),
              "exit:99": ("exit", "99"), "[2001:db8::1]:5": ("2001:db8::1", "5"), "2001:db8::1": ("2001:db8::1", "51820"), " 1.2.3.4 ": ("1.2.3.4", "51820")}
        for v, want in ok.items():
            self.assertEqual(awgconf.spare_endpoint(v, "51820"), want, v)
        for v in ("300.1.1.1", "1.2.3", "a b", ":5", "x:", "x:0", "x:70000", "[1.2.3.4]:5", "http://x", "-x", "x.1", "1.2.3.4:５", "1.2.3.4\nPostUp = x"):
            with self.assertRaises(awgconf.ConfigError, msg=v):
                awgconf.spare_endpoint(v, "51820")

    def test_check(self):
        awg = awgconf.parse_upstream(j31.up(1)["config"])
        self.assertEqual([checks.spare(v, awg) for v in (None, "", " 203.0.113.7:5 ")], ["", "", "203.0.113.7:5"])
        self.assertEqual(checks.spare("203.0.113.7", awgconf.parse_upstream("socks5://192.0.2.7:1080")), "")
        for v in ("x y", 5, ["a"]):
            with self.assertRaises(checks.HTTPError):
                checks.spare(v, awg)

    def test_telegram_says_it(self):
        for key in ("ev.exit_spare", "ev.exit_main"):
            kind, text = notify.ENGINE_EVENTS[key]
            self.assertEqual(kind, "exit")
            for lang, texts in notify.TEXTS.items():
                self.assertIn("{name}", texts[text], lang)

    def test_card_and_window(self):
        import test_v127_s31c as c
        st = c.state()
        st["upstreams"] = [c.up(1, "NL", endpoint=MAIN, spare="203.0.113.7", health={"state": "up", "healthy": True, "spare": True, "endpoint": SPARE}),
                           c.up(2, "DE", endpoint=MAIN, spare="", health={"state": "up", "healthy": True, "spare": False, "endpoint": MAIN}),
                           c.up(3, "P", endpoint=MAIN, spare="", kind="socks5", health={"state": "up", "healthy": True})]
        got = c.node("""const [a, b] = S.upstreams, seen = [exitServer(a), exitServer(b), exitServer({ ...a, enabled: false })];
          const save = async (id, v) => { await editUpstream(id); seen.push(!$("#u-sparef").hidden); $("#u-spare").value = v;
            await EL["#u-save"].onclick(); seen.push(LOG.api.filter((x) => x[0] === "PUT").pop()[2].spare); };
          await save("u2", " 203.0.113.9:5 ");
          await save("u3", "203.0.113.9");
          return seen;""", st)
        self.assertEqual(got, [SPARE, MAIN, MAIN, True, "203.0.113.9:5", False, None])          # у SOCKS5 поля нет — и в запросе нет


if __name__ == "__main__":
    unittest.main()
