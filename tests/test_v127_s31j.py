"""1.27.0, этап 3.1, часть 5 — дорога выхода меняется на ходу: выход упал или вернулся — открытые соединения не молчат (владелец
2026-12-21), сервер выхода во внутренней сети (#70), новый порт отправителя у молчащего выхода (#75, #76), правда об адресах сервера
(#70, Н9 и Н10). Настоящее ядро — RoadChangeTest (своя сеть, `unshare -n`) и сетевые тесты. Каждая защита проверена ломкой (скрипт вне
репозитория).
python3 -m unittest tests.test_v127_s31j"""
import contextlib
import inspect
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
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

from app import awgconf, balance, ctflush, engine, nftgen, srcaddr  # noqa: E402
from app.engine import common, roads, tunnels  # noqa: E402

INNER = bool(os.environ.get("AWGR_S31J_INNER"))
KEY, PUB = "A" * 42 + "E=", "B" * 42 + "A="
CLIENT, SITE, SITE2, SERVER = f31.CLIENT, f31.SITE, f31.SITE2, f31.SERVER
OTHER = "10.8.1.77"                  # второй клиент
A1, A2 = "10.97.0.2", "10.98.0.2"    # адреса туннелей выходов


def up(n, addr=None, host="203.0.113.7", mask=False, **kw):
    """Выход AmneziaWG или WireGuard с адресом туннеля addr."""
    return {"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "fallback": "block",
            "config": f"[Interface]\nPrivateKey = {KEY}\nAddress = {addr or f'10.9{6 + n}.0.2'}/32\n{'Jc = 4' if mask else ''}\n"
                      f"[Peer]\nPublicKey = {PUB}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {host}:51820\n", **kw}


def two_clients(e):
    e.clients = [{"public_key": "a", "ip": CLIENT, "name": "a", "proto": "awg"}, {"public_key": "b", "ip": OTHER, "name": "b", "proto": "awg"}]


# ============================================================================================ какие записи закрыть
class StrayedTest(unittest.TestCase):
    """ctflush.strayed: запись судится по тому, под какую дорогу подменён её адрес."""

    def job(self, default, rules=(), live=None, **kw):
        return {"ways": {"pols": [{"rules": list(rules), "default": default}], "who": {CLIENT: 0}, "marks": [0x2001, 0x2002, 0x2003],
                         "live": {"8193": A1, "8194": A2, "8195": ""} if live is None else live, "tunnels": [A1, A2]},
                "lists": {"n1": [SITE2 + "/32"]}, "skip": ["10.0.0.0/8"], **kw}

    @staticmethod
    def row(rdst, dst=SITE, mark=0, rsrc=None, src=CLIENT, proto=17, dport=443):
        return {"src": src, "dst": dst, "rsrc": rsrc or dst, "rdst": rdst, "mark": mark, "proto": proto, "dport": dport}

    def gone(self, job, *rows):
        return [i for i, _ in enumerate(rows) if rows[i] in ctflush.strayed(job, list(rows))]

    def test_fell_to_direct(self):
        own, wan = self.row(CLIENT), self.row("192.0.2.1")
        for way in ("direct", "direct@198.51.100.7"):
            self.assertEqual(self.gone(self.job(way), self.row(A1), self.row(A2), wan, own), [0, 1], way)
        # адрес клиента совпал с адресом туннеля, подмены нет — не то
        j = self.job("direct")
        j["ways"]["who"] = {A1: 0}
        self.assertEqual(self.gone(j, self.row(A1, src=A1)), [])

    def test_came_back(self):
        self.assertEqual(self.gone(self.job("=" + A1), self.row(A1), self.row("192.0.2.1"), self.row(A2), self.row(CLIENT)), [1, 2, 3])
        self.assertEqual(self.gone(self.job("="), self.row(CLIENT), self.row("192.0.2.1"), self.row(A1)), [1, 2])       # выход SOCKS5

    def test_closed_waits(self):
        self.assertEqual(self.gone(self.job("-"), self.row(A1), self.row("192.0.2.1"), self.row(CLIENT)), [])

    def test_only_what_the_rule_leads_there(self):
        """Правило — в выход, «По умолчанию» — напрямую: загрузка «Напрямую» клиента живёт."""
        j = self.job("direct", [[["n1"], "=" + A1]])
        self.assertEqual(self.gone(j, self.row("192.0.2.1"), self.row("192.0.2.1", SITE2), self.row(A1, SITE2), self.row(A1)), [1, 3])

    def test_left_alone(self):
        """Соединение посредника и DNS на сервере (перенаправлено), местные сети — не дело выхода."""
        self.assertEqual(self.gone(self.job("=" + A1), self.row(CLIENT, rsrc=SERVER), self.row(CLIENT, dst="10.0.0.9")), [])

    def test_balanced_stay_on_their_exit(self):
        j = self.job("bal=" + A1)
        self.assertEqual(self.gone(j, self.row(A2, mark=0x2002), self.row(A1, mark=0x2001), self.row(CLIENT, mark=0x2003)), [])
        self.assertEqual(self.gone(j, self.row("192.0.2.1"), self.row(A2), self.row(A1)), [0, 1])        # с запасного — на свой
        j = self.job("bal=" + A1, live={"8193": A1})
        self.assertEqual(self.gone(j, self.row(A2, mark=0x2002), self.row(A1, mark=0x2001)), [0])        # его выход лёг

    def test_mark_of_an_exit_past_the_exits(self):
        """Поток UDP, который вела программа выходов SOCKS5: подмены адреса нет, а дорога теперь — напрямую."""
        self.assertEqual(self.gone(self.job("direct"), self.row(CLIENT, mark=0x2003), self.row(CLIENT)), [0])

    def test_quic_by_name_keeps_its_own_exit(self):
        q = ctflush.QUIC_CT_BIT
        j = self.job("-", live={"8193": A1})
        self.assertEqual(self.gone(j, self.row(A1, mark=0x2001 | q), self.row(A2, mark=0x2002 | q), self.row("192.0.2.1", mark=0xE100 | q)), [1])

    def test_reply_source_is_read(self):
        """entry: откуда придёт ответ — по нему видно перенаправленное."""
        import struct
        a = lambda t, d: struct.pack("=HH", len(d) + 4, t) + d + b"\0" * (-len(d) % 4)  # noqa: E731
        ip = lambda s, d: a(1, a(1, socket.inet_aton(s)) + a(2, socket.inet_aton(d)))  # noqa: E731
        e = ctflush.entry(a(1, ip(CLIENT, SITE) + a(2, a(1, b"\x06"))) + a(2, ip(SERVER, A1)))
        self.assertEqual((e["src"], e["dst"], e["rsrc"], e["rdst"]), (CLIENT, SITE, SERVER, A1))


# ============================================================================================ когда и что спрашивать
class DropsTest(f31.UnitCase):
    """_road_drops: дорога выхода сменилась — одно задание ctflush, с путями клиентов."""

    def setUp(self):
        super().setUp()
        two_clients(self.e)
        self.out = '{"seen": 1, "deleted": 1}'
        self.jobs = []

        def ns(cmd, input=None, **kw):  # noqa: A002
            self.jobs.append(json.loads(input))
            return mock.Mock(returncode=0, stdout=self.out, stderr="")
        self.t.ns = ns
        self.e.trigger = mock.Mock()

    def look(self, st, **ok):
        """Проход: ok — {выход: работает ли (None — подключается)}; → задания ctflush."""
        self.jobs.clear()
        for uid, v in ok.items():
            self.e.health[uid] = {"healthy": bool(v), "state": "connecting" if v is None else "up" if v else "stale"}
        self.e._pol_memo = None
        self.e._road_drops(self.t, st)
        return [j["ways"] for j in self.jobs]

    def way(self, got, ip=CLIENT):
        (w,) = got
        return w["pols"][w["who"][ip]]["default"]

    def test_falls_and_comes_back(self):
        st = f31.state([up(1, fallback="direct")], clients={"b": {"outbound": "direct"}})
        self.assertEqual(self.way(self.look(st, u1=True)), "=" + A1)                # первый раз после запуска панели — тоже
        self.assertEqual(self.look(st, u1=True), [])
        got = self.look(st, u1=False)
        self.assertEqual((self.way(got), self.way(got, OTHER)), ("direct", "direct"))
        self.assertEqual((got[0]["live"], got[0]["tunnels"]), ({}, [A1]))
        self.assertEqual(self.look(st, u1=False), [])
        got = self.look(st, u1=True)
        self.assertEqual((self.way(got), self.way(got, OTHER), got[0]["live"]), ("=" + A1, "direct", {"8193": A1}))

    def test_closed_is_not_a_new_way(self):
        """Резерв «Блокировать» и «подключается»: соединения ждут выход; вернулся тот же — задания нет, другой дорогой — есть."""
        st = f31.state([up(1)])
        self.look(st, u1=True)
        got = self.look(st, u1=False)
        self.assertEqual(self.way(got), "-")                        # лёг — задание идёт (метки балансировки), а путь клиента закрыт
        self.assertEqual(self.look(st, u1=None), [])
        self.look(st, u1=True)
        self.assertEqual(self.look(st, u1=None), [])                # перезапущен: подключается — ничего не трогать
        self.assertEqual(self.look(st, u1=True), [])
        self.assertEqual(self.way(self.look(st, u1=False)), "-")    # упал снова — то же, что в первый раз

    def test_each_protocol_has_its_own_fallback(self):
        """«Напрямую» резерва — с основного адреса протокола клиента: у WireGuard он ещё не работает — закрыто, соединения ждут."""
        self.e.clients[1]["proto"] = "wg"
        st = f31.state([up(1, fallback="direct")], clients={"b": {"outbound": "up:u1"}})
        self.look(st, u1=True)
        with mock.patch.object(self.e, "resolve", lambda out, st, depth=0, proto=None: "block" if proto == "wg" else "direct"):
            got = self.look(st, u1=False)
        self.assertEqual((self.way(got), self.way(got, OTHER)), ("direct", "-"))

    def test_restart_of_the_panel_waits(self):
        """Выходы ещё подключаются: ни одного соединения не трогать; первый ответ — и разобраться."""
        st = f31.state([up(1, fallback="direct")])
        self.assertEqual(self.look(st, u1=None), [])
        self.assertEqual(self.way(self.look(st, u1=False)), "direct")

    def test_another_address_of_the_tunnel(self):
        self.look(f31.state([up(1)]), u1=True)
        got = self.look(f31.state([up(1, "10.97.0.9")]), u1=True)
        self.assertEqual((self.way(got), got[0]["tunnels"]), ("=10.97.0.9", [A1, "10.97.0.9"]))

    def test_fallback_is_another_exit(self):
        st = f31.state([up(1, fallback="up:u2"), up(2)])
        self.look(st, u1=True, u2=True)
        self.assertEqual(self.way(self.look(st, u1=False)), "=" + A2)

    def test_rules_of_the_client(self):
        rule = {"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True}
        st = f31.state([up(1, fallback="direct")], default="direct", rules=[rule])
        self.look(st, u1=True)
        (w,) = self.look(st, u1=False)
        self.assertEqual(w["pols"], [{"rules": [[["n1"], "direct"]], "default": "direct"}])
        self.assertEqual((self.jobs[0]["lists"], self.jobs[0]["skip"]), ({"n1": [SITE2 + "/32"]}, list(nftgen.LOCAL_NETS)))

    def test_domain_rules_are_not_by_address(self):
        rule = {"id": "r1", "lists": ["d1"], "outbound": "up:u1", "enabled": True}
        st = f31.state([up(1, fallback="direct")], default="direct", rules=[rule])
        st["lists"].append({"id": "d1", "kind": "domains"})
        self.assertEqual(self.look(st, u1=True)[0]["pols"], [{"rules": [], "default": "direct"}])

    def test_balancing(self):
        st = f31.state([up(1), up(2)], default="direct")
        st["routing"]["balance"] = {"on": True, "skip": []}
        self.e.bal = {"a": "u1", "b": "u2"}
        got = self.look(st, u1=True, u2=True)
        self.assertEqual((self.way(got), self.way(got, OTHER)), ("bal=" + A1, "bal=" + A2))
        self.e.bal = {"a": "u2", "b": "u2"}                         # u1 лёг, его резерв — «Блокировать»: всё равно закрыть его метку
        got = self.look(st, u1=False)
        self.assertEqual((self.way(got), got[0]["live"]), ("bal=" + A2, {"8194": A2}))
        self.assertEqual(list(self.e._drops_sni), ["up:u1"])        # и соединения посредника через него
        self.e._drops_sni.clear()
        self.look(st, u1=True)
        self.assertEqual((len(self.look(st, u1=False)), list(self.e._drops_sni)), (1, ["up:u1"]))     # упал второй раз — снова
        self.e.bal = {}
        self.assertEqual(self.way(self.look(st, u2=False)), "direct")       # лежат все — «По умолчанию»

    def test_failed_job_is_repeated(self):
        st = f31.state([up(1, fallback="direct")])
        self.look(st, u1=True)
        self.out = "Traceback"
        with self.assertLogs("awgr.engine", "WARNING"):
            self.assertEqual(len(self.look(st, u1=False)), 1)
            self.assertEqual(len(self.look(st, u1=False)), 1)
        self.out = '{"seen": 1, "deleted": 1}'
        self.assertEqual(len(self.look(st, u1=False)), 1)
        self.assertEqual(self.look(st, u1=False), [])

    def test_no_exits_no_questions(self):
        was, self.e.clients = self.e.clients, []
        self.assertEqual(self.look(f31.state([up(1)]), u1=True), [])
        self.assertFalse(hasattr(self.e, "_road_was"))              # клиенты не прочитаны — разобраться, когда прочитаются
        self.e.clients = was
        self.assertEqual(self.look(f31.state([], default="direct")), [])

    def test_exit_deleted_or_switched_off(self):
        st = f31.state([up(1, fallback="direct")])
        self.look(st, u1=True)
        st["upstreams"][0]["enabled"] = False
        self.assertEqual(self.way(self.look(st)), "direct")
        st["upstreams"][0]["enabled"] = True
        self.look(st, u1=True)
        (w,) = self.look(f31.state([], default="direct"))
        self.assertEqual((w["marks"], w["tunnels"]), ([0x2001], [A1]))

    def test_the_handler_closes_its_own(self):
        """Посредник держит выход соединения сам: через упавший оно молчало бы. С резервом «Блокировать» — ждёт, как и остальные."""
        st = f31.state([up(1, fallback="direct")])
        self.look(st, u1=True)
        self.assertFalse(self.e.__dict__.get("_drops_sni"))
        self.e._drop_gen = 4
        self.look(st, u1=False)
        self.assertEqual((self.e._drops_sni, self.e._drop_at, self.e._drop_gen), ({"up:u1": {}}, {"up:u1": 5}, 5))
        self.e.trigger.assert_called()
        self.e._drops_sni.clear()
        st = f31.state([up(1)])
        self.look(st, u1=True)
        self.look(st, u1=False)
        self.assertEqual(self.e._drops_sni, {})
        st = f31.state([f31.up(1, fallback="direct")])               # выход SOCKS5: свои соединения закроет программа (_sox_drops)
        self.run_exit(1)
        self.look(st, u1=True)
        self.assertEqual((len(self.look(st, u1=False)), self.e._drops_sni), (1, {}))

    def test_the_pass_asks_after_the_rules(self):
        src = inspect.getsource(engine.Engine.reconcile)
        at = [src.index(x) for x in ("self._sync_rules(t)\n", "self._run_drops(t, st)", "self._road_drops(t, st)", "self._sox_drops(t, st)")]
        self.assertEqual(at, sorted(at))

    def test_the_answer_names_the_connections_of_socks_users(self):
        rows = [StrayedTest.row(A1, src=s, proto=p) for s, p in ((OTHER, 6), (OTHER, 6), (OTHER, 17), (CLIENT, 6))]
        for tell in ([OTHER], []):
            job = {"ways": {"pols": [{"rules": [], "default": "direct"}], "who": {CLIENT: 0, OTHER: 0}, "live": {}, "marks": [], "tunnels": [A1],
                            "tell": tell}}
            out = io.StringIO()
            with mock.patch.object(ctflush.socket, "socket"), mock.patch.object(ctflush, "dump", return_value=rows), \
                    mock.patch.object(ctflush, "delete", side_effect=lambda s, e: len(e)), \
                    mock.patch.object(sys, "stdin", io.StringIO(json.dumps(job))), contextlib.redirect_stdout(out):
                ctflush.main()
            self.assertEqual(json.loads(out.getvalue()), {"seen": 4, "deleted": 4, **({"gone": [[OTHER, SITE]]} if tell else {})})

    def test_socks_users_are_reset_by_their_program(self):
        """Приложение пользователя SOCKS5, которое только читает, узнаёт об обрыве от самой программы входа."""
        self.e.clients[1]["proto"] = "socks"
        self.out = json.dumps({"seen": 2, "deleted": 2, "gone": [[OTHER, SITE]]})
        with mock.patch.object(type(self.e), "_cut_socks") as cut:
            st = f31.state([up(1, fallback="direct")])
            (w,) = self.look(st, u1=True)
            self.assertEqual(w["tell"], [OTHER])
            cut.assert_not_called()                                 # «было» неизвестно
            self.look(st, u1=False)
            job, more = cut.call_args.args[1:]
        self.assertEqual(job["clients"], {OTHER: {"old": {"rules": [], "default": "=" + A1}, "new": {"rules": [], "default": "direct"}}})
        self.assertEqual(more, [[OTHER, SITE]])

    def test_cut_socks_takes_both(self):
        from app import socksbox
        self.e.clients[1]["proto"] = "socks"
        self.t.socks = mock.Mock(hd="hd")
        old, new = {"rules": [], "default": "=" + A1}, {"rules": [], "default": "direct"}
        with mock.patch.object(socksbox, "sites", return_value=[(OTHER, SITE)]), mock.patch.object(socksbox, "cut", return_value=2) as cut:
            self.e._cut_socks(self.t, {"clients": {OTHER: {"old": old, "new": new}}}, [[OTHER, SITE], [OTHER, SITE2]])
            self.assertEqual(cut.call_args.args[1], [[OTHER, SITE], [OTHER, SITE2]])
            self.e._cut_socks(self.t, {"clients": {OTHER: {"old": old, "new": old}}})
            self.assertEqual(cut.call_count, 1)


# ============================================================================================ #70: сервер выхода во внутренней сети
class InsideTest(f31.UnitCase):
    """Выход к серверу в частной сети — дорогой самой системы, без метки исходящего адреса."""

    def setUp(self):
        super().setUp()
        self.st = f31.state([], out_hosts=["198.51.100.7"], out_main="198.51.100.7")
        self.e.addr_slot = lambda ip: 1
        self.e._rr_busy, self.e.lock = set(), threading.RLock()

    def test_private_networks(self):
        for ip, want in (("10.0.0.3", True), ("172.16.0.1", True), ("172.32.0.1", False), ("192.168.1.1", True), ("100.64.0.1", True),
                         ("100.128.0.1", False), ("203.0.113.7", False), ("fd00::1", False), (None, False), ("host.lan", False)):
            self.assertIs(srcaddr.private(ip), want, ip)

    def test_no_mark_and_no_dependency(self):
        out, ins = up(1), up(2, host="10.0.0.3")
        self.assertEqual((self.e.exit_mark(self.st, out), self.e.exit_mark(self.st, ins)), (0x2101, 0))
        self.e._addr_rt = {"198.51.100.7": {"state": "failed"}}
        self.assertEqual((self.e.bind_ok(self.st, out), self.e.bind_ok(self.st, ins), self.e.bind_pending(self.st, ins)), (False, True, False))
        self.st["upstreams"] = [ins]
        self.e.health = {"u2": {"healthy": True}}
        self.assertEqual(self.e.resolve("up:u2", self.st), 2)               # неработающий исходящий адрес его не роняет
        self.assertEqual(self.e.exit_mark(self.st, {**ins, "bind": "198.51.100.7"}), 0)
        self.assertFalse(self.e.exit_inside({"config": "broken"}))

    def test_proxy_inside(self):
        self.assertTrue(self.e.exit_inside({"config": "socks5://172.17.0.2:1080"}))
        self.assertFalse(self.e.exit_inside({"config": "socks5://proxy.lan:1080"}))

    def test_name_is_known_after_the_start(self):
        """Имя разбирается при запуске: туннель сразу без метки, и следующий проход его не перезапускает."""
        u = up(1, host="exit.lan")
        pc = awgconf.parse_upstream(u["config"])
        r = common.UpRT(1, self.e.up_hash(pc, 0x2101), "k")
        r.mark = 0x2101
        self.e._start_road(r, pc, "exit.lan", "10.0.0.3")
        mark = self.e.exit_mark(self.st, u)
        self.assertEqual((r.mark, mark, r.conf_hash), (0, 0, self.e.up_hash(pc, mark)))
        self.e._start_road(r := common.UpRT(1, "h", "k"), pc, "exit.lan", "203.0.113.7")
        self.assertEqual((r.conf_hash, self.e.exit_mark(self.st, u)), ("h", 0x2101))

    def test_the_tunnel_is_set_up_without_the_mark(self):
        import test_v127_s31i as i31
        t, e = i31.Net(), self.e
        e.event, e.wg_kernel = mock.Mock(), lambda t: True
        u = up(1, host="exit.lan")
        pc = awgconf.parse_upstream(u["config"])
        with mock.patch.object(tunnels, "RUN_DIR", self.dirs), mock.patch.object(awgconf, "resolve_host", return_value="10.0.0.3"):
            e._start_up(t, "u1", u, pc, "h", 0x2101)
            self.assertNotIn("FwMark", t.confs["awgr1"])
            self.assertIn("Endpoint = 10.0.0.3:51820", t.confs["awgr1"])
        with mock.patch.object(tunnels, "RUN_DIR", self.dirs), mock.patch.object(awgconf, "resolve_host", return_value="203.0.113.9"):
            e._start_up(t, "u1", u, pc, "h", 0x2101)
            self.assertIn("FwMark = 0x2101", t.confs["awgr1"])

    def test_the_road_moves_with_the_name(self):
        """Имя стало указывать во внутреннюю сеть: адрес и метка меняются одной командой, туннель тот же."""
        u = up(1, host="exit.lan")
        self.e.store = mock.Mock(snapshot=lambda: self.st)
        self.st["upstreams"] = [u]
        pc = self.e.parsed(u)
        r = self.e.rt["u1"] = common.UpRT(1, self.e.up_hash(pc, 0x2101), "k")
        r.mark, r.engine = 0x2101, "wg"
        with mock.patch.object(awgconf, "resolve_host", return_value="10.0.0.3"):
            self.e._reresolve(self.t, u, r, {"endpoint": "203.0.113.7:51820"}, time.time())
            self.wait()
        self.assertEqual([c for c, _ in self.t.log], [["wg", "set", "awgr1", "fwmark", "0x0", "peer", PUB, "endpoint", "10.0.0.3:51820"]])
        self.assertEqual((r.mark, r.conf_hash), (0, self.e.up_hash(pc, self.e.exit_mark(self.st, u))))

    def wait(self):
        end = time.monotonic() + 5
        while self.e._rr_busy and time.monotonic() < end:
            time.sleep(0)
            threading.Event().wait(0.01)

    def test_proxy_with_a_new_address(self):
        """Прокси, заданный именем, переехал: адрес — программе выходов, проверка — сразу."""
        u = {**f31.up(1), "config": "socks5://proxy.example.com:1080"}
        self.e.store = mock.Mock(snapshot=lambda: self.st)
        r = self.run_exit(1)
        self.e._socks_res["u1"] = {"ok": False, "at": 0}
        self.e.trigger = mock.Mock()
        with mock.patch.object(awgconf, "resolve_host", return_value="192.0.2.9"):
            self.e._reresolve(self.t, u, r, {"endpoint": "192.0.2.7:1080"}, time.time())
            self.wait()
        self.assertEqual((r.socks_ip, r.mark, self.e._socks_res), ("192.0.2.9", 0x2101, {}))
        self.assertEqual((r.conf_hash, self.t.log), (self.e.up_hash(self.e.parsed(u), 0x2101), []))
        self.e.trigger.assert_called()
        self.assertEqual(self.e.events, [("info", "ev.endpoint_changed", "x1")])

    def test_stopped_exit_is_not_touched(self):
        u = up(1, host="exit.lan")
        r = common.UpRT(1, "h", "k")
        with mock.patch.object(awgconf, "resolve_host", return_value="10.0.0.3"):
            self.e._reresolve(self.t, u, r, {"endpoint": "203.0.113.7:51820"}, time.time())
            self.wait()
        self.assertEqual((self.t.log, self.e.events, getattr(self.e, "_ep_ip", {})), ([], [], {}))

    def test_where_the_exits_connect_from(self):
        self.st["upstreams"] = [up(1), up(2, host="10.0.0.3")]
        self.e._addr_rec = lambda: {"ours": {}}
        self.e.system_v4 = lambda: "192.0.2.1"
        uses = self.e.addrs_view(self.st)["uses"]
        self.assertEqual((uses["198.51.100.7"]["exits"], uses["system"]["exits"]), (["x1"], ["x2"]))


# ============================================================================================ #75, #76: новый порт
class PortTest(f31.UnitCase):
    """Выход молчит — подключаться с нового порта, без перезапуска туннеля."""

    def setUp(self):
        super().setUp()
        p = mock.patch.object(roads, "clock", lambda: self.now)
        p.start()
        self.addCleanup(p.stop)
        self.r = common.UpRT(1, "h", "k")
        self.r.engine, self.e._rr_busy = "wg", set()

    def look(self, alive=False, fell=False, after=0):
        self.now += after
        self.t.log.clear()
        self.e._fresh_port(self.t, up(1), self.r, alive, fell)
        return [c for c, _ in self.t.log]

    PORT = [["wg", "set", "awgr1", "listen-port", "0"]]

    def test_never_answered(self):
        self.assertEqual(self.look(), [])
        self.assertEqual(self.look(after=roads.PORT_EVERY - 1), [])
        self.assertEqual(self.look(after=1), self.PORT)
        self.assertEqual(self.look(after=roads.PORT_EVERY - 1), [])
        self.assertEqual(self.look(after=1), self.PORT)
        self.assertEqual(self.e.events, [("info", "ev.exit_port", "x1")])           # событие — одно на простой

    def test_worked_and_fell(self):
        self.assertEqual(self.look(alive=True), [])
        self.assertEqual(self.look(fell=True), self.PORT)                           # молчит уже дольше срока — сразу
        self.assertEqual(self.look(fell=True, after=roads.PORT_EVERY - 1), [])
        self.assertEqual(self.look(alive=True), [])
        self.r.engine = "go"
        self.assertEqual(self.look(fell=True), [["awg", *self.PORT[0][1:]]])
        self.assertEqual(len(self.e.events), 2)

    def test_refused_is_tried_later(self):
        self.t.ns = mock.Mock(side_effect=subprocess.TimeoutExpired("awg", 15))
        self.look(fell=True)
        self.look(fell=True)
        self.assertEqual((self.t.ns.call_count, self.e.events), (1, []))            # зависший amneziawg-go не держит каждый проход

    def test_the_pass_calls_it(self):
        st = f31.state([up(1)])
        self.e.rt["u1"] = self.r
        self.r.started = time.time() - 60
        for hs, want in ((0, (False, False)), (time.time() - 500, (False, True)), (time.time(), (True, True))):
            with mock.patch.object(self.e, "_fresh_port") as f, mock.patch.object(self.e, "_exit_said"), \
                    mock.patch.object(self.e, "_pass_dumps", return_value=({"awgr1": {"p": {"handshake": hs, "rx": 1, "tx": 1, "endpoint": "x"}}}, None)):
                self.e._update_health(self.t, st)
            self.assertEqual(f.call_args.args[3:], want)
        with mock.patch.object(self.e, "_fresh_port") as f, mock.patch.object(self.e, "_exit_said"), \
                mock.patch.object(self.e, "_pass_dumps", return_value=({"awgr1": {}}, None)):
            self.e._update_health(self.t, st)
        f.assert_not_called()                                       # туннель не ответил на вопрос


class ProxyCheckTest(f31.UnitCase):
    """Лежащий прокси проверяется чаще: выход возвращается сразу, а не до минуты спустя."""

    def test_how_often(self):
        from app import socks
        u, r = f31.up(1), self.run_exit(1)
        self.e.sox_alive, self.e._socks_udp = lambda *a: True, lambda *a: None
        self.e._exit_said = self.e.trigger = mock.Mock()
        for ok, age, asks in ((False, socks.CHECK_DOWN - 1, 0), (False, socks.CHECK_DOWN + 1, 1), (True, socks.CHECK_DOWN + 1, 0), (True, socks.CHECK_EVERY, 1)):
            now = time.time()
            self.e._socks_res["u1"] = {"ok": ok, "at": now - age, "ms": 1, "error": None}
            with mock.patch.object(socks, "check_in", return_value={"ok": True, "ms": 1, "at": now, "error": None}) as c:
                self.e._socks_health(self.t, u, r, now, {}, f31.state([u]))
                end = time.monotonic() + 5
                while self.e._socks_busy and time.monotonic() < end:
                    threading.Event().wait(0.01)
            self.assertEqual(c.call_count, asks, (ok, age))

    def test_name_of_a_silent_proxy_is_asked_again(self):
        u, r = f31.up(1), self.run_exit(1)
        self.e.sox_alive, self.e._socks_udp = lambda *a: True, lambda *a: None
        self.e._exit_said = self.e.trigger = mock.Mock()
        r.started, now = time.time() - tunnels.RERESOLVE_AFTER - 1, time.time()
        for ok, want in ((False, 1), (True, 0)):
            self.e._socks_res["u1"] = {"ok": ok, "at": now, "ms": 1, "error": None}
            with mock.patch.object(self.e, "_reresolve") as f:
                self.e._socks_health(self.t, u, r, now, {}, f31.state([u]))
            self.assertEqual([c.args[3] for c in f.call_args_list], [{"endpoint": "192.0.2.7:1080"}] * want)


# ============================================================================================ правда об адресах сервера (Н9, Н10)
IN, OUT = "10.0.0.2", "198.51.100.9"


class AddressTruthTest(unittest.TestCase):
    """«Убран из системы» — только про адрес, который панель убрала; внутренний входящий — «есть на сервере», без проверки интернетом."""

    def setUp(self):
        import test_v125
        self.t = test_v125.AddressesInSystemTest("test_added_checked_and_removed")
        self.t.setUp()
        self.addCleanup(self.t.tearDown)
        for a in (IN, OUT):
            self.t.host.probe[a] = {"ok": False, "err": "no_connection", "detail": "timed out"}

    def tick(self, **settings):
        self.t.tick(**settings)
        return {x["ip"]: x for k in ("in", "out") for x in self.t.eng.addrs_view(self.t.store.snapshot())[k]}

    def test_an_address_of_the_owner(self):
        """Внутренний адрес второй сетевой карты вписан в исходящие: не работает, но на месте — «убран» про него неправда."""
        self.t.host.addrs[IN] = {"dev": "eth1", "label": "eth1"}
        x = self.tick(out_hosts=[IN])[IN]
        self.assertEqual((x["state"], x["removed"], x["inside"], self.t.host.removed), ("bad", False, True, []))
        self.assertEqual(self.t.events, ["ev.addr_bad_here"])

    def test_an_address_the_panel_took_away(self):
        x = self.tick(out_hosts=[OUT])[OUT]
        self.assertEqual((x["state"], x["removed"], x["inside"], self.t.host.removed), ("bad", True, False, [OUT]))
        self.assertEqual(self.t.events, ["ev.addr_bad"])
        self.t.host.addrs[OUT] = {"dev": "eth1", "label": "eth1"}       # человек добавил его сам
        self.t.eng.addr_rt()[OUT]["at"] = 0                             # прошло 15 минут: новая проверка
        self.assertIs(self.tick()[OUT]["removed"], False)

    def test_incoming_inside(self):
        self.t.host.addrs[IN] = {"dev": "eth1", "label": "eth1"}
        with mock.patch.object(self.t.eng, "_addr_probe", side_effect=AssertionError("не спрашивать")):
            x = self.tick(extra_hosts=[IN])[IN]
        self.assertEqual((x["state"], x["inside"], x["ours"], self.t.events), ("ok", True, False, []))
        del self.t.host.addrs[IN]                                       # сетевую карту убрали: не добавлять его на интерфейс интернета
        x = self.tick()[IN]
        self.assertEqual((x["state"], x["inside"], x["error"].key, self.t.host.added), ("failed", False, "addr.gone", []))
        self.t.host.addrs[IN] = {"dev": "eth1", "label": "eth1"}
        self.assertEqual(self.tick()[IN]["state"], "ok")

    def test_from_incoming_to_outgoing(self):
        """«Есть на сервере» входящего адреса — не «работает» исходящего: он проверяется с начала."""
        self.t.host.addrs[IN] = {"dev": "eth1", "label": "eth1"}
        self.assertEqual(self.tick(extra_hosts=[IN])[IN]["state"], "ok")
        self.assertEqual(self.tick(extra_hosts=[], out_hosts=[IN])[IN]["state"], "bad")
        self.t.eng.public_v4 = OUT                                      # облако: внешний адрес сервера — «уже на сервере»
        self.assertEqual(self.tick(extra_hosts=[OUT])[OUT]["state"], "ok")
        self.assertEqual(self.tick(extra_hosts=[], out_hosts=[OUT])[OUT]["state"], "bad")

    def test_incoming_that_is_not_there(self):
        """Внутренний адрес, которого на сервере нет: как раньше — проверка и «нет на сервере»."""
        self.t.eng.public_v4 = "203.0.113.5"
        x = self.tick(extra_hosts=[IN])[IN]
        self.assertEqual((x["state"], x["removed"], self.t.host.removed, self.t.events), ("bad", True, [IN], ["ev.addr_bad"]))


class TabTest(unittest.TestCase):
    """Слова на вкладках — код вкладок в node."""

    def run_js(self, code, addrs=None, **st):
        import test_v127_s31c as c
        return c.node(code, {**c.state(**st), **({"addrs": addrs} if addrs else {})})

    def test_address_lines(self):
        got = self.run_js("""const x = (o) => addrLine({ ip: "10.0.0.2", error: { $t: "addr.gone", p: {} }, ...o }, false).replace(/<[^>]+>/g, "");
          const y = (o) => addrLine({ error: { $t: "addr.gone", p: {} }, state: "bad", ...o }, true).replace(/<[^>]+>/g, "");
          return [x({ state: "ok", inside: true }), x({ state: "bad", inside: true }), x({ state: "ok", ours: true }), x({ state: "failed" }),
            y({ ip: "10.0.0.2", inside: true }), y({ ip: "203.0.113.9", removed: true }), y({ ip: "203.0.113.9" })];""")
        here, gone = "✓ 10.0.0.2 — есть на сервере · внутренний адрес — для клиентов из этой сети", "адреса больше нет в системе сервера"
        self.assertEqual(got, [here, here, "✓ 10.0.0.2 — панель добавила его в систему сервера", f"✕ 10.0.0.2 — нет на сервере: {gone}",
                               f"✕ 10.0.0.2 — не заработал: {gone}. Новая проверка — через 15 минут."
                               "Внутренний адрес: в интернет с него не выйти, а выходу во внутренней сети он не нужен.",
                               f"✕ 203.0.113.9 — не заработал: {gone}. Убран из системы, новая проверка — через 15 минут.",
                               f"✕ 203.0.113.9 — не заработал: {gone}. Новая проверка — через 15 минут."])

    def test_state_in_the_window_of_an_address(self):
        addrs = {"system": {"ip": "203.0.113.5"}, "out": [], "in": [{"ip": "10.0.0.2", "state": "bad", "inside": True}], "mains": {}}
        self.assertEqual(self.run_js('return inState("10.0.0.2").key;', addrs), "ra.in_ok")

    def test_same_networks_as_the_server(self):
        ips = ["10.0.0.3", "172.15.0.1", "172.16.0.1", "172.31.9.9", "172.32.0.1", "192.168.1.1", "192.169.0.1", "100.63.0.1", "100.64.0.1",
               "100.127.0.1", "100.128.0.1", "203.0.113.7", "host.lan", ""]
        self.assertEqual(self.run_js(f"return {json.dumps(ips)}.map(privateIp);"), [srcaddr.private(x) for x in ips])

    def test_exit_window(self):
        """Подсказка под «Подключаться с адреса» — по адресу в конфиге, у имени — по тому, что знает панель."""
        got = self.run_js("""const seen = [], conf = (h) => `[Peer]\nEndpoint = ${h}:51820\n`;
          const put = (v) => { EL["#u-conf"].value = v; EL["#u-conf"].oninput(); seen.push(!EL["#u-inside"].hidden); };
          await editUpstream(null);
          seen.push(!EL["#u-inside"].hidden);
          [conf("10.0.0.3"), conf("203.0.113.7"), conf("exit.lan"), conf("[fd00::1]"), "socks5://172.17.0.2:1080", "socks5://203.0.113.7:1080"].forEach(put);
          S.upstreams[0].inside = true;
          await editUpstream("u1");                     // сохранённый конфиг не меняли: имя во внутренней сети
          seen.push(!EL["#u-inside"].hidden);
          put(conf("other.example.com"));
          put(conf("10.0.0.3"));
          for (const v of ["203.0.113.7:99", "10.0.0.4:99", ""]) { $("#u-spare").value = v; $("#u-spare").oninput(); seen.push(!EL["#u-inside"].hidden); }
          return [seen, bindHintHtml("up:u1"), bindHintHtml("up:u2") !== ""];""", {"system": {"ip": "203.0.113.5"}, "main": "", "mains": {},
                                                                                  "out": [{"ip": "198.51.100.7", "state": "ok"}]})
        self.assertEqual(got, [[False, True, False, False, False, True, False, True, False, True, False, True, True], "", True])

    def test_the_view(self):
        from app.api import state as api_state
        from app.panel import engine
        st = engine.store.snapshot()
        for host, want in (("10.0.0.3", True), ("203.0.113.7", False)):
            self.assertIs(api_state._upstream_view(st, up(77, A1, host=host), set(), {})["inside"], want)


# ============================================================================================ настоящее ядро
def hwaddr(dev: str) -> bytes:
    """MAC интерфейса в сети этого потока."""
    import fcntl
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        return fcntl.ioctl(s.fileno(), 0x8927, struct.pack("256s", dev.encode()))[18:24]       # SIOCGIFHWADDR


def neigh(dev: str, ip: str, mac: bytes) -> None:
    """Постоянная запись ARP: ip — за этим MAC."""
    import sox_net
    body = struct.pack("BBHiHBB", socket.AF_INET, 0, 0, socket.if_nametoindex(dev), 0x80, 0, 1)        # NUD_PERMANENT
    sox_net.ask(28, sox_net.CREATE | sox_net.REPLACE, body + sox_net.attr(1, socket.inet_aton(ip)) + sox_net.attr(2, mac))   # RTM_NEWNEIGH


def real_case():
    """Класс с настоящей дорогой — функцией, чтобы прямой прогон модуля его не находил."""
    import sox_net
    road = f31.real_cases()[0].__mro__[1]

    class Change(road):
        """Выходы AmneziaWG и WireGuard — пары veth с именами туннелей: в своей сети за ними тот же сайт отвечает X1 и X2. Клиентов двое."""

        def setUp(self):
            super().setUp()
            two_clients(self.e)
            self.e.balancer, self.e._bals, self.e.bal_by, self.e.rbal = balance.Balancer(), {}, {}, {}
            for n, a in ((1, A1), (2, A2)):
                x = sox_net.Space()
                self.stack.callback(x.close)
                x.wire(f"awgr{n}", "x0")
                sox_net.link_up(f"awgr{n}")
                sox_net.addr(f"awgr{n}", f"169.254.200.{n}/32")
                mac = hwaddr(f"awgr{n}")

                def inner(n=n, a=a, mac=mac):
                    for d in ("lo", "x0"):
                        sox_net.link_up(d)
                    sox_net.addr("x0", "10.99.0.1/24")
                    sox_net.route(a + "/32", dev="x0")
                    neigh("x0", a, mac)         # адрес туннеля — за awgrN, без proxy ARP
                    # вопрос ARP о сайте приходит с адреса awgrN: без пути к нему его отбросит rp_filter, а он у новой сети — от системы
                    # (у Ubuntu 2, в песочнице 0: здесь проходило, на машине GitHub — нет)
                    sox_net.route(f"169.254.200.{n}/32", dev="x0")
                    for s in (SITE, SITE2):
                        sox_net.addr("lo", s + "/32")
                        self.serve(f"X{n}", (s, 443))
                        self.serve(f"X{n}", (s, 53), udp=True)
                x.run(inner)
                self.e.rt[f"u{n}"] = common.UpRT(n, "h", self.e.target.key)
            self.cli.run(lambda: sox_net.addr("c0", OTHER + "/24"))
            # ответ на пакет с адресом туннеля, ушедший мимо него, пропадает молча (без маршрута sendto сайта — ошибка, и он кончился бы)
            self.net.run(lambda: [sox_net.route(x + "/32", dev="i0") for x in (A1, A2)])

        def step(self, st, drops=True, **ok):
            e, t = self.e, self.e.target
            for uid, v in ok.items():
                e.health[uid] = {"healthy": v, "state": "up" if v else "stale"}
            e._pol_memo, e._drop_upto = None, getattr(e, "_drop_gen", 0)
            if self.balanced:
                e._balance(st)
            e._sync_rules(t, add_only=True)
            t.ns(["nft", "-f", "-"], input=e.build_ruleset(t, st, None))
            e._sync_rules(t)
            if drops:
                e._road_drops(t, st)

        def call(self, who=CLIENT, port=53):
            """Открытое соединение клиента: UDP — «звонок», TCP — 443."""
            def go():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if port == 53 else socket.SOCK_STREAM)
                self.stack.callback(s.close)
                s.settimeout(1.5)
                s.bind((who, 0))
                s.connect((SITE, port))
                return s
            return self.cli.run(go)

        def broken(self, s):
            """TCP: сайт новой дороги соединения не знает — сброс, а не молчание."""
            with self.assertRaises(ConnectionError):
                for _ in range(3):
                    s.send(b"hi")
                    with contextlib.suppress(TimeoutError):
                        s.recv(100)

        def test_fell_and_came_back(self):
            st = f31.state([up(1, A1, fallback="direct"), up(2, A2)], clients={"b": {"outbound": "direct"}})
            self.step(st, u1=True, u2=True)
            udp, tcp = self.call(), self.call(port=443)
            his, his_tcp = self.call(OTHER), self.call(OTHER, 443)
            self.assertEqual([self.says(x) for x in (udp, tcp, his, his_tcp)], [b"X1 hi", b"X1 hi", b"DIRECT hi", b"DIRECT hi"])
            self.step(st, drops=False, u1=False)
            with self.assertRaises(TimeoutError):           # так было: звонок молчит, пока приложение не начнёт заново
                self.says(udp)
            self.step(st)
            self.assertEqual(self.says(udp), b"DIRECT hi")
            self.broken(tcp)
            self.assertEqual([self.says(x) for x in (his, his_tcp)], [b"DIRECT hi"] * 2)        # чужое соединение живо
            new = self.call(port=443)
            self.says(new)
            self.step(st, u1=True)
            self.assertEqual(self.says(udp), b"X1 hi")
            self.broken(new)
            self.assertEqual([self.says(x) for x in (his, his_tcp)], [b"DIRECT hi"] * 2)

        def test_to_another_exit(self):
            st = f31.state([up(1, A1, fallback="up:u2"), up(2, A2)])
            self.step(st, u1=True, u2=True)
            udp = self.call()
            self.assertEqual(self.says(udp), b"X1 hi")
            self.step(st, u1=False)
            self.assertEqual(self.says(udp), b"X2 hi")
            self.step(st, u1=True)
            self.assertEqual(self.says(udp), b"X1 hi")

        def test_block_waits(self):
            """Резерв «Блокировать»: соединение ждёт и продолжается, когда выход вернулся."""
            st = f31.state([up(1, A1), up(2, A2)])
            self.step(st, u1=True, u2=True)
            tcp = self.call(port=443)
            self.assertEqual(self.says(tcp), b"X1 hi")
            self.step(st, u1=False)
            tcp.send(b"late")
            with self.assertRaises(TimeoutError):
                tcp.recv(100)
            self.step(st, u1=True)
            tcp.settimeout(10)
            self.assertEqual(tcp.recv(100), b"X1 late")

        def test_balanced(self):
            """Балансировка: выход лёг — его соединения закрыты, хоть резерв у него «Блокировать»; у соседа не оборвалось ничего."""
            self.balanced = True
            st = f31.state([up(1, A1), up(2, A2)], default="direct")
            st["routing"]["balance"] = {"on": True, "skip": []}
            self.step(st, u1=True, u2=True)
            udp = [self.call(CLIENT), self.call(OTHER)]
            first = [self.says(x) for x in udp]
            self.assertEqual(sorted(first), [b"X1 hi", b"X2 hi"])
            on1, on2 = udp if first[0] == b"X1 hi" else udp[::-1]
            tcp = self.call(OTHER if on2 is udp[1] else CLIENT, 443)
            self.assertEqual(self.says(tcp), b"X2 hi")
            self.step(st, u1=False)
            self.assertEqual([self.says(x) for x in (on1, on2, tcp)], [b"X2 hi"] * 3)

        def test_fell_while_the_panel_was_away(self):
            st = f31.state([up(1, A1, fallback="direct"), up(2, A2)])
            self.step(st, u1=True, u2=True)
            udp = self.call()
            self.says(udp)
            del self.e._road_was                            # панель запущена заново
            self.step(st, u1=False)
            self.assertEqual(self.says(udp), b"DIRECT hi")
            del self.e._road_was
            self.step(st, u1=False)
            self.assertEqual(self.says(udp), b"DIRECT hi")
    return Change


if INNER:
    Change = real_case()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class RoadChangeTest(unittest.TestCase):
    """Настоящие nftables, conntrack и маршруты: каждая проверка Change — в своей сети и своём процессе."""


if not INNER:
    for _n in ("test_fell_and_came_back", "test_to_another_exit", "test_block_waits", "test_balanced", "test_fell_while_the_panel_was_away"):
        setattr(RoadChangeTest, _n, f31._in_a_network_of_its_own("Change", _n, module="tests.test_v127_s31j", env="AWGR_S31J_INNER"))


if __name__ == "__main__":
    unittest.main()
