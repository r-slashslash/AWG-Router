"""Исправления проверки Я, чат 4в — выходы через прокси: Я4б.19 (сторожа — раньше правок), Я4б.03, 05, 06, 07, 10, 11, 13, 16, 18, Я4а.15 и
Я5.16 (тот же probe.main). Каждый тест красный без своего исправления."""
import contextlib
import io
import json
import os
import resource
import select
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

import test_v124_cfdns as tc  # noqa: E402
import test_v127_s31f as f31  # noqa: E402
from app import awgconf, netns, panel, probe, socks, socksout  # noqa: E402
from app.api import state as api_state  # noqa: E402
from app.engine import sox  # noqa: E402
from app.i18n import Msg  # noqa: E402
from node_page import page  # noqa: E402

LO = "127.0.0.1"
FIRST, *REST = (t[0] for t in socks.CHECK_TARGETS)
ALL = sorted([FIRST, *REST])


def demo() -> dict:
    """Настоящий ответ /api/state демо-панели."""
    if not panel.engine.clients:
        panel.engine.reconcile()
    return json.loads(json.dumps(api_state.get_state(tc.Req({})), default=lambda m: m.to_json()))


# ==================================================================================== прокси под рукой
class Proxy:
    """Прокси SOCKS5: how — {адрес сайта или "hello": что делать}. "open" — сайт ответил, "silent" — молчать, "reset" — оборвать, число — код
    отказа. asked — какие сайты просили, hellos — сколько раз здоровались."""

    def __init__(self, login=("alice", "pw"), **how):
        self.how, self.login, self.asked, self.hellos = {k.replace("_", "."): v for k, v in how.items()}, login, [], 0
        self.srv = socket.create_server((LO, 0), backlog=50)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        with c, contextlib.suppress(OSError):
            self.hellos += 1
            if self.how.get("hello") == "silent":
                c.recv(300)
                c.recv(300)
                return
            n = c.recv(2)[1]
            c.recv(n)
            if self.login:
                c.sendall(b"\x05\x02")
                u = c.recv(c.recv(2)[1]).decode()
                p = c.recv(c.recv(1)[0]).decode()
                c.sendall(b"\x01" + (b"\x00" if (u, p) == self.login else b"\x01"))
            else:
                c.sendall(b"\x05\x00")
            head = c.recv(10)
            if len(head) < 10:
                return
            ip = socket.inet_ntoa(head[4:8])
            self.asked.append(ip)
            way = self.how.get(ip, "open")
            if way == "silent":
                c.recv(300)
            elif way == "reset":
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif way == "open":
                c.sendall(b"\x05\x00\x00\x01" + bytes(6))
                if c.recv(4096):
                    c.sendall(b"\x15")
            else:
                c.sendall(b"\x05" + bytes([way]) + b"\x00\x01" + bytes(6))

    def conf(self, **kw):
        u, p = self.login or ("", "")
        return {"host": LO, "port": self.port, "user": u, "password": p, **kw}


class CheckCase(unittest.TestCase):
    """Сроки — секунда вместо восьми: сам порядок вопросов от них не зависит."""
    WAIT = 1.0

    def setUp(self):
        real = socks.connect_check
        p = mock.patch.object(socks, "connect_check", lambda *a, **kw: real(*a, **{**kw, "timeout": self.WAIT}))
        p.start()
        self.addCleanup(p.stop)

    def proxy(self, *a, **how):
        px = Proxy(*a, **how)
        self.addCleanup(px.srv.close)
        return px

    def check(self, px, **kw):
        t0 = time.monotonic()
        got = socks.check(px.conf(**kw))
        return got["ok"], got["error"] and got["error"].key, time.monotonic() - t0


class OtherSitesTest(CheckCase):
    """Я4б.10: прокси впустил, а 1.1.1.1 за ним молчит (из России — в трети случаев; в Китае закрыт и 8.8.8.8) — спросить другие сайты, а не
    считать прокси лежащим."""

    def test_silent_first_site(self):
        px = self.proxy(**{FIRST: "silent"})
        ok, err, _ = self.check(px)
        self.assertEqual((ok, err, px.asked[0]), (True, None, FIRST))

    def test_one_of_four_answers(self):
        for good in REST:
            px = self.proxy(**{x: "silent" for x in ALL if x != good})
            ok, err, secs = self.check(px)
            f31.e31.until(lambda: len(px.asked) >= len(ALL), what="the other sites asked")     # ответ одного бывает раньше вопроса другому
            self.assertEqual((ok, err, px.asked[0], sorted(px.asked)), (True, None, FIRST, ALL), good)
            self.assertLess(secs, 1.8 * self.WAIT)                                      # не дожидаясь молчащих

    def test_refused_and_cut(self):
        """Отказал в первом сайте или оборвал — остальные спрашиваются (Я4б.19, chk-second)."""
        for way in (1, 2, 4, 5, "reset"):
            px = self.proxy(**{FIRST: way})
            ok, err, _ = self.check(px)
            self.assertEqual((ok, err, px.asked[0]), (True, None, FIRST), way)

    def test_burst_by_the_site_that_answers(self):
        """Понимает ли прокси одну отправку — спрашивать сайтом, который ответил: молчание другого — не о прокси."""
        px = self.proxy(**{x: "silent" for x in ALL if x != REST[-1]})
        self.assertIs(socks.check(px.conf(burst=True))["burst"], True)
        self.assertEqual(px.asked[-1], REST[-1])
        self.assertNotIn("burst", socks.check(px.conf()))

    def test_panel_out_of_threads(self):
        """Сбой самой панели — не повод ждать вечно."""
        real, seen = socks.connect_check, []

        def broken(*a, **kw):
            seen.append(a[4][0])
            if len(seen) > 1:
                raise MemoryError
            return real(*a, **kw)
        px, got = self.proxy(**{FIRST: 5}), []
        with mock.patch.object(socks, "connect_check", broken):
            th = threading.Thread(target=lambda: got.append(self.check(px)[:2]), daemon=True)
            th.start()
            th.join(5)
        self.assertEqual(got, [(False, "socks.connect_failed")])
        self.assertEqual(sorted(seen), ALL)

    def test_first_site_answers(self):
        px = self.proxy()
        self.assertTrue(self.check(px)[0])
        self.assertEqual(px.asked, [FIRST])

    def test_all_silent(self):
        """За прокси нет ничего — два срока, а не четыре: на резерв — не минутой позже."""
        px = self.proxy(**dict.fromkeys(ALL, "silent"))
        ok, err, secs = self.check(px)
        self.assertEqual((ok, err, sorted(px.asked)), (False, "socks.timeout", ALL))
        self.assertLess(secs, 2.8 * self.WAIT)

    def test_proxy_itself_is_silent(self):
        """Молчит уже на приветствие — не ждать вдвое дольше: клиенты ушли бы с него на резерв позже."""
        px = self.proxy(hello="silent")
        ok, err, secs = self.check(px)
        self.assertEqual((ok, err, px.hellos), (False, "socks.timeout", 1))
        self.assertLess(secs, 1.8 * self.WAIT)

    def test_wrong_password_is_asked_once(self):
        px = self.proxy()
        self.assertEqual(self.check(px, password="no")[:2], (False, "socks.auth_failed"))
        self.assertEqual((px.hellos, px.asked), (1, []))
        px.srv.close()
        with mock.patch.object(socks, "_connect", side_effect=ConnectionRefusedError(111, "Connection refused")) as c:
            self.assertEqual(self.check(px)[:2], (False, "socks.unreachable"))
        self.assertEqual(c.call_count, 1)


class RefusedTest(CheckCase):
    """Я4б.16: 3proxy на неверный логин отвечает «принят», а потом — код 2 на любой сайт."""

    def test_words(self):
        px = self.proxy(**dict.fromkeys(ALL, 2))
        self.assertEqual(self.check(px)[:2], (False, "socks.refused"))
        px = self.proxy(**dict.fromkeys(ALL, 5))
        got = socks.check(px.conf())["error"]
        self.assertEqual((got.key, got.p), ("socks.connect_failed", {"code": 5, "reason": "connection refused"}))


# ==================================================================================== прокси этого же сервера
class LoopbackTest(CheckCase):
    """Я4б.18: режим контейнера, прокси на 127.0.0.1 сервера — оттуда, откуда к нему ходят, его не видно; сказать, какой адрес вписать."""

    def ask(self, ip, kind="router", ok=False, gw="172.17.0.1"):
        got = {"ok": ok, "ms": None, "error": None if ok else Msg("socks.unreachable", error="refused"), "at": 1.0}
        with mock.patch.object(netns, "inside", lambda pid, fn, timeout: dict(got)), mock.patch.object(netns, "gateway", lambda pid: {7: gw}[pid]):
            return socks.check_in(mock.Mock(pid=7, kind=kind), {"port": 1083}, ip)["error"]

    def test_which_address(self):
        e = self.ask(LO, gw="172.18.0.1")
        self.assertEqual((e.key, e.p), ("socks.loopback", {"ip": LO, "addr": "172.18.0.1", "port": 1083}))
        self.assertEqual(self.ask("127.0.0.53", gw=None).p["addr"], "172.17.0.1")
        self.assertEqual(self.ask("::1").key, "socks.loopback")

    def test_others_as_before(self):
        self.assertEqual(self.ask(LO, kind="host").key, "socks.unreachable")       # на хосте 127.0.0.1 — сам сервер
        self.assertEqual(self.ask("172.17.0.1").key, "socks.unreachable")
        self.assertIsNone(self.ask(LO, ok=True))

    def test_no_network_of_the_server(self):
        with mock.patch.object(netns, "inside", side_effect=FileNotFoundError("gone")), mock.patch.object(netns, "gateway", lambda pid: None):
            self.assertEqual(socks.check_in(mock.Mock(pid=7, kind="host"), {"port": 1}, "1.2.3.4")["error"].key, "socks.unreachable")
            self.assertEqual(socks.check_in(mock.Mock(pid=7, kind="router"), {"port": 1}, LO)["error"].key, "socks.loopback")

    def test_gateway(self):
        rows = ["Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
                "eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0",               # сама сеть — без шлюза
                "awgr1\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0",              # 0.0.0.0/1 — не «по умолчанию»
                "eth1\t00000000\t0100000A\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0",
                "eth1\t0200000A\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0",
                "awgr2\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0",            # «по умолчанию» в туннель — без шлюза
                "eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0"]
        with mock.patch.object(netns.sys, "byteorder", "little"):
            for text, want in (("\n".join(rows) + "\n", "172.17.0.1"), ("\n".join(rows[:-1]) + "\n", None), ("", None), (rows[0] + "\nмусор\n", None)):
                with mock.patch("builtins.open", mock.mock_open(read_data=text)) as op:
                    self.assertEqual(netns.gateway(42), want)
                op.assert_called_once_with("/proc/42/net/route")
        self.assertIsNone(netns.gateway(2 ** 30))                                  # процесса нет


# ==================================================================================== программа выходов
class AliveAgainTest(f31.UnitCase):
    """Я4б.05: программа падает и поднимается — срок до резерва идёт от последнего падения, а не от первого; падает без конца — резерв
    всё-таки. Настоящие проходы (состояние — раньше запуска) раз в 10 с и присмотр раз в секунду; часы — свои."""

    def setUp(self):
        super().setUp()
        self.r = self.run_exit(1)
        self.st = f31.state([f31.up(1, fallback="direct")])
        self.past, self.pass_at, self.lives = [], self.now, None
        self.answers["stats"] = lambda m: self.stats(m) if self.e.sox is None or self.e.sox.proc.poll() is None else None    # None — спрашивает сам запуск
        self.go()
        self.worked(1000)

    def worked(self, secs):
        """До первого падения программа проработала столько."""
        self.e._sox_retry = self.born = self.now - secs
        self.r.sox_lost, self.r.sox_back = None, 0

    def go(self):
        """Кусок прохода: сначала состояние выхода, потом программа — как в Engine.reconcile."""
        n = len(self.started)
        ok = self.e.sox_alive("u1", self.r, self.e.sox_ask({"op": "stats"}) if self.e.sox else None)
        self.e.health["u1"] = {"healthy": ok}
        if not ok:
            self.past.append(self.now)
        self.e._sync_sox(self.t, self.st)
        self.pass_at = self.now
        if len(self.started) > n and self.e.sox:
            self.born = self.now

    def run_for(self, secs, falls=()):
        """falls — на каких секундах убить работающую; self.lives — сколько секунд живёт каждая, кроме первой. → на какой секунде клиенты
        ушли на резерв (None — не ушли)."""
        t0, self.past = self.now, []
        for s in range(secs):
            self.now = t0 + s
            p = self.e.sox and self.e.sox.proc
            if p and p.returncode is None and (s in falls or self.lives is not None and self.now - self.born >= self.lives):
                p.returncode = -9
            if p and p.returncode is not None or self.e._sox_due() or self.now - self.pass_at >= 10:
                self.go()
        return self.past[0] - t0 if self.past else None

    def test_works_between_the_falls(self):
        for secs, falls in ((1000, (0, 18, 22, 26)), (1, (0, 18, 22, 26)), (1000, (0, 4, 8)), (1, (0, 4, 8)), (1000, (0, 11, 22, 33)), (3, (0, 14, 25, 39))):
            with self.subTest(secs=secs, falls=falls):
                self.run_for(30)
                self.worked(secs)
                self.assertIsNone(self.run_for(90, falls))

    def test_falls_for_ever(self):
        """Живёт по нескольку секунд — клиентам всё-таки резерв, и проход, который застал её живой, этого не отменяет; поднялась и работает
        — обратно на выход."""
        for lives in (0, 1, 4, 8):
            with self.subTest(lives=lives):
                self.lives = None
                self.run_for(30)
                self.worked(1000)
                self.lives = lives
                self.assertIn(self.run_for(120, (0,)), range(sox.SOX_GRACE, 3 * sox.SOX_GRACE))
        self.assertFalse(self.e.health["u1"]["healthy"])
        self.lives = None
        self.assertIsNotNone(self.run_for(25))
        self.assertTrue(self.e.health["u1"]["healthy"])
        self.assertEqual((self.r.sox_lost, self.r.sox_back), (None, 0))

    def test_does_not_start(self):
        """Не поднимается вовсе — срок прежний."""
        self.e.sox.proc.returncode = -9
        with mock.patch.object(sox.subprocess, "Popen", lambda cmd, **kw: mock.Mock(poll=lambda: 1, returncode=1)):
            self.assertIn(self.run_for(60), range(sox.SOX_GRACE, sox.SOX_GRACE + 2))

    def test_up_but_silent(self):
        """Запустилась, а не отвечает (или порт выхода не её) — это ещё не «работает»."""
        self.r.sox_lost, self.r.sox_back = self.now - 5, 0
        for stats in (None, {"exits": {}, "ports": []}, {"exits": {"u1": {}}, "ports": []}):
            self.e._sox_back(stats)
            self.assertEqual((self.r.sox_lost, self.r.sox_back), (self.now - 5, 0), stats)
        self.e._sox_back(self.stats(None))
        self.assertEqual((self.r.sox_lost, self.r.sox_back), (None, 1))

    def test_gone_to_the_fallback_stays_there(self):
        """Клиенты уже на резерве: программа, которая поднялась и тут же упала, не возвращает их на выход без неё."""
        self.r.sox_lost = self.now - sox.SOX_GRACE
        self.e._sox_back(self.stats(None))
        self.assertEqual(self.r.sox_lost, self.now - sox.SOX_GRACE)


class NewNetworkTest(f31.UnitCase):
    """Я4б.06: выходы остановила сама панель (сеть сервера новая, цель пропала) — запускать сразу, без паузы «после падения»."""

    def test_no_pause(self):
        st = f31.state([f31.up(1)])
        self.run_exit(1)
        self.e._sync_sox(self.t, st)
        self.now += 3
        self.e._stop_all()
        self.t.key = "k2"
        self.run_exit(1)
        self.e._sync_sox(self.t, st)
        self.assertEqual(len(self.started), 2)
        self.assertIsNotNone(self.e.sox)


class LimitsTest(unittest.TestCase):
    """Я4б.19, nofile: соединение через выход — шесть дескрипторов, мягкий предел 1024 у панели — около 170 соединений."""

    def test_open_files(self):
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard <= 256:
            self.skipTest("жёсткий предел дескрипторов не выше 256")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "c.json"), "w") as f:
            json.dump({"version": socksout.VERSION, "exits": {}, "listen": []}, f)
        start = ("import resource, runpy, sys; resource.setrlimit(resource.RLIMIT_NOFILE, (256, resource.getrlimit(resource.RLIMIT_NOFILE)[1])); "
                 "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')")
        p = subprocess.Popen([sys.executable, "-c", start, socksout.__file__, "--conf", f.name], stderr=subprocess.PIPE, cwd="/")
        self.addCleanup(p.wait, 10)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.terminate)
        self.assertTrue(select.select([p.stderr], [], [], 15)[0], "программа выходов ничего не написала")
        self.assertIn(b"started", p.stderr.readline())
        with open(f"/proc/{p.pid}/limits") as f:
            self.assertEqual(next(x.split()[3] for x in f if x.startswith("Max open files")), str(hard))


class LongLoginTest(unittest.TestCase):
    """Я4б.03: SOCKS5 передаёт не больше 255 байт логина и пароля; окно считало буквы, а программа выходов из-за одного такого выхода не
    брала настроек ни одного."""

    def test_bytes_not_letters(self):
        for user, pw in (("я" * 127, "ж" * 127), ("u" * 255, "p" * 255)):
            s = awgconf.parse_upstream(f"{LO}:1080:{user}:{pw}").socks
            self.assertEqual((s["user"], s["password"]), (user, pw))
            raw = json.dumps({"version": 1, "exits": {"e": {"ip": LO, "port": 1, "user": user, "password": pw}}}).encode()
            self.assertEqual(socksout.Conf(raw).exits["e"]["password"], pw.encode())
        for text in (f"{LO}:1080:u:" + "ж" * 128, f"{LO}:1080:" + "я" * 128 + ":p", "socks5://u:" + "%E5%AF%86" * 86 + f"@{LO}:1", f"{LO}:1:u:" + "p" * 256):
            with self.assertRaises(awgconf.ConfigError) as cm:
                awgconf.parse_upstream(text)
            self.assertEqual(cm.exception.msg.key, "cfg.socks_auth", text[:40])


class LongLoginExitTest(f31.UnitCase):
    def test_saved_one_does_not_stop_the_others(self):
        """Сохранённый раньше или из копии: не запускается он один, с причиной на карточке, остальные работают."""
        bad = f31.up(2)
        bad["config"] = f"socks5://u:{'%D0%B6' * 130}@{LO}:1081"
        st = f31.state([f31.up(1), bad])
        for k, v in {"_up_hash": {}, "server_engine": "go"}.items():
            setattr(self.e, k, v)
        with mock.patch.object(self.e, "sox_probe", lambda t: "reject"):
            self.e._sync_upstreams(self.t, st)
        self.assertEqual(set(self.e.rt), {"u1"})
        self.assertEqual(self.e.health["u2"]["error"].key, "cfg.socks_auth")
        self.e._sync_sox(self.t, st)
        self.assertEqual(set(self.conf()["exits"]), {"u1"})


class RelayTest(unittest.TestCase):
    def test_behind_the_providers_nat(self):
        """Я4б.11: прокси назвал для UDP внутренний адрес провайдера (100.64.0.0/10) — до него отсюда не дойти. Прокси в Tailscale (у него самого
        100.64…), который называет адрес своей сети Docker, — как было: адрес самого прокси."""
        for got, proxy, want in (("100.64.0.9", "8.8.8.8", "8.8.8.8"), ("100.127.255.254", "8.8.8.8", "8.8.8.8"), ("100.128.0.1", "8.8.8.8", "100.128.0.1"),
                                 ("172.17.0.2", "100.64.0.5", "100.64.0.5"), ("192.168.1.5", "100.64.0.5", "100.64.0.5"),
                                 ("100.64.0.9", "100.64.0.5", "100.64.0.9"), ("100.64.0.9", "192.168.1.5", "192.168.1.5"),
                                 ("192.168.1.9", "192.168.1.5", "192.168.1.9"), ("8.8.4.4", "192.168.1.5", "8.8.4.4")):
            self.assertEqual(socksout.relay_addr(got, 7, proxy), (want, 7), (got, proxy))


# ==================================================================================== карточка выхода
class CardTest(f31.UnitCase):
    """Я4б.19, hlt-alive и hlt-fresh: «работает» — только если программа держит выход и проверка прокси недавняя."""

    def setUp(self):
        super().setUp()
        self.r, self.u = self.run_exit(1), f31.up(1)
        self.r.started = self.now - 1000
        self.st = f31.state([self.u])
        self.e._sox_ports = {("u1", None): 10500}
        self.e._exit_turn, self.e._socks_udp = mock.Mock(), lambda *a: True
        self.e._worked_before, self.e._rr_busy = lambda *a: False, set()
        self.e._socks_busy.add("u1")                                # проверка идёт — новую не начинать
        self.ok = {"exits": {"u1": {}}, "ports": [10500]}

    def card(self, stats, age=5.0, ok=True):
        self.e._socks_res["u1"] = {"ok": ok, "ms": 20, "at": self.now - age, "error": None if ok else Msg("socks.timeout")}
        self.e._socks_health(self.t, self.u, self.r, self.now, stats, self.st)
        h = self.e.health["u1"]
        return h["healthy"], h["state"], h["error"] and h["error"].key

    def test_no_program(self):
        self.assertEqual(self.card(self.ok), (True, "up", None))
        self.assertEqual(self.card(None), (True, "up", None))               # панель её поднимает
        self.now += sox.SOX_GRACE
        self.assertEqual(self.card(None), (False, "stale", "socks.tunnel_down"))
        self.e.sox_error = Msg("sys.socks_start_failed", detail="x")
        self.assertEqual(self.card(None), (False, "stale", "sys.socks_start_failed"))
        self.assertEqual(self.card(None, ok=False), (False, "stale", "socks.timeout"))
        self.assertEqual(self.card(self.ok), (True, "up", None))

    def test_old_check(self):
        self.assertEqual(self.card(self.ok, age=socks.CHECK_FRESH - 1)[:2], (True, "up"))
        self.assertEqual(self.card(self.ok, age=socks.CHECK_FRESH)[:2], (False, "stale"))


class CardWordsTest(unittest.TestCase):
    def test_words(self):
        """Я4б.13, 16, 18: новые слова — на четырёх языках, с адресом и портом; туннеля к прокси больше нет."""
        h = {"state": "stale", "healthy": False, "kind": "socks5"}
        up = {"id": "u1", "num": 1, "name": "P", "kind": "socks5", "enabled": True, "fallback": "block", "endpoint": "127.0.0.1:1083", "refs": [],
              "quota_action": "notify", "traffic": {"rx": 0, "tx": 0}, "total": {}}
        s = demo()
        errs = {"tunnel_down": {}, "refused": {}, "loopback": {"ip": LO, "addr": "172.17.0.1", "port": 1083}}
        s["upstreams"] = [{**up, "id": k, "health": {**h, "error": Msg("socks." + k, **p).to_json()}} for k, p in errs.items()]
        seen = set()
        for lang in ("ru", "en", "zh", "fa"):
            text = page('return $$(".exit").map((x) => x.textContent);', {**s, "clients": [], "groups": {}}, lang=lang, tab="exits")[:3]
            self.assertEqual(len(text), 3, lang)
            for x in text:
                self.assertNotIn("socks.", x, lang)
                self.assertNotIn("{", x, lang)
            self.assertTrue(all(w in text[2] for w in (LO, "172.17.0.1", "1083")), (lang, text[2]))
            self.assertNotRegex(" ".join(text), r"туннель к прокси|tunnel to the proxy|隧道|تونل به")
            seen |= set(text)
        self.assertEqual(len(seen), 12)


# ==================================================================================== кнопка «Проверить» и адреса сервера
class ProbeMainTest(unittest.TestCase):
    """Я4а.15, Я5.16: закрыты 1.1.1.1 и 8.8.8.8, а интернет есть — «Проверить» и проверка адреса говорят то же, что карточка."""

    def run_main(self, closed=(), *args, ms=None, dns=(), whoami=None):
        self.asked, self.http = [], []
        lock, left = threading.Lock(), dict(ms or {})

        def answer(host, port=443, timeout=6, mark=None):
            with lock:
                self.asked.append(host)
            if host in closed:
                time.sleep(0.2)
                raise TimeoutError("timed out")
            time.sleep(0.05 if host == "223.5.5.5" else 0)
            return left.get(host, [30.0]).pop(0) if len(left.get(host, [])) > 1 else left.get(host, [30.0])[0]

        def get(host, path, tls=False):
            self.http.append(host)
            if host in closed or host == whoami:
                raise TimeoutError("timed out")
            return "ip=203.0.113.9\nloc=RU\n" if host == "1.1.1.1" else '{"ip": "203.0.113.9", "country": "RU"}' if host == "ipinfo.io" else "203.0.113.9"

        out, t0 = io.StringIO(), time.monotonic()
        with mock.patch.object(probe, "answer_ms", answer), mock.patch.object(probe, "http_get", get), \
                mock.patch.object(probe, "dns_ok", lambda h, timeout=3, mark=None: h in dns), mock.patch.object(probe, "udp_ok", lambda *a: False), \
                mock.patch.multiple(probe, MARK=0, UDP=False, HOSTS={}, SRC=""), \
                mock.patch.object(sys, "argv", ["probe.py", "0", *args]), contextlib.redirect_stdout(out):
            probe.main()
        self.took = time.monotonic() - t0
        return json.loads(out.getvalue())

    def test_as_before(self):
        """Отвечает 1.1.1.1 — только он, лучший из трёх замеров; чужих адресов не спрашивать."""
        got = self.run_main(ms={"1.1.1.1": [50.0, 20.0, 40.0]})
        self.assertEqual(got, {"ok": True, "latency_ms": 20, "ip": "203.0.113.9", "cc": "RU"})
        self.assertEqual((self.asked, self.http), (["1.1.1.1"] * 3, ["1.1.1.1"]))

    def test_closed_ones(self):
        got = self.run_main(closed=("1.1.1.1", "8.8.8.8"), ms={"77.88.8.8": [9.0]})
        self.assertEqual((got["ok"], got["latency_ms"], got["ip"], got["cc"]), (True, 9, "203.0.113.9", "RU"))
        self.assertEqual(self.http, ["ipinfo.io"])                                  # 1.1.1.1 второй раз не ждать
        self.assertEqual(self.asked.count("1.1.1.1"), 1)
        self.assertLess(self.took, 0.38)                                            # остальные — разом и до первого ответа

    def test_who_is_it_unknown(self):
        """Адреса, который видят сайты, не узнать — интернет всё равно есть."""
        got = self.run_main(closed=("1.1.1.1", "8.8.8.8", "ipinfo.io", "ifconfig.me"))
        self.assertEqual((got["ok"], got["ip"], got["warn"]), (True, None, "no_ip"))

    def test_nothing_answers(self):
        got = self.run_main(closed=probe.BEYOND)
        self.assertEqual(got, {"ok": False, "err": "no_connection", "detail": "timed out"})
        self.assertEqual(sorted(self.asked), sorted(probe.BEYOND))                      # каждого — по разу
        self.assertLess(self.took, 0.6)                                             # два срока, как раньше: чужой адрес на карте не дольше (Я5.20)

    def test_udp_as_on_the_card(self):
        self.assertIs(self.run_main((), "--udp", dns=("77.88.8.8",))["udp"], True)
        self.assertIs(self.run_main((), "--udp")["udp"], False)
        self.assertNotIn("udp", self.run_main())


class FirstAnswerTest(unittest.TestCase):
    def test_does_not_wait_for_the_silent(self):
        """Ответил один — дальше не ждать: сюда смотрит и проверка «за туннелем»."""
        def answer(host, timeout=6, mark=None):
            time.sleep({"1.1.1.1": 1.5, "8.8.8.8": 1.5, "77.88.8.8": 0.1, "223.5.5.5": 0.02}[host])
            if host == "223.5.5.5":
                raise OSError("reset")
            return 100.4
        t0 = time.monotonic()
        with mock.patch.object(probe, "answer_ms", answer):
            self.assertEqual(probe.beyond(timeout=3), {"ok": True, "ms": 100, "host": "77.88.8.8"})
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertEqual(probe.beyond(timeout=-0.5, hosts=("1.1.1.1",)), {"ok": False})      # срок вышел, а никто не ответил


# ==================================================================================== окно выхода
class WindowTest(unittest.TestCase):
    """Я4б.07: что разобрано по полям, то и уходит; чужая схема — не SOCKS5."""

    def sent(self, *lines, tab="socks5", fields=None):
        s = demo()
        fill = "".join(f"set({json.dumps(k)}, {json.dumps(v)});" for k, v in (fields or {}).items())
        return page(f'''const out = [];
          for (const line of {json.dumps(lines)}) {{
            LOG.length = 0; await editUpstream(null); if ({json.dumps(tab)} === "socks5") $$("#u-kind button")[1].click();
            set("#u-conf", line); {fill}
            const f = ["#u-sh", "#u-sp", "#u-su", "#u-sw"].map((k) => $(k).value), socks = !$("#u-sf").hidden;
            await press("#u-save"); out.push([LOG[0][2].config, f, socks]); closeModal();
          }}
          return out;''', s, tab="exits")

    def test_signs_in_the_password(self):
        for line, want in (("socks5://user:pa/ss@1.2.3.4:1080", "pa/ss"), ("socks5://user:pa#s?s@1.2.3.4:1080", "pa#s?s"),
                           ("user:p/w@1.2.3.4:1080", "p/w"), ("socks5://user:100%@1.2.3.4:1080", "100%"), ("1.2.3.4:1080:user:a@b/c#d", "a@b/c#d"),
                           ("socks5://user:p%40ss@1.2.3.4:1080", "p@ss")):
            (conf, fields, _), = self.sent(line)
            self.assertEqual(fields, ["1.2.3.4", "1080", "user", want], line)
            s = awgconf.parse_upstream(conf).socks                                      # и панель понимает то же, что показали поля
            self.assertEqual([s["host"], str(s["port"]), s["user"], s["password"]], fields, line)

    def test_usual_lines(self):
        for line, want in (("1.2.3.4:1080", "socks5://1.2.3.4:1080"), ("socks5h://[2001:db8::1]:1080/", "socks5://[2001:db8::1]:1080"),
                           ("proxy.example.com", "socks5://proxy.example.com")):
            self.assertEqual(self.sent(line)[0][0], want, line)
        self.assertEqual(self.sent("", fields={"#u-sh": " proxy.example.com ", "#u-sp": "1080", "#u-su": "я", "#u-sw": "/"})[0][0],
                         "socks5://%D1%8F:%2F@proxy.example.com:1080")

    def test_other_schemes(self):
        """«http://…» раньше разбиралось как логин «http» — и собранная из полей строка сохранилась бы."""
        for line in ("http://user:pass@1.2.3.4:8080", "https://user:pass@1.2.3.4:8080"):
            (conf, fields, _), = self.sent(line)
            self.assertEqual(fields, ["", "", "", ""], line)
            with self.assertRaises(awgconf.ConfigError) as cm:
                awgconf.parse_upstream(conf)
            self.assertEqual(cm.exception.msg.key, "cfg.socks_bad", conf)
            (again, _, on_socks), = self.sent(line, tab="awg")                          # вставили в окно AmneziaWG — те же слова о прокси
            self.assertEqual((again, on_socks), (conf, True))
        self.assertFalse(self.sent("https://example.com/sub/abc", tab="awg")[0][2])
        self.assertEqual(self.sent("musor", tab="awg")[0][0], "musor")                  # конфиг AmneziaWG — как вписан

    def test_saved_line_is_not_sent_again(self):
        """Строку не трогали — её и не слать: панель хранит «!» как «%21», окно собрало бы её иначе."""
        raw = awgconf.parse_upstream("1.2.3.4:1080:user:a!b(c)").raw
        self.assertIn("%21", raw)
        s = demo()
        up = {"id": "u1", "num": 1, "name": "P", "kind": "socks5", "enabled": True, "fallback": "block", "endpoint": "1.2.3.4:1080", "refs": [],
              "quota_action": "notify", "health": {"state": "up", "healthy": True, "kind": "socks5"}, "traffic": {"rx": 0, "tx": 0}, "total": {}}
        got = page('''await editUpstream("u1"); await wait(5); set("#u-name", "P2"); LOG.length = 0; await press("#u-save"); const a = LOG[0]; closeModal();
          await editUpstream("u1"); await wait(5); set("#u-sp", "1081"); LOG.length = 0; await press("#u-save"); return [a, LOG[0]];''',
                   {**s, "upstreams": [up], "clients": [], "groups": {}, "lists": []}, srv=f'return u.includes("/config") ? {json.dumps({"config": raw})} : {{}};', tab="exits")
        self.assertEqual([x[2] for x in got], [{"name": "P2"}, {"config": "socks5://user:a!b(c)@1.2.3.4:1081"}])


if __name__ == "__main__":
    unittest.main()
