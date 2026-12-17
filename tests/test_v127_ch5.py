"""1.27.0, решения проверки Ч, часть 5: программа входа SOCKS5. Повтор той же неверной пары — не новая ошибка (Ч6.04); один
логин не занимает всю программу (Ч3а.02) и не раздувает её именами (Ч3а.04); кончились дескрипторы — процессор свободен, а
панель слышно (Ч3а.06); десятки честных подключений разом (Ч6.29); сервер DNS ответил ошибкой — следующий (Ч6.19); у сайта
несколько адресов — все по очереди (Ч6.28); два логина за одним адресом и UDP — очередь (Ч6.09); удалённый пользователь имён
больше не спрашивает (Ч3а.05); stats помещается в ответ (Ч3а.08); сменился путь — открытые соединения SOCKS5 сбрасываются
(Ч6.27). Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import resource
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import config, socksbox, socksinput as si  # noqa: E402
from app.engine import Engine  # noqa: E402
import test_v127_socks as ts  # noqa: E402

ANNA, ANNA_PW = "anna", "pw-anna-1234567890ab"
BOT, BOT_PW = "bot", "pw-bot-1234567890abcd"
DEAD = "127.0.0.77"                       # «адрес сайта», на котором никто не слушает: отказ сразу


def wait(cond, secs=5.0):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return bool(cond())


class Base(ts.Base):
    def patch(self, **kw):
        for k, v in kw.items():
            p = mock.patch.object(si, k, v)
            p.start()
            self.addCleanup(p.stop)

    def st(self, *names):
        s = self.box.call(self.box.srv.stats)
        return s[names[0]] if len(names) == 1 else tuple(s[n] for n in names)

    def log_in(self, login, pw, src=None):
        """→ сокет после верного логина."""
        c, _, st = ts.hello(self.port, login, pw, src)
        self.addCleanup(c.close)
        self.assertEqual(st, b"\x01\x00")
        return c

    def ask_assoc(self, login, pw, src, cport=0):
        """Послать UDP ASSOCIATE и не ждать ответа (он может быть в очереди) → управляющее соединение."""
        c = self.log_in(login, pw, src)
        c.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack("!H", cport))
        return c

    def answered(self, c, timeout):
        """Ответ на UDP ASSOCIATE за срок → адрес для датаграмм или None — молчит."""
        r = ts.recvn(c, 10, timeout)
        if len(r) < 10:
            return None
        self.assertEqual(r[1], 0)
        return socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0]

    def udp(self, src, port=0):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((src, port))
        u.settimeout(3)
        self.addCleanup(u.close)
        return u

    def echo_udp(self, u, bnd, data=b"x"):
        u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, data), bnd)
        try:
            return u.recvfrom(2048)[0][-len(data):]
        except socket.timeout:
            return None


# ------------------------------------------------------------------------- Ч6.04: повтор той же неверной пары
class SamePairTest(Base):
    def test_an_old_password_does_not_lock_the_neighbours(self):
        """Устройство с прежним паролем стучится без конца — сосед за тем же адресом с верным паролем входит; в счётчике за
        сутки — каждая попытка."""
        for _ in range(60):
            c, _, st = ts.hello(self.port, ANNA, "old-password-123", src="127.0.0.20")
            self.assertEqual(st, b"\x01\x01")
            c.close()
        for _ in range(3):
            self.log_in(BOT, BOT_PW, src="127.0.0.20").close()
        self.assertEqual(self.st("auth_fail", "auth_blocked", "fails_day", "fail_addrs_day"), (60, 0, 60, 1))
        self.assertEqual(self.box.call(lambda: len(self.box.srv.fails["127.0.0.20"])), 1)

    def test_eight_different_still_lock(self):
        """Старое устройство и подбор вместе: разных пар — восемь, адрес закрыт и для верного пароля."""
        for i in range(si.FAIL_MAX):
            for _ in range(2):
                c, _, _ = ts.hello(self.port, ANNA, f"guess-number-{i}", src="127.0.0.21")
                c.close()
        c, _, st = ts.hello(self.port, ANNA, ANNA_PW, src="127.0.0.21")
        c.close()
        self.assertEqual(st, b"\x01\x01")
        self.assertEqual(self.st("auth_blocked"), 2)        # повтор восьмой пары — уже под блокировкой, и верный пароль

    def test_many_at_once_get_eight_checks(self):
        """Девяносто шесть соединений разом (Ч6.29), каждое — со своим паролем: проверено восемь, остальным — отказ без
        проверки, и верному среди них тоже."""
        cs = []
        for _ in range(si.PRE_PER_KEY):
            c = socket.create_connection((ts.LO, self.port), timeout=5, source_address=("127.0.0.22", 0))
            self.addCleanup(c.close)
            c.sendall(b"\x05\x01\x02")
            cs.append(c)
        for c in cs:
            self.assertEqual(ts.recvn(c, 2), b"\x05\x02")
        pws = [f"flood-pass-{i:04d}" for i in range(len(cs))]
        pws[-1] = ANNA_PW
        for c, pw in zip(cs, pws):
            c.sendall(b"\x01\x04anna" + bytes([len(pw)]) + pw.encode())
            time.sleep(0.001)
        self.assertEqual([ts.recvn(c, 2) for c in cs], [b"\x01\x01"] * len(cs))
        self.assertEqual(self.st("auth_fail", "auth_blocked"), (len(cs), len(cs) - si.FAIL_MAX))

    def bare(self):
        srv = si.Server.__new__(si.Server)
        srv.fails, srv.fail_pairs, srv.fail_hours, srv.fail_addrs = {}, {}, [], {}
        srv.pair_salt, srv.users = b"s" * 16, {}
        return srv

    def test_window_and_addresses(self):
        srv, ip = self.bare(), "198.51.100.7"
        p = srv.pair(b"anna", b"old")
        for t in range(0, 590, 10):
            srv.note_fail(ip, now=1000.0 + t, pair=p)
        self.assertEqual(srv.fails[ip], [1000.0])
        srv.note_fail(ip, now=1000.0 + si.FAIL_WINDOW, pair=p)          # новое окно — снова одна ошибка
        self.assertEqual(srv.fails[ip], [1000.0, 1000.0 + si.FAIL_WINDOW])
        srv.note_fail("198.51.100.8", now=1001.0, pair=p)               # у другого адреса — свой счёт
        self.assertEqual(len(srv.fails["198.51.100.8"]), 1)
        # у IPv6 — счёт сети /64: тот же телефон со сменным адресом — та же пара; другая /64 той же /48 — новая
        for a in ("2001:db8:1:1::5", "2001:db8:1:1::6", "2001:db8:1:2::5"):
            srv.note_fail(a, now=1002.0, pair=p)
        self.assertEqual((len(srv.fails["2001:db8:1:1::/64"]), len(srv.fails["net:2001:db8:1::/48"])), (1, 2))

    def test_the_fingerprint(self):
        """Пары различаются и логином; отпечаток — не сам пароль, и у каждого запуска программы свой."""
        srv = self.bare()
        self.assertNotEqual(srv.pair(b"ab", b"c"), srv.pair(b"a", b"bc"))
        self.assertNotEqual(srv.pair(b"anna", b"one"), srv.pair(b"bot", b"one"))
        self.assertNotEqual(srv.pair(b"anna", b"one"), srv.pair(b"anna", b"two"))
        self.assertEqual(len(srv.pair(b"anna", b"one" * 50)), 16)
        a, b = si.Server(self.box.conf), si.Server(self.box.conf)
        self.assertNotEqual(a.pair(b"anna", b"one"), b.pair(b"anna", b"one"))
        c, _, _ = ts.hello(self.port, ANNA, "plain-secret-77", src="127.0.0.23")
        c.close()
        self.assertNotIn("plain-secret-77", repr(self.box.call(lambda: self.box.srv.fail_pairs)))

    def test_old_pairs_are_forgotten(self):
        srv = self.bare()
        for i in range(5):
            srv.note_fail("198.51.100.7", now=1000.0 + i, pair=srv.pair(b"a", b"%d" % i))
        srv.note_fail("198.51.100.7", now=1000.0 + si.FAIL_WINDOW + 10, pair=srv.pair(b"a", b"new"))
        self.assertEqual(len(srv.fail_pairs["198.51.100.7"]), 1)
        srv.prune(now=1000.0 + 3 * si.FAIL_WINDOW)
        self.assertEqual((srv.fails, srv.fail_pairs), ({}, {}))
        with mock.patch.object(si, "FAIL_KEYS_MAX", 3):                 # память — только у адресов, которые в счёте
            for i in range(9):
                srv.note_fail(f"198.51.100.{i}", now=1.0, pair=srv.pair(b"a", b"x"))
        self.assertEqual(sorted(srv.fail_pairs), sorted(srv.fails))
        self.assertEqual(len(srv.fails), 3)


# ------------------------------------------------------------------------- Ч3а.02: один логин — не вся программа
class OneLoginTest(Base):
    def test_one_login_hits_its_own_limit(self):
        self.patch(USER_SESSIONS_MAX=3)
        held = []
        for _ in range(3):
            c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.30")
            self.assertIsNotNone(self.answered(c, 3))
            held.append(c)
        for cmd in (1, 3):                                  # и CONNECT, и UDP: отказ — на запрос, логин верный
            c = self.log_in(ANNA, ANNA_PW, "127.0.0.31")
            rep, _ = ts.request(c, cmd, ts.SITE, self.echo.port)
            self.assertEqual(rep, si.REP_FAIL)
            self.assertTrue(ts.closed_soon(c))
        self.assertEqual((self.st("user_full"), self.echo.tcp_from), (2, []))
        c, rep = ts.connect(self.port, BOT, BOT_PW, ts.SITE, self.echo.port, src="127.0.0.30")
        self.addCleanup(c.close)
        self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))        # остальным — как обычно
        held[0].close()
        self.assertTrue(wait(lambda: self.st("assocs") == 2))
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)                            # место освободилось — снова можно

    def test_numbers(self):
        """Предел логина — с запасом для программы «на всё устройство» и много меньше общего."""
        self.assertGreaterEqual(si.USER_SESSIONS_MAX, 1024)
        self.assertLessEqual(si.USER_SESSIONS_MAX * 8, si.SESSIONS_MAX)
        self.assertLessEqual(si.PRE_TOTAL * 8, si.SESSIONS_MAX)


# ------------------------------------------------------------------------- Ч6.29: честный всплеск
class BurstTest(Base):
    def test_a_phone_back_online(self):
        """Девяносто программ одного телефона подключились разом и логинятся, когда все уже подключены, — вошли все."""
        cs = [socket.create_connection((ts.LO, self.port), timeout=5, source_address=("127.0.0.32", 0)) for _ in range(90)]
        for c in cs:
            self.addCleanup(c.close)
        time.sleep(0.3)
        for c in cs:
            c.sendall(b"\x05\x01\x02" + b"\x01\x04anna" + bytes([len(ANNA_PW)]) + ANNA_PW.encode())
        self.assertEqual([ts.recvn(c, 4) for c in cs], [b"\x05\x02\x01\x00"] * 90)
        self.assertEqual(self.st("limited", "evicted"), (0, 0))

    def test_the_limits_still_nest(self):
        """Один адрес — не больше половины сети /48, она — не больше четверти общего: наплыв из одной сети не занимает всё."""
        self.assertLessEqual(si.PRE_PER_KEY * 2, si.PRE_PER_NET)
        self.assertLessEqual(si.PRE_PER_NET * 4, si.PRE_TOTAL)


# ------------------------------------------------------------------------- Ч3а.04: имена
class NamesLimitTest(Base):
    def flood(self, u, bnd, n, tag, size=8):
        for i in range(n):
            u.sendto(ts.udp_pkt(f"n{i}-{tag}.test", 80, b"y" * size), bnd)

    def counts(self):
        srv = self.box.srv
        return self.box.call(lambda: (len(srv.users[ANNA].asking), [len(b.pending) for b in srv.binds.values()]))

    def test_names_of_one_user(self):
        """Молчащий DNS и поток новых имён: сразу спрашивается не больше предела, лишнее — в отброс; другой пользователь
        входит и работает, а имя, которое уже спрашивается, ждёт ответа и при полном пределе."""
        self.patch(ASKING_MAX=20, UDP_NAMES_MAX=8, DNS_SECS=1.0)
        self.dns.silent = True
        for k in range(4):
            c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.33")
            self.flood(self.udp("127.0.0.33"), self.answered(c, 3), 30, f"a{k}")
        self.assertTrue(wait(lambda: self.st("udp_drop") >= 100))
        asking, pending = self.counts()
        self.assertEqual(asking, 20)
        self.assertLessEqual(max(pending), 8)
        self.assertLessEqual(len({q[2] for q in self.dns.asked}), 20)
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "more.test", self.echo.port)      # и по TCP — сразу, а не через 4 с
        c.close()
        self.assertEqual(rep, si.REP_HOST)
        self.assertGreater(self.st("names_full"), 0)
        c, rep = ts.connect(self.port, BOT, BOT_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))
        self.assertTrue(wait(lambda: self.counts()[0] == 0, 10))                        # срок вышел — места свободны
        self.dns.silent = False
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "site.test", self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)

    def test_the_same_name_is_not_refused(self):
        self.patch(ASKING_MAX=1)
        self.dns.silent = True
        out = []

        def one():
            c, rep = ts.connect(self.port, ANNA, ANNA_PW, "site.test", self.echo.port)
            c.close()
            out.append(rep)
        ths = [threading.Thread(target=one) for _ in range(3)]
        for t in ths:
            t.start()
        time.sleep(0.5)
        self.dns.silent = False
        for t in ths:
            t.join(15)
        self.assertEqual(out, [0, 0, 0])

    def test_bytes_that_wait_for_a_name(self):
        """Большие датаграммы к одному имени: ждут не больше UDP_HELD_MAX байт; имя разобралось — дошли, и место свободно."""
        self.patch(UDP_HELD_MAX=10_000)
        self.dns.silent = True
        c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.34")
        bnd, u = self.answered(c, 3), self.udp("127.0.0.34")
        for i in range(8):
            u.sendto(ts.udp_pkt("site.test", self.echo.port, bytes([65 + i]) * 3000), bnd)
        self.assertTrue(wait(lambda: self.st("udp_drop") == 5))
        b = self.box.call(lambda: next(iter(self.box.srv.binds.values())))
        self.assertEqual(b.held, 9000)
        self.dns.silent = False
        got = sorted(u.recvfrom(65536)[0][-1:] for _ in range(3))
        self.assertEqual((got, b.held, b.pending), ([b"A", b"B", b"C"], 0, {}))
        self.assertEqual(self.st("udp_drop"), 5)


# ------------------------------------------------------------------------- Ч3а.06: дескрипторы кончились
PROG = """import ipaddress, sys
from app import socksinput as si
si.DENY_ALWAYS = tuple(n for n in si.DENY_ALWAYS if str(n) != "127.0.0.0/8")
sys.exit(si.main(sys.argv[1:]))
"""


class NoDescriptorsTest(unittest.TestCase):
    """Настоящий процесс с малым пределом дескрипторов (как контейнер LXC)."""
    LIMIT = 60

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.conf, self.ctl = os.path.join(self.dir, "input.json"), os.path.join(self.dir, "ctl.sock")
        self.users = {ANNA: (ANNA_PW, ts.A1), BOT: (BOT_PW, ts.A2)}
        si.write_config(self.conf, ts.users_cfg(self.users))
        self.log = os.path.join(self.dir, "socks.log")
        n = self.LIMIT
        self.proc = subprocess.Popen(
            [sys.executable, "-c", PROG, "--conf", self.conf, "--ctl", self.ctl, "--log", self.log], cwd=ROOT,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (n, n)))
        self.addCleanup(self.stop)
        self.assertTrue(wait(lambda: os.path.exists(self.ctl), 20))
        self.echo = ts.Echo()
        self.addCleanup(self.echo.close)
        t, u, self.port = ts.same_port_pair()
        with t, u:
            self.assertEqual(si.control(self.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])["tcp"], [self.port])
        self.conns = []

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)

    def cpu(self):
        with open(f"/proc/{self.proc.pid}/stat") as f:
            x = f.read().rsplit(")", 1)[1].split()
        return (int(x[11]) + int(x[12])) / os.sysconf("SC_CLK_TCK")

    def fill(self, cmd=3):
        """Соединения anna, пока программа принимает → сколько вошло."""
        for i in range(self.LIMIT):
            c = socket.create_connection((ts.LO, self.port), timeout=0.6, source_address=("127.0.0.36", 0))
            self.addCleanup(c.close)
            try:
                c.sendall(b"\x05\x01\x02" + b"\x01\x04anna" + bytes([len(ANNA_PW)]) + ANNA_PW.encode())
                if ts.recvn(c, 4, 0.6) != b"\x05\x02\x01\x00":
                    return i
                rep, _ = ts.request(c, cmd, ts.SITE, self.echo.port)
            except OSError:
                return i
            if rep != 0:
                return i
            self.conns.append(c)
        self.fail("the limit was not reached")

    def test_idle_processor_and_the_panel_is_heard(self):
        """У предела: процессор программы свободен, панель получает stats и reload, удалённый пользователь теряет доступ
        сразу, и принимать программа начинает снова сама."""
        n = self.fill()
        self.assertGreater(n, 10)
        extra = [socket.create_connection((ts.LO, self.port), timeout=5) for _ in range(5)]
        for c in extra:
            self.addCleanup(c.close)
        a, t0 = self.cpu(), time.monotonic()
        time.sleep(1.5)
        used = (self.cpu() - a) / (time.monotonic() - t0)
        self.assertLess(used, 0.25)
        for _ in range(3):                                  # не один раз: запасные дескрипторы возвращаются
            s = si.control(self.ctl, {"op": "stats"}, timeout=3)
            self.assertEqual((s["ok"], s["online"]), (True, 1))
            time.sleep(2 * si.ACCEPT_PAUSE + 0.1)           # ждущие приёма забирают всё, что освободилось, кроме запасных
        self.assertGreater(s["fd_full"], 0)
        bad = dict(self.users)
        with open(self.conf, encoding="utf-8") as f:
            old = json.load(f)
        for _ in range(2):                                  # файл читается и у предела — сколько бы раз ни просили
            si.write_config(self.conf, ts.users_cfg(bad, old=old))
            r = si.control(self.ctl, {"op": "reload"}, timeout=3)
            self.assertTrue(r["ok"], r)
        del bad[ANNA]
        si.write_config(self.conf, ts.users_cfg(bad))
        r = si.control(self.ctl, {"op": "reload"}, timeout=3)
        self.assertEqual((r["ok"], r["users"]), (True, 1), r)
        self.assertGreaterEqual(r["dropped"], n)
        self.assertTrue(all(ts.closed_soon(c, 2) for c in self.conns))
        c, _, st = ts.hello(self.port, BOT, BOT_PW)
        self.addCleanup(c.close)
        self.assertEqual(st, b"\x01\x00")
        with open(self.log, encoding="utf-8") as f:
            self.assertEqual(f.read().count("out of file descriptors"), 1)               # не строкой на каждую попытку

    def test_open_connections_wait_for_a_pipe(self):
        """Открытому соединению нужен канал, а дескрипторов нет: данные ждут, соединение не рвётся."""
        c, rep = ts.connect(self.port, BOT, BOT_PW, ts.SITE, self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual(rep, 0)
        self.fill()
        c.sendall(b"late")
        c.settimeout(0.7)
        with self.assertRaises(socket.timeout):
            c.recv(10)                                      # канала нет — молчит, а не сброс
        for x in self.conns[:6]:
            x.close()
        self.assertEqual(ts.recvn(c, 4, 5), b"late")


class AcceptPauseTest(Base):
    def setUp(self):
        super().setUp()
        self.errors = []
        self.box.call(self.box.loop.set_exception_handler, lambda loop, ctx: self.errors.append(ctx))

    def test_both_sockets_rest(self):
        """Принять нечем (запасных дескрипторов тоже нет): и порт, и сокет управления зовутся раз в ACCEPT_PAUSE, а не без
        остановки; появились — обслужены те же, кто ждал."""
        self.patch(ACCEPT_PAUSE=0.2)
        srv, calls = self.box.srv, []

        def none(*a):
            calls.append(1)
            raise OSError(si.errno.EMFILE, "x")
        with mock.patch.object(srv, "_with_spare", none):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(s.close)
            s.settimeout(3)
            s.connect(self.box.ctl)
            s.sendall(b'{"op": "stats"}\n')
            time.sleep(0.7)
        self.assertTrue(2 <= len(calls) <= 5, len(calls))
        self.assertIn(b'"ok": true', s.recv(65536))
        listen = srv.tcp[0]
        fake = mock.Mock(spec=["accept", "fileno"], fileno=listen.fileno, accept=mock.Mock(side_effect=none))
        calls.clear()
        self.box.call(lambda: (srv.tcp.__setitem__(0, fake), self.box.loop.add_reader(listen.fileno(), srv.on_accept, fake)))
        c = socket.create_connection((ts.LO, self.port), timeout=5)
        self.addCleanup(c.close)
        c.sendall(b"\x05\x01\x02")
        time.sleep(0.7)
        self.assertTrue(2 <= len(calls) <= 5, len(calls))
        self.box.call(lambda: (srv.tcp.__setitem__(0, listen), self.box.loop.add_reader(listen.fileno(), srv.on_accept, listen)))
        self.assertEqual(ts.recvn(c, 2), b"\x05\x02")
        self.assertEqual(self.errors, [])

    def test_the_spare_descriptor(self):
        """Запасной отдаётся только тогда, когда дескрипторов нет, и сразу возвращается; другая ошибка — как есть."""
        srv = self.box.srv
        self.assertEqual(len(srv._spare), si.CTL_SPARE)
        for code, want in ((si.errno.EMFILE, "ok"), (si.errno.ENOENT, None)):
            seen = []

            def fn(code=code, seen=seen):
                seen.append(list(srv._spare))
                if len(seen) == 1:
                    raise OSError(code, "x")
                return "ok"
            if want:
                self.assertEqual(self.box.call(srv._with_spare, fn), want)
                self.assertEqual([len(x) for x in seen], [si.CTL_SPARE, si.CTL_SPARE - 1])
            else:
                with self.assertRaises(OSError):
                    self.box.call(srv._with_spare, fn)
                self.assertEqual(len(seen), 1)
            self.assertEqual(len(srv._spare), si.CTL_SPARE)
        left = list(srv._spare)
        self.box.call(srv.close)
        for fd in left:                                     # программа останавливается — запасные закрыты
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_a_closed_connection_does_not_wait_for_a_pipe(self):
        """Соединение ждёт канал и закрылось: в цикл его дескриптор не возвращается — номер уже мог достаться другому."""
        self.patch(ACCEPT_PAUSE=0.3)
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, ts.SITE, self.echo.port)
        self.assertEqual(rep, 0)
        again = []
        with mock.patch.object(si.Pipes, "take", side_effect=OSError(si.errno.EMFILE, "x")), \
                mock.patch.object(si.Pump, "_again", lambda p: again.append(p)):
            c.sendall(b"late")
            time.sleep(0.1)
            self.assertEqual(self.st("sessions"), 1)        # ждёт, а не оборвано
            self.box.call(lambda: [s.abort() for s in list(self.box.srv.sessions)])
            time.sleep(0.5)
        c.close()
        self.assertEqual((again, self.errors), ([], []))

    def test_a_replaced_port_is_not_listened_again(self):
        """Порт сменили, пока приём ждал: прежний сокет в цикл не возвращается."""
        self.patch(ACCEPT_PAUSE=0.1)
        srv = self.box.srv
        old = self.box.call(lambda: (srv._rest(srv.tcp[0], srv.on_accept, srv.tcp[0]), srv.tcp[0])[1])
        t, u, port = ts.same_port_pair()
        self.box.call(srv.set_listeners, [t, u])
        time.sleep(0.3)
        self.assertEqual(old.fileno(), -1)
        c = self.log_in_at(port)
        self.assertEqual((self.box.call(lambda: len(srv.tcp)), self.errors), (1, []))
        c.close()

    def log_in_at(self, port):
        c, _, st = ts.hello(port, BOT, BOT_PW)
        self.assertEqual(st, b"\x01\x00")
        return c


# ------------------------------------------------------------------------- Ч6.19: сервер DNS ответил ошибкой
class CodeDns(ts.FakeDns):
    """DNS, у которого имени можно задать код ответа: rcode — ошибка на любой запрос."""

    def answer(self, q, tcp):
        name, _, question = self._parse(q)
        rc = self.names.get(name, {}).get("rcode")
        if rc:
            return q[:2] + struct.pack("!HHHHH", 0x8180 | rc, 1, 0, 0, 0) + question
        return super().answer(q, tcp)


class DnsErrorTest(Base):
    def setUp(self):
        super().setUp()
        self.one = CodeDns("127.0.0.55", self.dns_port, {"site.test": {"A": [ts.SITE]}})
        self.two = CodeDns("127.0.0.56", self.dns_port, {"site.test": {"A": [ts.SITE]}})
        self.addCleanup(self.one.close)
        self.addCleanup(self.two.close)
        self.assertTrue(self.box.write(self.cfg(dns=["127.0.0.55", "127.0.0.56"]))["ok"])

    def go(self):
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "site.test", self.echo.port)
        c.close()
        return rep

    def test_the_next_server(self):
        for rc in (2, 5, 4):                                # SERVFAIL, REFUSED, NOTIMP
            with self.subTest(rcode=rc):
                self.one.names["site.test"] = {"rcode": rc}
                self.box.call(lambda: self.box.srv.users[ANNA].cache.clear())
                self.two.asked.clear()
                self.assertEqual(self.go(), 0)
                self.assertEqual([q[1] for q in self.two.asked], [ts.A1])

    def test_all_failed_is_short(self):
        """Ошибкой ответили все: отказ, каждый спрошен один раз (второй обход — для потерянных пакетов, а не для перегруженного
        сервера), а ожил — имя открывается через DNS_FAIL_TTL, а не через полминуты."""
        self.patch(DNS_FAIL_TTL=0.4)
        for d in (self.one, self.two):
            d.names["site.test"] = {"rcode": 2}
        self.assertEqual(self.go(), si.REP_HOST)
        self.assertEqual((len(self.one.asked), len(self.two.asked)), (1, 1))
        self.assertEqual(self.go(), si.REP_HOST)            # помнится: серверы не спрошены снова
        self.assertEqual((len(self.one.asked), len(self.two.asked)), (1, 1))
        self.one.names["site.test"] = {"A": [ts.SITE]}
        time.sleep(0.45)
        self.assertEqual(self.go(), 0)
        self.assertLessEqual(si.DNS_FAIL_TTL * 5, si.DNS_NEG_TTL)

    def test_no_such_name_is_an_answer(self):
        self.one.names["site.test"] = {"nx": True}
        self.assertEqual(self.go(), si.REP_HOST)
        self.assertEqual(self.two.asked, [])
        until = self.box.call(lambda: self.box.srv.users[ANNA].cache["site.test"][1]) - time.monotonic()
        self.assertGreater(until, si.DNS_NEG_TTL - 5)


# ------------------------------------------------------------------------- Ч6.28: у сайта несколько адресов
class AddressesTest(Base):
    NAMES = {"two.test": {"A": [DEAD, ts.SITE]}, "near.test": {"A": [DEAD, ts.A3]}, "bad.test": {"A": [ts.A3, ts.SITE]},
             "own.test": {"A": [ts.A3]}}

    def cached(self, name):
        return self.box.call(lambda: self.box.srv.users[ANNA].cache[name][0])

    def test_the_next_address(self):
        for _ in range(2):
            c, rep = ts.connect(self.port, ANNA, ANNA_PW, "two.test", self.echo.port)
            self.addCleanup(c.close)
            self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))
        self.assertEqual(self.echo.tcp_from, [ts.A1, ts.A1])            # и второй адрес — с адреса пользователя
        self.assertEqual(self.cached("two.test"), (ts.SITE, DEAD))      # ответивший — первым для следующих
        self.assertEqual(len(self.dns.asked), 1)

    def test_the_second_one_is_forbidden(self):
        inside = ts.Echo(ts.A3)                             # «сосед» в подсети пользователей
        self.addCleanup(inside.close)
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "near.test", inside.port)
        c.close()
        self.assertEqual((rep, inside.tcp_from), (si.REP_REFUSED, []))
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "own.test", inside.port)
        c.close()
        self.assertEqual((rep, inside.tcp_from), (si.REP_NOT_ALLOWED, []))
        c, rep = ts.connect(self.port, ANNA, ANNA_PW, "bad.test", self.echo.port)       # запрещён первый — идём ко второму
        self.addCleanup(c.close)
        self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))

    def test_udp_takes_the_allowed_one(self):
        inside = ts.Echo(ts.A3)
        self.addCleanup(inside.close)
        c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.37")
        bnd, u = self.answered(c, 3), self.udp("127.0.0.37")
        for _ in range(2):                                  # первая датаграмма ждёт имя, вторая — из кэша
            u.sendto(ts.udp_pkt("bad.test", self.echo.port, b"u"), bnd)
            self.assertEqual(u.recvfrom(2048)[0][-1:], b"u")
        u.sendto(ts.udp_pkt("own.test", inside.port, b"u"), bnd)
        time.sleep(0.2)
        u.sendto(ts.udp_pkt("own.test", inside.port, b"u"), bnd)
        self.assertTrue(wait(lambda: self.st("udp_drop") == 2))
        self.assertEqual(inside.udp_from, [])

    def test_silent_addresses_share_one_term(self):
        """Адрес молчит (а не отказывает): следующему остаётся время, а на все вместе — один срок."""
        self.patch(CONNECT_SECS=1.6, CONNECT_NEXT=0.3)
        tried = []
        real = self.box.loop.sock_connect

        async def slow(sk, addr):
            tried.append(addr[0])
            if addr[0].startswith("127.0.0.7"):
                await si.asyncio.sleep(30)
            return await real(sk, addr)
        self.dns.names["slow.test"] = {"A": [DEAD, ts.SITE]}
        self.dns.names["dead.test"] = {"A": [f"127.0.0.7{i}" for i in range(9)] + ["127.0.0.79"]}
        with mock.patch.object(self.box.loop, "sock_connect", slow):
            t = time.monotonic()
            c, rep = ts.connect(self.port, ANNA, ANNA_PW, "slow.test", self.echo.port)
            self.addCleanup(c.close)
            self.assertEqual((rep, tried), (0, [DEAD, ts.SITE]))
            self.assertLess(time.monotonic() - t, 1.2)
            tried.clear()
            t = time.monotonic()
            c, rep = ts.connect(self.port, ANNA, ANNA_PW, "dead.test", self.echo.port)
            c.close()
            took = time.monotonic() - t
        self.assertEqual(rep, si.REP_HOST)
        self.assertGreater(took, 1.3)
        self.assertLess(took, 2.6)
        self.assertEqual(len(tried), si.ADDRS_MAX)          # адресов не больше предела, каждый — один раз
        self.assertEqual(len(set(tried)), len(tried))

    def test_the_client_left_meanwhile(self):
        """Пользователь удалён, пока пробовали первый адрес: ко второму не идём."""
        self.patch(CONNECT_NEXT=0.6)
        tried = []

        async def slow(sk, addr):
            tried.append(addr[0])
            await si.asyncio.sleep(30)
        with mock.patch.object(self.box.loop, "sock_connect", slow):
            c = self.log_in(ANNA, ANNA_PW)
            c.sendall(b"\x05\x01\x00\x03\x08two.test" + struct.pack("!H", self.echo.port))
            self.assertTrue(wait(lambda: tried))
            self.box.write(self.cfg({BOT: (BOT_PW, ts.A2)}))
            self.assertTrue(ts.closed_soon(c))
            time.sleep(0.9)
        self.assertEqual(tried, [DEAD])


# ------------------------------------------------------------------------- Ч6.09: два логина за одним адресом и UDP
SRC = "127.0.0.40"


class TurnTest(Base):
    def test_both_get_their_datagrams_through(self):
        """Связки двоих просят вместе: второму отвечаем, когда первый дождался своей датаграммы, — оба работают, каждый со
        своего адреса."""
        a, b = self.ask_assoc(ANNA, ANNA_PW, SRC), None
        bnd = self.answered(a, 3)
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertIsNone(self.answered(b, 0.4))
        ua, ub = self.udp(SRC), self.udp(SRC)
        self.assertEqual(self.echo_udp(ua, bnd, b"anna"), b"anna")
        bnd2 = self.answered(b, 3)
        self.assertIsNotNone(bnd2)
        self.assertEqual(self.echo_udp(ub, bnd2, b"bot"), b"bot")
        self.assertEqual(self.echo_udp(ua, bnd, b"more"), b"more")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2, ts.A1])
        self.assertEqual(self.st("udp_ambiguous", "turned", "turn_late"), (0, 1, 0))
        self.assertEqual(self.box.call(lambda: dict(self.box.srv.turns)), {})

    def test_a_silent_one_gives_way(self):
        """Первый открыл связку и молчит: через ASSOC_TURN она закрыта, второй работает. Один за адресом — молчит сколько
        угодно."""
        self.patch(ASSOC_TURN=0.6)
        alone = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.41")
        self.answered(alone, 3)
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a, 3)
        time.sleep(0.3)
        t = time.monotonic()
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        bnd = self.answered(b, 3)
        self.assertIsNotNone(bnd)
        self.assertGreater(time.monotonic() - t, 0.15)
        self.assertLess(time.monotonic() - t, 1.5)
        self.assertTrue(ts.closed_soon(a, 1))
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A2])
        self.assertFalse(ts.closed_soon(alone, 0.5))
        self.assertEqual(self.st("turn_late"), 1)

    def test_a_fresh_one_is_not_closed_for_the_age_of_the_queue(self):
        """Срок — у самой связки: открытая из очереди только что не закрывается потому, что следующий ждёт уже долго."""
        self.patch(ASSOC_TURN=1.0)
        a1 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd = self.answered(a1, 3)
        b1 = self.ask_assoc(BOT, BOT_PW, SRC)
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        b2 = self.ask_assoc(BOT, BOT_PW, SRC)
        time.sleep(0.6)
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"a1"), b"a1")
        self.assertIsNotNone(self.answered(b1, 1))
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"b1"), b"b1")
        self.assertIsNotNone(self.answered(a2, 1))          # ~0,65 с от начала очереди
        time.sleep(0.6)                                     # ~1,25 с: b2 ждёт дольше срока, a2 — нет
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"a2"), b"a2")
        self.assertIsNotNone(self.answered(b2, 1))
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A2, ts.A1])
        self.assertEqual(self.st("turn_late"), 0)

    def test_order_and_whole_groups(self):
        """Порядок — как пришли; подряд идущие связки одного логина открываются вместе."""
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd = self.answered(a, 3)
        bs = [self.ask_assoc(BOT, BOT_PW, SRC) for _ in range(3)]
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.assertIsNone(self.answered(a2, 0.2))           # тот же логин, что ждёт, но очередь уже есть — за ботом
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd), b"x")
        self.assertTrue(all(self.answered(b, 1) for b in bs))
        self.assertIsNone(self.answered(a2, 0.2))
        for _ in bs:
            self.assertEqual(self.echo_udp(self.udp(SRC), bnd), b"x")
        self.assertIsNotNone(self.answered(a2, 1))

    def test_those_who_left_do_not_hold_the_queue(self):
        """Клиент в очереди ушёл, и связка впереди закрылась — следующий получает ответ сразу, а не через срок."""
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a, 3)
        gone = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertTrue(wait(lambda: self.st("turned") == 1))
        n = self.st("sessions")
        gone.close()
        self.assertTrue(wait(lambda: self.st("sessions") == n - 1, 1))                  # видно сразу, хотя ответа не было
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertIsNone(self.answered(b, 0.2))
        a.close()
        self.assertIsNotNone(self.answered(b, 1))
        b.close()
        self.assertTrue(wait(lambda: not self.box.call(lambda: self.box.srv.waiting)))
        self.assertEqual(self.box.call(lambda: dict(self.box.srv.turns)), {})

    def test_a_removed_user_in_the_queue(self):
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a, 3)
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertTrue(wait(lambda: self.st("turned") == 1))
        self.assertEqual(self.box.write(self.cfg({ANNA: (ANNA_PW, ts.A1)}))["dropped"], 1)
        self.assertTrue(ts.closed_soon(b, 1))
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.assertIsNotNone(self.answered(a2, 1))          # ушедший очередь не держит

    def test_named_port_does_not_wait(self):
        """Порт назван в запросе — непонятного нет: отвечаем сразу, и очередь он не держит."""
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a, 3)
        ub = self.udp(SRC)
        b = self.ask_assoc(BOT, BOT_PW, SRC, cport=ub.getsockname()[1])
        bnd = self.answered(b, 1)
        self.assertIsNotNone(bnd)
        self.assertEqual(self.echo_udp(ub, bnd, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A2])
        u2 = self.udp("127.0.0.42")
        n = self.ask_assoc(BOT, BOT_PW, "127.0.0.42", cport=u2.getsockname()[1])
        self.answered(n, 1)
        self.assertIsNotNone(self.answered(self.ask_assoc(ANNA, ANNA_PW, "127.0.0.42"), 1))

    def test_two_busy_phones(self):
        """Два телефона «всё через прокси» за одним роутером: у каждого новая связка раз в 30 мс, первая датаграмма — через
        40 мс (дорога). Раньше через несколько секунд UDP пропадал у обоих; теперь отвечено всё."""
        bad, done = [], []

        def phone(login, pw, n, base):
            def flow(i):
                try:
                    c, _, st = ts.hello(self.port, login, pw, SRC)
                    with c:
                        c.sendall(b"\x05\x03\x00\x01" + bytes(6))
                        r = ts.recvn(c, 10, 8)
                        time.sleep(0.04)
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                            u.bind((SRC, base + i))         # у каждого потока свой порт: случайные изредка повторяются
                            u.settimeout(5)
                            u.sendto(ts.udp_pkt(ts.SITE, self.echo.port, b"%s-%d" % (login.encode(), i)),
                                     (ts.LO, struct.unpack("!H", r[8:10])[0]))
                            d = u.recvfrom(2048)[0][10:]
                            (done if d == b"%s-%d" % (login.encode(), i) else bad).append((login, i, d))
                except (OSError, struct.error) as e:
                    bad.append((login, i, repr(e)))
            ths = []
            for i in range(n):
                ths.append(threading.Thread(target=flow, args=(i,)))
                ths[-1].start()
                time.sleep(0.03)
            for t in ths:
                t.join(30)
        ps = [threading.Thread(target=phone, args=x) for x in ((ANNA, ANNA_PW, 20, 20000), (BOT, BOT_PW, 20, 21000))]
        for p in ps:
            p.start()
        for p in ps:
            p.join(60)
        self.assertEqual((bad, len(done)), ([], 40))
        self.assertEqual(self.st("udp_ambiguous"), 0)
        self.assertEqual((self.echo.udp_from.count(ts.A1), self.echo.udp_from.count(ts.A2)), (20, 20))

    def test_the_term_is_a_few_seconds(self):
        """Дольше задержки любой сети и повтора приложения, короче срока, за который приложения бросают запрос (5 с)."""
        self.assertTrue(2 <= si.ASSOC_TURN <= 4)

    def test_a_stop_answers_nobody_in_the_queue(self):
        """Программа останавливается: ждущим в очереди — обрыв, а не «связка открыта»."""
        self.answered(self.ask_assoc(ANNA, ANNA_PW, SRC), 3)
        b = [self.ask_assoc(BOT, BOT_PW, SRC) for _ in range(8)]
        self.assertTrue(wait(lambda: self.box.call(lambda: len(self.box.srv.turns[SRC].q)) == 8))
        self.box.call(self.box.srv.close)
        self.assertEqual([ts.recvn(c, 10, 2) for c in b], [b""] * 8)
        self.assertEqual(self.box.call(lambda: (len(self.box.srv.groups), self.box.srv.waiting)), (0, {}))


class SwapTest(Base):
    """Датаграмма к связке не привязана: короткий поток занимает связку соседнего потока того же логина, кончается — и первая
    датаграмма соседнего приходит, когда не ждёт никто или ждёт уже другой логин. Нашёл test_two_busy_phones."""

    def swapped(self):
        """Две связки anna; поток второй успел раньше, занял первую и кончился → (управляющее первой, адрес, порт второго)."""
        a1 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd = self.answered(a1, 3)
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a2, 3)
        u2 = self.udp(SRC)
        self.assertEqual(self.echo_udp(u2, bnd, b"two"), b"two")
        a2.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 1))
        return a1, bnd, u2

    def state(self):
        srv = self.box.srv
        return self.box.call(lambda: (len(srv.binds), sum(len(w) for w in srv.waiting.values()), len(srv.groups)))

    def test_the_other_flow_is_not_lost(self):
        self.patch(ASSOC_QUIET=0.3)
        a1, bnd, u2 = self.swapped()
        u1 = self.udp(SRC)
        self.assertEqual(self.echo_udp(u1, bnd, b"one"), b"one")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A1])
        self.assertTrue(wait(lambda: self.state() == (1, 0, 1), 2))     # сопоставление кончившегося потока группа отдала
        self.assertEqual(self.echo_udp(u1, bnd, b"more"), b"more")
        a1.close()
        self.assertTrue(wait(lambda: self.state() == (0, 0, 0), 2))

    def test_another_login_never_gets_it(self):
        """Второй логин уже в очереди: связка ему — после датаграммы соседнего потока, и та ушла со своего адреса."""
        a1 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd = self.answered(a1, 3)
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a2, 3)
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"two"), b"two")
        a2.close()
        self.assertIsNone(self.answered(b, 0.4))
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"one"), b"one")
        self.assertIsNotNone(self.answered(b, 1))
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A1, ts.A2])

    def test_the_place_is_kept_for_a_while_only(self):
        """Связка и правда не понадобилась: запасной сокет ждёт ASSOC_TURN с открытия соседней, потом уходит — другой логин
        получает ответ, а соседняя связка и её поток живут."""
        self.patch(ASSOC_TURN=0.8, ASSOC_QUIET=0.2)
        a1 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd, u1 = self.answered(a1, 3), self.udp(SRC)
        self.assertEqual(self.echo_udp(u1, bnd, b"live"), b"live")
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a2, 3)
        a2.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 1))
        out = self.box.call(lambda: self.box.srv.waiting[SRC][0].out)
        t = time.monotonic()
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.assertIsNotNone(self.answered(b, 3))
        self.assertLess(time.monotonic() - t, 1.5)
        self.assertEqual(out.fileno(), -1)
        self.assertFalse(ts.closed_soon(a1, 0.3))
        self.assertEqual(self.echo_udp(u1, bnd, b"still"), b"still")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A1])
        # давно открытой связке запасной не нужен вовсе: её поток начался
        time.sleep(0.6)
        a3 = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.45")
        self.assertEqual(self.echo_udp(self.udp("127.0.0.45"), self.answered(a3, 3), b"x"), b"x")
        time.sleep(0.9)
        a4 = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.45")
        self.answered(a4, 3)
        a4.close()
        self.assertTrue(wait(lambda: "127.0.0.45" not in self.box.call(lambda: dict(self.box.srv.waiting)), 1))

    def test_an_expired_place_takes_no_datagram(self):
        """Никто не ждал, и запасной сокет пережил свой срок: датаграмма с нового порта его уже не занимает."""
        self.patch(ASSOC_TURN=0.4)
        a1, bnd, _ = self.swapped()
        time.sleep(0.5)
        u = self.udp(SRC)
        u.settimeout(0.4)
        self.assertIsNone(self.echo_udp(u, bnd, b"late"))
        self.assertEqual(self.state(), (1, 0, 1))
        self.assertFalse(ts.closed_soon(a1, 0.2))

    def test_an_open_association_comes_first(self):
        """Открыта новая связка — её датаграмма занимает её, а не запасной сокет: соседний живой поток группа не отдаёт."""
        self.patch(ASSOC_QUIET=0.2)
        a1 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd, u1 = self.answered(a1, 3), self.udp(SRC)
        self.assertEqual(self.echo_udp(u1, bnd, b"live"), b"live")
        a2 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a2, 3)
        a2.close()
        self.assertTrue(wait(lambda: self.st("assocs") == 1))
        a3 = self.ask_assoc(ANNA, ANNA_PW, SRC)
        self.answered(a3, 3)
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"new"), b"new")
        time.sleep(0.5)
        self.assertEqual(self.state(), (2, 1, 1))
        before = len(self.echo.udp_from)
        self.assertEqual(self.echo_udp(u1, bnd, b"still"), b"still")
        self.assertEqual(len(self.echo.udp_from), before + 1)

    def test_datagrams_after_the_end(self):
        """Поток anna кончился, а его датаграммы ещё в дороге: ждущую связку другого логина они не занимают — ни байта с его
        адреса; у него самого всё работает. Порт назван в запросе — его."""
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd, ua = self.answered(a, 3), self.udp(SRC)
        self.assertEqual(self.echo_udp(ua, bnd, b"anna"), b"anna")
        a.close()
        self.assertTrue(wait(lambda: self.st("binds") == 0))
        b = self.ask_assoc(BOT, BOT_PW, SRC)
        self.answered(b, 3)
        ua.settimeout(0.4)
        self.assertIsNone(self.echo_udp(ua, bnd, b"anna-late"))
        self.assertEqual(self.echo_udp(self.udp(SRC), bnd, b"bot"), b"bot")
        self.assertEqual((self.echo.udp_from, self.st("udp_ambiguous")), ([ts.A1, ts.A2], 1))
        self.answered(self.ask_assoc(BOT, BOT_PW, SRC, cport=ua.getsockname()[1]), 3)
        self.assertEqual(self.echo_udp(ua, bnd, b"named"), b"named")
        self.assertEqual(self.echo.udp_from[-1], ts.A2)

    def test_ended_flows_are_forgotten(self):
        """Порты кончившихся потоков помнятся GONE_SECS — список не растёт, сколько бы потоков ни прошло."""
        self.patch(GONE_SECS=0.2)
        for _ in range(4):
            a = self.ask_assoc(ANNA, ANNA_PW, SRC)
            self.assertEqual(self.echo_udp(self.udp(SRC), self.answered(a, 3)), b"x")
            a.close()
            self.assertTrue(wait(lambda: self.st("binds") == 0))
            time.sleep(0.25)
        self.assertEqual(self.box.call(lambda: len(self.box.srv.gone)), 1)

    def test_the_port_is_free_again(self):
        """Порт помнится за прежним логином недолго, своему логину — не мешает никогда; память — только о недавних."""
        self.patch(GONE_SECS=0.5)
        a = self.ask_assoc(ANNA, ANNA_PW, SRC)
        bnd, u = self.answered(a, 3), self.udp(SRC)
        for login, pw, pause in ((ANNA, ANNA_PW, 0), (BOT, BOT_PW, 0.6)):
            self.assertEqual(self.echo_udp(u, bnd), b"x")
            a.close()
            self.assertTrue(wait(lambda: self.st("binds") == 0))
            time.sleep(pause)
            a = self.ask_assoc(login, pw, SRC)
            self.answered(a, 3)
        self.assertEqual(self.echo_udp(u, bnd, b"bot"), b"bot")
        self.assertEqual(self.echo.udp_from, [ts.A1, ts.A1, ts.A2])
        u2 = self.udp(SRC)
        self.answered(self.ask_assoc(BOT, BOT_PW, SRC), 3)
        self.assertEqual(self.echo_udp(u2, bnd), b"x")
        time.sleep(0.6)
        a.close()
        self.box.call(lambda: [x.close() for x in list(self.box.srv.sessions)])
        self.assertEqual(len(self.box.srv.gone), 2)


# ------------------------------------------------------------------------- Ч3а.05: удалённый пользователь имён не спрашивает
class RemovedAsksNothingTest(Base):
    def test_no_queries_after_the_reload(self):
        self.patch(DNS_SECS=0.3, DNS_TRIES=4)
        self.dns.silent = True
        c = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.43")
        bnd, u = self.answered(c, 3), self.udp("127.0.0.43")
        u.sendto(ts.udp_pkt("udp.test", 80, b"x"), bnd)
        t = self.log_in(ANNA, ANNA_PW)
        t.sendall(b"\x05\x01\x00\x03\x08tcp.test\x00\x50")
        b = self.log_in(BOT, BOT_PW)
        b.sendall(b"\x05\x01\x00\x03\x08bot.test\x00\x50")
        self.assertTrue(wait(lambda: len({q[2] for q in self.dns.asked}) == 3))
        self.assertTrue(self.box.write(self.cfg({BOT: (BOT_PW, ts.A2)}))["ok"])
        n = len(self.dns.asked)
        time.sleep(1.0)
        after = self.dns.asked[n:]
        self.assertEqual([q for q in after if q[1] == ts.A1], [])
        self.assertTrue([q for q in after if q[1] == ts.A2])            # у оставшегося запросы идут дальше


# ------------------------------------------------------------------------- Ч3а.08: stats помещается в ответ
class BigStatsTest(Base):
    def test_seven_thousand_long_logins(self):
        cfg = ts.users_cfg({}, subnet="10.64.0.0/18")
        h = si.hash_password("x" * 20)
        cfg["users"] = {f"user-{i:05d}-" + "l" * 21: dict(h, addr=f"10.64.{1 + i // 250}.{1 + i % 250}") for i in range(7400)}
        self.assertEqual(self.box.write(cfg)["users"], 7400)

        def busy():
            for u in self.box.srv.users.values():
                u.sessions.add(object())
        self.box.call(busy)
        s = si.control(self.box.ctl, {"op": "stats"})
        self.assertEqual((s["ok"], s["online"]), (True, 7400))
        self.box.call(lambda: [u.sessions.clear() for u in self.box.srv.users.values()])


# ------------------------------------------------------------------------- Ч6.27: сменился путь — соединения SOCKS5 сброшены
class CutTest(Base):
    def open(self, login, pw, site=ts.SITE, port=0):
        c, rep = ts.connect(self.port, login, pw, site, port or self.echo.port)
        self.addCleanup(c.close)
        self.assertEqual((rep, self.roundtrip(c)), (0, b"hello"))
        return c

    def ask(self, **msg):
        return si.control(self.box.ctl, msg)

    def test_only_the_connection_whose_path_changed(self):
        other = ts.Echo("127.0.0.78")
        self.addCleanup(other.close)
        a1, a2, b = self.open(ANNA, ANNA_PW), self.open(ANNA, ANNA_PW, "127.0.0.78", other.port), self.open(BOT, BOT_PW)
        self.assertEqual(self.ask(op="cut", conns=[[ts.A1, ts.SITE]]), {"ok": True, "cut": 1})
        a1.settimeout(2)
        with self.assertRaises(ConnectionResetError):       # приложение только читает — и узнаёт сразу
            a1.recv(1)
        self.assertEqual((self.roundtrip(a2), self.roundtrip(b)), (b"hello", b"hello"))
        self.assertEqual(self.ask(op="cut", conns=[[ts.A1, "127.0.0.78"], [ts.A2, ts.SITE]])["cut"], 2)
        self.assertTrue(ts.closed_soon(a2) and ts.closed_soon(b))
        self.assertEqual(self.st("cut"), 3)

    def test_the_list(self):
        """С кем соединены: только те, о ком спросили, адрес — один раз; закрытое, ещё не соединённое и связка UDP — нет."""
        self.assertEqual(self.ask(op="sites", users=[ts.A1, ts.A2]), {"ok": True, "sites": {}})
        a, _, b = self.open(ANNA, ANNA_PW), self.open(ANNA, ANNA_PW), self.open(BOT, BOT_PW)
        s = self.ask_assoc(BOT, BOT_PW, "127.0.0.44")
        self.answered(s, 3)
        self.assertEqual(self.ask(op="sites", users=[ts.A1])["sites"], {ts.A1: [ts.SITE]})
        self.assertEqual(self.ask(op="sites", users=[ts.A1, ts.A2, "10.9.9.9"])["sites"], {ts.A1: [ts.SITE], ts.A2: [ts.SITE]})
        b.close()
        self.assertTrue(wait(lambda: self.ask(op="sites", users=[ts.A2])["sites"] == {}))
        a.close()
        self.patch(CONNECT_SECS=1.0)
        tried = []

        async def silent(sk, addr):
            tried.append(addr)
            await si.asyncio.sleep(30)
        with mock.patch.object(self.box.loop, "sock_connect", silent):
            c = self.log_in(BOT, BOT_PW)
            c.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(DEAD) + struct.pack("!H", 443))
            self.assertTrue(wait(lambda: tried))
            self.assertEqual(self.ask(op="sites", users=[ts.A2])["sites"], {})     # ещё соединяется: пойдёт уже новым путём
            self.assertEqual(ts.recvn(c, 10, 3)[:2], b"\x05\x04")

    def test_everything_else_lives(self):
        """Другой пользователь, другой сайт, мусор — ничего; связка UDP того же пользователя работает и после обрыва."""
        c = self.open(ANNA, ANNA_PW)
        for junk in ([], [[]], [None], ["x"], [[1, 2, 3]], [[[], {}]], [[ts.A2, ts.SITE]], [[ts.A1, DEAD]], [[ts.A1, None]]):
            self.assertEqual(self.ask(op="cut", conns=junk), {"ok": True, "cut": 0}, junk)
        s = self.ask_assoc(ANNA, ANNA_PW, "127.0.0.44")
        bnd, u = self.answered(s, 3), self.udp("127.0.0.44")
        self.assertEqual(self.echo_udp(u, bnd), b"x")
        self.assertEqual(self.ask(op="cut", conns=[[ts.A1, ts.SITE]])["cut"], 1)
        self.assertTrue(ts.closed_soon(c))
        self.assertEqual(self.echo_udp(u, bnd), b"x")

    def test_the_panel_sends_parts(self):
        """Адресов много: сообщениями, каждое — в предел программы и при самых длинных адресах."""
        sent = []
        users = [f"255.255.{i // 250 + 100}.{i % 250}" for i in range(2500)]
        conns = [[u, "255.255.255.254"] for u in users]

        def program(hd, m):
            sent.append((hd, m))
            return {"ok": True, "cut": 7, "sites": {u: ["1.1.1.1", "2.2.2.2"] for u in m.get("users", ())}}
        with mock.patch.object(socksbox, "control", side_effect=program):
            got = socksbox.sites("/hd", users)
            self.assertEqual(got, [(u, d) for u in users for d in ("1.1.1.1", "2.2.2.2")])
            self.assertEqual([m["users"] for _, m in sent], [users[:1000], users[1000:2000], users[2000:]])
            del sent[:]
            self.assertEqual(socksbox.cut("/hd", conns), 21)
        self.assertEqual([m["conns"] for _, m in sent], [conns[:1000], conns[1000:2000], conns[2000:]])
        self.assertEqual({hd for hd, _ in sent}, {"/hd"})
        self.assertLess(max(len(json.dumps(m)) for _, m in sent), si.CTL_MAX)
        with mock.patch.object(socksbox, "control", return_value={"ok": False, "error": "unknown op 'cut'"}):
            self.assertEqual((socksbox.cut("/hd", conns), socksbox.sites("/hd", users)), (0, []))      # программа прежнего образа

    def test_the_longest_answer(self):
        """Все места программы заняты, у каждого соединения свой сайт — ответ помещается в то, что панель читает."""
        srv = self.box.srv
        n = si.SESSIONS_MAX
        fake = [SimpleNamespace(addr=f"255.255.{100 + i // 250}.{i % 250}", sessions=[
            SimpleNamespace(site=f"203.{100 + j // 10000}.{100 + j // 100 % 100}.{100 + j % 100}") for j in range(i, n, 1000)]) for i in range(1000)]
        with mock.patch.object(srv, "users", {str(i): u for i, u in enumerate(fake)}):
            got = self.ask(op="sites", users=[u.addr for u in fake])
        self.assertEqual(sum(len(x) for x in got["sites"].values()), n)


class PathChangeTest(unittest.TestCase):
    """Проход панели: после новых правил и удаления записей — сбросить у программы входа соединения, чей путь сменился."""
    JOB = {"old": {"rules": [[["l1"], "direct"]], "default": "direct", "drules": []},
           "new": {"rules": [[["l1"], "direct"]], "default": "block", "drules": []}}

    def run_drops(self, sites=(), t=None, clients=None, cut=None):
        e = Engine.__new__(Engine)
        e._cidrs = lambda lid: ["203.0.113.80/32"]
        e.clients = clients if clients is not None else [
            {"ip": "10.8.3.5", "public_key": "s1", "proto": "socks"}, {"ip": "10.8.3.6", "public_key": "s2", "proto": "socks"},
            {"ip": "10.8.1.2", "public_key": "a", "proto": "awg"}, {"ip": "10.8.1.3", "public_key": "b"}]
        e._drops = {"10.8.3.5": self.JOB, "10.8.1.2": self.JOB}
        t = t or mock.Mock(socks=SimpleNamespace(hd="/hd"))
        log = []
        t.ns.side_effect = lambda *a, **kw: (log.append("ctflush"), SimpleNamespace(stdout='{"seen": 0, "deleted": 0}', stderr=""))[1]

        def ask(hd, users):
            log.append((hd, users))
            if isinstance(sites, Exception):
                raise sites
            return list(sites)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(socksbox, "sites", side_effect=ask), \
                mock.patch.object(socksbox, "cut", side_effect=cut or (lambda hd, c: (log.append((hd, c)), len(c))[1])):
            e._run_drops(t, {})
        return log

    def test_the_connections_whose_path_changed(self):
        """Спрошены только пользователи SOCKS5 и только со сменой пути; сброшены соединения с новым путём — и когда записи
        conntrack уже нет («deleted: 0»: её убрало ядро); сайт из списка, путь к которому прежний, и местный адрес — живут."""
        got = self.run_drops([("10.8.3.5", "203.0.113.80"), ("10.8.3.5", "203.0.113.81"), ("10.8.3.5", "192.168.1.5"),
                              ("10.8.3.5", "198.51.100.7")])
        self.assertEqual(got, ["ctflush", ("/hd", ["10.8.3.5"]),
                               ("/hd", [["10.8.3.5", "203.0.113.81"], ["10.8.3.5", "198.51.100.7"]])])

    def test_nothing_to_cut(self):
        ask = ("/hd", ["10.8.3.5"])
        self.assertEqual(self.run_drops([]), ["ctflush", ask])
        self.assertEqual(self.run_drops([("10.8.3.5", "203.0.113.80")]), ["ctflush", ask])
        self.assertEqual(self.run_drops(t=mock.Mock(socks=None)), ["ctflush"])                # вход выключен
        self.assertEqual(self.run_drops(clients=[{"ip": "10.8.1.2", "public_key": "a", "proto": "awg"}]), ["ctflush"])

    def test_a_silent_program_does_not_stop_the_pass(self):
        ask = ("/hd", ["10.8.3.5"])
        for err in (socket.timeout("x"), ConnectionRefusedError(), ValueError("answer too long")):
            self.assertEqual(self.run_drops(err), ["ctflush", ask])
            self.assertEqual(self.run_drops([("10.8.3.5", "203.0.113.81")], cut=mock.Mock(side_effect=err)), ["ctflush", ask])

    def test_the_words(self):
        """Обещания «переподключатся по новому пути» больше нет: приложение, которое только читает, у VPN не переподключится."""
        import test_v127_texts as tt
        d = tt.dicts(tt.read("app", "static", "i18n.js"))
        self.assertEqual(sorted(d), ["en", "fa", "ru", "zh"])
        for lang, t in d.items():
            self.assertEqual(t["toast.reconnect"].rstrip(".。"), t["srv.socks_subnet_hint"].rstrip(".。"), lang)


if __name__ == "__main__":
    unittest.main()
