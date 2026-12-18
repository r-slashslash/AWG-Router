"""Вход SOCKS5 — программа на открытом порту (1.27.0, этап 2.4, часть 3; app/socksinput.py).

Настоящий сервер в своём цикле asyncio на петле: адреса пользователей — 127.0.3.x (вся 127/8 — петля, привязаться можно и
без root), «интернет» — эхо TCP и UDP на 127.0.0.2, которые записывают адрес отправителя; DNS — свой сервер на 127.0.0.53,
он записывает, с какого адреса спросили. Каждая защита — с ломкой (скрипт поломок — вне репозитория): на сломанной защите
тест краснеет."""
import asyncio
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import logging
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import socksinput as si  # noqa: E402

logging.getLogger("awgr.socks").setLevel(logging.ERROR)      # пропущенные пользователи и т.п. — не в вывод тестов

LO = "127.0.0.1"
SITE = "127.0.0.2"
NET = "127.0.3.0/24"
A1, A2, A3 = "127.0.3.2", "127.0.3.3", "127.0.3.4"
# петлю 127/8 тест пускает как «интернет»: остальное из DENY_ALWAYS — как у людей
DENY_TEST = tuple(n for n in si.DENY_ALWAYS if str(n) != "127.0.0.0/8")


def recvn(c, n, timeout=5.0):
    c.settimeout(timeout)
    b = b""
    while len(b) < n:
        try:
            part = c.recv(n - len(b))
        except (ConnectionResetError, socket.timeout):
            break
        if not part:
            break
        b += part
    return b


def closed_soon(c, timeout=3.0) -> bool:
    """Соединение закрыто сервером (EOF или сброс), а не просто молчит."""
    c.settimeout(timeout)
    try:
        return c.recv(1) == b""
    except ConnectionResetError:
        return True
    except socket.timeout:
        return False


def same_port_pair(host=LO):
    """TCP (слушает) и UDP на одном номере порта — как их открывает панель."""
    for _ in range(50):
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind((host, 0))
        port = t.getsockname()[1]
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind((host, port))
        except OSError:
            t.close()
            u.close()
            continue
        t.listen(128)
        return t, u, port
    raise RuntimeError("no free port pair")


class Echo:
    """«Сайт»: эхо TCP и UDP на одном порту; помнит адреса отправителей."""

    def __init__(self, host=SITE):
        self.t, self.u, self.port = same_port_pair(host)
        self.tcp_from, self.udp_from = [], []
        self.stop = False
        self.conns = []
        threading.Thread(target=self._tcp, daemon=True).start()
        threading.Thread(target=self._udp, daemon=True).start()

    def _tcp(self):
        self.t.settimeout(0.2)
        while not self.stop:
            try:
                c, a = self.t.accept()
            except (socket.timeout, OSError):
                continue
            self.tcp_from.append(a[0])
            self.conns.append(c)
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()

    @staticmethod
    def _echo(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    c.shutdown(socket.SHUT_WR)
                    break
                c.sendall(d)
        except OSError:
            pass

    def _udp(self):
        self.u.settimeout(0.2)
        while not self.stop:
            try:
                d, a = self.u.recvfrom(65536)
            except (socket.timeout, OSError):
                continue
            self.udp_from.append(a[0])
            try:
                self.u.sendto(d, a)
            except OSError:
                pass

    def close(self):
        self.stop = True
        for s in [self.t, self.u, *self.conns]:
            s.close()


class FakeDns:
    """DNS по UDP и TCP: имена → адреса; помнит, с какого адреса и о чём спросили. tc — ответ по UDP обрезан (только
    по TCP), silent — не отвечать, nx — «нет такого имени»."""

    def __init__(self, host, port, names):
        self.names = names
        self.asked = []                 # (вид, адрес отправителя, имя, тип)
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind((host, port))
        self.t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.t.bind((host, port))
        self.t.listen(16)
        self.stop = False
        self.silent = False
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    @staticmethod
    def _parse(q):
        i, labels = 12, []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode())
            i += q[i] + 1
        qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
        return ".".join(labels), qtype, q[12:i + 5]

    def answer(self, q, tcp):
        name, qtype, question = self._parse(q)
        rec = self.names.get(name, {})
        qid = q[:2]
        if rec.get("nx") or name not in self.names:
            return qid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + question
        if rec.get("tc") and not tcp:
            return qid + struct.pack("!HHHHH", 0x8380, 1, 0, 0, 0) + question
        rr = b""
        n = 0
        for a in rec.get("A" if qtype == 1 else "AAAA", []):
            data = socket.inet_aton(a) if qtype == 1 else socket.inet_pton(socket.AF_INET6, a)
            rr += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, rec.get("ttl", 60), len(data)) + data
            n += 1
        return qid + struct.pack("!HHHHH", 0x8180, 1, n, 0, 0) + question + rr

    def _udp(self):
        self.u.settimeout(0.2)
        while not self.stop:
            try:
                q, a = self.u.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            name, qtype, _ = self._parse(q)
            self.asked.append(("udp", a[0], name, qtype))
            if self.silent or self.names.get(name, {}).get("silent"):
                continue
            self.u.sendto(self.answer(q, False), a)

    def _tcp(self):
        self.t.settimeout(0.2)
        while not self.stop:
            try:
                c, a = self.t.accept()
            except (socket.timeout, OSError):
                continue
            with c:
                ln = struct.unpack("!H", recvn(c, 2))[0]
                q = recvn(c, ln)
                name, qtype, _ = self._parse(q)
                self.asked.append(("tcp", a[0], name, qtype))
                r = self.answer(q, True)
                c.sendall(struct.pack("!H", len(r)) + r)

    def close(self):
        self.stop = True
        self.u.close()
        self.t.close()


def users_cfg(users, **kw):
    """users: {логин: (пароль, адрес)} → файл настроек входа (build_config)."""
    return si.build_config([{"login": k, "password": v[0], "addr": v[1]} for k, v in users.items()],
                           kw.pop("subnet", NET), **kw)


class Box:
    """Настоящий сервер входа в своём потоке: файл настроек, сокет управления, порт — переданные сокеты."""

    def __init__(self, cfg, listen=True):
        self.dir = tempfile.mkdtemp()
        self.conf = os.path.join(self.dir, "input.json")
        self.ctl = os.path.join(self.dir, "ctl.sock")
        si.write_config(self.conf, cfg)
        self.loop = asyncio.new_event_loop()
        self.th = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.th.start()
        self.srv = self.run(self._make())
        self.port = None
        if listen:
            t, u, self.port = same_port_pair()
            self.call(self.srv.set_listeners, [t, u])

    async def _make(self):
        s = si.Server(self.conf, self.ctl)
        await s.start()
        return s

    def run(self, coro, timeout=10):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def call(self, fn, *a):
        async def go():
            return fn(*a)
        return self.run(go())

    def write(self, cfg):
        si.write_config(self.conf, cfg)
        return self.call(self.srv.reload)

    def close(self):
        try:
            self.call(self.srv.close)
            time.sleep(0.05)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.th.join(5)
            self.loop.close()
            shutil.rmtree(self.dir, ignore_errors=True)


def hello(port, login, pw, src=None, methods=b"\x02", host=LO):
    """Приветствие и логин. → (сокет, ответ на методы, ответ на логин или None)."""
    c = socket.create_connection((host, port), timeout=5, source_address=(src, 0) if src else None)
    c.sendall(b"\x05" + bytes([len(methods)]) + methods)
    m = recvn(c, 2)
    if m != b"\x05\x02":
        return c, m, None
    lb, pb = login.encode(), pw.encode()
    c.sendall(b"\x01" + bytes([len(lb)]) + lb + bytes([len(pb)]) + pb)
    return c, m, recvn(c, 2)


def request(c, cmd, host, port, atyp=None):
    """Запрос → (код ответа, (адрес, порт) из ответа) или (None, None) — соединение закрыто."""
    if atyp is None:
        atyp = 1 if host.replace(".", "").isdigit() else 3
    if atyp == 1:
        a = socket.inet_aton(host)
    elif atyp == 4:
        a = socket.inet_pton(socket.AF_INET6, host)
    else:
        a = bytes([len(host.encode())]) + host.encode()
    c.sendall(bytes([5, cmd, 0, atyp]) + a + struct.pack("!H", port))
    h = recvn(c, 4)
    if len(h) < 4:
        return None, None
    alen = {1: 4, 4: 16}.get(h[3], 0)
    rest = recvn(c, alen + 2)
    ip = (socket.inet_ntoa(rest[:4]) if alen == 4 else socket.inet_ntop(socket.AF_INET6, rest[:16]))
    return h[1], (ip, struct.unpack("!H", rest[alen:alen + 2])[0])


def connect(port, login, pw, host, dport, src=None, atyp=None):
    c, m, st = hello(port, login, pw, src)
    if st != b"\x01\x00":
        c.close()
        raise AssertionError(f"login failed: {m!r} {st!r}")
    rep, bnd = request(c, 1, host, dport, atyp)
    return c, rep


class Base(unittest.TestCase):
    """Сервер с двумя пользователями, эхо, DNS; петля пускается как «интернет»."""
    USERS = {"anna": ("pw-anna-1234567890ab", A1), "bot": ("pw-bot-1234567890abcd", A2)}
    NAMES = {}
    ACCEPT = None

    def setUp(self):
        p = mock.patch.object(si, "DENY_ALWAYS", DENY_TEST)
        p.start()
        self.addCleanup(p.stop)
        self.echo = Echo()
        self.addCleanup(self.echo.close)
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t.bind(("127.0.0.53", 0))
        self.dns_port = t.getsockname()[1]
        t.close()
        p2 = mock.patch.object(si, "DNS_PORT", self.dns_port)
        p2.start()
        self.addCleanup(p2.stop)
        names = {"site.test": {"A": [SITE]}, **self.NAMES}
        self.dns = FakeDns("127.0.0.53", self.dns_port, names)
        self.addCleanup(self.dns.close)
        self.box = Box(self.cfg())
        self.addCleanup(self.box.close)
        self.port = self.box.port

    def cfg(self, users=None, **kw):
        """Файл настроек, как его пишет панель: соль и хеш прежнего файла остаются, пока пароль тот же."""
        kw.setdefault("dns", ["127.0.0.53"])
        if self.ACCEPT is not None:
            kw.setdefault("accept", self.ACCEPT)
        box = getattr(self, "box", None)
        if box is not None and "old" not in kw:
            with open(box.conf) as f:
                kw["old"] = json.load(f)
        return users_cfg(self.USERS if users is None else users, **kw)

    def roundtrip(self, c, data=b"hello"):
        c.sendall(data)
        return recvn(c, len(data))


# ===================================================================================== логин, свой адрес
class AuthTest(Base):
    def test_user_goes_out_from_its_own_address(self):
        """Каждый пользователь — свой адрес в подсети входа (С24): «сайт» видит 127.0.3.2 у anna и 127.0.3.3 у bot."""
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        self.assertEqual(rep, 0)
        self.assertEqual(self.roundtrip(c), b"hello")
        c.close()
        c, rep = connect(self.port, "bot", "pw-bot-1234567890abcd", SITE, self.echo.port)
        self.assertEqual(self.roundtrip(c), b"hello")
        c.close()
        self.assertEqual(self.echo.tcp_from, [A1, A2])

    def test_reply_hides_the_users_address(self):
        """В ответе на CONNECT — нули: подсеть пользователей программам не видна."""
        c, m, st = hello(self.port, "anna", "pw-anna-1234567890ab")
        rep, bnd = request(c, 1, SITE, self.echo.port)
        c.close()
        self.assertEqual((rep, bnd), (0, ("0.0.0.0", 0)))

    def test_wrong_password_and_unknown_login(self):
        for login, pw in (("anna", "wrong-password-123"), ("nobody", "pw-anna-1234567890ab"),
                          ("anna", "pw-bot-1234567890abcd")):
            c, m, st = hello(self.port, login, pw)
            self.assertEqual(st, b"\x01\x01", (login, pw))
            self.assertTrue(closed_soon(c))
            c.close()
        self.assertEqual(self.echo.tcp_from, [])

    def test_no_password_no_entry(self):
        """Без логина и пароля (метод 0) — отказ 0xFF: открытого прокси нет."""
        c, m, st = hello(self.port, "", "", methods=b"\x00")
        self.assertEqual(m, b"\x05\xff")
        self.assertTrue(closed_soon(c))
        c.close()

    def test_login_subnegotiation_version(self):
        """Логин и пароль — только версии 1 (RFC 1929), иначе отказ, даже с верным паролем."""
        c = socket.create_connection((LO, self.port), timeout=5)
        c.sendall(b"\x05\x01\x02")
        self.assertEqual(recvn(c, 2), b"\x05\x02")
        lb, pb = b"anna", b"pw-anna-1234567890ab"
        c.sendall(b"\x02" + bytes([len(lb)]) + lb + bytes([len(pb)]) + pb)
        self.assertTrue(closed_soon(c))
        c.close()

    def test_keepalive_on_client_connections(self):
        """Исчезнувший клиент (телефон без сети) не держит соединение и связку UDP вечно."""
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        got = self.box.call(lambda: [(s.cli.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE),
                                      s.out.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE))
                                     for s in self.box.srv.sessions])
        c.close()
        self.assertEqual(got, [(1, 1)])

    def test_not_socks5(self):
        c = socket.create_connection((LO, self.port), timeout=5)
        c.sendall(b"\x04\x01\x00\x50\x7f\x00\x00\x02\x00")      # SOCKS4
        self.assertTrue(closed_soon(c))
        c.close()

    def test_bind_command_refused(self):
        c, m, st = hello(self.port, "anna", "pw-anna-1234567890ab")
        rep, _ = request(c, 2, SITE, self.echo.port)
        c.close()
        self.assertEqual(rep, si.REP_CMD)

    def test_never_without_the_users_address(self):
        """Адрес пользователя не привязывается (нет маршрута local) — отказ 0x01; без своего адреса соединение не
        открывается никогда: «сайт» не видит ни одного подключения."""
        cfg = self.cfg({"far": ("pw-far-123456789012", "192.0.2.10")}, subnet="192.0.2.0/24")
        self.assertTrue(self.box.write(cfg)["ok"])
        c, rep = connect(self.port, "far", "pw-far-123456789012", SITE, self.echo.port)
        c.close()
        self.assertEqual(rep, si.REP_FAIL)
        time.sleep(0.2)
        self.assertEqual(self.echo.tcp_from, [])

    def test_big_transfer_and_half_close(self):
        """Данные через os.splice целиком; клиент закрыл свою сторону — «сайт» получил конец и ответ дошёл."""
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        data = os.urandom(3 << 20)
        got = bytearray()
        eof = []
        c.settimeout(15)

        def reader():
            try:
                while True:
                    d = c.recv(1 << 16)
                    if not d:
                        eof.append(True)
                        break
                    got.extend(d)
            except OSError:
                pass
        th = threading.Thread(target=reader, daemon=True)
        th.start()
        c.sendall(data)
        c.shutdown(socket.SHUT_WR)
        th.join(20)
        c.close()
        self.assertEqual(bytes(got), data)
        self.assertEqual(eof, [True])                 # конец дошёл: «сайт» получил его и закрыл свою сторону


# ===================================================================================== перебор паролей (С28)
class GuessTest(Base):
    def test_eight_wrong_then_even_the_right_one_is_refused(self):
        for i in range(si.FAIL_MAX):
            c, _, st = hello(self.port, "anna", f"wrong-pass-{i}234567", src="127.0.0.9")
            self.assertEqual(st, b"\x01\x01")
            c.close()
        before = self.box.call(lambda: list(self.box.srv.fails["127.0.0.9"]))
        c, _, st = hello(self.port, "anna", "pw-anna-1234567890ab", src="127.0.0.9")
        c.close()
        self.assertEqual(st, b"\x01\x01")
        for _ in range(3):
            c, _, _ = hello(self.port, "anna", "wrong-pass-1234567", src="127.0.0.9")
            c.close()
        # отказы под блокировкой окно не продлевают: оно кончится через 10 минут после восьмого неверного
        self.assertEqual(self.box.call(lambda: list(self.box.srv.fails["127.0.0.9"])), before)
        s = self.box.call(self.box.srv.stats)
        self.assertEqual(s["auth_blocked"], 4)
        self.assertEqual((s["fails_day"], s["fail_addrs_day"]), (8, 1))
        # другой адрес — свой счёт: сосед, подбирающий пароли, не закрывает вход остальным
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port, src="127.0.0.10")
        self.assertEqual(self.roundtrip(c), b"hello")
        c.close()

    def test_seven_wrong_do_not_block(self):
        for i in range(si.FAIL_MAX - 1):
            c, _, st = hello(self.port, "anna", f"wrong-pass-{i}234567", src="127.0.0.11")
            c.close()
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port, src="127.0.0.11")
        self.assertEqual(rep, 0)
        c.close()

    def test_blocked_attempts_do_not_extend_and_the_window_passes(self):
        srv = si.Server.__new__(si.Server)
        srv.fails, srv.fail_pairs, srv.fail_hours, srv.fail_addrs = {}, {}, [], {}
        for i in range(si.FAIL_MAX):
            srv.note_fail("198.51.100.7", now=1000.0 + i)
        self.assertTrue(srv.blocked("198.51.100.7", now=1100.0))
        self.assertTrue(srv.blocked("198.51.100.7", now=1000.0 + si.FAIL_WINDOW - 1))
        self.assertFalse(srv.blocked("198.51.100.7", now=1000.0 + si.FAIL_WINDOW + 0.5))
        self.assertFalse(srv.blocked("198.51.100.8", now=1100.0))

    def test_ipv6_counts_by_64_and_48(self):
        """IPv6: адреса одной /64 — один счёт (их у одного человека миллиарды); /48 — свой предел 32."""
        srv = si.Server.__new__(si.Server)
        srv.fails, srv.fail_pairs, srv.fail_hours, srv.fail_addrs = {}, {}, [], {}
        for i in range(si.FAIL_MAX):
            srv.note_fail(f"2001:db8:1:1::{i + 1:x}", now=10.0)
        self.assertTrue(srv.blocked("2001:db8:1:1::ffff", now=11.0))
        self.assertFalse(srv.blocked("2001:db8:1:2::1", now=11.0))
        for n in range(4):                         # ещё 4 сети /64 той же /48 — по 8: всего 40 ≥ 32
            for i in range(si.FAIL_MAX):
                srv.note_fail(f"2001:db8:1:{0x10 + n:x}::{i + 1:x}", now=12.0)
        self.assertTrue(srv.blocked("2001:db8:1:ff::1", now=13.0))
        self.assertFalse(srv.blocked("2001:db8:2::1", now=13.0))

    def test_the_hash_is_computed_for_an_unknown_login_too(self):
        """Неверный логин и неверный пароль считаются одинаково: хеш — всегда (по времени ответа не узнать, есть ли
        такой логин)."""
        calls = []
        real = si.digest

        def spy(salt, pw):
            calls.append(salt)
            return real(salt, pw)
        with mock.patch.object(si, "digest", spy):
            c, _, st = hello(self.port, "no-such-login", "whatever-12345", src="127.0.0.12")
            c.close()
        self.assertEqual(st, b"\x01\x01")
        self.assertEqual(calls, [si.DUMMY_SALT])

    def test_prune_forgets_old(self):
        srv = si.Server.__new__(si.Server)
        srv.fails, srv.fail_pairs, srv.fail_hours, srv.fail_addrs = {}, {}, [], {}
        u = si.User("a", "00", "0" * 64, A1)
        u.cache = {"old.test": ("1.2.3.4", 5.0, 0), "new.test": ("1.2.3.5", 5000.0, 0)}
        srv.users, srv.places, srv.deaf = {"a": u}, {}, {}
        srv.note_fail("198.51.100.3", now=10.0)
        srv.note_fail("198.51.100.4", now=200.0)
        srv.prune(now=10.0 + si.FAIL_WINDOW + 1)
        self.assertEqual(list(srv.fails), ["198.51.100.4"])
        self.assertEqual(list(u.cache), ["new.test"])

    def test_day_counter(self):
        srv = si.Server.__new__(si.Server)
        srv.fails, srv.fail_pairs, srv.fail_hours, srv.fail_addrs = {}, {}, [], {}
        srv._day_note("198.51.100.1", 1_000_000.0)
        srv._day_note("198.51.100.1", 1_000_100.0)
        srv._day_note("198.51.100.2", 1_003_700.0)
        srv._day_prune(1_003_800.0)
        self.assertEqual((sum(c for _, c in srv.fail_hours), len(srv.fail_addrs)), (3, 2))
        srv._day_prune(1_000_000.0 + si.DAY + 3600)
        self.assertEqual((sum(c for _, c in srv.fail_hours), len(srv.fail_addrs)), (1, 1))


class PreLoginTest(Base):
    def test_per_address_limit(self):
        idle = [socket.create_connection((LO, self.port), source_address=("127.0.0.20", 0)) for _ in
                range(si.PRE_PER_KEY)]
        time.sleep(0.2)
        extra = socket.create_connection((LO, self.port), source_address=("127.0.0.20", 0))
        self.assertTrue(closed_soon(extra))
        extra.close()
        # другой адрес входит
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port, src="127.0.0.21")
        self.assertEqual(rep, 0)
        c.close()
        for s in idle:
            s.close()

    def test_total_limit(self):
        """Всего полно — новое соединение не отвергается, а вытесняет самое старое ждущее у адреса, у которого ждущих больше
        всех (Н20, часть 5в2; подробно — test_v127_socks8): всего их не больше PRE_TOTAL."""
        with mock.patch.object(si, "PRE_TOTAL", 3):
            idle = [socket.create_connection((LO, self.port), source_address=(f"127.0.0.{30 + i}", 0))
                    for i in range(3)]
            time.sleep(0.2)
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port, src="127.0.0.40")
            self.assertEqual(rep, 0)
            self.assertTrue(closed_soon(idle[0]))
            self.assertEqual(self.box.call(lambda: self.box.srv.pre_total), 2)
            c.close()
            for s in idle:
                s.close()

    def test_handshake_deadline(self):
        """Соединение, которое молчит, закрывается по сроку до логина: пустые соединения вход не занимают."""
        with mock.patch.object(si, "HANDSHAKE_SECS", 0.4):
            c = socket.create_connection((LO, self.port))
            c.sendall(b"\x05")
            t = time.monotonic()
            self.assertTrue(closed_soon(c, 3))
            self.assertLess(time.monotonic() - t, 2.5)
            c.close()
        time.sleep(0.1)
        self.assertEqual(self.box.call(lambda: (self.box.srv.pre_total, dict(self.box.srv.pre))), (0, {}))

    def test_sessions_cap(self):
        with mock.patch.object(si, "SESSIONS_MAX", 1):
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
            extra = socket.create_connection((LO, self.port))
            self.assertTrue(closed_soon(extra))
            extra.close()
            c.close()


# ===================================================================================== «Принимать подключения» (С27)
class AcceptTest(Base):
    ACCEPT = {"internet": True, "local": False}

    def test_local_refused_without_a_byte(self):
        c = socket.create_connection((LO, self.port), timeout=5)
        c.sendall(b"\x05\x01\x02")
        self.assertTrue(closed_soon(c))
        c.close()
        self.assertEqual(self.box.call(self.box.srv.stats)["refused_from"], 1)

    def test_box_cleared_closes_open_connections(self):
        """Снятая галочка — сразу: открытое соединение с адреса этого вида обрывается."""
        self.assertTrue(self.box.write(self.cfg(accept={"internet": True, "local": True}))["ok"])
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        self.assertEqual(self.roundtrip(c), b"hello")
        idle = socket.create_connection((LO, self.port))      # и то, что ещё до логина
        time.sleep(0.1)
        r = self.box.write(self.cfg(accept={"internet": True, "local": False}))
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(r["dropped"], 2)
        self.assertTrue(closed_soon(c))
        self.assertTrue(closed_soon(idle))
        c.close()
        idle.close()

    def test_what_is_local(self):
        own = frozenset({"203.0.113.5"})
        for ip in ("127.0.0.1", "127.9.9.9", "10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "100.64.0.1",
                   "100.127.255.254", "::1", "fd00::1", "fc00::1", "fe80::1", "203.0.113.5"):
            self.assertTrue(si.is_local(ip, own), ip)
        for ip in ("8.8.8.8", "172.32.0.1", "172.15.255.255", "100.128.0.1", "192.169.0.1", "2001:db8::1",
                   "203.0.113.6", "11.0.0.1", "not-an-ip"):
            self.assertFalse(si.is_local(ip, own), ip)

    def test_mapped_address_is_the_ipv4_one(self):
        """Двойной сокет IPv6 видит IPv4 как ::ffff:a.b.c.d — «откуда» решается по настоящему IPv4."""
        self.assertEqual(si.peer_ip(("::ffff:127.0.0.1", 1, 0, 0)), "127.0.0.1")
        self.assertEqual(si.peer_ip(("fe80::1%eth0", 1, 0, 2)), "fe80::1")
        self.assertTrue(si.is_local(si.peer_ip(("::ffff:192.168.0.5", 1, 0, 0))))
        self.assertFalse(si.is_local(si.peer_ip(("::ffff:8.8.8.8", 1, 0, 0))))

    def test_internet_only_and_local_only(self):
        c = si.Conf(self.cfg(accept={"internet": True, "local": False}))
        self.assertTrue(c.allowed("8.8.8.8") and c.allowed("2001:db8::1"))
        self.assertFalse(c.allowed("127.0.0.1") or c.allowed("192.168.1.2") or c.allowed("fe80::1"))
        c = si.Conf(self.cfg(accept={"internet": False, "local": True}, own=["203.0.113.5"]))
        self.assertFalse(c.allowed("8.8.8.8") or c.allowed("2001:db8::1"))
        self.assertTrue(c.allowed("127.0.0.1") and c.allowed("203.0.113.5") and c.allowed("fd12::3"))


# ===================================================================================== IPv6 назначения и запреты
class TargetTest(Base):
    NAMES = {"v6only.test": {"AAAA": ["2001:db8::5"]}, "both.test": {"A": [SITE], "AAAA": ["2001:db8::6"]},
             "inside.test": {"A": [A3]}}

    def test_ipv6_destination_is_0x08(self):
        c, m, st = hello(self.port, "anna", "pw-anna-1234567890ab")
        rep, _ = request(c, 1, "2001:db8::1", 443, atyp=4)
        c.close()
        self.assertEqual(rep, si.REP_ATYP)

    def test_ipv6_only_name_is_0x08(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "v6only.test", 443)
        c.close()
        self.assertEqual(rep, si.REP_ATYP)

    def test_ipv6_literal_as_a_name_is_0x08(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "[2001:db8::1]", 443)
        c.close()
        self.assertEqual(rep, si.REP_ATYP)

    def test_name_with_both_goes_by_ipv4(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "both.test", self.echo.port)
        self.assertEqual(rep, 0)
        self.assertEqual(self.roundtrip(c), b"hello")
        c.close()

    def test_unknown_name_is_0x04_without_an_aaaa_query(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "nowhere.test", 443)
        c.close()
        self.assertEqual(rep, si.REP_HOST)
        self.assertEqual([q[3] for q in self.dns.asked if q[2] == "nowhere.test"], [1])

    def test_own_subnet_is_not_allowed(self):
        """Пользователи не видят друг друга и сам вход: адрес подсети пользователей — 0x02, и по имени тоже."""
        for host in (A3, "inside.test"):
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", host, self.echo.port)
            c.close()
            self.assertEqual(rep, si.REP_NOT_ALLOWED, host)

    def test_loopback_multicast_and_zero_not_allowed(self):
        """Петля входа, «этот хост», групповые и служебные — 0x02 (список как у людей, без подмены тестов)."""
        real = tuple(si.ipaddress.ip_network(n) for n in ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"))
        with mock.patch.object(si, "DENY_ALWAYS", real):
            for host in (SITE, "224.0.0.1", "0.0.0.1", "255.255.255.255"):
                c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", host, self.echo.port)
                c.close()
                self.assertEqual(rep, si.REP_NOT_ALLOWED, host)
        self.assertEqual(self.echo.tcp_from, [])

    def test_refused_port_is_0x05(self):
        s = socket.socket()
        s.bind((SITE, 0))
        port = s.getsockname()[1]
        s.close()
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, port)
        c.close()
        self.assertEqual(rep, si.REP_REFUSED)


class DenyListTest(unittest.TestCase):
    def test_module_list(self):
        """Настоящий список запретов модуля: петля, «этот хост», групповые и служебные; и своя подсеть."""
        nets = {str(n) for n in si.DENY_ALWAYS}
        self.assertTrue({"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"} <= nets)
        c = si.Conf(users_cfg({"a": ("pw-a-123456789012345", A1)}))
        for ip in ("127.0.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", A3):
            self.assertTrue(c.denied(ip), ip)
        self.assertFalse(c.denied("8.8.8.8"))


# ===================================================================================== имена (С29)
class DnsTest(Base):
    NAMES = {"tc.test": {"A": [SITE], "tc": True}, "slow.test": {"A": [SITE]}}

    def test_names_asked_from_the_users_address(self):
        """Имя спрашивается с адреса пользователя — его путём через маршрутизатор, а не с адреса входа."""
        for login, pw in (("anna", "pw-anna-1234567890ab"), ("bot", "pw-bot-1234567890abcd")):
            c, rep = connect(self.port, login, pw, "site.test", self.echo.port)
            self.assertEqual(rep, 0)
            self.assertEqual(self.roundtrip(c), b"hello")
            c.close()
        self.assertEqual([(q[1], q[2]) for q in self.dns.asked], [(A1, "site.test"), (A2, "site.test")])

    def test_cache_is_per_user(self):
        for _ in range(3):
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
            c.close()
        self.assertEqual(len(self.dns.asked), 1)

    def test_truncated_answer_over_tcp_from_the_users_address(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "tc.test", self.echo.port)
        self.assertEqual(rep, 0)
        c.close()
        self.assertEqual([(q[0], q[1]) for q in self.dns.asked], [("udp", A1), ("tcp", A1)])

    def test_silent_server_then_the_next(self):
        second = FakeDns("127.0.0.54", self.dns_port, {"site.test": {"A": [SITE]}})
        self.addCleanup(second.close)
        self.dns.silent = True
        with mock.patch.object(si, "DNS_SECS", 0.3):
            self.assertTrue(self.box.write(self.cfg(dns=["127.0.0.53", "127.0.0.54"]))["ok"])
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
            c.close()
        self.assertEqual(rep, 0)
        self.assertEqual([q[1] for q in second.asked], [A1])

    def test_no_dns_servers(self):
        self.assertTrue(self.box.write(self.cfg(dns=[]))["ok"])
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
        c.close()
        self.assertEqual(rep, si.REP_HOST)

    def test_same_name_at_once_is_asked_once(self):
        self.dns.silent = True
        outs = []

        def one():
            c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
            outs.append(rep)
            c.close()
        ths = [threading.Thread(target=one) for _ in range(4)]
        for t in ths:
            t.start()
        time.sleep(0.5)
        self.dns.silent = False
        for t in ths:
            t.join(15)
        self.assertEqual(outs, [0] * 4)
        firsts = [q for q in self.dns.asked if q[0] == "udp"]
        self.assertLessEqual(len(firsts), 2)          # один запрос и, может быть, его повтор — но не четыре

    def test_bad_names(self):
        for host in ("a..b", "-" * 64 + ".test", "a b.test", "x" * 254):
            with self.assertRaises(si.Refuse, msg=host):
                si.dns_name(host)
        self.assertEqual(si.dns_name("Пример.РФ."), "xn--e1afmkfd.xn--p1ai")
        self.assertEqual(si.dns_name("Site.Test."), "site.test")

    def test_answer_parsing(self):
        qid, q = si.dns_query("site.test", 1)
        r = self.dns.answer(q, False)
        self.assertEqual(si.dns_answer(r, qid, 1)[:2], ([SITE], 60))
        with self.assertRaises(ValueError):
            si.dns_answer(r, (qid + 1) % 65536, 1)
        with self.assertRaises(ValueError):
            si.dns_answer(r[:20], qid, 1)
        for cut in range(12, len(r)):
            try:
                si.dns_answer(r[:cut], qid, 1)
            except (ValueError, IndexError, struct.error):
                pass


# ===================================================================================== UDP ASSOCIATE
def udp_pkt(host, port, data):
    if host.replace(".", "").isdigit():
        return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port) + data
    return b"\x00\x00\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port) + data


class UdpTest(Base):
    def assoc(self, login, pw, src=LO, cport=0):
        c, m, st = hello(self.port, login, pw, src)
        self.assertEqual(st, b"\x01\x00")
        rep, bnd = request(c, 3, "0.0.0.0", cport, atyp=1)
        self.assertEqual(rep, 0)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((src, cport))
        u.settimeout(3)
        return c, u, bnd

    def test_udp_through_the_users_address(self):
        c, u, bnd = self.assoc("anna", "pw-anna-1234567890ab")
        self.assertEqual(bnd, (LO, self.port))         # тот же номер порта, что TCP
        u.sendto(udp_pkt(SITE, self.echo.port, b"ping"), bnd)
        d, _ = u.recvfrom(2048)
        self.assertEqual(d, b"\x00\x00\x00\x01" + socket.inet_aton(SITE) + struct.pack("!H", self.echo.port) + b"ping")
        u.sendto(udp_pkt("site.test", self.echo.port, b"named"), bnd)
        d, _ = u.recvfrom(2048)
        self.assertTrue(d.endswith(b"named"))
        self.assertEqual(set(self.echo.udp_from), {A1})
        self.assertEqual([q[1] for q in self.dns.asked], [A1])
        u.close()
        c.close()

    def test_association_ends_with_its_tcp(self):
        c, u, bnd = self.assoc("anna", "pw-anna-1234567890ab")
        u.sendto(udp_pkt(SITE, self.echo.port, b"1"), bnd)
        u.recvfrom(2048)
        c.close()
        time.sleep(0.3)
        u.sendto(udp_pkt(SITE, self.echo.port, b"2"), bnd)
        with self.assertRaises(socket.timeout):
            u.settimeout(0.6)
            u.recvfrom(2048)
        u.close()
        self.assertEqual(len(self.echo.udp_from), 1)

    def test_other_sender_address_is_dropped(self):
        c, u, bnd = self.assoc("anna", "pw-anna-1234567890ab", src="127.0.0.50")
        x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        x.bind(("127.0.0.51", 0))
        x.sendto(udp_pkt(SITE, self.echo.port, b"intruder"), bnd)
        time.sleep(0.3)
        self.assertEqual(self.echo.udp_from, [])
        x.close()
        u.close()
        c.close()

    def test_two_logins_from_one_address_never_mixed(self):
        """Две программы на одном адресе (127.0.0.1), обе «с любого порта»: датаграмма не уходит с адреса чужого
        пользователя — пока непонятно, чья она, она отбрасывается. Вместе они не ждут — их разводит очередь (Ч6.09,
        test_v127_ch5); здесь очередь обойдена: второй слой держит и без неё."""
        srv = self.box.srv
        with mock.patch.object(srv, "do_assoc", lambda s, cport: srv._open_assoc(s, cport, (s.ip, srv.main))):
            c1, u1, bnd = self.assoc("anna", "pw-anna-1234567890ab", src="127.0.0.60")
            c2, u2, _ = self.assoc("bot", "pw-bot-1234567890abcd", src="127.0.0.60")
        u2.sendto(udp_pkt(SITE, self.echo.port, b"bot"), bnd)
        time.sleep(0.3)
        self.assertEqual(self.echo.udp_from, [])
        self.assertGreaterEqual(self.box.call(self.box.srv.stats)["udp_ambiguous"], 1)
        for s in (u1, u2, c1, c2):
            s.close()

    def test_explicit_ports_tell_them_apart(self):
        p1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        p1.bind(("127.0.0.61", 0))
        port1 = p1.getsockname()[1]
        p1.close()
        c1, u1, bnd = self.assoc("anna", "pw-anna-1234567890ab", src="127.0.0.61", cport=port1)
        c2, u2, _ = self.assoc("bot", "pw-bot-1234567890abcd", src="127.0.0.61")
        u2.sendto(udp_pkt(SITE, self.echo.port, b"bot"), bnd)
        u2.recvfrom(2048)
        u1.sendto(udp_pkt(SITE, self.echo.port, b"anna"), bnd)
        u1.recvfrom(2048)
        self.assertEqual(self.echo.udp_from, [A2, A1])
        for s in (u1, u2, c1, c2):
            s.close()

    def test_udp_ipv6_and_own_subnet_dropped(self):
        inside = Echo(A3)                              # «сосед» в подсети пользователей: ему — ничего
        self.addCleanup(inside.close)
        c, u, bnd = self.assoc("anna", "pw-anna-1234567890ab")
        u.sendto(b"\x00\x00\x00\x04" + bytes(16) + struct.pack("!H", 53) + b"x", bnd)
        u.sendto(udp_pkt(A3, inside.port, b"x"), bnd)
        u.sendto(b"\x00\x00\x01\x01" + socket.inet_aton(SITE) + struct.pack("!H", self.echo.port) + b"frag", bnd)
        time.sleep(0.3)
        self.assertEqual((self.echo.udp_from, inside.udp_from), ([], []))
        u.close()
        c.close()

    def test_bnd_behind_cloud_nat(self):
        """Ответ на UDP ASSOCIATE: адрес, на который подключились; частный адрес клиенту из интернета (облако с NAT) — нули:
        клиент шлёт на адрес прокси."""
        self.assertEqual(si.bnd_for("203.0.113.5", "198.51.100.1"), "203.0.113.5")
        self.assertEqual(si.bnd_for("10.0.0.5", "198.51.100.1", frozenset({"10.0.0.5"})), "0.0.0.0")
        self.assertEqual(si.bnd_for("10.0.0.5", "10.0.0.9"), "10.0.0.5")
        self.assertEqual(si.bnd_for("127.0.0.1", "127.0.0.1"), "127.0.0.1")
        self.assertEqual(si.bnd_for("fd00::5", "2001:db8::1"), "::")
        self.assertEqual(si.addr_bytes("::"), b"\x04" + bytes(16))


# ===================================================================================== настройки на ходу
class ReloadTest(Base):
    def test_removed_user_cut_others_untouched(self):
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        b, _ = connect(self.port, "bot", "pw-bot-1234567890abcd", SITE, self.echo.port)
        self.assertEqual(self.roundtrip(a), b"hello")
        r = self.box.write(self.cfg({"bot": self.USERS["bot"]}))
        self.assertEqual((r["ok"], r["users"], r["dropped"]), (True, 1, 1))
        self.assertTrue(closed_soon(a))
        self.assertEqual(self.roundtrip(b, b"still"), b"still")
        a.close()
        b.close()

    def test_new_password_cuts(self):
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        users = dict(self.USERS, anna=("new-pw-anna-123456789", A1))
        r = self.box.write(self.cfg(users))
        self.assertEqual(r["dropped"], 1)
        self.assertTrue(closed_soon(a))
        a.close()

    def test_same_passwords_written_again_cut_nobody(self):
        """Панель пишет файл заново (другой пользователь добавлен): у прежних — та же соль и хеш, никого не обрывает."""
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        with open(self.box.conf) as f:
            old = json.load(f)
        users = dict(self.USERS, new=("pw-new-1234567890abcd", A3))
        cfg = si.build_config([{"login": k, "password": v[0], "addr": v[1]} for k, v in users.items()], NET,
                              dns=["127.0.0.53"], old=old)
        self.assertEqual(cfg["users"]["anna"], old["users"]["anna"])
        r = self.box.write(cfg)
        self.assertEqual((r["users"], r["dropped"]), (3, 0))
        self.assertEqual(self.roundtrip(a, b"alive"), b"alive")
        a.close()

    def test_new_address_cuts(self):
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        users = dict(self.USERS, anna=("pw-anna-1234567890ab", A3))
        with open(self.box.conf) as f:
            old = json.load(f)
        cfg = si.build_config([{"login": k, "password": v[0], "addr": v[1]} for k, v in users.items()], NET,
                              dns=["127.0.0.53"], old=old)
        self.assertEqual(self.box.write(cfg)["dropped"], 1)
        self.assertTrue(closed_soon(a))
        a.close()

    def test_udp_association_of_a_removed_user_ends(self):
        c, m, st = hello(self.port, "anna", "pw-anna-1234567890ab")
        rep, bnd = request(c, 3, "0.0.0.0", 0, atyp=1)
        self.box.write(self.cfg({"bot": self.USERS["bot"]}))
        self.assertTrue(closed_soon(c))
        c.close()
        self.assertEqual(self.box.call(lambda: (len(self.box.srv.binds), dict(self.box.srv.waiting),
                                                dict(self.box.srv.groups))), (0, {}, {}))

    def test_broken_file_keeps_the_old(self):
        with open(self.box.conf, "w") as f:
            f.write("{broken")
        r = self.box.call(self.box.srv.reload)
        self.assertFalse(r["ok"])
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        self.assertEqual(rep, 0)
        c.close()

    def test_new_dns_servers_forget_names(self):
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
        c.close()
        self.box.write(self.cfg(dns=["127.0.0.53", "127.0.0.53"]))
        c, rep = connect(self.port, "anna", "pw-anna-1234567890ab", "site.test", self.echo.port)
        c.close()
        self.assertEqual(len(self.dns.asked), 2)


class ConfTest(unittest.TestCase):
    def test_bad_users_skipped(self):
        good = si.hash_password("pw-good-12345678901")
        d = {"version": si.VERSION, "subnet": NET, "users": {
            "ok": dict(good, addr=A1), "outside": dict(good, addr="10.0.0.2"), "dup": dict(good, addr=A1),
            "badhash": {"salt": "zz", "hash": "x", "addr": A2}, "nohash": {"addr": A3}, "v6": dict(good, addr="::1")}}
        c = si.Conf(d)
        self.assertEqual(list(c.users), ["ok"])

    def test_broken_files(self):
        for d in ({"version": 99}, [], {"version": si.VERSION, "subnet": "fd00::/64"},
                  {"version": si.VERSION, "dns": ["2001:db8::1"]}, {"version": si.VERSION, "own": ["x"]}):
            with self.assertRaises((ValueError, TypeError), msg=d):
                si.Conf(d)

    def test_accept_defaults_and_strict_true(self):
        c = si.Conf({"version": si.VERSION})
        self.assertTrue(c.internet and c.local)
        c = si.Conf({"version": si.VERSION, "accept": {"internet": "no", "local": 1}})
        self.assertFalse(c.internet or c.local)        # только настоящее true включает

    def test_file_is_private(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "input.json")
            si.write_config(p, si.build_config([{"login": "a", "password": "pw-a-12345678901234", "addr": A1}], NET))
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            with open(p) as f:
                text = f.read()
            self.assertNotIn("pw-a-12345678901234", text)
        finally:
            shutil.rmtree(d)

    def test_hash(self):
        h = si.hash_password("secret-pass-1")
        self.assertEqual(si.digest(h["salt"], b"secret-pass-1"), h["hash"])
        self.assertNotEqual(si.hash_password("secret-pass-1")["salt"], h["salt"])


# ===================================================================================== порт от панели (С25)
class HandoverTest(Base):
    def test_listen_through_the_control_socket(self):
        t, u, port = same_port_pair()
        r = si.control(self.box.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
        t.close()
        u.close()
        self.assertEqual((r["ok"], r["tcp"], r["udp"]), (True, [port], [port]))
        c, rep = connect(port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        self.assertEqual(self.roundtrip(c), b"hello")
        c.close()

    def test_new_port_keeps_open_connections(self):
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        t, u, port = same_port_pair()
        si.control(self.box.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
        t.close()
        u.close()
        self.assertEqual(self.roundtrip(a, b"kept"), b"kept")
        with self.assertRaises(OSError):
            socket.create_connection((LO, self.port), timeout=2).close()
        b, rep = connect(port, "bot", "pw-bot-1234567890abcd", SITE, self.echo.port)
        self.assertEqual(rep, 0)
        a.close()
        b.close()

    def test_same_sockets_again_change_nothing(self):
        """Панель передала те же сокеты ещё раз (после своего перезапуска у неё их нет; стоит проверить — шлёт снова):
        связки UDP и соединения живут."""
        t, u, port = same_port_pair()
        si.control(self.box.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
        c, m, st = hello(port, "anna", "pw-anna-1234567890ab")
        rep, bnd = request(c, 3, "0.0.0.0", 0, atyp=1)
        before = self.box.call(lambda: [id(x) for x in self.box.srv.tcp + self.box.srv.udp])
        r = si.control(self.box.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
        self.assertEqual(self.box.call(lambda: [id(x) for x in self.box.srv.tcp + self.box.srv.udp]), before)
        t.close()
        u.close()
        self.assertEqual((r["tcp"], r["udp"]), ([port], [port]))
        self.assertFalse(closed_soon(c, 0.3))
        c.close()

    def test_port_change_ends_udp_associations_of_the_old_port(self):
        c, m, st = hello(self.port, "anna", "pw-anna-1234567890ab")
        rep, bnd = request(c, 3, "0.0.0.0", 0, atyp=1)
        uc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uc.bind((LO, 0))
        uc.sendto(udp_pkt(SITE, self.echo.port, b"x"), bnd)
        uc.settimeout(3)
        uc.recvfrom(2048)
        t, u, port = same_port_pair()
        si.control(self.box.ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
        t.close()
        u.close()
        self.assertTrue(closed_soon(c))
        c.close()
        uc.close()

    def test_bad_handed_sockets_refused(self):
        r, w = os.pipe()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)      # не слушает
        ans = si.control(self.box.ctl, {"op": "listen"}, [r, s.fileno()])
        os.close(r)
        os.close(w)
        s.close()
        self.assertEqual((ans["tcp"], ans["udp"]), ([], []))

    def test_stats_and_unknown_op(self):
        a, _ = connect(self.port, "anna", "pw-anna-1234567890ab", SITE, self.echo.port)
        s = si.control(self.box.ctl, {"op": "stats"})
        self.assertEqual((s["ok"], s["online"], s["users"], s["tcp"]), (True, 1, 2, [self.port]))
        self.assertFalse(si.control(self.box.ctl, {"op": "nope"})["ok"])
        self.assertFalse(si.control(self.box.ctl, ["listen"])["ok"])
        a.close()

    def test_reload_through_the_control_socket(self):
        si.write_config(self.box.conf, self.cfg({"bot": self.USERS["bot"]}))
        self.assertEqual(si.control(self.box.ctl, {"op": "reload"})["users"], 1)

    @unittest.skipUnless(os.geteuid() == 0, "нужен root: другой пользователь подключается к сокету управления")
    def test_control_refuses_another_user(self):
        """Сокет управления слушает только своего пользователя (и root): даже если до файла добрались (права папки
        сломаны), порт и пользователей не передать."""
        os.chmod(self.box.dir, 0o755)
        os.chmod(self.box.ctl, 0o777)
        code = ("import sys; sys.path.insert(0, %r); from app import socksinput as si"
                "\ntry:\n    print(repr(si.control(%r, {'op': 'stats'})))\nexcept OSError:\n    print('None')"
                % (ROOT, self.box.ctl))
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=20,
                             preexec_fn=lambda: (os.setgid(65534), os.setuid(65534)))
        self.assertEqual(out.stdout.strip(), "None", out.stderr)

    def test_control_socket_is_private(self):
        self.assertEqual(os.stat(self.box.ctl).st_mode & 0o077, 0)

    def test_long_path(self):
        """Путь к сокету длиннее предела адреса Unix (папка установки глубоко, панель видит её через /proc/1/root)."""
        deep = os.path.join(self.box.dir, *(["d" * 40] * 3))
        os.makedirs(deep)
        link = os.path.join(deep, "ctl.sock")
        os.link(self.box.ctl, link)
        self.assertGreater(len(link), 108)
        self.assertTrue(si.control(link, {"op": "stats"})["ok"])

    def test_listen_sockets(self):
        """Сокеты для передачи: TCP слушает, UDP на том же порту; без IPv6 в ядре — IPv4."""
        p = Echo().port
        socks = si.listen_sockets(0)
        try:
            kinds = sorted(s.type for s in socks)
            self.assertEqual(kinds, sorted([socket.SOCK_STREAM, socket.SOCK_DGRAM]))
            self.assertTrue(all(s.family in (socket.AF_INET, socket.AF_INET6) for s in socks))
        finally:
            for s in socks:
                s.close()
        self.assertTrue(p)


class ProgramTest(unittest.TestCase):
    """Настоящий процесс `python3 -m app.socksinput`: порт — от «панели», пользователи — SIGHUP."""

    def test_process(self):
        d = tempfile.mkdtemp()
        echo = Echo()
        proc = None
        try:
            conf, ctl = os.path.join(d, "input.json"), os.path.join(d, "ctl.sock")
            si.write_config(conf, users_cfg({"anna": ("pw-anna-1234567890ab", A1)}))
            proc = subprocess.Popen([sys.executable, "-m", "app.socksinput", "--conf", conf, "--ctl", ctl,
                                     "--log", os.path.join(d, "socks.log")], cwd=ROOT)
            for _ in range(100):
                if os.path.exists(ctl):
                    break
                time.sleep(0.05)
            t, u, port = same_port_pair()
            r = si.control(ctl, {"op": "listen"}, [t.fileno(), u.fileno()])
            t.close()
            u.close()
            self.assertEqual(r["tcp"], [port])
            c, rep = connect(port, "anna", "pw-anna-1234567890ab", SITE, echo.port)
            self.assertEqual(rep, si.REP_NOT_ALLOWED)       # петля закрыта по-настоящему
            c.close()
            si.write_config(conf, users_cfg({"bob": ("pw-bob-1234567890abc", A2)}))
            proc.send_signal(__import__("signal").SIGHUP)
            for _ in range(100):
                if si.control(ctl, {"op": "stats"})["reloads"]:
                    break
                time.sleep(0.05)
            c, m, st = hello(port, "anna", "pw-anna-1234567890ab")
            self.assertEqual(st, b"\x01\x01")
            c.close()
            c, m, st = hello(port, "bob", "pw-bob-1234567890abc")
            self.assertEqual(st, b"\x01\x00")
            c.close()
        finally:
            if proc:
                proc.terminate()
                proc.wait(10)
            echo.close()
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
