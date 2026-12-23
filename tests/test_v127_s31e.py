"""Свои выходы SOCKS5 — программа (1.27.0, этап 3.1, часть 3а; app/socksout.py и общий потолок памяти app/tcpmem.py).

Программа — настоящая, в своём цикле asyncio на петле; прокси — свой, с капризами настоящих (проглатывает пачку, молчит,
отказывает, обрывает); «сайт» 198.51.100.7 — эхо на петле, куда прокси ведёт всех. tproxy без root нет, поэтому куда шёл
клиент, подсказывает тест (site_of). Настоящая дорога — метка, таблица `local`, tproxy, UDP с адреса сайта — в своей сети
(`unshare -n`, только root): RealRoadTest запускает этот же файл. Каждая защита — с ломкой."""
import asyncio
import contextlib
import errno
import fcntl
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import socks, socksinput, tcpmem  # noqa: E402
from app import socksout as so  # noqa: E402

LO, SITE = "127.0.0.1", "198.51.100.7"
USER, PW = "alice", "s3cret"
INNER = os.environ.get("AWGR_S31E_INNER") == "1"


def recvn(c, n, timeout=5.0):
    """Ровно n байт или сколько пришло до конца; обрыв — исключение."""
    c.settimeout(timeout)
    b = b""
    while len(b) < n:
        part = c.recv(min(1 << 20, n - len(b)))
        if not part:
            break
        b += part
    return b


def ending(c, timeout=5.0) -> str:
    """Чем кончилось соединение: eof, reset или silent; всё недочитанное — прочь."""
    c.settimeout(timeout)
    try:
        while c.recv(1 << 20):
            pass
        return "eof"
    except ConnectionResetError:
        return "reset"
    except socket.timeout:
        return "silent"


def until(fn, timeout=5.0, what="condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        r = fn()
        if r:
            return r
        time.sleep(0.01)
    raise AssertionError(f"not in {timeout} s: {what}")


def rst(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


class Proxy:
    """Прокси SOCKS5 для тестов. mode: ok | swallow (прочитал всё разом, понял только приветствие — как microsocks) | refuse |
    nologin | silent | drop (закрыл после выбора входа) | anon (логин не спрашивает, даже если предложен только он). wait —
    сколько идёт до сайта, pause — между выбором входа и ответом на логин. site(сокет, куда) — «сайт», по умолчанию эхо."""

    def __init__(self, auth=True, mode="ok", wait=0.0, site=None, host=LO, port=0, pause=0.0):
        self.auth, self.mode, self.wait, self.site, self.pause = auth, mode, wait, site or self.echo, pause
        self.t = socket.socket()
        self.t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.t.bind((host, port))
        self.t.listen(512)
        self.u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.u.bind((host, 0))
        self.host, self.port = self.t.getsockname()
        self.bursts, self.asked, self.logins, self.early = [], [], [], []     # сколько байт пришло разом, куда, кто, лишнее
        self.conns, self.grams, self.assoc, self.stop, self.tail = [], [], [], False, b""     # tail — чем дополнить ответ UDP
        self.threads = [threading.Thread(target=self.accept, daemon=True), threading.Thread(target=self.udp, daemon=True)]
        for t in self.threads:
            t.start()

    def accept(self):
        self.t.settimeout(0.1)
        while not self.stop:
            try:
                c, _ = self.t.accept()
            except OSError:
                continue
            c.settimeout(10)
            self.conns.append(c)
            t = threading.Thread(target=self.run, args=(c,), daemon=True)
            self.threads.append(t)
            t.start()

    def run(self, c):
        with contextlib.suppress(OSError, IndexError):
            self.talk(c)

    def talk(self, c):
        b = c.recv(4096)
        self.bursts.append(len(b))
        if self.mode == "silent":
            return
        want = 2 if self.auth else 0
        if self.mode == "anon" and len(b) > 2 + b[1]:
            c.sendall(b"\x05\x00\x05\x07\x00\x01" + bytes(6))       # логин принял за запрос
            return
        if want not in b[2:2 + b[1]] and self.mode != "anon":
            c.sendall(b"\x05\xff")
            return
        c.sendall(bytes([5, want]))
        b = b[2 + b[1]:] if self.mode != "swallow" else b""
        if self.mode == "drop" and b:
            c.close()
            return
        if self.auth:
            b = b or c.recv(4096)
            n = b[1]
            m = b[2 + n]
            self.logins.append((b[2:2 + n], b[3 + n:3 + n + m]))
            bad = self.mode.startswith("nologin")
            time.sleep(self.pause)
            c.sendall(b"\x01" + bytes([bad]) + (b"\x05\x01\x00\x01" + bytes(6) if self.mode == "nologin+" else b""))
            if bad:
                return
            b = b[3 + n + m:]
        b = b or c.recv(4096)
        size = {1: 10, 4: 22, 3: 7 + b[4]}[b[3]]
        self.early.append(b[size:])
        to = so.of_key(b[3:size]) if b[3] != 3 else (b[5:5 + b[4]].decode(), b[-2] << 8 | b[-1])
        self.asked.append((b[1], *to))
        time.sleep(self.wait)
        if self.mode == "refuse":
            c.sendall(b"\x05\x05\x00\x01" + bytes(6))
            return
        if b[1] == 3:
            self.assoc.append(c)
            c.sendall(b"\x05\x00\x00" + so.key_of(*self.u.getsockname()))
            return
        self.site(c, to)

    @staticmethod
    def hello(c, data=b""):
        c.sendall(b"\x05\x00\x00\x01" + bytes(6) + data)

    def echo(self, c, _to):
        self.hello(c)
        while d := c.recv(65536):
            c.sendall(d)
        c.shutdown(socket.SHUT_WR)

    def udp(self):
        self.u.settimeout(0.1)
        while not self.stop:
            try:
                d, a = self.u.recvfrom(65536)
            except OSError:
                continue
            self.grams.append((a, d))
            with contextlib.suppress(OSError):
                self.u.sendto(d + self.tail, a)

    def close(self):
        self.stop = True
        for s in [self.t, *self.conns]:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
            s.close()
        for t in self.threads:
            t.join(3)
        self.u.close()


class Box:
    """Программа в своём цикле. Куда шёл клиент — self.site."""

    def __init__(self, exits, limits=None, listen=None, **conf):
        self.d = tempfile.mkdtemp(prefix="s31e-")
        self.path, self.ctl, self.hand = (os.path.join(self.d, x) for x in ("out.json", "c.sock", "h.sock"))
        self.site = (SITE, 80)
        if listen is None:
            ports: list = []
            while len(ports) < len(exits):              # свободный порт бывает и тем же, что в прошлый раз
                ports += {free_port()} - {*ports}
            listen = [{"port": q, "exit": u} for q, u in zip(ports, exits)]
        self.conf = {"version": 1, "exits": exits, "limits": limits or {}, "listen": listen, "beat": os.path.join(self.d, "beat"), **conf}
        self.write()
        self.patches = [] if INNER else [mock.patch.object(so, "transparent", lambda s: None),
                                         mock.patch.object(so, "site_of", lambda s: self.site)]
        for p in self.patches:
            p.start()
        self.logged: list = []
        self.patches.append(mock.patch.object(so, "log", self.logged.append))
        self.patches[-1].start()
        self.loop = so.LOOP = asyncio.new_event_loop()
        self.prog = so.Program(self.path, self.ctl, self.hand)
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.failed = self.do(self.prog.start)

    def write(self):
        with open(self.path, "w") as f:
            json.dump(self.conf, f)

    def do(self, fn, *a):
        """fn в потоке программы."""
        out, done = [], threading.Event()

        def run():
            try:
                out.append((fn(*a), None))
            except BaseException as e:  # noqa: BLE001
                out.append((None, e))
            done.set()
        self.loop.call_soon_threadsafe(run)
        if not done.wait(10):
            raise AssertionError("the program's loop is stuck")
        r, e = out[0]
        if e:
            raise e
        return r

    def ask(self, **msg):
        return socksinput.control(self.ctl, msg)

    def reload(self, **conf):
        self.conf.update(conf)
        self.write()
        return self.ask(op="reload")

    def port(self, i=0):
        return self.conf["listen"][i]["port"]

    def connect(self, i=0, host=LO):
        c = socket.create_connection((LO, self.port(i)), timeout=5, source_address=(host, 0))
        return c

    def stat(self, uid="e1"):
        return self.ask(op="stats")["exits"][uid]

    def close(self):
        try:
            self.do(self.prog.close)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(5)
            self.loop.close()
            for p in reversed(self.patches):
                p.stop()
            so.LOOP = None
            shutil.rmtree(self.d, ignore_errors=True)


def free_port():
    with socket.socket() as t, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
        t.bind((LO, 0))
        with contextlib.suppress(OSError):
            u.bind(t.getsockname())
        return t.getsockname()[1]


def exit_(p, **kw):
    return {"ip": p.host, "port": p.port, **({"user": USER, "password": PW} if p.auth else {}), "burst": True, **kw}


class Case(unittest.TestCase):
    def proxy(self, *a, **kw):
        p = Proxy(*a, **kw)
        self.addCleanup(p.close)
        return p

    def box(self, exits, *a, **kw):
        if isinstance(exits, Proxy):
            exits = {"e1": exit_(exits)}
        self.unbox()                          # цикл у программы один на процесс
        b = self.b = Box(exits, *a, **kw)
        self.addCleanup(self.unbox)
        return b

    b = None

    def unbox(self):
        b, self.b = self.b, None
        if b is not None:
            b.close()

    def conn(self, b, i=0, host=LO):
        c = b.connect(i, host)
        self.addCleanup(c.close)
        return c

    def turned_away(self, b, **kw):
        """Новое соединение сброшено. Сброс может обогнать и само «соединилось»."""
        try:
            c = self.conn(b, **kw)
        except ConnectionResetError:
            return
        self.assertEqual(ending(c), "reset")

    def says(self, c, data=b"hello"):
        c.sendall(data)
        self.assertEqual(recvn(c, len(data)), data)


# --------------------------------------------------------------------------------- рукопожатие
class HandshakeTest(Case):
    def test_one_go(self):
        """Приветствие, логин и запрос — одной отправкой; первые байты приложения — только после ответа."""
        p = self.proxy(wait=0.2)
        b = self.box(p)
        c = self.conn(b)
        self.says(c)
        self.assertEqual(p.asked, [(1, SITE, 80)])
        self.assertEqual(p.logins, [(USER.encode(), PW.encode())])
        self.assertEqual(p.bursts, [3 + 3 + len(USER) + len(PW) + 10])
        self.assertEqual(p.early, [b""], "the app's bytes went along with the request")
        self.assertTrue(b.stat()["burst"])

    def test_one_go_without_a_login(self):
        p = self.proxy(auth=False)
        b = self.box(p)
        self.says(self.conn(b))
        self.assertEqual(p.bursts, [3 + 10])
        self.assertEqual(p.early, [b""])

    def test_step_by_step(self):
        """Панель ещё не знает, понимает ли прокси пачку, — по шагам."""
        p = self.proxy()
        b = self.box({"e1": exit_(p, burst=None)})
        self.says(self.conn(b))
        self.assertEqual(p.bursts, [4])
        self.assertEqual(p.asked, [(1, SITE, 80)])

    def test_login_is_optional_step_by_step(self):
        """Логин вписан, а прокси его не спрашивает: по шагам предлагаются оба входа."""
        p = self.proxy(auth=False)
        b = self.box({"e1": {"ip": LO, "port": p.port, "user": USER, "password": PW, "burst": True}})
        self.says(self.conn(b))
        self.assertEqual(len(p.bursts), 2)            # пачка предлагает только логин — отказ, потом по шагам
        self.assertFalse(b.stat()["burst"])
        p = self.proxy(auth=False, mode="anon")       # выбрал «без пароля», хотя не предлагали, и принял логин за запрос
        b = self.box({"e1": {"ip": LO, "port": p.port, "user": USER, "password": PW, "burst": True}})
        self.says(self.conn(b))

    def test_swallowed(self):
        """Прокси прочитал пачку и понял только приветствие (microsocks): соединение открывается по шагам, следующие — сразу по
        шагам."""
        with mock.patch.multiple(so, BURST_SECS=0.15, BURST_SLOW=0.15):
            for auth in (True, False):
                p = self.proxy(auth=auth, mode="swallow")
                b = self.box(p)
                self.says(self.conn(b))
                self.assertFalse(b.stat()["burst"])
                self.assertEqual(len(p.bursts), 2)
                self.says(self.conn(b))
                self.assertEqual((len(p.bursts), p.bursts[-1]), (3, 4 if auth else 3))

    def test_dropped(self):
        """Прокси закрыл соединение, увидев лишнее после приветствия, — то же самое."""
        p = self.proxy(mode="drop")
        b = self.box(p)
        self.says(self.conn(b))
        self.assertFalse(b.stat()["burst"])

    def test_learned_stays_until_the_proxy_changes(self):
        p = self.proxy(mode="drop")
        b = self.box(p)
        self.says(self.conn(b))
        b.reload(exits={"e1": exit_(p, down=9e9)})
        self.assertFalse(b.stat()["burst"], "a new limit made it forget")
        b.reload(exits={"e1": exit_(p, mark=0, password="other")})
        self.assertTrue(b.stat()["burst"])

    def test_slow_site_is_not_a_bad_proxy(self):
        """Вход принят, а сайт отвечает долго: ждать, а не подключаться второй раз и не отучаться от пачки."""
        with mock.patch.multiple(so, BURST_SECS=0.15, BURST_SLOW=5.0):
            p = self.proxy(wait=0.6, pause=0.05)
            b = self.box(p)
            self.says(self.conn(b))
            self.assertEqual(len(p.bursts), 1)
            self.assertTrue(b.stat()["burst"])

    def test_slow_site_without_a_login(self):
        """Без логина медленный сайт от проглоченной пачки не отличить: пробуем по шагам, но прокси винить не в чем; понимал
        пачку только что — не пробуем и этого."""
        with mock.patch.multiple(so, BURST_SLOW=0.15, BURST_QUICK=0.3):
            p = self.proxy(auth=False, wait=0.6)
            b = self.box(p)
            self.says(self.conn(b))
            self.assertEqual(len(p.bursts), 2)
            self.assertTrue(b.stat()["burst"], "a slow site made the proxy look bad")
            p.wait = 0.0
            self.says(self.conn(b))
            p.wait = 0.6
            self.says(self.conn(b))
            self.assertEqual(len(p.bursts), 4)

    def refused(self, why, p, n=1, **kw):
        b = self.box(p, **kw)
        t = time.monotonic()
        self.turned_away(b)
        self.assertLess(time.monotonic() - t, 3)
        st = b.stat()
        self.assertIn(why, st["error"])
        self.assertEqual((st["tcp"], st["fails"], len(p.bursts)), (0, 1, n))
        self.assertTrue(any(why in x for x in b.logged))
        return b

    def test_refusals(self):
        """Отказ прокси — сброс клиенту сразу, причина — панели."""
        self.refused("connection refused", self.proxy(mode="refuse"))
        self.refused("login rejected", self.proxy(mode="nologin"))
        self.refused("login rejected", self.proxy(mode="nologin+"))

    def test_timeout(self):
        with mock.patch.multiple(so, DIAL_SECS=0.4):
            self.refused("timed out", self.proxy(mode="silent"))

    def test_no_proxy(self):
        p = self.proxy()
        p.host = "127.0.0.9"
        self.refused("refused", p, 0)

    def test_error_goes_away(self):
        p = self.proxy(mode="refuse")
        b = self.refused("connection refused", p)
        p.mode = "ok"
        self.says(self.conn(b))
        self.assertIsNone(b.stat()["error"])

    def test_log_once_a_minute(self):
        p = self.proxy(mode="refuse")
        b = self.box(p)
        for _ in range(5):
            self.turned_away(b)
        self.assertEqual(sum("refused" in x for x in b.logged), 1)

    def test_bytes_right_after_the_answer(self):
        """Сайт заговорил первым, и его байты пришли вместе с ответом прокси: ни один не пропал."""
        data = os.urandom(5000)
        for ans in (b"\x01" + bytes(6), b"\x04" + bytes(18), b"\x03\x04host" + bytes(2)):
            def site(c, _to, ans=ans):
                c.sendall(b"\x05\x00\x00" + ans + data)
                c.shutdown(socket.SHUT_WR)
            for burst in (True, False):
                p = self.proxy(site=site)
                b = self.box({"e1": exit_(p, burst=burst)})
                self.assertEqual(recvn(self.conn(b), 6000), data)

    def test_old_login_is_not_for_the_new_proxy(self):
        """Прокси выхода сменили, пока связка UDP подключалась к прежнему: новый логин прежнему не уходит."""
        for burst in (False, True):
            p = self.proxy()
            b = self.box({"e1": exit_(p, burst=burst)})
            with mock.patch.object(so.Dial, "start", lambda self: None):
                d = b.do(so.Dial, b.prog.exits["e1"], so.CMD_UDP, so.key_of("0.0.0.0", 0), lambda *a: None)
            b.reload(exits={"e1": exit_(p, burst=burst, user="new", password="new", port=free_port())})
            b.do(d.start)
            until(lambda p=p: p.logins)
            self.assertEqual(p.logins, [(USER.encode(), PW.encode())])
            b.do(d.stop)


class BurstCheckTest(Case):
    """Проверка прокси панелью узнаёт, понимает ли он пачку (socks.burst_check)."""

    def test_kinds(self):
        for auth in (True, False):
            for mode, want in (("ok", True), ("refuse", True), ("swallow", False), ("silent", None)):
                p = self.proxy(auth=auth, mode=mode)
                self.assertIs(socks.burst_check(LO, p.port, *((USER, PW) if auth else ()), timeout=0.4), want, (auth, mode))
            self.assertIsNone(socks.burst_check(LO, free_port(), *((USER, PW) if auth else ())))
        p = self.proxy(mode="drop")
        self.assertIs(socks.burst_check(LO, p.port, USER, PW), False)
        p = self.proxy(auth=False)
        self.assertIs(socks.burst_check(LO, p.port, USER, PW), False)        # пачка с логином, а прокси его не спрашивает

    def test_with_the_check(self):
        """Вместе с обычной проверкой и только по просьбе; прокси, который не понял пачку, всё равно работает."""
        def site(c, _to):
            p.hello(c)
            c.recv(1000)
            c.sendall(b"tls")
        for mode, want in (("ok", True), ("swallow", False)):
            p = self.proxy(site=site, mode=mode)
            conf = {"host": LO, "port": p.port, "user": USER, "password": PW}
            with mock.patch.object(socks, "BURST_WAIT", 0.3):
                r = socks.check({**conf, "burst": True})
            self.assertEqual((r["ok"], r["burst"]), (True, want))
            n = len(p.bursts)
            self.assertNotIn("burst", socks.check(conf))
            self.assertEqual(len(p.bursts), n + 1)

    def test_from_the_network_of_the_server(self):
        class T:
            @staticmethod
            def ns(argv, input=None, timeout=None, check=True):
                return subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout)

        def site(c, _to):
            p.hello(c)
            c.recv(1000)
            c.sendall(b"tls")
        p = self.proxy(site=site)
        conf = {"port": p.port, "user": USER, "password": PW}
        self.assertIs(socks.check_in(T(), {**conf, "burst": True}, LO)["burst"], True)
        self.assertNotIn("burst", socks.check_in(T(), conf, LO))


# --------------------------------------------------------------------------------- передача
class RelayTest(Case):
    def test_big_both_ways(self):
        p = self.proxy()
        b = self.box(p)
        c = self.conn(b)
        data = os.urandom(6 << 20)
        t = threading.Thread(target=lambda: (c.sendall(data), c.shutdown(socket.SHUT_WR)))
        t.start()
        self.assertEqual(recvn(c, len(data), 20), data)
        self.assertEqual(ending(c), "eof")
        t.join()
        st = until(lambda: (s := b.stat())["tcp"] == 0 and s)
        self.assertEqual((st["up"], st["down"]), (len(data), len(data)))
        full = b.ask(op="stats")
        self.assertEqual(full["held"], 0)
        self.assertLessEqual(full["pipes"], so.PIPES_FREE)

    def test_half_close(self):
        """Клиент договорил — сайт ещё отвечает: ответ доходит целиком."""
        def site(c, _to):
            p.hello(c)
            while c.recv(65536):
                pass
            c.sendall(b"x" * 300_000)
            c.shutdown(socket.SHUT_WR)
        p = self.proxy(site=site)
        c = self.conn(self.box(p))
        c.sendall(b"req")
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(len(recvn(c, 400_000)), 300_000)

    def test_broken_by_the_site(self):
        """Сайт оборвал соединение: приложение получает всё пришедшее, потом видит обрыв, а не обычный конец."""
        size = 900_000
        for slow in (False, True):
            gone = threading.Event()

            def site(c, _to, gone=gone):
                p.hello(c)
                c.sendall(b"y" * size)
                # до программы дошло всё; у медленного клиента остаток ещё в её очередях
                until(lambda: struct.unpack("i", fcntl.ioctl(c.fileno(), termios.TIOCOUTQ, bytes(4)))[0] == 0)
                rst(c)
                gone.set()
            p = self.proxy(site=site)
            b = self.box(p)
            c = socket.socket()
            self.addCleanup(c.close)
            if slow:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32_768)
            c.connect((LO, b.port()))
            got = late = 0
            c.settimeout(5)
            with self.assertRaises(ConnectionResetError):
                while d := c.recv(30_000):
                    got += len(d)
                    late += len(d) if gone.is_set() else 0
                    if slow:
                        time.sleep(0.005)
                self.fail(f"an ordinary end after {got}")
            if slow:
                self.assertGreater(late, 50_000)
            self.assertEqual(got, size)
            until(lambda: b.stat()["tcp"] == 0)

    def test_broken_by_the_client(self):
        seen = []

        def site(c, _to):
            p.hello(c)
            c.recv(10)
            seen.append(ending(c))
        p = self.proxy(site=site)
        b = self.box(p)
        c = b.connect()
        c.sendall(b"1")
        until(lambda: b.stat()["up"] == 1)
        rst(c)
        self.assertEqual(until(lambda: seen), ["reset"])
        until(lambda: b.stat()["tcp"] == 0)

    def test_a_crowd_is_noticed(self):
        """Программа говорит потолку о каждом открывшемся соединении: тесно — окно к прокси малое."""
        with mock.patch.object(tcpmem.Ceiling, "open", autospec=True) as op:
            b = self.box(self.proxy())
            self.says(self.conn(b))
            s = next(iter(b.prog.exits["e1"].sessions))
            op.assert_called_once_with(b.prog.ceil, s.px)

    def test_slow_client_holds_little(self):
        """Клиент не читает: сервер не копит — прокси ждёт."""
        sent = [0]

        def site(c, _to):
            p.hello(c)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            c.settimeout(1.5)
            with contextlib.suppress(socket.timeout):
                while True:
                    sent[0] += c.send(bytes(65536))
        p = self.proxy(site=site)
        b = self.box(p)
        c = socket.socket()
        self.addCleanup(c.close)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        c.connect((LO, b.port()))
        time.sleep(1.2)
        mem = b.ask(op="stats")["mem"]
        self.assertGreater(mem, 0)
        self.assertLess(mem, 3 << 20)
        self.assertLess(b.ask(op="stats")["held"], so.PIPE)

    def test_no_pipes(self):
        """Дескрипторы кончились: канала ядра нет — байты идут через буфер программы, все и по порядку."""
        p = self.proxy()
        b = self.box(p)
        c = self.conn(b)
        self.says(c)
        b.do(b.prog.pipes.close)
        data = os.urandom(3 << 20)
        with mock.patch.object(so.os, "pipe2", side_effect=OSError(errno.EMFILE, "x")):
            t = threading.Thread(target=lambda: (c.sendall(data), c.shutdown(socket.SHUT_WR)))
            t.start()
            self.assertEqual(recvn(c, len(data), 20), data)
            self.assertEqual(ending(c), "eof")
            t.join()

    def test_pipe_with_foreign_bytes_is_never_reused(self):
        pp = so.Pipes()
        a = pp.take()
        os.write(a[1], b"secret of another")
        pp.give(a, False)
        self.assertEqual((pp.free, pp.made), ([], 0))
        a = pp.take()
        pp.give(a, True)
        self.assertEqual(pp.take(), a)
        pp.give(a, True)
        pp.close()
        self.assertEqual(pp.made, 0)

    def test_session_closed_with_bytes_in_the_pipe(self):
        """Клиент не читает, соединение обрывают: канал с его байтами не достаётся следующему."""
        def site(c, _to):
            p.hello(c)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(b"A" * 65536)
        p = self.proxy(site=site)
        b = self.box(p)
        c = b.connect()
        until(lambda: b.ask(op="stats")["held"] > 0)
        rst(c)
        until(lambda: b.stat()["tcp"] == 0)
        self.assertEqual(b.ask(op="stats")["held"], 0)
        left = [fcntl.ioctl(x[0], termios.FIONREAD, bytes(4)) for x in b.prog.pipes.free]
        self.assertEqual(left, [bytes(4)] * len(left))
        p.site = p.echo
        self.says(self.conn(b), b"B" * 100_000)

    def test_sockets_to_the_client(self):
        """К клиенту — BBR; обе стороны: пропавший собеседник не держит соединение вечно, неотправленного — немного."""
        with open("/proc/sys/net/ipv4/tcp_available_congestion_control") as f:
            have = "bbr" in f.read().split()
        with open("/proc/sys/net/ipv4/tcp_congestion_control") as f:
            usual = f.read().strip().encode()
        p = self.proxy()
        b = self.box(p, cc="bbr")
        self.says(self.conn(b))
        s = next(iter(b.prog.exits["e1"].sessions))
        cc = [x.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).split(b"\0")[0] for x in (s.cli, s.px)]
        if have:
            self.assertEqual(cc[0], b"bbr")
        self.assertEqual(cc[1], usual, "BBR is for the clients' side only")
        for x in (s.cli, s.px):
            got = [x.getsockopt(socket.IPPROTO_TCP, o) for o in (socket.TCP_USER_TIMEOUT, so.TCP_NOTSENT_LOWAT, socket.TCP_NODELAY)]
            self.assertEqual(got, [so.GONE_MS, so.LOWAT, 1])
            self.assertEqual(x.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE), 1)

    def test_kernel_without_bbr(self):
        p = self.proxy()
        b = self.box(p, cc="nosuchcc")
        self.says(self.conn(b))
        self.assertEqual(b.ask(op="stats")["cc"], "")

    def test_fast_connection_gets_more(self):
        """Быстрому соединению — порции и запас больше, стало медленнее вчетверо — снова малые."""
        p = self.proxy()
        b = self.box(p)
        self.says(self.conn(b))
        s = next(iter(b.prog.exits["e1"].sessions))

        def lowat(rate):
            b.do(s.pace, 1, rate)
            return s.cli.getsockopt(socket.IPPROTO_TCP, so.TCP_NOTSENT_LOWAT)
        self.assertEqual([lowat(r) for r in (1e6, 7e6, 3e6, 1e6)], [so.LOWAT, so.LOWAT_FAST, so.LOWAT_FAST, so.LOWAT])

    def test_error_in_a_handler_ends_only_its_connection(self):
        p = self.proxy()
        b = self.box(p)
        good, bad = self.conn(b), self.conn(b)
        self.says(good)
        self.says(bad)
        real = so.Pump.move

        def move(self, most):
            if self.s is victim:
                raise RuntimeError("boom")
            return real(self, most)
        peer = bad.getsockname()
        victim = next(s for s in b.prog.exits["e1"].sessions if s.cli.getpeername() == peer)
        with mock.patch.object(so.Pump, "move", move):
            bad.sendall(b"x")
            self.assertEqual(ending(bad), "reset")
            self.says(good)
        self.assertTrue(any("boom" in x for x in b.logged))


# --------------------------------------------------------------------------------- приём
class AcceptTest(Case):
    def test_stray(self):
        """Пришли прямо на порт, а не через правила: куда — неизвестно. Сброс, к прокси — ничего."""
        p = self.proxy()
        b = self.box(p)
        for site in ((LO, b.port()), ("127.0.0.9", 80)):
            b.site = site
            self.turned_away(b)
        b.site = next(iter(b.prog.ports.values())).addr = ("::1", 7)           # и сам порт с другим адресом петли (IPv6)
        self.turned_away(b)
        self.assertEqual((p.bursts, b.ask(op="stats")["stray"]), ([], 3))

    def test_one_client_does_not_take_every_place(self):
        with mock.patch.object(so, "CLIENT_MAX", 3):
            p = self.proxy()
            b = self.box(p)
            cs = [self.conn(b) for _ in range(3)]
            for c in cs:
                self.says(c)
            self.turned_away(b)
            self.says(self.conn(b, host="127.0.0.5"))
            cs[0].close()
            until(lambda: b.stat()["tcp"] == 3)
            self.says(self.conn(b))
        self.assertEqual(b.ask(op="stats")["refused"], 1)

    def test_places_in_all(self):
        with mock.patch.object(so, "SESSIONS_MAX", 2):
            b = self.box(self.proxy())
            cs = [self.conn(b, host=f"127.0.0.{i}") for i in (5, 6)]
            for c in cs:
                self.says(c)
            self.turned_away(b, host="127.0.0.7")

    def test_out_of_descriptors(self):
        """Принять нечем: приём ждёт, а не крутит процессор; панель слышно; место появилось — принимает снова."""
        p = self.proxy()
        b = self.box(p)
        port = next(iter(b.prog.ports.values()))
        real, calls = port.tcp, []

        class Full:
            def accept(self):
                calls.append(1)
                raise OSError(errno.EMFILE, "x")

            def __getattr__(self, k):
                return getattr(real, k)
        port.tcp = Full()
        c = self.conn(b)
        time.sleep(0.5)
        self.assertLess(len(calls), 6)
        self.assertGreater(b.ask(op="stats")["fd_full"], 0)
        port.tcp = real
        self.says(c)

    def test_panel_is_heard_without_descriptors(self):
        b = self.box(self.proxy())
        self.assertEqual(len(b.prog._spare), so.CTL_SPARE)
        hard = [0]

        def fn():
            if not hard[0]:
                hard[0] = 1
                self.assertEqual(len(b.prog._spare), so.CTL_SPARE)
                raise OSError(errno.EMFILE, "x")
            self.assertEqual(len(b.prog._spare), so.CTL_SPARE - 1)
            return "ok"
        self.assertEqual(b.do(b.prog.with_spare, fn), "ok")
        self.assertEqual(len(b.prog._spare), so.CTL_SPARE)


# --------------------------------------------------------------------------------- предел скорости
def flood(p):
    def site(c, _to):
        p.hello(c)
        with contextlib.suppress(OSError):
            while True:
                c.sendall(bytes(65536))
    return site


class LimitTest(Case):
    RATE = 2_500_000                     # 20 Мбит/с

    def pull(self, conns, secs, skip=0.5):
        """Качать со всех сразу; → байт/с каждого после разгона."""
        got, end = [0] * len(conns), time.monotonic() + skip + secs
        start = time.monotonic() + skip

        def run(i, c):
            c.settimeout(5)
            while time.monotonic() < end:
                n = len(c.recv(65536))
                if time.monotonic() >= start:
                    got[i] += n
        ts = [threading.Thread(target=run, args=x) for x in enumerate(conns)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return [x / secs for x in got]

    def test_limit_is_held_and_shared(self):
        p = self.proxy()
        p.site = flood(p)
        b = self.box({"e1": exit_(p, down=self.RATE)})
        r = self.pull([self.conn(b) for _ in range(4)], 2)
        self.assertAlmostEqual(sum(r) / self.RATE, 1, delta=0.12)
        for x in r:
            self.assertAlmostEqual(x / self.RATE, 0.25, delta=0.06)

    def test_upload(self):
        got = [0]

        def site(c, _to):
            p.hello(c)
            while d := c.recv(65536):
                got[0] += len(d)
        p = self.proxy(site=site)
        b = self.box({"e1": exit_(p, up=self.RATE)})
        c = self.conn(b)
        c.settimeout(5)
        end = time.monotonic() + 2.5
        while time.monotonic() < end:
            c.send(bytes(65536))
        self.assertAlmostEqual(b.stat()["up"] / self.RATE / 2.5, 1, delta=0.15)

    def test_quiet_connection_goes_first(self):
        """Восемь качают под пределом 5 Мбит/с, рядом щелчок: он не ждёт их очереди."""
        p = self.proxy()
        p.site = flood(p)
        b = self.box({"e1": exit_(p, down=625_000, up=625_000)})
        cs = [self.conn(b) for _ in range(8)]
        t = threading.Thread(target=self.pull, args=(cs, 2))
        t.start()
        time.sleep(0.7)
        p.site = p.echo
        c = self.conn(b)
        self.says(c)
        waits = []
        for _ in range(20):
            t0 = time.monotonic()
            self.says(c, b"click")
            waits.append(time.monotonic() - t0)
            time.sleep(0.03)
        t.join()
        self.assertLess(sorted(waits)[10], 0.03)
        self.assertLess(max(waits), 0.15)

    def test_rule_and_exit(self):
        """Порт правила: предел правила внутри предела выхода. Правило одно на два выхода — вместе не больше его предела."""
        p = self.proxy()
        p.site = flood(p)
        b = self.box({"e1": exit_(p, down=self.RATE), "e2": exit_(p)}, {"7": {"down": self.RATE / 2}},
                     [{"port": free_port(), "exit": "e1"}, {"port": free_port(), "exit": "e1", "lim": 7},
                      {"port": free_port(), "exit": "e2", "lim": 7}])
        free, r1, r2 = self.pull([self.conn(b, i) for i in (0, 1, 2)], 2)
        self.assertAlmostEqual((r1 + r2) / self.RATE, 0.5, delta=0.07)
        self.assertAlmostEqual((free + r1) / self.RATE, 1, delta=0.12)

    def test_limit_changes_on_the_fly(self):
        """Новый предел, снятый предел — соединения живут, тот, кто ждал очереди, не забыт."""
        p = self.proxy()
        p.site = flood(p)
        b = self.box({"e1": exit_(p, down=self.RATE)})
        cs = [self.conn(b) for _ in range(3)]
        self.pull(cs, 0.5)
        self.assertEqual(b.reload(exits={"e1": exit_(p, down=self.RATE / 4)})["cut"], 0)
        self.assertAlmostEqual(sum(self.pull(cs, 1.5)) / self.RATE, 0.25, delta=0.05)
        self.assertEqual(b.reload(exits={"e1": exit_(p)})["cut"], 0)
        r = self.pull(cs, 0.5, 0.2)
        self.assertGreater(min(r), self.RATE * 2)

    def test_closed_connection_gives_back(self):
        """Соединение закрылось, пока ждало второго предела: взятое впрок у первого вернулось."""
        b = self.box(self.proxy())

        def run():
            rule, ex = so.Fair(1e6), so.Fair(1e6)
            ex.tokens, ex.t = -1e9, time.monotonic()
            s = mock.Mock(hot=True)
            with socket.socket() as a, socket.socket() as c:
                p = so.Pump(s, 1, a, c)
                p.gates, p.held = (rule, ex), True
                was = rule.tokens
                rule.enter(p)
                self.assertEqual((p.step, round(was - rule.tokens)), (1, rule.q))
                p.close()
                self.assertAlmostEqual(rule.tokens, was, delta=rule.q / 10)
                # а прошло меньше порции — с первого предела столько и взято
                ex.drop()
                ex.tokens, p.dead, p.step = ex.burst, False, 0
                was = rule.tokens
                with mock.patch.object(so.Pump, "move", lambda self, most: 100), mock.patch.object(so.Pump, "listen", lambda self: None):
                    rule.enter(p)
                self.assertAlmostEqual(was - rule.tokens, 100, delta=rule.q / 10)
            for g in (rule, ex):
                g.drop()
        b.do(run)

    def fair(self, rate=1e6):
        loop = mock.Mock()
        return so.Fair(rate, loop)

    def test_udp_and_tcp_share(self):
        """Качает TCP — UDP, который ни в чём не ждёт, получает не больше половины; один — весь предел."""
        for busy, part in ((True, 0.5), (False, 1.0)):
            g, now, got = self.fair(), [100.0], 0
            g.t = now[0]
            g.timer = object() if busy else None
            with mock.patch.object(so.time, "monotonic", lambda now=now: now[0]):
                for _ in range(4000):
                    now[0] += 0.001
                    got += g.udp(1200, False) if g.udp.__self__ is g else 0
                    got += g.udp(1200, False)
            self.assertAlmostEqual(got / 4e6, part, delta=0.06)

    def test_quiet_udp_passes(self):
        """Рядом качают UDP — звонок проходит; но «тихие» все вместе предел не обходят."""
        g, now = self.fair(), [100.0]
        g.t = now[0]
        with mock.patch.object(so.time, "monotonic", lambda: now[0]):
            lost = 0
            for i in range(3000):
                now[0] += 0.001
                for _ in range(3):
                    g.udp(1200, False)
                if i % 10 == 0:
                    lost += g.udp(160, True) < 160
            self.assertEqual(lost, 0)
            got = 0
            for _ in range(3000):
                now[0] += 0.001
                got += sum(g.udp(1200, True) for _ in range(5))
            self.assertLess(got / 3e6, 1.15)

    def test_what_is_quiet(self):
        f = so.Flow.__new__(so.Flow)
        f.win = [0.0, 0, 0.0, 0]
        now = [50.0]
        with mock.patch.object(so.time, "monotonic", lambda: now[0]):
            call = []
            for _ in range(100):
                now[0] += 0.01
                call.append(f.quiet(0, 160, 1e6))
            self.assertTrue(all(call))
            load = []
            for _ in range(100):
                now[0] += 0.01
                load.append(f.quiet(1, 12_000, 1e6))
            self.assertLess(sum(load), 25)


# --------------------------------------------------------------------------------- управление
class ControlTest(Case):
    def two(self):
        p, q = self.proxy(), self.proxy()
        b = self.box({"e1": exit_(p), "e2": exit_(q)})
        return p, q, b

    def test_another_proxy_cuts_only_its_own(self):
        p, q, b = self.two()
        c1, c2 = self.conn(b, 0), self.conn(b, 1)
        self.says(c1)
        self.says(c2)
        r = self.proxy()
        self.assertEqual(b.reload(exits={"e1": exit_(r), "e2": exit_(q)}), {"ok": True, "cut": 1, "failed": {}})
        self.assertEqual(ending(c1), "reset")
        self.says(c2)
        self.says(self.conn(b, 0))
        self.assertEqual(len(r.asked), 1)

    def test_every_field_of_the_proxy(self):
        p = self.proxy()
        b = self.box(p)
        for kw, cut in (({"user": "bob"}, 1), ({"password": "x"}, 1), ({"burst": None}, 0), ({"up": 1e9}, 0), ({}, 0)):
            b.reload(exits={"e1": exit_(p)})
            c = self.conn(b)
            self.says(c)
            b.reload(exits={"e1": exit_(p, **({} if kw else {}))})
            self.assertEqual(b.reload(exits={"e1": exit_(p, **kw)})["cut"], cut, kw)
            if cut:
                self.assertEqual(ending(c), "reset")
            else:
                self.says(c)
                c.close()
                until(lambda: b.stat()["tcp"] == 0)

    def test_exit_is_gone(self):
        p, q, b = self.two()
        c = self.conn(b, 0)
        self.says(c)
        port = b.port(0)
        b.reload(exits={"e2": exit_(q)}, listen=b.conf["listen"][1:])
        self.assertEqual(ending(c), "reset")
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection((LO, port), timeout=3)
        self.says(self.conn(b, 0))
        self.assertEqual(list(b.ask(op="stats")["exits"]), ["e2"])

    def test_bad_file(self):
        """Испорченный файл — прежние настройки; порт без выхода — тоже: слушать и не знать куда нельзя."""
        p = self.proxy()
        b = self.box(p)
        c = self.conn(b)
        good = b.ask(op="stats")["conf"]
        listen = b.conf["listen"]
        for bad in ({"version": 2}, {"exits": {"e1": {"ip": "no", "port": 1}}}, {"exits": {"e1": exit_(p, port=0)}}, {"exits": {}},
                    {"listen": [{"port": listen[0]["port"], "exit": "e1", "lim": 3}]}, {"exits": {"e1": exit_(p, user="u" * 256)}}):
            was = dict(b.conf)
            r = b.reload(**bad)
            self.assertFalse(r["ok"], bad)
            b.conf = was
        with open(b.path, "w") as f:
            f.write("{")
        self.assertFalse(b.ask(op="reload")["ok"])
        self.says(c)
        self.assertEqual(b.ask(op="stats")["conf"], good)

    def test_busy_port(self):
        """Один порт занят — остальные работают, панель знает какой."""
        p = self.proxy()
        with socket.socket() as t:
            t.bind((LO, 0))
            t.listen(1)
            busy = t.getsockname()[1]
            b = self.box({"e1": exit_(p)}, listen=[{"port": busy, "exit": "e1"}, {"port": free_port(), "exit": "e1"}])
            self.assertEqual(list(b.failed), [str(busy)])
            self.says(self.conn(b, 1))
            self.assertEqual(list(b.ask(op="reload")["failed"]), [str(busy)])
        self.assertEqual(b.ask(op="reload")["failed"], {})
        self.says(self.conn(b, 0))

    def test_port_moves_to_another_exit(self):
        p, q, b = self.two()
        c = self.conn(b, 0)
        self.says(c)
        listen = [{**b.conf["listen"][0], "exit": "e2"}, b.conf["listen"][1]]
        b.reload(listen=listen)
        self.says(c)
        self.says(self.conn(b, 0))
        self.assertEqual((len(p.asked), len(q.asked)), (1, 1))

    def test_cut(self):
        p, q, b = self.two()

        def opened():
            cs = {}
            for k, i, host, site in (("a", 0, "127.0.0.5", "198.51.100.1"), ("b", 0, "127.0.0.5", "198.51.100.2"),
                                     ("c", 0, "127.0.0.6", "198.51.100.1"), ("d", 1, "127.0.0.6", "198.51.100.1")):
                b.site = (site, 443)
                cs[k] = self.conn(b, i, host)
                self.says(cs[k])
            return cs
        for msg, gone in (({"exits": ["e1"]}, "abc"), ({"clients": ["127.0.0.6"]}, "cd"),
                          ({"conns": [["127.0.0.5", "198.51.100.2"], ["9.9.9.9", "198.51.100.1"]]}, "b"), ({"exits": ["nope"]}, ""), ({}, "")):
            cs = opened()
            self.assertEqual(b.ask(op="cut", **msg), {"ok": True, "cut": len(gone), "udp": 0}, msg)
            for k, c in cs.items():
                if k in gone:
                    self.assertEqual(ending(c), "reset", (msg, k))
                else:
                    self.says(c)
                    c.close()
            until(lambda: not any(x["tcp"] for x in b.ask(op="stats")["exits"].values()))

    def test_cut_while_it_opens(self):
        """Соединение, которое ещё открывается, — тоже: иначе оно жило бы на прежнем пути."""
        p = self.proxy(wait=0.5)
        b = self.box(p)
        c = self.conn(b)
        until(lambda: p.asked)
        self.assertEqual(b.ask(op="cut", clients=[LO])["cut"], 1)
        self.assertEqual(ending(c), "reset")

    def test_conns(self):
        p, q, b = self.two()
        self.says(self.conn(b, 0, "127.0.0.5"))
        self.says(self.conn(b, 1, "127.0.0.6"))
        self.assertEqual(b.ask(op="conns", clients=["127.0.0.5", "127.0.0.6", "1.1.1.1"])["conns"],
                         [["127.0.0.5", SITE, "e1", 6, 80], ["127.0.0.6", SITE, "e2", 6, 80]])
        self.assertEqual(b.ask(op="conns", clients=["127.0.0.5"])["conns"], [["127.0.0.5", SITE, "e1", 6, 80]])

    def test_odd_messages(self):
        b = self.box(self.proxy())
        self.assertFalse(b.ask(op="nope")["ok"])
        self.assertFalse(socksinput.control(b.ctl, ["x"])["ok"])
        for raw in (b"not json\n", b"\xff\xfe\n", b""):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(5)
                s.connect(b.ctl)
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
                self.assertEqual(s.recv(10), b"")
        self.assertTrue(b.ask(op="stats")["ok"])
        self.assertEqual(os.stat(b.ctl).st_mode & 0o077, 0)

    def test_long_message_comes_in_parts(self):
        b = self.box(self.proxy())
        msg = json.dumps({"op": "conns", "clients": [f"10.0.{i >> 8}.{i & 255}" for i in range(4000)]}).encode() + b"\n"
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(b.ctl)
            for i in range(0, len(msg), 9000):
                s.sendall(msg[i:i + 9000])
                time.sleep(0.001)
            self.assertEqual(json.loads(s.recv(1000)), {"ok": True, "conns": [], "more": False})

    def test_pulse(self):
        """Пульс — пока живы оба потока."""
        b = self.box(self.proxy())
        beat = b.conf["beat"]
        until(lambda: os.path.exists(beat))
        m = os.stat(beat).st_mtime_ns
        until(lambda: os.stat(beat).st_mtime_ns != m)
        with mock.patch.object(so, "BEAT_STALE", -1.0):
            time.sleep(0.1)
            m = os.stat(beat).st_mtime_ns
            time.sleep(1.5)
            self.assertEqual(os.stat(beat).st_mtime_ns, m)

    def test_stop_is_a_break(self):
        """Программу останавливают: приложение видит обрыв, а не докачанный файл."""
        p = self.proxy()
        b = Box({"e1": exit_(p)})
        c = b.connect()
        self.addCleanup(c.close)
        self.says(c)
        b.close()
        self.assertEqual(ending(c), "reset")

    def test_as_a_program(self):
        """Файлом, как его запускает панель (рядом — tcpmem.py, пакета app нет): запуск, SIGHUP, остановка; нет настроек — код 1."""
        d = tempfile.mkdtemp(prefix="s31e-")
        self.addCleanup(shutil.rmtree, d, True)
        conf, ctl = os.path.join(d, "c.json"), os.path.join(d, "c.sock")
        prog = os.path.join(ROOT, "app", "socksout.py")
        r = subprocess.run([sys.executable, prog, "--conf", conf], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not started", r.stderr)
        with open(conf, "w") as f:
            json.dump({"version": 1}, f)
        with open(os.path.join(d, "log"), "w") as lf:
            pr = subprocess.Popen([sys.executable, prog, "--conf", conf, "--ctl", ctl], stderr=lf, cwd="/")
        try:
            until(lambda: os.path.exists(ctl), 10)
            st = until(lambda: socksinput.control(ctl, {"op": "stats"}), 10)
            self.assertEqual((st["exits"], st["pid"]), ({}, pr.pid))
            pr.send_signal(1)
            until(lambda: socksinput.control(ctl, {"op": "stats"})["reloads"] == 1)
            pr.terminate()
            self.assertEqual(pr.wait(10), 0)
        finally:
            if pr.poll() is None:
                pr.kill()
                pr.wait()


# --------------------------------------------------------------------------------- адреса, UDP без ядра
class AddressTest(unittest.TestCase):
    def test_keys(self):
        for a in (("1.2.3.4", 5), ("2001:db8::7", 65535)):
            self.assertEqual(so.of_key(so.key_of(*a)), a)
        self.assertEqual(so.name_key("site.example", 443), b"\x03\x0csite.example\x01\xbb")
        self.assertEqual(so.name_key("пример.рф", 80)[2:-2], b"xn--e1afmkfd.xn--p1ai")
        for bad in ("", "a." * 200):
            with self.assertRaises((ValueError, UnicodeError)):
                so.name_key(bad, 1)

    def test_relay(self):
        """Куда слать UDP: то, до чего отсюда не дойти, — адрес самого прокси; 127.0.0.1 прокси — не наш."""
        for got, proxy, want in (("0.0.0.0", "8.8.8.8", "8.8.8.8"), ("127.0.0.1", "8.8.8.8", "8.8.8.8"), ("10.0.0.5", "8.8.8.8", "8.8.8.8"),
                                 ("8.8.4.4", "8.8.8.8", "8.8.4.4"), ("10.0.0.5", "10.0.0.2", "10.0.0.5"), ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
                                 ("127.0.0.1", "10.0.0.2", "10.0.0.2"), ("::", "8.8.8.8", "8.8.8.8"), ("2001:4860::1", "8.8.8.8", "8.8.8.8"),
                                 ("169.254.1.1", "10.0.0.2", "10.0.0.2"), ("224.0.0.1", "8.8.8.8", "8.8.8.8"), ("host", "8.8.8.8", "8.8.8.8"),
                                 ("2001:4860::1", "2001:4860::2", "2001:4860::1")):
            self.assertEqual(so.relay_addr(got, 7, proxy), (want, 7), (got, proxy))

    def test_ipv6_proxy(self):
        """Прокси с адресом IPv6 (правило «готово к IPv6»)."""
        c = so.Conf(json.dumps({"version": 1, "exits": {"e": {"ip": "2001:DB8:0::1", "port": 1}}}).encode())
        self.assertEqual(c.exits["e"]["ip"], "2001:db8::1")
        self.assertEqual(so.family("2001:db8::1"), socket.AF_INET6)


class BatchTest(unittest.TestCase):
    """Пачки: настоящие вызовы ядра на петле."""

    def pair(self):
        a, b = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in "ab")
        for s in (a, b):
            s.bind((LO, 0))
            s.settimeout(2)
            self.addCleanup(s.close)
        a.connect(b.getsockname())
        b.connect(a.getsockname())
        return a, b

    def run_on(self, hl, site):
        key = so.key_of(site, 53)
        self.assertEqual(len(key) + 3, hl)
        cli, conn = self.pair()
        out, relay = self.pair()
        B = so.Batch(hl)
        self.addCleanup(B.keep.clear)
        f = so.Flow.__new__(so.Flow)
        f.loop, f.ex, f.src, f.out, f.fd, f.win = mock.Mock(), mock.Mock(ubytes=[0, 0]), ("x", 1), out, out.fileno(), [0.0, 0, 0.0, 0]
        f.ex.gates_down = lambda f, k: ()
        f.n, f.peers = [0, 0], {}
        c = mock.Mock(f=f, s=conn, fd=conn.fileno(), head=b"\0\0\0" + key, gates=((), ()))
        f.conns = {key: c}
        sent = [os.urandom(n) for n in (1, 1200, 0, 9000, 60_000)]
        for d in sent:
            cli.send(d)
        B.up(c)
        self.assertEqual([relay.recv(65536) for _ in sent], [b"\0\0\0" + key + d for d in sent])
        self.assertEqual((f.ex.ubytes, f.n), ([sum(map(len, sent)), 0], [5, 0]))
        # вниз: живому — с его сокета, остальным — через answer; часть датаграммы, чужой вид адреса, огрызок — прочь
        other = so.key_of(site, 99)
        bad = so.key_of("1.2.3.4" if hl == 22 else "2001:db8::1", 53)
        for d in (b"\0\0\0" + key + b"one", b"\0\0\0" + key + b"two", b"\0\0\0" + other + b"three", b"\0\0\1" + key + b"part",
                  b"\0\0\0" + bad + b"alien" * 9, b"\0\0", b"\0\0\0" + key + b"four"):
            relay.send(d)
        B.down(f)
        self.assertEqual([cli.recv(100) for _ in range(3)], [b"one", b"two", b"four"])
        self.assertEqual([(a[0], a[1], [bytes(x) for x in a[2]]) for a, _ in f.loop.answer.call_args_list], [(other, ("x", 1), [b"three"])])
        cli.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            cli.recv(10)
        B.buf.release()

    def test_ipv4(self):
        self.run_on(10, "1.2.3.4")

    def test_ipv6(self):
        self.run_on(22, "2001:db8::5")

    def test_through_libc(self):
        """Процессор, для которого номера вызовов не записаны: через libc."""
        with mock.patch.object(so.platform, "machine", lambda: "riscv64"):
            self.run_on(10, "1.2.3.4")

    def test_limit_cuts_the_tail(self):
        f = so.Flow.__new__(so.Flow)
        f.win, f.src = [0.0, 0, 0.0, 0], ("10.9.0.1", 5)
        g = so.Fair(1e6, mock.Mock())
        with g.mu:
            g.tokens, g.t = 5000 - g.slack, time.monotonic()
        was = g.tokens
        with mock.patch.object(f.__class__, "quiet", lambda *a: False):
            k, n = f.cut((g,), 0, [3000] * 4, 12_000)
        self.assertEqual((k, n), (1, 3000))
        self.assertAlmostEqual(was - g.tokens, 3000, delta=700)


class UdpLoopTest(Case):
    """Связки: сроки, пределы, чужой поток."""

    def flow(self, b, src):
        """Связка — в потоке UDP."""
        out, done = [], threading.Event()
        with mock.patch.object(b.prog, "associate", lambda f: None):
            b.prog.udp.call(lambda: (out.append(b.prog.udp.new_flow(b.prog.exits["e1"], src)), done.set()))
            done.wait(5)
        return out[0]

    def test_quietest_leaves(self):
        with mock.patch.multiple(so, UDP_CLIENT=2, UDP_FLOWS=3):
            b = self.box(self.proxy())
            a1, a2 = self.flow(b, ("1.1.1.1", 1)), self.flow(b, ("1.1.1.1", 2))
            a1.at += 5
            a3 = self.flow(b, ("1.1.1.1", 3))
            self.assertEqual([x.dead for x in (a1, a2, a3)], [False, True, False])
            self.flow(b, ("2.2.2.2", 1)).at += 9
            a3.at -= 5
            self.flow(b, ("3.3.3.3", 1))
            self.assertEqual([x.dead for x in (a1, a3)], [False, True])
            self.assertEqual(len(b.prog.udp.flows), 3)

    def test_how_long(self):
        b = self.box(self.proxy())
        f = self.flow(b, ("1.1.1.1", 1))
        f.n = [1, 1]
        self.assertEqual([f.stale(f.at + t) for t in (29, 31)], [False, True])
        f.n = [3, 1]
        self.assertEqual([f.stale(f.at + t) for t in (31, 119, 121)], [False, False, True])

    def test_waiting_is_bounded(self):
        """Датаграммы, пока связки нет: не больше UDP_WAIT в одной и UDP_HELD во всех; закрылась — место вернулось."""
        b = self.box(self.proxy())
        port = next(iter(b.prog.ports.values()))
        f = self.flow(b, ("1.1.1.1", 1))
        u = b.prog.udp
        data = memoryview(bytes(1000))
        with mock.patch.multiple(so, UDP_WAIT=5, UDP_HELD=100_000):
            done = threading.Event()
            u.call(lambda: ([f.up(port, so.key_of(SITE, 9), data) for _ in range(9)], done.set()))
            done.wait(5)
            self.assertEqual((len(f.wait), u.held), (5, 5 * 1010))
        with mock.patch.multiple(so, UDP_HELD=6000):
            done = threading.Event()
            u.call(lambda: ([f.up(port, so.key_of(SITE, 9), data) for _ in range(9)], done.set()))
            done.wait(5)
            self.assertEqual(len(f.wait), 5)
        u.call(f.close)
        until(lambda: u.held == 0 and not u.flows and not u.per)

    def test_refused_association(self):
        """Прокси не умеет UDP: спрашиваем раз в UDP_RETRY, а не на каждую датаграмму."""
        p = self.proxy(mode="refuse")
        b = self.box(p)
        done, out = threading.Event(), []
        b.prog.udp.call(lambda: (out.append(b.prog.udp.new_flow(b.prog.exits["e1"], ("1.1.1.1", 1))), done.set()))
        done.wait(5)
        f = out[0]
        until(lambda: f.wait is None)
        port = next(iter(b.prog.ports.values()))
        done.clear()
        b.prog.udp.call(lambda: ([f.up(port, so.key_of(SITE, 9), memoryview(b"x")) for _ in range(9)], done.set()))
        done.wait(5)
        self.assertEqual((p.asked, f.dead, b.prog.udp.held), ([(3, "0.0.0.0", 0)], False, 0))
        self.assertEqual(b.stat()["error"], "UDP: refused: connection refused")
        self.assertEqual([f.stale(f.at + t) for t in (so.UDP_RETRY - 1, so.UDP_RETRY + 1)], [False, True])
        f.at -= so.UDP_RETRY
        until(lambda: not b.prog.udp.flows)

    def test_error_does_not_stop_udp(self):
        b = self.box(self.proxy())
        u = b.prog.udp
        done = threading.Event()
        u.todo.extend([(lambda: 1 / 0, ()), (done.set, ())])          # две просьбы на одно пробуждение: вторая не забыта
        os.eventfd_write(u.wake, 1)
        self.assertTrue(done.wait(5))
        self.assertTrue(any("ZeroDivisionError" in x for x in b.logged))


# --------------------------------------------------------------------------------- потолок памяти
class Sk:
    """Сокет для потолка: сколько лежит и какие пределы ему ставили."""

    def __init__(self, r=0, w=0, rb=6 << 20, sb=4 << 20, force=True, lock=True):
        self.r, self.w, self.buf, self.force, self.lock, self.sets = r, w, [rb, sb], force, lock, []
        self.rtt, self.asked = 0.02, 0          # дорога до той стороны, с, и сколько раз о ней спросили

    def getsockopt(self, lev, opt, n=0):
        if (lev, opt) == (socket.IPPROTO_TCP, socket.TCP_INFO):
            self.asked += 1
            return (bytes(tcpmem.RTT_AT) + struct.pack("=I", int(self.rtt * 1e6)) + bytes(100))[:n]
        if opt == tcpmem.SO_BUF_LOCK:
            if not self.lock:
                raise OSError(errno.ENOPROTOOPT, "x")
            return 0
        assert (lev, opt) == (socket.SOL_SOCKET, tcpmem.SO_MEMINFO)
        return struct.pack("=9i", self.r, self.buf[0], 0, self.buf[1], -5, self.w, 0, 0, 0)

    def setsockopt(self, lev, opt, v):
        if opt == tcpmem.SO_BUF_LOCK:
            if not self.lock:
                raise OSError(errno.ENOPROTOOPT, "x")
            self.sets.append(("lock", v))
            return
        if opt == socket.SO_RCVLOWAT:
            self.sets.append(("lowat", v))
            return
        if opt in tcpmem.SO_FORCE:
            if not self.force:
                raise OSError(errno.EPERM, "x")
            way = tcpmem.SO_FORCE.index(opt)
        else:
            way = tcpmem.SO_PLAIN.index(opt)
        self.buf[way] = v * 2
        self.sets.append((way, v * 2))


class Con:
    def __init__(self, *socks):
        self.socks, self.hot, self.closed, self.took, self.rates = socks, False, False, [0, 0], []

    def pace(self, i, rate):
        self.rates.append((i, rate))


MB = 1 << 20


class CeilingTest(unittest.TestCase):
    """Нижняя граница — 64 МБ, доля — 32."""

    def setUp(self):
        self.now, self.cpu, self.todo, self.used = 1000.0, 7.0, [], None
        self.c = tcpmem.Ceiling(lambda t, fn: self.todo.append((t, fn)), [64 * 256], lambda: self.used, lambda: self.now, lambda: self.cpu)

    def tick(self, *cons, took=(0, 0), n=1, dt=0.1):
        for _ in range(n):
            for c in cons:
                c.took = list(took)
                if not c.hot:
                    self.c.add(c)
            self.now += dt
            self.assertEqual(len(self.todo), 1)
            self.todo.pop()[1]()

    def test_level(self):
        inf = float("inf")
        self.assertIsNone(tcpmem.level([1, 2, 3], 6))
        self.assertIsNone(tcpmem.level([], 6))
        self.assertEqual(tcpmem.level([1, 2, 30], 13), 10)
        self.assertEqual(tcpmem.level([30, 1, 30], 21), 10)
        self.assertEqual(tcpmem.level([inf, 4], 10), 6)
        self.assertEqual(tcpmem.level([inf] * 4, 8), 2)

    def test_fits(self):
        """Помещаются — никого не трогаем: одна загрузка получает сколько угодно до доли."""
        a, b = Con(Sk(w=20 * MB), Sk()), Con(Sk(w=5 * MB), Sk())
        self.tick(a, b, n=20)
        self.assertEqual([s.sets for c in (a, b) for s in c.socks], [[], [], [], []])
        self.assertEqual(self.c.total, 25 * MB)

    def test_level_for_the_big_ones(self):
        """Не помещаются — сжимаются только большие, вместе — ровно доля."""
        big = [Con(Sk(w=20 * MB, sb=24 * MB), Sk()) for _ in range(2)]
        small = [Con(Sk(w=MB, sb=24 * MB), Sk()) for _ in range(4)]
        self.tick(*big, *small)
        self.assertEqual([c.socks[0].buf[1] for c in big], [14 * MB] * 2)
        self.assertEqual([c.socks[0].sets for c in small], [[]] * 4)
        # очередь ушла до предела и снова в него упёрлась: он остаётся, а не скачет
        for c in big:
            c.socks[0].w = 14 * MB
        self.tick(*big, *small, n=10)
        self.assertEqual([c.socks[0].buf[1] for c in big], [14 * MB] * 2)

    def test_comes_back(self):
        """Соседи ушли: предел растёт вдвое за раз до прежнего размера, потом размер снова подбирает ядро."""
        a, b = (Con(Sk(w=40 * MB, sb=48 * MB), Sk()) for _ in "ab")
        self.tick(a, b)
        s = a.socks[0]
        self.assertEqual(s.buf[1], 16 * MB)
        b.closed = True
        self.c.forget(b)
        s.w = MB
        s.sets.clear()
        self.tick(a, n=4)
        self.assertEqual(s.sets, [(1, 32 * MB), (1, 48 * MB), ("lock", 0)])
        self.assertFalse(self.c.tight)

    def test_receive_queue_shrinks_gently(self):
        """Место в окне уже обещано: за раз — не больше доли прочитанного, иначе ядро бросает пришедшее. Не читают — ждём."""
        cs = [Con(Sk(), Sk(r=30 * MB, rb=32 * MB)) for _ in range(8)]
        s = cs[0].socks[1]
        self.tick(*cs, took=(0, 0), n=3, dt=0.03)
        self.assertEqual(s.sets, [])
        self.tick(*cs, took=(0, 4 * MB), dt=0.03)
        self.assertEqual(s.buf[0] / MB, 32 - 4 * tcpmem.GENTLE)
        self.tick(*cs, took=(0, 4 * MB), n=4, dt=0.03)
        self.assertEqual(s.buf[0] / MB, 32 - 20 * tcpmem.GENTLE)
        self.tick(*cs, took=(0, 4 * MB), n=100, dt=0.03)
        self.assertEqual(s.buf[0] / MB, 4)

    def test_what_only_lies_there(self):
        """Прокси быстрый, клиент медленный: принятое, которое он не успевает забирать, убирается — не больше, чем он берёт за LAG."""
        c = Con(Sk(), Sk(r=5 * MB))
        s = c.socks[1]

        def step(n, took):
            for _ in range(n):
                self.tick(c, took=(0, took))
                s.r = min(s.r, s.buf[0] - MB)         # ядро держит в очереди не больше предела
        step(5, 200_000)
        self.assertEqual(s.sets, [], "not from the first half a second: a download only starts")
        step(400, 200_000)
        self.assertLess(s.r, 200_000 / 0.1 * tcpmem.LAG * 1.2)
        self.assertGreater(s.r, tcpmem.KEEP)
        # клиент ускорился и вычерпал очередь: мешает уже окно — растёт обратно, потом размер снова подбирает ядро
        s.r = 1000
        step(20, 5 * MB)
        self.assertEqual(s.buf[0], 6 * MB)
        self.assertEqual(s.sets[-3], ("lock", 0))

    def test_queue_that_empties_is_not_spare(self):
        """Очередь бывает большой, но и пустеет: она работает, трогать её нельзя; и у быстрого клиента — тоже."""
        a, b = Con(Sk(), Sk()), Con(Sk(), Sk(r=5 * MB))
        for i in range(60):
            a.socks[1].r = 0 if i % 4 == 0 else 5 * MB
            b.took = [0, 2 * MB]
            self.tick(a, took=(0, 200_000)) if b.hot else (self.c.add(b), self.tick(a, took=(0, 200_000)))
        self.assertEqual([a.socks[1].sets, b.socks[1].sets], [[], []])

    def test_vanished_client_is_watched(self):
        """Телефон пропал: ничего не идёт, а лежит много, — занятое им считается."""
        c = Con(Sk(w=3 * MB), Sk())
        self.tick(c)
        for _ in range(5):
            self.now += 0.1
            self.todo.pop()[1]()
        self.assertEqual(self.c.total, 3 * MB)
        c.socks[0].w = 0
        for _ in range(2):                                          # стихло — ещё один просмотр, и всё
            self.now += 0.1
            self.todo.pop()[1]()
        self.assertEqual((self.c.total, self.c.busy, self.todo, self.c.armed), (0, 0, [], False))
        self.tick(c)
        self.assertEqual(c.rates[0], (0, 0.0))

    def test_others_on_the_server(self):
        """Память заняли другие программы: наша доля меньше, но не ноль."""
        self.c.total = 10 * MB
        for used, room in ((None, 32), (10 * MB, 32), (40 * MB, 51.2 - 30), (400 * MB, 8)):
            self.used = used
            self.assertAlmostEqual(self.c.room() / MB, room, places=3)

    def test_floor(self):
        cs = [Con(Sk(w=MB), Sk(r=MB)) for _ in range(3000)]
        self.tick(*cs)
        self.assertEqual(self.c.L, tcpmem.L_MIN)

    def test_two_queues_of_one_socket(self):
        """Отпускаем одну очередь сокета — другая остаётся под нашим пределом."""
        s = Sk()
        self.c.tight = {(s, 0): 5, (s, 1): 5}
        self.c._free(s, 1, MB)
        self.assertEqual(s.sets, [(1, MB), ("lock", 2)])
        s.sets.clear()
        self.c.tight[(s, 1)] = 5
        self.c._free(s, 0, MB)
        self.assertEqual(s.sets, [(0, MB), ("lock", 1), ("lowat", MB), ("lowat", 1)])      # порог чтения: окно раздвинет само ядро (Э1.06)

    def test_old_kernel_and_no_rights(self):
        s = Sk(force=False, lock=False)
        self.c.tight = {(s, 1): 5}
        self.c._free(s, 1, MB // 4)
        self.assertEqual((s.sets, self.c.tight), ([(1, MB // 4)], {}))
        # без права на большие очереди (LXC): предел, который ядро молча урезало бы, не ставим, приём не трогаем
        s.sets.clear()
        self.assertEqual([self.c._set(s, 1, MB), self.c._set(s, 1, MB // 4), self.c._set(s, 0, MB // 4)], [False, True, False])
        cs = [Con(Sk(w=30 * MB, sb=32 * MB, force=False), Sk()) for _ in range(2)]
        self.tick(*cs)
        self.assertFalse(self.c.tight)

    def test_crowd_opens_with_small_windows(self):
        """Две сотни загрузок открылись разом, раньше первого просмотра: окна сразу малые, а у первых из них — прежние, но до просмотра
        не растут. «Прежний размер» — тот, что был, а не придуманный (Щ2.17: с «4 МБ» окно росло до мегабайт там, где его никто не
        просил). Прошла толпа — обычные."""
        sks = [Sk(rb=131_072) for _ in range(2000)]
        for s in sks:
            self.c.open(s)
        self.assertEqual([sks[i].buf[0] for i in (0, 40, 199, 399, 1999)],
                         [131_072] * 2 + [int(32 * MB / n / 2) // 2 * 2 for n in (200, 400)] + [2 * tcpmem.L_MIN])
        self.assertEqual({len(s.sets) for s in sks}, {1})
        self.assertEqual((len(self.c.tight), {*self.c.tight.values()}), (2000, {131_072}))
        self.now += tcpmem.FRESH
        self.tick(Con(Sk(), Sk()))
        s = Sk(rb=131_072)
        self.c.open(s)
        self.assertEqual(s.buf[0], 131_072)
        n = len(self.c.tight)
        self.assertFalse(self.c._set(Sk(force=False), 0, 65536))
        self.c.busy = 5000
        self.c.open(Sk(force=False))
        self.assertEqual(len(self.c.tight), n)

    def test_new_one_waits_for_the_first_look(self):
        """Одна загрузка: её окно отпущено первым же просмотром, а он — сразу за первыми байтами. Стихло — просмотров нет."""
        s, c = Sk(rb=131_072), None
        self.c.open(s)
        self.assertEqual(s.sets, [(0, 131_072)])
        c = Con(Sk(), s)
        self.c.add(c)
        self.assertEqual(self.todo[0][0], tcpmem.SOON)
        self.tick(c)
        self.assertEqual((s.sets[-3], self.c.tight, self.c.each), (("lock", 0), {}, tcpmem.INF))
        self.c.open(Sk(rb=131_072))                                 # открылось и молчит
        for _ in range(10):
            self.now += 0.1
            for _, fn in [self.todo.pop() for _ in range(len(self.todo))]:
                fn()
        self.assertEqual((self.c.armed, len(self.c.tight), self.c.busy), (False, 1, 0))

    def test_first_of_a_crowd(self):
        """Сотня открылась разом, а байты пока у десятка: их уже много, и окна десятка ещё стоят."""
        cs = [Con(Sk(), Sk(rb=131_072)) for _ in range(100)]
        for c in cs:
            self.c.open(c.socks[1])
        self.tick(*cs[:10])
        self.assertEqual({c.socks[1].buf[0] for c in cs[:10]}, {131_072})
        self.assertEqual(len(self.c.tight), 100 + 10)               # и к клиентам: не мешают — пусть не растут

    def test_old_kernel_locks_only_when_it_must(self):
        """До 5.14 запертое не отпереть: окно, запертое «на всякий случай», осталось бы таким навсегда."""
        sks = [Sk(rb=131_072, lock=False) for _ in range(200)]
        for s in sks:
            self.c.open(s)
        self.assertEqual([i for i, s in enumerate(sks) if not s.sets][-1], 127)

    def test_forget(self):
        c = Con(Sk(w=90 * MB, sb=90 * MB), Sk(r=9 * MB, rb=9 * MB))
        self.tick(c, n=12)
        self.assertTrue(self.c.tight and self.c.idle and self.c.big)
        c.closed = True
        self.c.forget(c)
        self.assertFalse(self.c.tight or self.c.idle or self.c.big)

    def test_many_are_looked_at_less_often(self):
        """Просмотр сам занимает процессор: не чаще чем раз в DUTY его затрат. Прервали посреди просмотра — затраты не растут."""
        c = Con(Sk(w=MB), Sk())
        real = c.socks[0].getsockopt

        def slow(*a):
            self.now += 0.4
            self.cpu += 0.05
            return real(*a)
        c.socks[0].getsockopt = slow
        self.tick(c)
        self.assertAlmostEqual(self.todo[0][0], 0.05 * tcpmem.DUTY)

    def test_sooner_when_it_fills(self):
        a = Con(Sk(w=12 * MB), Sk())
        self.tick(a)
        self.assertEqual(self.todo[0][0], tcpmem.SOON)
        a.socks[0].w = MB
        self.tick(a)
        self.assertEqual(self.todo[0][0], tcpmem.EVERY)

    def test_bound(self):
        self.assertEqual(tcpmem.low_bound([9825, 13101, 19650]), 9825 * 4096)
        with tempfile.NamedTemporaryFile("w", suffix=".mem") as f:
            f.write("MemTotal:        1024000 kB\n")
            f.flush()
            real = open

            def no_sysctl(p, *a, **kw):
                if str(p).startswith("/proc/sys"):
                    raise FileNotFoundError(p)
                return real(p, *a, **kw)
            with mock.patch("builtins.open", no_sysctl):
                self.assertEqual(tcpmem.low_bound(None, f.name), 1024000 * 1024 * 3 // 64)
                self.assertEqual(tcpmem.low_bound([0], "/nonexistent"), 32 << 20)

    def test_in_use(self):
        self.assertGreaterEqual(tcpmem.in_use(), 0)
        self.assertIsNone(tcpmem.in_use("/nonexistent"))

    def test_real_sockets(self):
        """Настоящие сокеты: занятое видно, предел ставится и снимается."""
        with socket.socket() as t:
            t.bind((LO, 0))
            t.listen(1)
            a = socket.create_connection(t.getsockname())
            b, _ = t.accept()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while True:
                a.send(bytes(65536))
        c = Con(a, b)
        low = tcpmem.Ceiling(lambda *x: None, [200], lambda: None)
        low.add(c)
        low.tick()
        self.assertGreater(low.total, 200_000)
        self.assertLess(a.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF), 400_000)
        self.assertIn((a, 1), low.tight)


# --------------------------------------------------------------------------------- настоящая дорога (только root)
def netlink(typ, flags, body):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as s:
        s.bind((0, 0))
        s.send(struct.pack("IHHII", 16 + len(body), typ, 5 | flags, 1, 0) + body)
        e = struct.unpack("i", s.recv(65536)[16:20])[0]
        if e:
            raise OSError(-e, os.strerror(-e))


def attr(t, d):
    return struct.pack("HH", len(d) + 4, t) + d + b"\0" * (-len(d) % 4)


MARK = {0: 0x2001, 1: 0x2002}


class Road:
    """Своя сеть: петля, метка → таблица `local default dev lo`, tproxy — как будет в цепочке c_socks (часть 3б). Клиент — в этой
    же сети, с меткой выхода: его пакеты идут той же дорогой."""

    def setUp(self):
        lo = socket.if_nametoindex("lo")
        netlink(16, 0, struct.pack("BxHiII", 0, 0, lo, 1, 1))
        for a in ("10.9.0.1", "10.9.0.2"):
            with contextlib.suppress(FileExistsError):
                netlink(20, 0x600, struct.pack("BBBBi", 2, 32, 0, 0, lo) + attr(2, socket.inet_aton(a)) + attr(1, socket.inet_aton(a)))
        for k, v in (("src_valid_mark", 1), ("rp_filter", 2)):
            with open(f"/proc/sys/net/ipv4/conf/all/{k}", "w") as f:
                f.write(str(v))
        for i, m in MARK.items():
            t = 100 + i
            with contextlib.suppress(FileExistsError):
                netlink(24, 0x600, struct.pack("BBBBBBBBI", 2, 0, 0, 0, t, 4, 254, 2, 0) + attr(15, struct.pack("I", t))
                        + attr(4, struct.pack("i", lo)) + attr(7, socket.inet_aton("10.9.0.1")))
            with contextlib.suppress(FileExistsError):
                netlink(32, 0x600, struct.pack("BBBBBBBBI", 2, 0, 0, 0, t, 0, 0, 1, 0) + attr(15, struct.pack("I", t))
                        + attr(10, struct.pack("I", m)) + attr(6, struct.pack("I", t)))

    def rules(self, b, extra=""):
        lines = "".join(f"meta mark {m:#x} meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{b.port(i)} accept\n"
                        f"meta mark {m:#x} meta l4proto tcp reject with tcp reset\nmeta mark {m:#x} reject\n"
                        for i, m in MARK.items() if i < len(b.conf["listen"]))
        text = (f"table inet t\ndelete table inet t\ntable inet t {{\nchain c {{\ntype filter hook prerouting priority -80;\n{extra}{lines}}}\n}}\n")
        subprocess.run(["nft", "-f", "-"], input=text, text=True, check=True)

    def client(self, typ=socket.SOCK_STREAM, i=0, src="10.9.0.1", port=0):
        s = socket.socket(socket.AF_INET, typ)
        self.addCleanup(s.close)
        s.setsockopt(socket.SOL_SOCKET, so.SO_MARK, MARK[i])
        s.bind((src, port))
        s.settimeout(3)
        return s


def real_cases():
    class RealRoad(Road, Case):
        def test_tcp(self):
            p = self.proxy()
            b = self.box(p)
            self.rules(b)
            c = self.client()
            c.connect((SITE, 8080))
            self.says(c, os.urandom(200_000))
            self.assertEqual(p.asked, [(1, SITE, 8080)])
            self.assertEqual(b.ask(op="conns", clients=["10.9.0.1"])["conns"], [["10.9.0.1", SITE, "e1", 6, 8080]])

        def test_directly_to_the_port(self):
            p = self.proxy()
            b = self.box(p)
            self.turned_away(b)
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(u.close)
            u.sendto(b"x", (LO, b.port()))
            time.sleep(0.2)
            self.assertEqual((p.bursts, b.prog.udp.flows), ([], {}))

        def test_program_is_dead(self):
            """Программы нет — отказ сразу, а не молчание."""
            b = Box({"e1": exit_(self.proxy())})
            self.rules(b)
            b.close()
            c = self.client()
            t = time.monotonic()
            with self.assertRaises(ConnectionRefusedError):
                c.connect((SITE, 80))
            self.assertLess(time.monotonic() - t, 1)

        def test_udp(self):
            """Одна связка на порт клиента; ответ — с адреса того, кого спросили; живой поток — своим сокетом; после cut — по нынешним
            правилам."""
            p = self.proxy()
            q = self.proxy()
            b = self.box({"e1": exit_(p), "e2": exit_(q)})
            self.rules(b)
            u = self.client(socket.SOCK_DGRAM)
            for host in (SITE, "203.0.113.5"):
                u.sendto(b"ask " + host.encode(), (host, 53))
                self.assertEqual(u.recvfrom(100), (b"ask " + host.encode(), (host, 53)))
            self.assertEqual([x[0] for x in p.asked], [3])
            for i in range(40):
                d = os.urandom(900 + i)
                u.sendto(d, (SITE, 53))
                self.assertEqual(u.recvfrom(2000), (d, (SITE, 53)))
            st = b.stat()
            self.assertEqual((st["udp"], st["up"]), (1, st["down"]))
            f = next(iter(b.prog.udp.flows.values()))
            self.assertEqual([so.of_key(k) for k in f.conns], [(SITE, 53)])
            self.assertEqual(b.ask(op="conns", clients=["10.9.0.1"])["conns"], [["10.9.0.1", SITE, "e1", 17, 53]])
            # путь сменился: без cut ядро отдаёт пакеты прежнему сокету, с ним — новому выходу
            u.setsockopt(socket.SOL_SOCKET, so.SO_MARK, MARK[1])
            u.sendto(b"moved", (SITE, 53))
            self.assertEqual(u.recv(100), b"moved")
            self.assertEqual(q.asked, [])
            b.ask(op="cut", conns=[["10.9.0.1", SITE]])
            until(lambda: not f.conns)
            u.sendto(b"again", (SITE, 53))
            self.assertEqual(u.recvfrom(100), (b"again", (SITE, 53)))
            self.assertEqual([x[0] for x in q.asked], [3])
            b.ask(op="cut", exits=["e1"])
            until(lambda: f.dead)
            b.ask(op="cut", clients=["10.9.0.1"])
            until(lambda: not b.prog.udp.flows)

        def test_udp_burst_before_the_association(self):
            """Связка ещё открывается: начало потока ждёт, а не пропадает."""
            p = self.proxy(wait=0.3)
            b = self.box(p)
            self.rules(b)
            u = self.client(socket.SOCK_DGRAM)
            for i in range(100):
                u.sendto(b"%d" % i, (SITE, 9))
            self.assertEqual([u.recv(9) for _ in range(100)], [b"%d" % i for i in range(100)])
            self.assertEqual(b.prog.udp.held, 0)

        def test_proxy_ends_the_association(self):
            p = self.proxy()
            b = self.box(p)
            self.rules(b)
            u = self.client(socket.SOCK_DGRAM)
            u.sendto(b"1", (SITE, 9))
            u.recv(9)
            p.assoc[0].shutdown(socket.SHUT_RDWR)
            until(lambda: not b.prog.udp.flows)
            u.sendto(b"2", (SITE, 9))
            self.assertEqual(u.recv(9), b"2")
            self.assertEqual(len(p.asked), 2)

        def test_dead_relay_port(self):
            """Прокси больше не слушает UDP: отказ ядра (ICMP) не крутит поток UDP вечно."""
            p = self.proxy()
            b = self.box(p)
            self.rules(b)
            u = self.client(socket.SOCK_DGRAM)
            for _ in range(20):
                u.sendto(b"1", (SITE, 9))
                u.recv(9)
            p.stop = True
            p.threads[1].join()
            p.u.close()
            u.settimeout(0.05)
            for _ in range(5):
                u.sendto(b"2", (SITE, 9))
                with contextlib.suppress(OSError):
                    u.recv(9)
            n = [0]
            real = so.Batch.down
            with mock.patch.object(so.Batch, "down", lambda *a: (n.__setitem__(0, n[0] + 1), real(*a))):
                time.sleep(0.5)
            self.assertLess(n[0], 20)

        def test_limits_of_udp(self):
            """Пределы правила и выхода, в каждую сторону, — и у живого потока; тихий поток рядом не теряет."""
            rate = 250_000
            for rule, whole in (({"up": rate}, {"up": rate * 2}), ({"down": rate}, {"down": rate * 2}), ({"down": rate * 9}, {"down": rate})):
                p = self.proxy()
                b = self.box({"e1": exit_(p, **whole)}, {"3": rule},
                             [{"port": free_port(), "exit": "e1", "lim": 3}, {"port": free_port(), "exit": "e1"}])
                self.rules(b)
                u, call = self.client(socket.SOCK_DGRAM), self.client(socket.SOCK_DGRAM, 1)
                u.settimeout(0)
                got, lost, end = 0, 0, time.monotonic() + 1.5
                while time.monotonic() < end:
                    for _ in range(8):
                        u.sendto(bytes(1200), (SITE, 9))
                    call.sendto(b"v" * 160, (SITE, 10))
                    try:
                        call.settimeout(0.2)
                        call.recv(200)
                    except socket.timeout:
                        lost += 1
                    with contextlib.suppress(BlockingIOError):
                        while True:
                            got += len(u.recv(2000))
                    time.sleep(0.005)
                self.assertAlmostEqual(got / rate / 1.5, 1, delta=0.3, msg=rule)
                self.assertEqual(lost, 0, rule)

        def test_big_datagram(self):
            """С заголовком SOCKS5 датаграмма длиннее — делится, а не пропадает."""
            p = self.proxy()
            b = self.box(p)
            self.rules(b)
            lo = socket.if_nametoindex("lo")
            for mtu in (65536, 1500):         # как у настоящей дороги; вернуть — когда тест кончится
                netlink(16, 0, struct.pack("BxHiII", 0, 0, lo, 1, 1) + attr(4, struct.pack("I", mtu)))
            self.addCleanup(lambda: netlink(16, 0, struct.pack("BxHiII", 0, 0, lo, 1, 1) + attr(4, struct.pack("I", 65536))))
            u = self.client(socket.SOCK_DGRAM)
            for n in (1472, 9000, 60_000):
                d = os.urandom(n)
                u.sendto(d, (SITE, 9))
                self.assertEqual(u.recv(65536), d)

    return RealRoad


if INNER:
    RealRoad = real_cases()


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("unshare") and shutil.which("nft"), "root, unshare and nft")
class RealRoadTest(unittest.TestCase):
    def test_in_a_network_of_its_own(self):
        r = subprocess.run(["unshare", "-n", sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "tests.test_v127_s31e.RealRoad"],
                           cwd=ROOT, env={**os.environ, "AWGR_S31E_INNER": "1"}, capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr[-6000:])
        self.assertRegex(r.stderr, r"Ran (9|[1-9]\d) tests")


if __name__ == "__main__":
    unittest.main()
