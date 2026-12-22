"""1.27.0, этап 3.1, часть 3в — посредник правил по доменам (app/sniproxy.py) отдаёт соединения программе выходов SOCKS5
(app/socksout.py, Link): по имени сайта и те, что правила по адресам сами привели в такой выход. Обрыв сайта посредник больше не
выдаёт за обычный конец; потолок памяти TCP — у него и у входа SOCKS5. Настоящее ядро (перенаправление, tproxy, настройки от
настоящего прохода) — в своей сети (`unshare -n`, только root): HandRoadTest запускает этот же файл. Каждая защита проверена ломкой
(скрипт вне репозитория). python3 -m unittest tests.test_v127_s31g"""
import asyncio
import contextlib
import errno
import functools
import json
import os
import re
import shutil
import socket
import struct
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

from app import config, domains, lists, nftgen, sniproxy, socksinput, socksout as so, tcpmem  # noqa: E402
from app.engine import sni, sox  # noqa: E402

import test_v127_s31e as e31  # noqa: E402
import test_v127_s31f as f31  # noqa: E402

INNER = os.environ.get("AWGR_S31G_INNER") == "1"
LO, CLI, SITE = "127.0.0.1", "127.0.0.9", "198.51.100.80"     # сервер, клиент, сайт
NAME = "video.example"
HELLO = b"GET / HTTP/1.1\r\nHost: " + NAME.encode() + b"\r\n\r\n"
OTHER = b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"
RST = struct.pack("ii", 1, 0)


class Came(socket.socket):
    """Соединение клиента у посредника, каким его отдало перенаправление: исходный адрес — to."""
    to = (SITE, 80)

    def getsockopt(self, level, opt, *a):
        if level == socket.SOL_IP and opt == sniproxy.SO_ORIGINAL_DST:
            return b"\x02\x00" + struct.pack("!H", self.to[1]) + socket.inet_aton(self.to[0]) + bytes(8)
        return super().getsockopt(level, opt, *a)


class Desk:
    """Настоящий посредник (Sniffer) в своём цикле; соединения клиентов — open(). cfg — добавка к настройкам."""

    def __init__(self, sox_path="", exits=("e1",), default=None, rules=None, **cfg):
        self.d = tempfile.mkdtemp(prefix="s31g-")
        with open(os.path.join(self.d, "yt"), "w") as f:
            f.write(NAME + "\n")
        self.cfg = {"listen": LO, "clients": "127.0.0.0/8", "lists": {"yt": os.path.join(self.d, "yt")},
                    "sox": {"path": sox_path, "exits": list(exits)},
                    "policies": {"p_global": {"mark": 0, "acct": default or {"default": "direct"},
                                              "rules": rules if rules is not None else [{"lists": ["yt"], "to": {"exit": "e1", "acct": "e1"}}]}}, **cfg}
        self.write()
        self.loop = asyncio.new_event_loop()
        self.s = sniproxy.Sniffer(self.path)
        self.tasks: list = []
        self.logged: list = []
        self.patch = mock.patch.object(sniproxy, "log", self.logged.append)
        self.patch.start()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

    def write(self):
        self.path = os.path.join(self.d, "sni.json")
        with open(self.path, "w") as f:
            json.dump(self.cfg, f)

    def do(self, fn, *a):
        async def run():
            r = fn(*a)
            return await r if asyncio.iscoroutine(r) else r
        return asyncio.run_coroutine_threadsafe(run(), self.loop).result(10)

    def reload(self, **cfg):
        self.cfg.update(cfg)
        self.write()
        self.do(lambda: self.s.apply(sniproxy.load(self.path, self.s.files)))

    linger = RST        # как у слушающего сокета посредника

    def open(self, hello=HELLO, to=(SITE, 80), host=CLI, rcvbuf=0):
        """→ сокет приложения."""
        with socket.create_server((LO, 0)) as ls:
            app = socket.socket()
            if rcvbuf:
                app.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            app.settimeout(10)
            app.bind((host, 0))
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, self.linger)
            app.connect(ls.getsockname())
            c, _ = ls.accept()
        sk = Came(fileno=c.detach())
        sk.to = to
        if hello:
            app.sendall(hello)
        self.tasks.append(asyncio.run_coroutine_threadsafe(self.s.client(sk), self.loop))
        return app

    def stat(self, *keys):
        return tuple(self.do(lambda: [self.s.stats.get(k, 0) for k in keys]))

    def close(self):
        if self.loop.is_closed():
            return

        def end():
            if self.s.exits.sk is not None:
                self.s.exits.close()
        with contextlib.suppress(Exception):
            self.do(end)
        for t in self.tasks:
            t.cancel()
        with contextlib.suppress(Exception):
            self.do(lambda: asyncio.sleep(0.05))
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()
        self.patch.stop()
        shutil.rmtree(self.d, ignore_errors=True)


class Case(e31.Case):
    """Посредник и программа выходов — обе настоящие, прокси — тестовый."""

    def desk(self, b=None, **kw):
        d = Desk(b.hand if b else "", **kw)
        self.addCleanup(d.close)
        return d

    def app(self, d, *a, **kw):
        c = d.open(*a, **kw)
        self.addCleanup(c.close)
        return c

    def both(self, p=None, box=None, **kw):
        p = p or self.proxy()
        b = self.box({"e1": e31.exit_(p)}, nets=[CLI + "/32"], **(box or {}))
        b.site = (SITE, 80)
        return p, b, self.desk(b, **kw)

    def got(self, c, data):
        self.assertEqual(e31.recvn(c, len(data)), data)

    def quiet(self, d):
        """Посредник всё забыл: и открытые, и отданные."""
        e31.until(lambda: d.stat("active") == (0,), what="active == 0")
        self.assertEqual(d.do(lambda: (set(d.s.live), dict(d.s.exits.live), dict(d.s.exits.asked))), (set(), {}, {}))


# --------------------------------------------------------------------------------- сайт из правила: по имени
class ByNameTest(Case):
    def test_the_proxy_gets_the_name_and_the_first_bytes(self):
        """Прокси просят по имени сайта; начало, прочитанное ради имени, доходит первым и один раз, дальше — напрямую."""
        p, b, d = self.both()
        c = self.app(d)
        self.got(c, HELLO)
        self.says(c, b"more")
        self.assertEqual((p.asked, p.early), ([(1, NAME, 80)], [b""]))          # и не вместе с запросом: часть прокси их теряет
        d.do(lambda: asyncio.sleep(0.05))
        self.assertTrue(d.tasks[0].done())                                      # посредника в середине нет
        self.assertEqual(d.stat("conns", "active", "matched", "errors"), (1, 1, 1, 0))
        c.shutdown(socket.SHUT_WR)
        self.assertEqual(c.recv(10), b"")
        self.quiet(d)
        self.assertEqual(b.ask(op="stats")["exits"]["e1"]["tcp"], 0)

    def test_big_first_bytes_to_a_slow_proxy(self):
        """64 КБ начала, а прокси читает не торопясь: до байта и по порядку, вместе с тем, что пришло следом."""
        out, done = [], threading.Event()

        def site(c, to):
            e31.Proxy.hello(c)
            time.sleep(0.3)
            with contextlib.suppress(OSError):
                while part := c.recv(4096):
                    out.append(part)
                    time.sleep(0.0002)
            done.set()
        _, b, d = self.both(self.proxy(site=site))
        real = so.Dial.start

        def small(dial):
            real(dial)
            if dial.sk is not None:
                dial.sk.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        body = HELLO[:-2] + b"X: " + os.urandom(30_000).hex().encode() + b"\r\n\r\n"
        with mock.patch.object(so.Dial, "start", small):
            c = self.app(d, body)
            tail = os.urandom(300_000)
            c.sendall(tail)
            c.shutdown(socket.SHUT_WR)
            self.assertTrue(done.wait(20))
        self.assertEqual(b"".join(out), body + tail)
        self.assertEqual(b.ask(op="stats")["held"], 0)

    def test_no_pipe_for_the_first_bytes(self):
        """Начало не влезло в сокет, а канала ядра не дали: обрыв, а не дыра в данных."""
        _, b, d = self.both()
        with mock.patch.object(so.Pipes, "take", side_effect=OSError(errno.EMFILE, "x")), \
                mock.patch.object(so.Session, "run", lambda s: (setattr(s, "pumps", (so.Pump(s, 0, s.cli, Half(s.px)), so.Pump(s, 1, s.px, s.cli))),
                                                                s.pumps[0].push(s.first))):
            c = self.app(d)
            self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)

    def test_accounting(self):
        """Байты — под ключом посредника «клиент|выход|правило», в обе стороны, начало — тоже; у программы — в трафик выхода."""
        rules = [{"lists": ["yt"], "to": {"exit": "e1", "acct": "e1"}, "slot": 4}]
        _, b, d = self.both(rules=rules)
        c = self.app(d)
        self.got(c, HELLO)
        self.says(c, b"z" * 50_000)
        n = len(HELLO) + 50_000
        e31.until(lambda: d.s.bytes == {f"{CLI}|e1|4": [n, n]}, what=lambda: d.s.bytes)
        st = b.stat()
        self.assertEqual((st["up"], st["down"], st["tcp"]), (n, n, 1))
        c.close()
        self.quiet(d)
        self.assertEqual(d.s.bytes, {f"{CLI}|e1|4": [n, n]})

    def test_limits_of_the_rule_and_of_the_exit(self):
        """Предел правила (номер из настроек посредника) и предел выхода — те же, что у остальных соединений выхода."""
        def site(c, to):
            e31.Proxy.hello(c)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(bytes(65536))
        p = self.proxy(site=site)
        for down, lim, want in ((0, 3, 1.0), (2e6, None, 2.0), (2e6, 3, 1.0)):
            rules = [{"lists": ["yt"], "to": {"exit": "e1", "acct": "e1", **({"lim": (lim + 1) << 16} if lim else {})}}]
            b = self.box({"e1": e31.exit_(p, down=down)}, limits={"3": {"up": 0, "down": 1e6}}, nets=[CLI + "/32"])
            c = self.app(self.desk(b, rules=rules))
            n, t = 0, time.monotonic()
            while time.monotonic() - t < 1:
                n += len(c.recv(65536))
            self.assertTrue(want * 0.8 < n / 1e6 < want * 1.3, (down, lim, n))
            c.close()

    def test_first_bytes_are_under_the_limit(self):
        """Начало, которое прочитал посредник, уходит сразу, но в предел засчитано: следующее ждёт за него."""
        b = self.box({"e1": e31.exit_(self.proxy(), up=2e4)}, nets=[CLI + "/32"])
        body = HELLO[:-2] + b"X: " + b"y" * 40_000 + b"\r\n\r\n"
        c, t = self.app(self.desk(b), body), time.monotonic()
        self.got(c, body)
        self.assertLess(time.monotonic() - t, 1)
        self.says(c, b"more")
        self.assertGreater(time.monotonic() - t, 1.4)

    def test_both_ways_share_the_exits_limit(self):
        """Соединение от посредника и обычное вместе — не больше предела выхода (до части 3в — до двух)."""
        def site(c, to):
            e31.Proxy.hello(c)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(bytes(65536))
        b = self.box({"e1": e31.exit_(self.proxy(site=site), down=2e6)}, nets=[CLI + "/32"])
        d = self.desk(b)
        cs, n, t = [self.app(d), self.conn(b, host=CLI)], [0, 0], time.monotonic()
        for c in cs:
            c.setblocking(False)
        while time.monotonic() - t < 1.5:
            for i, c in enumerate(cs):
                with contextlib.suppress(BlockingIOError):
                    n[i] += len(c.recv(65536))
            time.sleep(0.001)
        self.assertTrue(2.4e6 < sum(n) < 3.6e6 and min(n) > sum(n) / 3, n)

    def test_refusals(self):
        """Сайт не открылся, нет такого выхода, имя не годится — клиенту сброс сразу, посредник считает ошибку."""
        for mode, exit_, hello in (("refuse", "e1", HELLO), ("ok", "e9", HELLO)):
            _, b, d = self.both(self.proxy(mode=mode), rules=[{"lists": ["yt"], "to": {"exit": exit_, "acct": exit_}}])
            t = time.monotonic()
            self.assertEqual(e31.ending(self.app(d, hello)), "reset")
            self.assertLess(time.monotonic() - t, 2)
            e31.until(lambda: d.stat("errors") == (1,), what="errors == 1")    # noqa: B023
            self.quiet(d)
            self.assertEqual(b.ask(op="stats")["links"], 1)

    def test_no_program(self):
        """Программы выходов нет — сброс сразу: другого пути у сайта нет. Поднялась — следующее соединение идёт через неё."""
        p = self.proxy()
        d = self.desk()
        d.s.cfg["sox"]["path"] = path = os.path.join(d.d, "h.sock")
        for _ in range(3):
            self.assertEqual(e31.ending(self.app(d)), "reset")
        self.assertEqual(d.stat("errors", "active"), (3, 0))
        self.assertEqual(len([x for x in d.logged if "doesn't answer" in x]), 1)       # в журнал — не на каждое
        b = self.box({"e1": e31.exit_(p)})
        os.symlink(b.hand, path)
        self.got(self.app(d), HELLO)

    def test_the_program_goes(self):
        """Программу перезапустили: отданное сброшено, посредник его забыл, новое — уже через новую."""
        p, b, d = self.both()
        path = os.path.join(d.d, "h.sock")
        os.symlink(b.hand, path)
        d.s.cfg["sox"]["path"] = path
        cs = [self.app(d) for _ in range(3)]
        for c in cs:
            self.got(c, HELLO)
        self.unbox()
        for c in cs:
            self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)
        self.assertEqual(sum(v[0] for v in d.s.bytes.values()), 3 * len(HELLO))        # последние байты не пропали
        b = self.box({"e1": e31.exit_(p)})
        os.unlink(path)
        os.symlink(b.hand, path)
        self.got(self.app(d), HELLO)
        self.assertEqual(d.stat("active"), (1,))

    def test_the_program_is_killed(self):
        """Программу убили, сказать она ничего не успела: посредник всё равно всё забыл. А заметил он это только на следующей отправке —
        соединение уходит уже к новой программе, а не в отказ."""
        p, b, d = self.both()
        path = os.path.join(d.d, "h.sock")
        os.symlink(b.hand, path)
        d.s.cfg["sox"]["path"] = path
        c = self.app(d)
        self.got(c, HELLO)
        d.do(lambda: d.loop.remove_reader(d.s.exits.sk.fileno()))
        with mock.patch.object(so.Link, "report", lambda x: None):
            self.unbox()
        self.assertEqual(e31.ending(c), "reset")
        self.assertEqual(d.stat("active"), (1,))                # ещё не знает
        b = self.box({"e1": e31.exit_(p)})
        os.unlink(path)
        os.symlink(b.hand, path)
        self.got(self.app(d), HELLO)
        self.assertEqual((d.stat("active", "errors"), len(d.do(lambda: dict(d.s.exits.live)))), ((1, 0), 1))

    def test_the_handler_goes(self):
        """Ушёл посредник (упал, правил по доменам больше нет): его соединения сбрасываются, остальные живут."""
        _, b, d = self.both()
        c, mine = self.app(d), self.conn(b)
        self.got(c, HELLO)
        self.says(mine)
        d.do(lambda: d.s.exits.sk.shutdown(socket.SHUT_RDWR))
        self.assertEqual(e31.ending(c), "reset")
        self.says(mine)
        self.assertEqual((b.ask(op="stats")["links"], b.stat()["tcp"]), (0, 1))

    def test_client_is_counted(self):
        """Предел соединений на одного клиента считает и отданные посредником — по настоящему адресу клиента."""
        with mock.patch.object(so, "CLIENT_MAX", 2):
            _, b, d = self.both()
            for _ in range(2):
                self.got(self.app(d), HELLO)
            self.assertEqual(e31.ending(self.app(d)), "reset")
            self.assertEqual(b.prog.clients, {CLI: 2})
            self.got(self.app(d, host="127.0.0.8"), HELLO)
            self.assertEqual(b.ask(op="stats")["refused"], 1)

    def test_socket_gets_what_accepted_ones_have(self):
        """У отданного сокета — то же, что у принятых программой: BBR (где ядро умеет), сброс при гибели программы, малая очередь."""
        p, b, d = self.both(box={"cc": "reno"})
        d.linger = struct.pack("ii", 0, 0)                      # и от слушающего сокета посредника не зависит
        self.got(self.app(d), HELLO)
        s = b.do(lambda: next(iter(b.prog.exits["e1"].sessions)))
        self.assertEqual(s.first, b"")                          # начало отдано — памяти не держит
        get = lambda lev, opt, n=0: s.cli.getsockopt(lev, opt, n) if n else s.cli.getsockopt(lev, opt)      # noqa: E731
        self.assertEqual(get(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).rstrip(b"\0"), b"reno")
        self.assertEqual(get(socket.SOL_SOCKET, socket.SO_LINGER, 8), RST)
        self.assertEqual(get(socket.IPPROTO_TCP, so.TCP_NOTSENT_LOWAT), so.LOWAT)
        self.assertEqual(get(socket.SOL_SOCKET, socket.SO_KEEPALIVE), 1)

    def test_a_crowd_at_once(self):
        """Программа занята, а соединений пришло больше, чем помещается в сокет: очередь, и доходят все; сверх HAND_MAX — отказ."""
        _, b, d = self.both()
        self.got(self.app(d), HELLO)                            # связь уже есть
        body = HELLO[:-2] + b"X: " + b"y" * 50_000 + b"\r\n\r\n"
        with mock.patch.object(sniproxy, "HAND_MAX", 20):
            stop = threading.Event()
            b.loop.call_soon_threadsafe(stop.wait, 5)
            cs = [self.app(d, body) for _ in range(30)]
            e31.until(lambda: len(d.s.exits.out) == 20, what="a queue")
            e31.until(lambda: d.stat("errors")[0] > 0, what="refused ones")
            stop.set()
            ok = 0
            for c in cs:
                with contextlib.suppress(ConnectionResetError):
                    self.got(c, body)
                    ok += 1
        self.assertEqual(ok, 30 - d.stat("errors")[0])
        self.assertGreater(ok, 20)
        self.assertEqual(b.ask(op="stats")["taken"], ok + 1)
        fds = len(os.listdir("/proc/self/fd"))
        for c in cs:
            c.close()
        self.quiet_after(d, 1)
        self.assertLess(len(os.listdir("/proc/self/fd")), fds - 2 * ok)

    def quiet_after(self, d, n):
        e31.until(lambda: d.stat("active") == (n,), what=f"active == {n}")

    def test_queued_ones_when_the_program_dies(self):
        """Программа умерла, не забрав очередь: соединения из неё — сброшены, а не забыты открытыми."""
        _, b, d = self.both()
        self.got(self.app(d), HELLO)
        body = HELLO[:-2] + b"X: " + b"y" * 50_000 + b"\r\n\r\n"
        stop = threading.Event()
        b.loop.call_soon_threadsafe(stop.wait, 5)
        cs = [self.app(d, body) for _ in range(20)]
        e31.until(lambda: d.s.exits.out, what="a queue")
        d.do(d.s.exits.close)
        stop.set()
        for c in cs:
            self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)


class Half:
    """Сокет, который берёт только половину."""

    def __init__(self, sk):
        self.sk = sk

    def send(self, data):
        return self.sk.send(data[:len(data) // 2])

    def __getattr__(self, n):
        return getattr(self.sk, n)


# --------------------------------------------------------------------------------- правила по адресам привели в выход SOCKS5
class JoinTest(Case):
    """Сайт не из списков, «По умолчанию» — выход SOCKS5: посредник открывает соединение, ядро отдаёт его программе — и дальше она
    ведёт клиента сама. Здесь вместо правил — адрес её порта."""

    def both(self, p=None, box=None, default=None, **kw):
        p, b, d = super().both(p, box, default=default or {"default": "e1", "slot": 7}, **kw)

        async def direct(ip, port, mark):
            self.marks.append((ip, port, mark))
            s = socket.create_connection((LO, b.port()))
            s.setblocking(False)
            self.outs.append(s.getsockname())
            return s
        self.marks, self.outs = [], []
        pt = mock.patch.object(sniproxy, "direct_socket", direct)
        pt.start()
        self.addCleanup(pt.stop)
        return p, b, d

    def test_the_program_takes_the_client(self):
        """Посредника в середине нет: ни его сокетов, ни второго счёта; клиент у программы настоящий; байты — под ключом посредника."""
        p, b, d = self.both()
        c = self.app(d, OTHER)
        self.got(c, OTHER)
        self.says(c, b"more" * 1000)
        self.assertEqual(p.asked, [(1, SITE, 80)])              # по адресу: имя ни в каком списке
        e31.until(lambda: d.tasks[0].done(), what="the handler is out")
        st = b.ask(op="stats")
        self.assertEqual((st["joined"], st["taken"], st["exits"]["e1"]["tcp"]), (1, 0, 1))
        self.assertEqual((b.prog.clients, b.prog.local), ({CLI: 1}, {}))
        n = len(OTHER) + 4000
        e31.until(lambda: d.s.bytes == {f"{CLI}|e1|7": [n, n]}, what="bytes")
        self.assertEqual((b.stat()["up"], b.stat()["down"]), (n, n))
        self.assertEqual(d.stat("active", "errors"), (1, 0))
        self.assertEqual([x.ip for x in d.do(lambda: list(d.s.live))], [SITE])     # смена пути его найдёт (Sniffer.drop)
        c.close()
        self.quiet(d)
        self.assertEqual(b.prog.clients, {})

    def test_client_has_too_many(self):
        """Предел на одного клиента — и при передаче открытого соединения: обрыв, а счёт клиентов и соединений сходится."""
        with mock.patch.object(so, "CLIENT_MAX", 1):
            _, b, d = self.both()
            c = self.app(d, OTHER)
            self.got(c, OTHER)
            self.assertEqual(e31.ending(self.app(d, OTHER)), "reset")
            e31.until(lambda: d.stat("active") == (1,), what="active == 1")
            self.says(c)
            self.assertEqual((b.prog.clients, b.prog.count, b.prog.local, b.ask(op="stats")["refused"]), ({CLI: 1}, 1, {}, 1))

    def test_message_overtakes_the_accept(self):
        """Сообщение пришло раньше, чем программа приняла само соединение; и приём, и сообщение — в любом порядке."""
        _, b, d = self.both()
        port = b.prog.ports[(LO, b.port())]
        b.do(lambda: b.loop.remove_reader(port.tcp.fileno()))
        c = self.app(d, OTHER)
        self.got(c, OTHER)
        self.assertEqual(b.ask(op="stats")["joined"], 1)

    def test_the_connection_never_came(self):
        """Правила повели не туда, куда думал посредник (частная сеть, другой выход): программа говорит «нет», он ведёт сам."""
        _, b, d = self.both(self.proxy())
        with socket.create_server((LO, 0)) as site:
            async def direct(ip, port, mark):
                s = socket.create_connection(site.getsockname())
                s.setblocking(False)
                return s
            with mock.patch.object(sniproxy, "direct_socket", direct):
                c = self.app(d, OTHER)
                x, _ = site.accept()
                self.addCleanup(x.close)
                x.settimeout(5)
                self.got(x, OTHER)
                x.sendall(b"hi")
                self.got(c, b"hi")
        self.assertEqual((b.ask(op="stats")["joined"], d.stat("active", "errors")), (0, (1, 0)))
        self.assertEqual(b.prog.exits["e1"].sessions, set())
        e31.until(lambda: d.s.bytes == {f"{CLI}|e1|7": [len(OTHER), 2]}, what="its own count")
        c.close()
        x.close()
        self.quiet(d)

    def test_a_site_that_speaks_first(self):
        """Сайт ответил раньше, чем посредник отдал клиента: байты уже у посредника — ведёт он, и они не теряются."""
        def site(c, to):
            e31.Proxy.hello(c)
            c.sendall(b"220 hi")
            with contextlib.suppress(OSError):
                while x := c.recv(1000):
                    c.sendall(x)
        _, b, d = self.both(self.proxy(site=site))
        real = sniproxy.Exits.join

        async def late(ex, *a):
            await asyncio.sleep(0.3)
            return await real(ex, *a)
        with mock.patch.object(sniproxy.Exits, "join", late):
            c = self.app(d, OTHER)
            self.got(c, b"220 hi" + OTHER)
        self.assertEqual(b.ask(op="stats")["joined"], 0)
        self.assertFalse(d.tasks[0].done())

    def test_proxy_refuses(self):
        """Сайт через прокси не открылся — клиенту сброс, успела программа взять его или ещё нет."""
        for wait in (0, 0.3):
            _, b, d = self.both(self.proxy(mode="refuse", wait=wait))
            self.assertEqual(e31.ending(self.app(d, OTHER)), "reset")
            self.quiet(d)
            e31.until(lambda: not b.prog.exits["e1"].sessions, what="no sessions")      # noqa: B023

    def test_limits_stay_with_the_port(self):
        """Предел правила по адресам — тот, с каким соединение пришло в программу (порт); сокет клиента метки предела не несёт:
        иначе его держали бы двое."""
        def site(c, to):
            e31.Proxy.hello(c)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(bytes(65536))
        q = e31.free_port()
        _, b, d = self.both(self.proxy(site=site), box={"limits": {"3": {"up": 0, "down": 1e6}}, "listen": [{"port": q, "exit": "e1", "lim": "3"}]},
                            default={"rules": [[["n1"], "e1", 2, 4 << 16]], "default": "direct"}, cidrs=self.cidrs())
        c = self.app(d, OTHER)
        n, t = 0, time.monotonic()
        while time.monotonic() - t < 1:
            n += len(c.recv(65536))
        self.assertTrue(0.8e6 < n < 1.3e6, n)
        self.assertEqual(self.marks, [(SITE, 80, sniproxy.LIM_TAG | 4 << 16)])
        s = b.do(lambda: next(iter(b.prog.exits["e1"].sessions)))
        self.assertEqual((s.lim, s.cli.getsockopt(socket.SOL_SOCKET, 36)), ("3", 0))

    def cidrs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "n1"), "w") as f:
            f.write(SITE + "/32\n")
        return {"n1": os.path.join(d, "n1")}

    def test_program_is_stuck(self):
        """Программа не отвечает — через CONNECT_TIMEOUT посредник больше не ждёт, а ожившей сказано, что соединения больше нет: клиенту
        сброс. Раньше он его не увидит — сокет едет к ней в сообщении; не ожила — панель её перезапустит (SOX_HANG), и сброс пошлёт ядро."""
        _, b, d = self.both()
        with mock.patch.object(sniproxy, "CONNECT_TIMEOUT", 0.3):
            stop = threading.Event()
            b.loop.call_soon_threadsafe(stop.wait, 8)
            c = self.app(d, OTHER)
            e31.until(lambda: d.stat("active", "errors") == (0, 1), 3, what="the handler gave up")
        self.quiet(d)
        stop.set()
        self.assertEqual(e31.ending(c), "reset")
        e31.until(lambda: not b.prog.exits["e1"].sessions, what="no sessions")

    def test_program_dies_while_asked(self):
        _, b, d = self.both()
        stop = threading.Event()
        b.loop.call_soon_threadsafe(stop.wait, 5)
        c = self.app(d, OTHER)
        e31.until(lambda: d.s.exits.asked, what="asked")
        d.do(d.s.exits.close)
        stop.set()
        self.unbox()
        self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)

    def test_only_exits_of_the_program(self):
        """Выход — не SOCKS5 («Напрямую», AmneziaWG) или сам этот сервер: программу не спрашивают."""
        for kw, own in (({"default": {"default": "a1"}}, ()), ({}, (SITE,))):
            _, b, d = self.both(**kw)
            with mock.patch.object(sniproxy, "own_addrs", return_value=frozenset(own)):
                self.got(self.app(d, OTHER), OTHER)
            self.assertEqual(b.ask(op="stats")["links"], 0)

    def test_strangers_and_used_up_ones(self):
        """Чужой адрес сайта, уже отданное, уже кончившееся — «нет», и у программы ничего не меняется."""
        _, b, d = self.both()
        c = self.app(d, OTHER)
        self.got(c, OTHER)
        s = b.do(lambda: next(iter(b.prog.exits["e1"].sessions)))
        out, _ = e31.Case.conn(self, b), None
        self.says(out)
        new, over = self.conn(b), self.conn(b)
        gone = over.getsockname()
        e31.until(lambda: len(b.prog.local) == 3, what="three of its own")
        over.close()
        e31.until(lambda: len(b.prog.local) == 2, what="the closed one is forgotten")
        link = b.do(lambda: next(iter(b.prog.links)))
        said = []
        with mock.patch.object(so.Link, "say", lambda x, m: said.append(m)):
            for i, of, ip in ((90, self.outs[0], SITE), (91, new.getsockname(), "203.0.113.1"), (92, out.getsockname(), SITE), (93, gone, SITE)):
                with socket.create_server((LO, 0)) as ls, socket.create_connection(ls.getsockname()):
                    a, _ = ls.accept()
                b.do(link.join, {"id": i, "of": of, "ip": ip, "port": 80, "acct": "x"}, a, b"", 0)
                self.assertEqual(a.fileno(), -1)
        self.assertEqual(said, [{"no": [90]}, {"no": [91]}, {"no": [92]}, {"no": [93]}])
        self.assertIs(s.closed, False)
        self.says(out)
        self.says(new)
        self.says(c)


# --------------------------------------------------------------------------------- смена пути
class NewPathTest(Case):
    OLD = {"rules": [], "drules": [[["yt"], "up:e1"]], "default": "up:e1"}

    def test_drop_cuts_what_was_given(self):
        """Сменили путь сайта из списка — обрывается только он; лимит выхода — всё, что через него; номер смены сделан один раз."""
        _, b, d = self.both()
        a, other = self.app(d), self.app(d, host="127.0.0.8")
        for c in (a, other):
            self.got(c, HELLO)
        new = {**self.OLD, "drules": [[["yt"], "block"]]}
        d.reload(drop=[{"gen": 1, "clients": {CLI: {"old": self.OLD, "new": new}}, "exits": []}])
        self.assertEqual(e31.ending(a), "reset")
        self.says(other)
        self.assertEqual(d.stat("drop"), (1,))
        e31.until(lambda: d.stat("active") == (1,), what="active")
        d.reload(drop=[{"gen": 2, "clients": {}, "exits": ["e1"]}])
        self.assertEqual(e31.ending(other), "reset")
        self.quiet(d)

    def test_panel_does_not_count_them_as_its_own(self):
        """conns — без соединений посредника: их путь решает имя, а панель сравнивает по адресу и оборвала бы лишнее; cut по паре —
        тоже мимо них, а по выходу и по клиенту — и их."""
        _, b, d = self.both()
        c, plain = self.app(d), self.conn(b, host=CLI)
        self.got(c, HELLO)
        self.says(plain)
        self.assertEqual(b.ask(op="conns", clients=[CLI])["conns"], [[CLI, SITE, "e1", 6, 80]])
        self.assertEqual(b.ask(op="cut", conns=[[CLI, SITE]])["cut"], 1)
        self.assertEqual(e31.ending(plain), "reset")
        self.says(c)
        self.assertEqual(b.ask(op="conns", clients=[CLI])["conns"], [])
        self.assertEqual(b.ask(op="cut", exits=["e1"])["cut"], 1)
        self.assertEqual(e31.ending(c), "reset")
        c = self.app(d)
        self.got(c, HELLO)
        self.assertEqual(b.ask(op="cut", clients=[CLI])["cut"], 1)
        self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)

    def test_proxy_of_the_exit_changed(self):
        _, b, d = self.both()
        c = self.app(d)
        self.got(c, HELLO)
        self.assertEqual(b.reload(exits={"e1": e31.exit_(self.proxy())})["cut"], 1)
        self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)

    def test_drop_while_the_program_is_asked(self):
        """Путь сменился, пока посредник ждал ответа программы: на прежнем соединение не остаётся, взяла она его или нет."""
        t = JoinTest()
        t.addCleanup, t.assertEqual = self.addCleanup, self.assertEqual
        _, b, d = JoinTest.both(t)
        stop = threading.Event()
        b.loop.call_soon_threadsafe(stop.wait, 5)
        c = self.app(d, OTHER)
        e31.until(lambda: d.s.exits.asked, what="asked")
        d.reload(drop=[{"gen": 1, "clients": {CLI: {"old": self.OLD, "new": {**self.OLD, "default": "block"}}}, "exits": []}])
        stop.set()
        self.assertEqual(e31.ending(c), "reset")
        self.quiet(d)
        e31.until(lambda: not b.prog.exits["e1"].sessions, what="no sessions")
        t.doCleanups()


# --------------------------------------------------------------------------------- сообщения
class LinkTest(Case):
    """Программа и посредник на одном сокете: испорченное сообщение никому не мешает."""

    def link(self, b):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.addCleanup(s.close)
        s.settimeout(5)
        s.connect(b.hand)
        return s

    def test_garbage(self):
        p, b, d = self.both()
        s = self.link(b)
        e31.until(lambda: len(b.prog.links) == 1, what="a link")
        a, z = socket.socketpair()
        self.addCleanup(a.close)
        fds = len(os.listdir("/proc/self/fd"))
        for msg, anc in ((b"\xff", ()), (b"[]", ()), (b"{}", ()), (b'{"id": 5}', ()), (b'{"cut": [1, "x", null]}', ()), (b'{"id": 6, "of": [1]}', (z,)),
                         (b'{"id": 7, "exit": "e1", "name": "", "port": 80, "ip": "1.1.1.1", "acct": "x"}', (z,)),
                         (b'{"id": 8, "exit": "e1"}', (z, z, z))):
            s.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"{len(anc)}i", *(x.fileno() for x in anc)))] if anc else [])
        ends = []
        while len(ends) < 4:
            ends += json.loads(s.recv(65536)).get("end") or []
        self.assertEqual(sorted(ends), [5, 6, 7, 8])
        z.close()
        self.assertEqual(len(os.listdir("/proc/self/fd")), fds - 1)
        self.assertEqual((b.prog.count, b.prog.exits["e1"].sessions), (0, set()))
        self.got(self.app(d), HELLO)

    def test_long_reports(self):
        """Ключей учёта — тысячи: сообщения частями, ни байта не потеряно, даже когда посредник не читает."""
        _, b, d = self.both()
        self.got(self.app(d), HELLO)
        x = b.do(lambda: next(iter(b.prog.links)))

        def fill():
            for i in range(25_000):
                x.add(f"10.8.{i >> 8}.{i & 255}|e1|{i}", i % 2, 10)
        stop = threading.Event()
        d.loop.call_soon_threadsafe(stop.wait, 3)
        for _ in range(3):
            b.do(fill)
            b.do(x.report)
        stop.set()
        e31.until(lambda: len(d.s.bytes) == 25_001 and sum(a + z for k, (a, z) in list(d.s.bytes.items()) if k.startswith("10.")) == 750_000,
                  what=lambda: len(d.s.bytes))
        self.got(self.app(d), HELLO)


# --------------------------------------------------------------------------------- соединения, которые ведёт сам посредник
class RelayTest(Case):
    """Сайт «напрямую» или через выход AmneziaWG: обрыв — обрывом, обычный конец — обычным концом."""

    def pair(self, hello=OTHER, rcvbuf=0, **kw):
        """→ (посредник, приложение, сайт)."""
        d = self.desk(**kw)
        ls = socket.create_server((LO, 0))
        self.addCleanup(ls.close)
        c = self.app(d, hello, to=ls.getsockname(), rcvbuf=rcvbuf)
        ls.settimeout(5)
        x, _ = ls.accept()
        self.addCleanup(x.close)
        x.settimeout(10)
        self.got(x, hello)
        return d, c, x

    def test_every_byte_both_ways(self):
        """Мегабайты в обе стороны сразу, получатели медленные; конец одной стороны другую не останавливает; счётчики сходятся."""
        d, c, x = self.pair()
        up, down = os.urandom(4_000_000), os.urandom(6_000_000)

        def send(s, data):
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
        out = {}

        def read(s, k):
            got = bytearray()
            while part := s.recv(70_000):
                got += part
                time.sleep(0.0005)
            out[k] = bytes(got)
        th = [threading.Thread(target=f, args=a, daemon=True) for f, a in ((send, (c, up)), (send, (x, down)), (read, (c, "down")), (read, (x, "up")))]
        for t in th:
            t.start()
        for t in th:
            t.join(20)
        self.assertTrue(out["up"] == up and out["down"] == down)
        self.quiet(d)
        self.assertEqual(d.s.bytes, {f"{CLI}|direct": [len(OTHER) + len(up), len(down)]})
        self.assertEqual(d.stat("errors"), (0,))

    def test_the_ceiling_forgets_closed_ones(self):
        """Просмотренное потолком памяти соединение закрылось — его сокетов потолок больше не держит."""
        d, c, x = self.pair()
        x.sendall(b"hi")
        self.got(c, b"hi")
        ceil = d.s.ceil
        e31.until(lambda: len(ceil.idle) == 2, what="a look of the ceiling")
        c.close()
        x.close()
        self.quiet(d)
        self.assertEqual(d.do(lambda: (dict(ceil.idle), set(ceil.big), dict(ceil.tight))), ({}, set(), {}))

    def test_a_cut_download_is_not_complete(self):
        """Сайт оборвал файл без указанной длины: всё пришедшее доходит, потом — обрыв, и у медленного приложения тоже."""
        for slow in (0, 0.002):
            d, c, x = self.pair(rcvbuf=8192 if slow else 0)
            x.sendall(b"d" * 60_000)
            time.sleep(0.1)
            e31.rst(x)
            got = 0
            with self.assertRaises(ConnectionResetError):
                while part := c.recv(4096):
                    got += len(part)
                    time.sleep(slow)
                self.fail(f"an ordinary end after {got} bytes")
            self.assertEqual(got, 60_000)
            self.quiet(d)

    def test_break_is_seen_while_sending(self):
        """Об обрыве сайта посредник узнаёт, когда шлёт ему: пришедшее раньше всё равно доходит."""
        d, c, x = self.pair(rcvbuf=4096)
        x.sendall(b"d" * 100_000)
        time.sleep(0.2)
        e31.rst(x)
        c.sendall(b"more")
        time.sleep(0.2)
        got = 0
        with self.assertRaises(ConnectionResetError):
            while part := c.recv(4096):
                got += len(part)
            self.fail("an ordinary end")
        self.assertEqual(got, 100_000)

    def test_the_app_breaks(self):
        """Приложение оборвало — сайт видит обрыв."""
        d, c, x = self.pair()
        e31.rst(c)
        self.assertEqual(e31.ending(x), "reset")
        self.quiet(d)

    def test_a_whole_answer_stays_whole(self):
        """Сайт ответил, закончил и закрылся, а приложение шлёт ещё: ответ целый и конец — обычный."""
        d, c, x = self.pair()
        x.sendall(b"answer")
        x.shutdown(socket.SHUT_WR)
        self.got(c, b"answer")
        self.assertEqual(c.recv(1), b"")
        x.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RST)
        x.close()
        time.sleep(0.1)
        c.sendall(b"more")
        self.quiet(d)
        self.assertEqual((d.stat("errors"), c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), c.recv(1)), ((0,), 0, b""))

    def test_both_break(self):
        """Обе стороны оборвали, остаток девать некуда: закрыто сразу, а не через RST_WAIT."""
        d, c, x = self.pair(rcvbuf=4096)
        x.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while True:
                x.send(b"r" * 100_000)
        time.sleep(0.2)
        e31.rst(x)
        c.sendall(b"more")
        time.sleep(0.1)
        self.assertEqual(d.stat("active"), (1,))
        e31.rst(c)
        e31.until(lambda: d.stat("active") == (0,), 3, what="closed")

    def test_the_app_never_reads_the_rest(self):
        """Сайт оборвал, а приложение остатка не читает: RST_WAIT без движения — и закрыто."""
        with mock.patch.object(sniproxy, "RST_WAIT", 0.5), mock.patch.object(sniproxy, "RST_POLL", 0.1):
            d, c, x = self.pair(rcvbuf=4096)
            x.setblocking(False)
            with contextlib.suppress(BlockingIOError):
                while True:
                    x.send(b"r" * 100_000)
            e31.rst(x)
            c.sendall(b"more")
            t = time.monotonic()
            e31.until(lambda: d.stat("active") == (0,), 5, what="closed")
            self.assertGreater(time.monotonic() - t, 0.3)

    def test_a_break_nobody_reads(self):
        """Приложение не читает, остаток больше очереди, сайт оборвал: его сокет не читается — обрыв виден взглядом раз в LOOK_EVERY."""
        with mock.patch.object(sniproxy, "RST_WAIT", 0.5), mock.patch.object(sniproxy, "LOOK_EVERY", 0.5):
            d, c, x = self.pair(rcvbuf=4096)
            x.sendall(b"r" * 150_000)
            time.sleep(0.2)
            e31.rst(x)
            self.assertEqual(d.stat("active"), (1,))
            e31.until(lambda: d.stat("active") == (0,), 5, what="closed")

    def test_site_does_not_open(self):
        """Сайт не открылся — приложению сброс; порт посредника, служебный адрес, «блок», незнакомая политика — обычный конец, как и было."""
        with socket.create_server((LO, 0)) as ls:
            dead = ls.getsockname()
        d = self.desk()
        self.assertEqual(e31.ending(self.app(d, OTHER, to=dead)), "reset")
        self.assertEqual(d.stat("errors"), (1,))
        self.quiet(d)
        d = self.desk(rules=[{"lists": ["yt"], "to": {"block": True}}])
        self.assertEqual(e31.ending(self.app(d)), "eof")
        self.assertEqual(e31.ending(self.app(d, None, to=("169.254.169.254", 80))), "eof")

    def test_idle(self):
        """Тишина дольше IDLE_TIMEOUT — закрыто, и это обрыв: недокачанный файл не выглядит целым."""
        real = asyncio.wait
        with mock.patch.object(sniproxy, "IDLE_TIMEOUT", 0.3), \
                mock.patch.object(sniproxy.asyncio, "wait", functools.partial(real)):
            d, c, x = self.pair()
            x.sendall(b"part")
            self.got(c, b"part")
            self.assertEqual(e31.ending(c), "reset")
            self.assertEqual(e31.ending(x), "reset")
            self.quiet(d)

    def test_new_path_is_a_break(self):
        """Смена пути — сбросом обеим сторонам: оборванная загрузка не выглядит докачанной."""
        d, c, x = self.pair()
        x.sendall(b"part")
        self.got(c, b"part")
        old = {"rules": [], "drules": [], "default": "direct@system"}
        d.reload(drop=[{"gen": 1, "clients": {CLI: {"old": old, "new": {**old, "default": "up:e1"}}}, "exits": []}])
        self.assertEqual((e31.ending(c), e31.ending(x)), ("reset", "reset"))
        self.quiet(d)

    def test_no_pipes(self):
        """Каналов ядра не дали: соединение сброшено, вторая сторона остановлена, дескрипторы на месте."""
        real, fds = os.pipe2, len(os.listdir("/proc/self/fd"))
        n = iter(range(100))

        def pipe2(flags):
            if next(n) == 1:
                raise OSError(errno.EMFILE, "Too many open files")
            return real(flags)
        with mock.patch.object(sniproxy.os, "pipe2", pipe2):
            d = self.desk()
            with socket.create_server((LO, 0)) as ls:
                c = self.app(d, OTHER, to=ls.getsockname())
                x, _ = ls.accept()
                self.assertEqual(e31.ending(c), "reset")
                x.close()
            self.quiet(d)
        self.assertEqual(d.stat("errors"), (1,))
        c.close()
        d.close()
        self.assertEqual(len(os.listdir("/proc/self/fd")), fds)

    def test_sockets(self):
        """Очередь неотправленного мала, у быстрой стороны — больше; порция чтения — по скорости; новое соединение — под потолком."""
        d = self.desk()
        with mock.patch.object(d.s.ceil, "open") as opened:
            with socket.create_server((LO, 0)) as ls:
                c = self.app(d, OTHER, to=ls.getsockname())
                x, _ = ls.accept()
                self.addCleanup(x.close)
                x.sendall(b"hi")
                self.got(c, b"hi")
        r = d.do(lambda: next(iter(d.s.ceil.hot or d.s.ceil.big or [None]))) or self.fail("not under the ceiling")
        opened.assert_called_once_with(r.socks[1])
        low = lambda: [s.getsockopt(socket.IPPROTO_TCP, sniproxy.TCP_NOTSENT_LOWAT) for s in r.socks]      # noqa: E731
        self.assertEqual(low(), [sniproxy.LOWAT] * 2)
        self.assertEqual([s.getsockopt(socket.SOL_SOCKET, socket.SO_LINGER, 8) for s in r.socks], [RST] * 2)
        seen, real = [], os.splice

        def splice(src, dst, n, **kw):
            seen.append(n)
            return real(src, dst, n, **kw)
        for rate, fast in ((7e6, True), (2e6, True), (1e6, False), (5e6, False)):
            d.do(r.pace, 1, rate)
            self.assertEqual((r.fast, low()), ([False, fast], [sniproxy.LOWAT_FAST if fast else sniproxy.LOWAT, sniproxy.LOWAT]), rate)
            with mock.patch.object(sniproxy.os, "splice", splice):
                x.sendall(b"hi")
                self.got(c, b"hi")
            self.assertIn(sniproxy.BUF if fast else sniproxy.LOWAT, seen)
            seen.clear()

    def test_accepted_ones_die_with_a_reset(self):
        """Принятое соединение с самого начала стоит «закрыть сбросом»: посредника убили — ядро не выдаст это за конец файла."""
        d, got = self.desk(), []

        async def client(sock):
            got.append(sock.getsockopt(socket.SOL_SOCKET, socket.SO_LINGER, 8))
            sock.close()
        port = e31.free_port()
        with mock.patch.object(d.s, "client", client):
            ls, task = d.do(d.s.open_listener, LO, port)
            socket.create_connection((LO, port)).close()
            e31.until(lambda: got, what="accepted")
            d.do(task.cancel)
            ls.close()
        self.assertEqual(got, [RST])

    def test_memory_numbers_from_the_panel(self):
        d = self.desk(tcp_mem=[1000, 2000, 3000])
        self.assertEqual(d.s.ceil.low, 1000 * tcpmem.PAGE)
        d.reload(tcp_mem=[500, 2000, 3000])
        self.assertEqual(d.s.ceil.low, 500 * tcpmem.PAGE)


# --------------------------------------------------------------------------------- вход SOCKS5: потолок без прав
class InputCeilingTest(unittest.TestCase):
    def test_only_the_send_queue(self):
        """recv=False: очередь приёма не трогается и не считается «нашей», отправка — сжимается и возвращается."""
        a, z = e31.pair() if hasattr(e31, "pair") else socket.socketpair()
        later, calls = [], []
        c = tcpmem.Ceiling(lambda t, f: later.append(f), [100, 200, 300], usage=lambda: None, recv=False)

        class S:
            socks, took, hot, closed = (a, z), [0, 0], False, False

            def pace(self, i, rate):
                calls.append((i, rate > 0))
        s = S()
        c.open(a)
        self.assertEqual((len(c.fresh), c.tight), (0, {}))
        s.took = [5, 0]
        c.add(s)
        with mock.patch.object(tcpmem.Ceiling, "_set", side_effect=lambda sk, way, size: calls.append(("set", way)) or True), \
                mock.patch.object(tcpmem, "L_MIN", 1), \
                mock.patch.object(tcpmem.struct, "unpack", return_value=(500_000, 900_000, 0, 900_000, 0, 800_000, 0, 0, 0)):
            later.pop()()
        self.assertEqual([x for x in calls if x[0] != "set"], [(0, True), (1, False)])
        self.assertEqual({x for x in calls if x[0] == "set"}, {("set", 1)})
        self.assertEqual(c.idle, {})
        for x in (a, z):
            x.close()

    def test_sessions_are_under_it(self):
        """Соединение прокси SOCKS5 — под потолком: малая очередь неотправленного у обеих сторон, быстрой — больше; закрылось — забыто."""
        import test_v127_socks as ts
        import test_v127_sh2 as sh2
        t = sh2.NoPipeTest("test_every_byte_both_ways")
        self.addCleanup(t.doClassCleanups)
        self.addCleanup(t.doCleanups)
        t.setUp()
        c, x = t.pair()
        x.sendall(b"hi")
        self.assertEqual(ts.recvn(c, 2), b"hi")
        srv = t.box.srv
        s = t.box.call(lambda: next(s for s in srv.sessions if s.pumps))
        low = lambda: [k.getsockopt(socket.IPPROTO_TCP, socksinput.TCP_NOTSENT_LOWAT) for k in s.socks]        # noqa: E731
        self.assertEqual((low(), s.hot, srv.ceil.recv), ([socksinput.LOWAT] * 2, True, False))
        t.box.call(lambda: s.pace(1, 7e6))
        self.assertEqual(low(), [socksinput.LOWAT_FAST, socksinput.LOWAT])
        t.box.call(lambda: s.pace(1, 1e6))
        self.assertEqual(low(), [socksinput.LOWAT] * 2)
        with mock.patch.object(srv.ceil, "forget") as forget:
            c.close()
            x.close()
            e31.until(lambda: forget.called, what="forget")
        forget.assert_called_with(s)


# --------------------------------------------------------------------------------- движок
class EngineTest(f31.UnitCase):
    def setUp(self):
        super().setUp()
        for k in ("SNI_CONF", "SNI_STATS", "SNI_BEAT", "LOG_DIR"):
            p = mock.patch.object(sni, k, os.path.join(self.dirs, "LOG_DIR" if k == "LOG_DIR" else k))
            p.start()
            self.addCleanup(p.stop)
        for p in (mock.patch.object(sni, "clock", lambda: self.now), mock.patch.object(sni.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)
        self.e.sni, self.e._sni_retry = None, 0.0
        self.e.listen_addrs = lambda t: [("awg", f31.SERVER, "10.8.1.0/24")]
        self.e._input_rule = lambda *a: None

    def test_settings_of_the_handler(self):
        """Посреднику — куда отдавать и какие выходы там есть; ни адреса прокси, ни логина, ни предела выхода; нет такого выхода —
        ничего лишнего."""
        st = f31.state([f31.up(1, rate_down=8.0), f31.up(2)], rules=[{"id": "r1", "lists": ["yt"], "outbound": "up:u2", "enabled": True}])
        st["lists"].append({"id": "yt", "kind": "domains"})
        self.run_exit(1)
        self.run_exit(2)
        self.e.health = {u: {"healthy": True} for u in ("u1", "u2")}
        with mock.patch.object(sox, "tcp_mem", return_value=[7, 8, 9]):
            self.assertEqual(self.e._sync_sni(self.t, st), config.SNI_PROXY_PORT)
        with open(sni.SNI_CONF) as f:
            text = f.read()
        c = json.loads(text)
        self.assertEqual(c["sox"], {"path": sox.SOX_HAND, "exits": ["u1", "u2"]})
        self.assertEqual(c["tcp_mem"], [7, 8, 9])
        to = [r["to"] for p in c["policies"].values() for r in p["rules"]]
        self.assertEqual(to, [{"exit": "u2", "acct": "u2"}])
        for word in ("s3cret", "alice", "192.0.2.7", "rates", "1000000"):
            self.assertNotIn(word, text)
        self.e.rt.clear()
        self.e.resolve = lambda out, st, proto=None: "direct" if out == "up:u1" else "block"
        self.e._sync_sni(self.t, st)
        with open(sni.SNI_CONF) as f:
            self.assertNotIn("sox", json.load(f))


    def test_every_way_is_remembered(self):
        """Любой выбранный путь соединения посредника остаётся в conntrack (c_pin) — и «Напрямую», и адрес, и выход, и балансировка."""
        a = nftgen.Addr("198.51.100.7", 3)
        ups = [{"id": f"u{n}", "num": n, "kind": "wg", "mtu": 1280} for n in (1, 2)]
        txt = nftgen.generate("awg0", {}, ups, {"rules": [], "default": nftgen.Sticky(1), "domain": [(["d"], "u2")]}, {"10.8.1.2": {
            "rules": [], "default": a, "domain": [(["d"], "direct")]}}, 10443, addrs={3: {"ip": a.ip, "dev": "eth0", "gw": "", "nat": "snat"}},
            balance={1, 2})
        ways = re.findall(r"chain (oqb?_\w+) \{\n(.*?)\n\t\}", txt, re.S)
        self.assertEqual(sorted(n for n, _ in ways), ["oq_a3", "oq_block", "oq_direct", "oq_u1", "oq_u2", "oqb_u1", "oqb_u2"])
        for name, body in ways:
            self.assertEqual("ct mark set" in body, name != "oq_block", name)


class Plain:
    """Соединение сайта без прокси: ответ «открыто» (Proxy.hello) ему не нужен."""

    def __init__(self, sk):
        self.sk, self.said = sk, False

    def sendall(self, data):
        if self.said:
            self.sk.sendall(data)
        self.said = True

    def __getattr__(self, n):
        return getattr(self.sk, n)


# ============================================================================================ настоящее ядро
def real_case():
    class HandRoad(f31.real_cases()[0].__base__):
        """Дорога части 3б и на ней настоящий посредник: перенаправление, его процесс и настройки — от настоящего прохода. Выход 1 — «По
        умолчанию», выход 2 — у правила «video.example»; сайт на 443 понимает и HTTP."""
        names = True

        def setUp(self):
            super().setUp()
            self.two = self.make_proxy(b"TWO ")
            for path, text in ((domains.path_for("yt"), NAME), (lists.path_for("n1"), f31.SITE2 + "/32")):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text + "\n")
            e = self.e
            e.sni, e._sni_retry, e._rlim_key = None, 0.0, e.target.key
            e.store = mock.Mock(snapshot=lambda: self.last)
            e.listen_addrs = lambda t: [("awg", f31.SERVER, "10.8.1.0/24")]
            self.stack.callback(e._stop_sni)

        def st(self, default="up:u1", to="up:u2", rule=None, **kw):
            st = f31.state([f31.up(1, self.proxy.port, **kw), f31.up(2, self.two.port, **kw)], default,
                           [{"id": "r1", "lists": ["yt"], "outbound": to, "enabled": True, **(rule or {})},
                            {"id": "r2", "lists": ["n1"], "outbound": "direct", "enabled": True}])
            st["lists"].append({"id": "yt", "kind": "domains"})
            self.last = st
            return st

        def ask(self, hello=HELLO, ip=f31.SITE, **kw):
            """→ (сокет, что ответили)."""
            s = self.dial(ip, **kw)
            return s, self.says(s, hello)

        def stats(self):
            return self.e.sox_ask({"op": "stats"})

        def test_by_name_and_by_address(self):
            """Сайт из списка — через выход правила, по имени; остальные — через «По умолчанию», и ведёт их программа сама; «Напрямую»
            правила по адресам — мимо неё; байты — каждому выходу и правилу, один раз."""
            st = self.st()
            self.ready(st)
            a, got = self.ask()
            self.assertEqual((got, (1, NAME, 443) in self.two.asked, (1, f31.SITE, 443) in self.two.asked), (b"TWO " + HELLO, True, False))
            b, got = self.ask(OTHER)
            self.assertEqual((got, (1, f31.SITE, 443) in self.proxy.asked), (b"PROXY " + OTHER, True))
            c, got = self.ask(OTHER, f31.SITE2)
            self.assertEqual(got, b"DIRECT " + OTHER)
            x = self.stats()
            self.assertEqual((x["taken"], x["joined"], x["links"], x["exits"]["u1"]["tcp"], x["exits"]["u2"]["tcp"]), (1, 1, 1, 1, 1))
            for s in (a, b, c):
                s.sendall(b"x" * 40_000)
                self.assertEqual(self.more(s), 40_000)
            time.sleep(1.2)                             # программа говорит посреднику раз в секунду
            self.e.sni.proc.terminate()
            self.e.sni.proc.wait(5)                     # последние счётчики — в файл
            self.e._sni_account()
            self.step(st)
            tot = {k: v["total"] for k, v in self.e.traffic.outs.items()}
            for uid in ("u1", "u2", "direct"):
                self.assertTrue(40_000 < tot[uid][0] < 40_500 and 40_000 < tot[uid][1] < 41_000, (uid, tot))
            rules = {k: sum(v["months"].popitem()[1]) for k, v in self.e.traffic.rules.items()}
            self.assertEqual(sorted(rules), ["_default", "r1", "r2"])
            self.assertTrue(all(80_000 < v < 82_000 for v in rules.values()), rules)

        @staticmethod
        def more(s):
            """Ответы тестового сайта без его подписи."""
            got = b""
            with contextlib.suppress(TimeoutError):
                while got.count(b"x") < 40_000:
                    got += s.recv(65536)
            return got.count(b"x")

        def test_rule_limit(self):
            """Ограничение скорости правила — и у сайта по имени (номер передаёт посредник), и у «по адресам» (порт программы)."""
            for rule, hello in (("yt", HELLO), ("n1", OTHER)):
                st = self.st(to="up:u1", default="direct")
                st["routing"]["rules"][0]["rate_down"] = 8.0
                st["routing"]["rules"][1].update(outbound="up:u2", rate_down=16.0)
                self.ready(st)
                s = self.dial(f31.SITE2 if rule == "n1" else f31.SITE, 443, timeout=5)
                p, want = (self.two, 16) if rule == "n1" else (self.proxy, 8)
                p.site = self.stream
                s.sendall(hello)
                n, t = 0, time.monotonic()
                while time.monotonic() - t < 1.5:
                    n += len(s.recv(1 << 18))
                self.assertTrue(0.8 * want < n * 8 / 1.5e6 < 1.35 * want, (rule, n * 8 / 1.5e6))
                s.close()

        @staticmethod
        def stream(c, to):
            e31.Proxy.hello(c)
            with contextlib.suppress(OSError):
                while True:
                    c.sendall(bytes(65536))

        def test_new_path(self):
            """Сменили выход правила: сайт из него обрывается, остальные соединения клиента живут; сменили «По умолчанию» — наоборот."""
            old = self.st()
            self.ready(old)
            (a, _), (b, _), (c, _) = self.ask(), self.ask(OTHER), self.ask(OTHER, f31.SITE2)
            new = self.st(to="direct")
            self.assertTrue(self.e.note_change(old, new))
            self.step(new)
            self.assertEqual(e31.ending(a), "reset")
            self.assertEqual((self.says(b), self.says(c)), (b"PROXY hi", b"DIRECT hi"))
            a, got = self.ask()
            self.assertEqual(got, b"DIRECT " + HELLO)
            last = self.st(to="direct", default="up:u2")
            self.assertTrue(self.e.note_change(new, last))
            self.step(last)
            self.assertEqual(e31.ending(b), "reset")
            self.assertEqual((self.says(a), self.says(c)), (b"DIRECT hi", b"DIRECT hi"))
            self.assertEqual(self.ask(OTHER)[1], b"TWO " + OTHER)

        def test_open_ones_survive_any_edit(self):
            """Правка чужого правила, лёгший чужой выход, доставшийся другому номер политики: открытые сайты клиента идут, как шли, — и
            «Напрямую», и через выход, который посредник ведёт сам (как у AmneziaWG). До 1.27.0 они молча зависали."""
            e, real = self.e, self.e._sync_sni

            def alone(t, st):
                with mock.patch.object(e, "sox_runs", dict):        # о программе выходов посредник не знает
                    return real(t, st)
            e._sync_sni = alone
            st = self.st(to="direct")
            rules = st["routing"]["rules"]
            self.ready(st)
            a, b = self.ask(OTHER, f31.SITE2)[0], self.ask(OTHER)[0]
            self.assertEqual(self.stats()["links"], 0)
            bad = {"ok": False, "ms": None, "error": None, "at": time.time()}
            for k, edit in enumerate((lambda: rules[0].update(outbound="block"), lambda: rules[0].update(outbound="direct"),
                                      lambda: rules.insert(0, {"id": "r9", "lists": ["yt"], "outbound": "up:u2", "enabled": True, "dns": ["9.9.9.9"]}),
                                      lambda: rules.pop(0))):
                edit()
                with mock.patch.object(e, "_socks_res", {**e._socks_res, "u2": bad} if k == 2 else e._socks_res):
                    for _ in range(2):                              # номер ушедшей политики занимают со следующего прохода
                        self.step(st)
                self.assertEqual((self.says(a), self.says(b)), (b"DIRECT hi", b"PROXY hi"), k)

        def test_used_up_exit(self):
            """Кончился месячный лимит выхода: его соединения — обрыв, какими бы они ни были, остальных не касается."""
            st = self.st()
            self.ready(st)
            (a, _), (b, _) = self.ask(), self.ask(OTHER)
            self.e.limit_reached(st, exits={"u2": "block"})
            self.e.over_quota = lambda u: u["id"] == "u2"
            self.e.quota_target = lambda u: "block"
            self.step(st)
            self.assertEqual(e31.ending(a), "reset")
            self.assertEqual(self.says(b), b"PROXY hi")
            self.assertEqual(self.ask()[1], b"")        # «блок»: закрыто без ответа

        def test_exit_goes_down(self):
            """Выход правила лёг: открытое через него обрывается, новое идёт по его резерву."""
            st = self.st(fallback="direct")
            self.ready(st)
            a, b = self.ask()[0], self.ask(OTHER)[0]
            bad = {"ok": False, "ms": None, "error": None, "at": time.time()}
            with mock.patch.object(self.e, "_socks_res", {**self.e._socks_res, "u2": bad}):
                self.step(st)
                self.assertEqual(e31.ending(a), "reset")
                self.assertEqual(self.says(b), b"PROXY hi")
                time.sleep(0.5)                         # посредник перечитывает настройки по сигналу
                self.assertEqual(self.ask()[1], b"DIRECT " + HELLO)

        def test_program_dies(self):
            """Программа упала: отданное ей сброшено, новому — отказ сразу, мимо выхода (резерв — «Напрямую») ничего; поднялась — работает."""
            st = self.st(fallback="direct")
            self.ready(st)
            cs = [self.ask()[0], self.ask(OTHER)[0]]
            self.e.sox.proc.kill()
            self.e.sox.proc.wait()
            for s in cs:
                self.assertEqual(e31.ending(s), "reset")
            quick = self.e.sox_probe(self.e.target) == "reject"     # ядро до 5.9 отказать в этом месте не умеет: второй ждёт срока
            for hello in (HELLO, OTHER) if quick else (HELLO,):
                s, t = self.dial(), time.monotonic()
                s.sendall(hello)
                self.assertEqual(e31.ending(s), "reset")
                self.assertLess(time.monotonic() - t, 1)
            self.e._sox_retry -= sox.SOX_PAUSE
            self.step(st)
            self.assertEqual((self.ask()[1], self.ask(OTHER)[1]), (b"TWO " + HELLO, b"PROXY " + OTHER))

        def test_handler_dies(self):
            """Посредник упал: его соединения сброшены, и отданные — тоже; следующий проход — новый посредник, всё работает."""
            st = self.st()
            self.ready(st)
            cs = [self.ask()[0], self.ask(OTHER)[0], self.ask(OTHER, f31.SITE2)[0]]
            self.e.sni.proc.kill()
            self.e.sni.proc.wait()
            for s in cs:
                self.assertEqual(e31.ending(s), "reset")
            self.e._sni_retry = 0.0
            self.step(st)
            self.assertEqual((self.ask()[1], self.ask(OTHER)[1]), (b"TWO " + HELLO, b"PROXY " + OTHER))
            self.assertEqual(self.stats()["links"], 1)

        def test_site_breaks(self):
            """Сайт (или прокси) оборвал файл без указанной длины: клиенту — всё пришедшее и обрыв, на каждой из трёх дорог."""
            def site(c, to):
                e31.Proxy.hello(c)
                c.recv(4096)
                c.sendall(b"d" * 60_000)
                time.sleep(0.2)                         # дошло: иначе сброс выбросил бы своё же неотправленное
                e31.rst(c)
            st = self.st()
            self.ready(st)
            self.proxy.site = self.two.site = site

            def inet():
                ls = socket.create_server((f31.SITE2, 80))
                self.stack.callback(ls.close)
                threading.Thread(target=lambda: site(Plain(ls.accept()[0]), None), daemon=True).start()
            self.net.run(inet)
            for hello, ip, port in ((HELLO, f31.SITE, 443), (OTHER, f31.SITE, 443), (OTHER, f31.SITE2, 80)):
                s = self.dial(ip, port, timeout=5)
                s.sendall(hello)
                n = 0
                with self.assertRaises(ConnectionResetError):
                    while d := s.recv(65536):
                        n += len(d)
                    self.fail("an ordinary end")
                self.assertEqual(n, 60_000)

        def test_last_domain_rule_is_gone(self):
            """Правил по доменам больше нет — нет и посредника, и его соединений: путь у них был по имени."""
            st = self.st()
            self.ready(st)
            s = self.ask()[0]
            st = {**st, "routing": {**st["routing"], "rules": st["routing"]["rules"][1:]}}
            self.step(st)
            self.assertIsNone(self.e.sni)
            self.assertEqual(e31.ending(s), "reset")
            self.assertEqual(self.ask()[1], b"PROXY " + HELLO)

    return HandRoad


if INNER:
    HandRoad = real_case()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class HandRoadTest(unittest.TestCase):
    """Каждая проверка HandRoad — в своей сети и своём процессе."""


_c = real_case()
for _n in unittest.TestLoader().getTestCaseNames(_c):
    _t = f31._in_a_network_of_its_own(_c.__name__, _n, "tests.test_v127_s31g", "AWGR_S31G_INNER")
    _t.__doc__ = getattr(_c, _n).__doc__
    setattr(HandRoadTest, _n, _t)
del _c                          # иначе unittest нашёл бы её в модуле и запустил здесь же


if __name__ == "__main__":
    unittest.main()
