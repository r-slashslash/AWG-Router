"""ЧЕРНОВИК этапа 3.1, часть 1 (замер): своя программа выходов SOCKS5. Только стандартная библиотека.

Соединения клиентов собирает ядро: пакет с меткой выхода → таблица выхода `local default dev lo` (наружу такой пакет уйти не
может никогда) → tproxy в nftables → сокет этой программы (127.0.0.1:порт выхода, IP_TRANSPARENT). Исходный адрес — адрес
самого принятого сокета. TCP — CONNECT к прокси и os.splice через общий запас каналов; UDP — одна связка UDP ASSOCIATE на
адрес и порт клиента, ответы — с адреса того, кто ответил.
Запуск: python3 own.py conf.json — {"exits": [{"port", "host", "pport", "user", "password", "rates": [от клиента, к клиенту]
байт/с, "limiter": "bucket"|"fair"}], "warm": N, "gso": true, "fast": true}
"""
import asyncio
import collections
import ctypes
import errno
import fcntl
import gc
import json
import os
import resource
import select
import signal
import socket
import struct
import sys
import threading
import time

IP_TRANSPARENT, IP_RECVORIGDSTADDR, UDP_SEGMENT, UDP_GRO = 19, 20, 103, 104
FLAGS = os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK
PIPE = 256 * 1024
TIMEOUT = 10.0
UDP_IDLE = 60.0
LINGER0 = struct.pack("ii", 1, 0)


class Pipes:
    def __init__(self):
        self.free = []

    def take(self):
        if self.free:
            return self.free.pop()
        r, w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            cap = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, PIPE)
        except OSError:
            cap = 65536
        return r, w, cap

    def give(self, p, empty):
        if empty and len(self.free) < 64:
            self.free.append(p)
        else:
            os.close(p[0])
            os.close(p[1])


PIPES = Pipes()


class Bucket:
    """Как у посредника сегодня (sniproxy.Bucket): прочитал порцию — ждёшь, пока бак не наполнится; порция до 256 КБ."""
    def __init__(self, loop, rate):
        self.loop, self.rate = loop, float(rate)
        self.burst = max(self.rate * 0.05, 65536.0)
        self.tokens, self.t = self.burst, time.monotonic()

    def spend(self, n):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate) - n
        self.t = now

    def udp(self, n):
        self.spend(n)
        if self.tokens < -self.burst:
            self.tokens += n
            return False
        return True

    def ready(self, p):
        """Сторона соединения готова читать."""
        n = p.move(PIPE)
        if n:
            self.spend(n)
            if self.tokens < 0:
                p.pause()
                self.loop.call_later(-self.tokens / self.rate, p.resume)


class Fair:
    """Предел скорости с очередью по соединениям: порции малы (5 мс предела), соединения получают их по кругу; то, которое
    до этого молчало (щелчок в браузере, звонок), — раньше тех, кто качает. Так же устроен fq_codel ядра."""
    def __init__(self, loop, rate):
        self.loop, self.rate = loop, float(rate)
        self.q = int(min(65536, max(8192, self.rate * 0.005)))
        self.burst = max(self.rate * 0.01, 2.0 * self.q)
        self.tokens, self.t = self.burst, time.monotonic()
        self.new, self.old, self.timer = collections.deque(), collections.deque(), None

    def fill(self):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now

    def udp(self, n):
        self.fill()
        if self.tokens < -max(self.rate * 0.05, 16384.0):
            return False
        self.tokens -= n
        return True

    def ready(self, p):
        p.pause()
        (self.old if p.busy else self.new).append(p)
        if self.timer is None:
            self.run()

    def run(self):
        self.timer = None
        self.fill()
        while self.tokens > 0 and (self.new or self.old):
            p = (self.new or self.old).popleft()
            n = p.move(self.q)
            self.tokens -= n
            if p.dead:
                continue
            p.busy = n >= self.q
            if p.busy and not p.blocked:
                self.old.append(p)
            else:
                p.resume()
        if self.new or self.old:
            self.timer = self.loop.call_later(max(0.001, -self.tokens / self.rate), self.run)


class Pump:
    """src → канал ядра → dst."""
    __slots__ = ("s", "src", "dst", "sfd", "dfd", "lim", "pipe", "n", "eof", "blocked", "dead", "busy", "on", "held")

    def __init__(self, s, src, dst, lim):
        self.s, self.src, self.dst, self.lim = s, src, dst, lim
        self.sfd, self.dfd = src.fileno(), dst.fileno()
        self.pipe, self.n = None, 0
        self.eof = self.blocked = self.dead = self.busy = self.on = self.held = False

    def resume(self):
        self.held = False
        if not (self.dead or self.eof or self.on or self.blocked):
            self.on = True
            LOOP.add_reader(self.sfd, self.on_read)

    def pause(self):
        self.held = True
        if self.on:
            self.on = False
            LOOP.remove_reader(self.sfd)

    def on_read(self):
        if self.lim is None:
            self.move(PIPE)
        else:
            self.lim.ready(self)

    def move(self, most):
        """Прочитать до most байт и отдать. → сколько прочитано."""
        if self.dead or self.blocked or self.eof:
            return 0
        if self.pipe is None:
            try:
                self.pipe = PIPES.take()
            except OSError:
                self.s.close(True)
                return 0
        try:
            k = os.splice(self.sfd, self.pipe[1], min(most, self.pipe[2] - self.n), flags=FLAGS)
        except (BlockingIOError, InterruptedError):
            if not self.n:
                PIPES.give(self.pipe, True)
                self.pipe = None
            return 0
        except OSError:
            self.s.close(True)
            return 0
        if k == 0:
            self.eof = True
            if self.on:
                self.on = False
                LOOP.remove_reader(self.sfd)
        else:
            self.n += k
            self.s.ex.bytes[0 if self.src is self.s.cli else 1] += k
        self.flush()
        return k

    def flush(self):
        while self.n:
            try:
                self.n -= os.splice(self.pipe[0], self.dfd, self.n, flags=FLAGS)
            except (BlockingIOError, InterruptedError):
                if not self.blocked:
                    self.blocked = True
                    if self.on:
                        self.on = False
                        LOOP.remove_reader(self.sfd)
                    LOOP.add_writer(self.dfd, self.flush)
                return
            except OSError:
                self.s.close(True)
                return
        if self.pipe is not None:
            PIPES.give(self.pipe, True)
            self.pipe = None
        if self.blocked:
            self.blocked = False
            LOOP.remove_writer(self.dfd)
            if not self.held:
                self.resume()
        if self.eof:
            try:
                self.dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self.s.half()

    def stop(self):
        if self.dead:
            return
        self.dead = True
        if self.on:
            LOOP.remove_reader(self.sfd)
        if self.blocked:
            LOOP.remove_writer(self.dfd)
        if self.pipe is not None:
            PIPES.give(self.pipe, self.n == 0)
            self.pipe = None


class Session:
    __slots__ = ("ex", "cli", "px", "a", "b", "halves")

    def __init__(self, ex, cli, px):
        self.ex, self.cli, self.px, self.halves = ex, cli, px, 0
        self.a = Pump(self, cli, px, ex.lim[0])
        self.b = Pump(self, px, cli, ex.lim[1])
        ex.sessions.add(self)
        self.a.resume()
        self.b.resume()

    def half(self):
        self.halves += 1
        if self.halves == 2:
            self.close(False)

    def close(self, rst):
        if self.a.dead:
            return
        self.a.stop()
        self.b.stop()
        self.ex.sessions.discard(self)
        for s in (self.cli, self.px):
            if rst:
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
                except OSError:
                    pass
            s.close()


async def recvn(s, n):
    b = await LOOP.sock_recv(s, n)
    while len(b) < n:
        c = await LOOP.sock_recv(s, n - len(b))
        if not c:
            break
        b += c
    if len(b) < n:
        raise OSError("proxy closed")
    return b


class Exit:
    def __init__(self, d, conf):
        self.port, self.addr = d["port"], (d["host"], d["pport"])
        self.user, self.pw = (d.get("user") or "").encode(), (d.get("password") or "").encode()
        kind = {"bucket": Bucket, "fair": Fair}.get(d.get("limiter"), Fair)
        self.lim = [kind(LOOP, r) if r else None for r in d.get("rates") or (0, 0)]
        self.sessions, self.bytes = set(), [0, 0]
        self.warm, self.pool = conf.get("warm", 0), collections.deque()
        self.filling = 0
        self.pipe = conf.get("pipe", 0)        # 1 — приветствие, логин и запрос одной пачкой; 2 — и первые байты клиента
        self.gso, self.fast = conf.get("gso", True), conf.get("fast", True)
        self.mode = conf.get("udp", 0)         # 1 — свой поток и по пакету за событие, без GRO/GSO
        self.batch = Batch() if self.mode == 3 else None
        if self.mode:
            self.gso = False
        self.flows, self.spoofs = {}, collections.OrderedDict()
        self.tcp = self.listener(socket.SOCK_STREAM)
        self.cc = (conf.get("cc") or "").encode()
        if self.cc:                               # принятые сокеты наследуют: к клиенту — BBR, система не меняется
            self.tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, self.cc)
        self.tcp.listen(4096)
        self.udp = self.listener(socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_IP, IP_RECVORIGDSTADDR, 1)
        big(self.udp)
        LOOP.add_reader(self.tcp.fileno(), self.on_accept)
        U.add_reader(self.udp.fileno(), self.on_udp)
        for _ in range(self.warm):
            self.refill()

    def listener(self, typ):
        s = socket.socket(socket.AF_INET, typ | socket.SOCK_NONBLOCK)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
        s.bind(("127.0.0.1", self.port))
        return s

    # ------------------------------------------------------------ TCP
    def on_accept(self):
        for _ in range(64):
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            c.setblocking(False)
            spawn(self.client(c))

    async def login(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.cc:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, self.cc)
            if RCVBUF:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)      # ядро удваивает
            await LOOP.sock_connect(s, self.addr)
            s.send(b"\x05\x02\x00\x02" if self.user else b"\x05\x01\x00")
            r = await recvn(s, 2)
            if r[1] == 2 and self.user:
                s.send(b"\x01" + bytes([len(self.user)]) + self.user + bytes([len(self.pw)]) + self.pw)
                if (await recvn(s, 2))[1]:
                    raise OSError("login rejected")
            elif r[1] != 0:
                raise OSError("no method")
            return s
        except BaseException:
            s.close()
            raise

    def refill(self):
        self.filling += 1
        spawn(self._refill())

    async def _refill(self):
        try:
            s = await asyncio.wait_for(self.login(), TIMEOUT)
            self.pool.append((s, time.monotonic()))
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.filling -= 1

    async def ask_pipe(self, cmd, ip, port, early=b""):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.cc:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, self.cc)
            if RCVBUF:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)      # ядро удваивает
            await LOOP.sock_connect(s, self.addr)
            b = b"\x05\x01\x02\x01" + bytes([len(self.user)]) + self.user + bytes([len(self.pw)]) + self.pw if self.user else b"\x05\x01\x00"
            s.send(b + b"\x05" + bytes([cmd]) + b"\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port) + early)
            h = await recvn(s, 8 if self.user else 6)
            if self.user and (h[1] != 2 or h[3]) or not self.user and h[1]:
                raise OSError("login rejected")
            h = h[-4:]
            if h[1]:
                raise OSError(f"refused {h[1]}")
            a = await recvn(s, 6 if h[3] == 1 else 18)
            return s, socket.inet_ntoa(a[:4]) if h[3] == 1 else "0.0.0.0", struct.unpack("!H", a[-2:])[0]
        except BaseException:
            s.close()
            raise

    async def ask(self, cmd, ip, port, cli=None):
        if self.pipe:
            early = b""
            if self.pipe == 2 and cli is not None:
                try:
                    early = cli.recv(4096)
                except BlockingIOError:
                    pass
            return await self.ask_pipe(cmd, ip, port, early)
        s = None
        while self.pool and s is None:
            s, at = self.pool.popleft()
            try:
                if s.recv(1, socket.MSG_PEEK) == b"" or time.monotonic() - at > 30:
                    s.close()
                    s = None
            except BlockingIOError:
                pass
            except OSError:
                s.close()
                s = None
        while len(self.pool) + self.filling < self.warm:
            self.refill()
        s = s or await self.login()
        try:
            s.send(b"\x05" + bytes([cmd]) + b"\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port))
            h = await recvn(s, 4)
            if h[1]:
                raise OSError(f"refused {h[1]}")
            if h[3] == 1:
                a = await recvn(s, 6)
                return s, socket.inet_ntoa(a[:4]), struct.unpack("!H", a[4:])[0]
            n = 16 if h[3] == 4 else (await recvn(s, 1))[0]
            a = await recvn(s, n + 2)
            return s, "0.0.0.0", struct.unpack("!H", a[-2:])[0]
        except BaseException:
            s.close()
            raise

    async def client(self, c):
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if LOWAT:
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NOTSENT_LOWAT, LOWAT)
            ip, port = c.getsockname()
            if ip == "127.0.0.1":
                raise OSError("not redirected")
            async with asyncio.timeout(TIMEOUT):
                s, _, _ = await self.ask(1, ip, port, c)
        except (OSError, asyncio.TimeoutError):
            try:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)
            except OSError:
                pass
            c.close()
            return
        Session(self, c, s)

    # ------------------------------------------------------------ UDP
    def on_udp(self):
        now = time.monotonic()
        for _ in range(64):
            try:
                n, anc, _, src = self.udp.recvmsg_into([BUF], 64)
            except OSError:
                return
            dst = None
            for lev, typ, d in anc:
                if lev == 0 and typ == IP_RECVORIGDSTADDR:
                    dst = d[4:8] + d[2:4]
            if dst is None or dst[:4] == b"\x7f\0\0\1" or (self.lim[0] and not self.lim[0].udp(n)):
                continue
            f = self.flows.get(src)
            if f is None:
                if len(self.flows) >= 4096:
                    continue
                f = self.flows[src] = Flow(self, src)
            f.at = now
            f.up(dst, n)

    def spoof(self, key):
        """Сокет с адресом сайта: ответ клиенту уходит с адреса того, кто ответил."""
        e = self.spoofs.get(key)
        if e is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
            s.bind((socket.inet_ntoa(key[:4]), key[4] << 8 | key[5]))
            e = self.spoofs[key] = [s, 0.0]
            if len(self.spoofs) > 2048:
                self.spoofs.popitem(False)[1][0].close()
        return e[0]

    @staticmethod
    def err(s):
        """Отложенная ошибка сокета (ICMP «порт недоступен») — прочитать, иначе событие повторялось бы вечно."""
        s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)

    def prune(self, now):
        for k in [k for k, f in self.flows.items() if now - f.at > UDP_IDLE]:
            self.flows[k].close()


def big(s):
    for o in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        s.setsockopt(socket.SOL_SOCKET, o, 4 << 20)


BUF = memoryview(bytearray(1 << 16))
ZC = socket.CMSG_SPACE(4)


def gro(anc):
    for lev, typ, d in anc:
        if lev == 17 and typ == UDP_GRO:
            return struct.unpack("i", d[:4])[0]
    return 0


class UdpLoop(threading.Thread):
    """UDP — свой поток с epoll вместо asyncio: на каждый пакет меньше работы Python (слабый сервер — вдвое больше пакетов)."""
    def __init__(self):
        super().__init__(daemon=True)
        self.ep, self.h = select.epoll(), {}

    def add_reader(self, fd, cb):
        self.h[fd] = cb
        self.ep.register(fd, select.EPOLLIN)

    def remove_reader(self, fd):
        if self.h.pop(fd, None):
            try:
                self.ep.unregister(fd)
            except OSError:
                pass

    def run(self):
        h, poll = self.h, self.ep.poll
        while True:
            for fd, _ in poll():
                f = h.get(fd)
                if f:
                    f()


class Batch:
    """Пачки UDP: recvmmsg и sendmmsg через ctypes — до 64 пакетов за вызов. Место пакета — 64 КБ (целая датаграмма), но память
    занимают только тронутые страницы. Вверх: данные ложатся после места под заголовок SOCKS5; вниз — заголовок срезается адресом."""
    N, S = 64, 65552

    def __init__(self):
        lib = ctypes.CDLL(None, use_errno=True)
        self.rx, self.tx = lib.recvmmsg, lib.sendmmsg
        self.rx.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_void_p)
        self.tx.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int)
        self.keep = []
        import mmap
        self.mm = mmap.mmap(-1, self.N * self.S)
        self.buf = memoryview(self.mm)
        base = self.addr(self.mm)
        self.up_r, self.up_len, _ = self.vec(base + 10, 65536)
        self.up_s, _, self.up_iov = self.vec(base, 0)
        self.dn_r, self.dn_len, _ = self.vec(base, 65536)
        self.dn_s, _, self.dn_iov = self.vec(base + 10, 0)

    def addr(self, b):
        c = (ctypes.c_char * len(b)).from_buffer(b)
        self.keep.append(c)
        return ctypes.addressof(c)

    def vec(self, base, n):
        iov, msg = bytearray(16 * self.N), bytearray(64 * self.N)
        ia, ma = self.addr(iov), self.addr(msg)
        for i in range(self.N):
            struct.pack_into("QQ", iov, 16 * i, base + i * self.S, n)
            struct.pack_into("QIxxxxQQQQixxxxIxxxx", msg, 64 * i, 0, 0, ia + 16 * i, 1, 0, 0, 0, 0)
        return ma, memoryview(msg).cast("I"), memoryview(iov).cast("Q")

    def up(self, c):
        """От клиента к прокси: соединённый сокет потока c → связка."""
        f, S, buf, ln, iov = c.f, self.S, self.buf, self.up_len, self.up_iov
        k = self.rx(c.fd, self.up_r, self.N, 0x40, None)
        if k <= 0:
            if k < 0 and ctypes.get_errno() not in (errno.EAGAIN, errno.EINTR):
                f.ex.err(c.s)
            return
        h, tot = c.h, 0
        for i in range(k):
            n = ln[16 * i + 14]
            buf[i * S:i * S + 10] = h
            iov[2 * i + 1] = n + 10
            tot += n
        lim = f.ex.lim[0]
        if lim and not lim.udp(tot):
            return
        self.tx(f.ofd, self.up_s, k, 0x40)
        f.at = time.monotonic()
        f.ex.bytes[0] += tot

    def down(self, f):
        """От прокси к клиенту: ответы одного сайта подряд — одним вызовом с его соединённого сокета."""
        S, buf, ln, iov, ex = self.S, self.buf, self.dn_len, self.dn_iov, f.ex
        k = self.rx(f.ofd, self.dn_r, self.N, 0x40, None)
        if k <= 0:
            if k < 0 and ctypes.get_errno() not in (errno.EAGAIN, errno.EINTR):
                ex.err(f.out)
            return
        i = tot = 0
        while i < k:
            o = i * S
            key, j = bytes(buf[o + 4:o + 10]), i
            while True:
                n = ln[16 * j + 14]
                iov[2 * j + 1] = max(0, n - 10)
                tot += n
                j += 1
                if j == k or buf[j * S + 4:j * S + 10] != key:
                    break
            c = f.conns.get(key)
            if c:
                self.tx(c.fd, self.dn_s + 64 * i, j - i, 0x40)
            else:
                try:
                    s = ex.spoof(key)
                    for x in range(i, j):
                        s.sendto(buf[x * S + 10:x * S + 10 + iov[2 * x + 1]], f.src)
                except OSError:
                    pass
            i = j
        f.at = time.monotonic()
        ex.bytes[1] += tot


U = None            # цикл UDP: LOOP или свой поток


class Flow:
    """UDP одного адреса и порта клиента: одна связка с прокси на все его сайты."""
    __slots__ = ("ofd", "ex", "src", "ctl", "out", "wait", "at", "dead", "seen", "conns")

    def __init__(self, ex, src):
        self.ex, self.src, self.ctl, self.out, self.wait, self.at = ex, src, None, None, [], 0.0
        self.dead, self.seen, self.conns = False, {}, {}
        LOOP.call_soon_threadsafe(spawn, self.open())

    async def open(self):
        try:
            async with asyncio.timeout(TIMEOUT):
                self.ctl, ip, port = await self.ex.ask(3, "0.0.0.0", 0)
            if self.dead:
                self.ctl.close()
                return
            o = self.out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
            big(o)
            if self.ex.gso:
                o.setsockopt(17, UDP_GRO, 1)
            o.connect((self.ex.addr[0] if ip == "0.0.0.0" else ip, port))
            self.ofd = o.fileno()
            B = self.ex.batch
            U.add_reader(o.fileno(), (lambda: B.down(self)) if B else self.on_out1 if self.ex.mode else self.on_out)
            LOOP.add_reader(self.ctl.fileno(), self.on_ctl)
            for p in self.wait:
                o.send(p)
            self.wait = None
        except (OSError, asyncio.TimeoutError):
            self.close()

    def on_ctl(self):
        try:
            if self.ctl.recv(64):
                return
        except BlockingIOError:
            return
        except OSError:
            pass
        self.close()

    def up(self, dst, n):
        if self.out is None or self.wait is not None:
            if self.wait is not None and len(self.wait) < 512:
                self.wait.append(b"\0\0\0\1" + dst + bytes(BUF[:n]))
            return
        try:
            self.out.sendmsg((b"\0\0\0\1" + dst, BUF[:n]))
        except OSError:
            pass
        self.ex.bytes[0] += n
        if self.ex.fast and dst not in self.conns:
            c = self.seen[dst] = self.seen.get(dst, 0) + 1
            if c == 16 and len(self.conns) < 64:            # живой поток — свой соединённый сокет: ядро собирает пачки (GRO)
                try:
                    self.conns[dst] = Conn(self, dst)
                except OSError:
                    pass
            elif len(self.seen) > 4096:
                self.seen.clear()

    def on_out1(self):
        ex = self.ex
        try:
            n = self.out.recv_into(BUF)
        except OSError:
            return
        if n < 10 or BUF[3] != 1 or ex.lim[1] and not ex.lim[1].udp(n):
            return
        k = bytes(BUF[4:10])
        c = self.conns.get(k)
        try:
            if c:
                c.s.send(BUF[10:n])
            else:
                ex.spoof(k).sendto(BUF[10:n], self.src)
        except OSError:
            pass
        self.at = time.monotonic()
        ex.bytes[1] += n - 10

    def on_out(self):
        ex, out = self.ex, self.out
        for _ in range(16):
            try:
                n, anc, _, _ = out.recvmsg_into([BUF], ZC)
            except OSError:
                return
            if n < 10:
                continue
            self.at = time.monotonic()
            if ex.lim[1] and not ex.lim[1].udp(n):
                continue
            g = gro(anc) if anc else 0
            if not g or g >= n:
                if BUF[3] == 1:
                    self.down(bytes(BUF[4:10]), [BUF[10:n]], 0, n - 10)
                continue
            i = 0
            while i < n:                                   # подряд идущие ответы одного сайта — одной отправкой
                k, segs, tot = bytes(BUF[i + 4:i + 10]), [], 0
                while i < n and BUF[i + 4:i + 10] == k:
                    e = min(i + g, n)
                    segs.append(BUF[i + 10:e])
                    tot += e - i - 10
                    i = e
                self.down(k, segs, g - 10, tot)

    def down(self, key, segs, g, tot):
        self.ex.bytes[1] += tot
        c = self.conns.get(key)
        try:
            s = c.s if c else self.ex.spoof(key)
            to = () if c else (self.src,)
            if len(segs) == 1:
                s.send(segs[0]) if c else s.sendto(segs[0], self.src)
                return
            try:
                s.sendmsg(segs, [(17, UDP_SEGMENT, struct.pack("H", g))], 0, *to)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.ECONNREFUSED):
                    return
                for x in segs:
                    s.sendmsg((x,), (), 0, *to)
        except OSError:
            pass

    def close(self):
        if self.dead:
            return
        self.dead = True
        self.ex.flows.pop(self.src, None)
        for c in self.conns.values():
            c.close()
        for s in (self.ctl, self.out):
            if s is not None:
                if s.fileno() >= 0:
                    (U if s is self.out else LOOP).remove_reader(s.fileno())
                s.close()


class Conn:
    """Живой поток клиент ↔ сайт: соединённый сокет с адресом сайта. Ядро отдаёт ему пакеты раньше общего сокета tproxy и без
    адресов в каждом, а с UDP_GRO — пачками."""
    __slots__ = ("f", "s", "h", "fd", "b", "mv", "tail")

    def __init__(self, f, dst):
        self.f, self.h = f, b"\0\0\0\1" + dst
        s = self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
            big(s)
            if f.ex.gso:
                s.setsockopt(17, UDP_GRO, 1)
            s.bind((socket.inet_ntoa(dst[:4]), dst[4] << 8 | dst[5]))
            s.connect(f.src)
        except OSError:
            s.close()
            raise
        self.fd = s.fileno()
        if f.ex.batch:
            B = f.ex.batch
            U.add_reader(s.fileno(), lambda: B.up(self))
            return
        if f.ex.mode:                               # заголовок SOCKS5 уже лежит перед местом для пакета: одна отправка без склейки
            self.b = bytearray(65536)
            self.b[:10] = self.h
            self.mv = memoryview(self.b)
            self.tail = self.mv[10:]
            U.add_reader(s.fileno(), self.on_read1)
            return
        U.add_reader(s.fileno(), self.on_read)

    def on_read1(self):
        """Один пакет за событие, без recvmsg и без разбора: UDP_GRO здесь выключен."""
        f = self.f
        try:
            n = self.s.recv_into(self.tail)
            lim = f.ex.lim[0]
            if lim and not lim.udp(n):
                return
            f.out.send(self.mv[:n + 10])
        except OSError:
            return
        f.at = time.monotonic()
        f.ex.bytes[0] += n

    def on_read(self):
        f, h = self.f, self.h
        out, lim = f.out, f.ex.lim[0]
        for _ in range(16):
            try:
                n, anc, _, _ = self.s.recvmsg_into([BUF], ZC)
            except OSError:
                return
            f.at = time.monotonic()
            if lim and not lim.udp(n):
                continue
            f.ex.bytes[0] += n
            g = gro(anc) if anc else 0
            try:
                if not g or g >= n:
                    out.sendmsg((h, BUF[:n]))
                    continue
                v, lim_n = [], 0
                for i in range(0, n, g):
                    v += (h, BUF[i:min(i + g, n)])
                    lim_n += 10 + g
                    if lim_n + 10 + g > 65000 or len(v) >= 128:
                        out.sendmsg(v, [(17, UDP_SEGMENT, struct.pack("H", g + 10))])
                        v, lim_n = [], 0
                if v:
                    out.sendmsg(v, [(17, UDP_SEGMENT, struct.pack("H", g + 10))])
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.ECONNREFUSED):
                    for i in range(0, n, g or n):
                        try:
                            out.sendmsg((h, BUF[i:min(i + (g or n), n)]))
                        except OSError:
                            pass

    def close(self):
        U.remove_reader(self.s.fileno())
        self.s.close()


TASKS = set()
LOWAT = RCVBUF = 0


def spawn(co):
    t = LOOP.create_task(co)
    TASKS.add(t)
    t.add_done_callback(TASKS.discard)


def main():
    global LOOP, U, LOWAT, RCVBUF
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    LOOP = asyncio.new_event_loop()
    with open(sys.argv[1]) as f:
        conf = json.load(f)
    LOWAT, RCVBUF = conf.get("lowat", 0), conf.get("rcvbuf", 0)
    if conf.get("with_sni"):                # «внутри посредника»: те же модули в памяти и его списки
        sys.path.insert(0, conf["with_sni"])
        from app import sniproxy  # noqa: F401
    U = UdpLoop() if conf.get("udp") or conf.get("uthread") else LOOP
    exits = [Exit(d, conf) for d in conf["exits"]]
    if U is not LOOP:
        U.start()
    gc.collect()
    gc.freeze()

    def tick():
        now = time.monotonic()
        for e in exits:
            e.prune(now)
        LOOP.call_later(5, tick)
    tick()
    LOOP.add_signal_handler(signal.SIGTERM, LOOP.stop)
    LOOP.add_signal_handler(signal.SIGUSR1, lambda: print(json.dumps(
        [{"sessions": len(e.sessions), "flows": len(e.flows), "spoofs": len(e.spoofs), "bytes": e.bytes, "conns": sum(len(f.conns) for f in e.flows.values())}
         for e in exits]), file=sys.stderr, flush=True))
    print("ready", file=sys.stderr, flush=True)
    LOOP.run_forever()


if __name__ == "__main__":
    main()
