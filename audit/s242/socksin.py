#!/usr/bin/env python3
"""Прототип своего входа SOCKS5 (этап 2.4, часть 2 — замер; не код панели).

Что умеет, ровно столько, сколько нужно замеру:
- SOCKS5 с логином и паролем (RFC 1929), CONNECT и UDP ASSOCIATE; BIND — отказ 0x07;
- каждый пользователь — свой адрес отправителя (bind к адресу пользователя, IP_BIND_ADDRESS_NO_PORT):
  TCP, UDP и запросы имён;
- имена (ATYP 3) спрашивает сам, с адреса пользователя, у заданного сервера DNS; только IPv4 — адрес IPv6 и
  имя лишь с адресами IPv6 — ответ 0x08 (правило «готово к IPv6»);
- передача данных TCP — os.splice через канал (без копирования в программу) или обычным копированием (--copy);
- пользователи — файл JSON, SIGHUP перечитывает его без обрыва остальных: удалённым и изменённым — обрыв;
- слушающие сокеты — свои (--listen) или переданные другим процессом по сокету unix (--fd-sock, SCM_RIGHTS):
  так панель открывает порт в сети хоста и отдаёт его входу (С25);
- предел перебора паролей и соединений до логина (С28) — упрощённо;
- SIGUSR1 — счётчики в файл --stats.
"""
import argparse
import asyncio
import errno
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import signal
import socket
import struct
import sys
import time

F_SETPIPE_SZ = 1031
IP_BIND_ADDRESS_NO_PORT = 24
SPLICE_FLAGS = getattr(os, "SPLICE_F_MOVE", 1) | getattr(os, "SPLICE_F_NONBLOCK", 2)

HANDSHAKE_SECS = 10.0
CONNECT_SECS = 10.0
DNS_SECS = 3.0
PRE_PER_IP = 32
PRE_TOTAL = 512
FAIL_MAX, FAIL_NET_MAX, FAIL_WINDOW = 8, 32, 600.0
UDP_BATCH = 64

REP_OK, REP_FAIL, REP_NOT_ALLOWED, REP_NET, REP_HOST, REP_REFUSED, REP_TTL, REP_CMD, REP_ATYP = range(9)


def norm(ip):
    """'::ffff:1.2.3.4' → '1.2.3.4' (двойной сокет IPv6 принимает и IPv4)."""
    if ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip.split("%", 1)[0]


def fail_keys(ip):
    """Ключи предела перебора: адрес (IPv6 — сеть /64) и сеть /48 у IPv6."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return str(a), None
    return str(ipaddress.ip_network(f"{a}/64", strict=False)), str(ipaddress.ip_network(f"{a}/48", strict=False))


def pw_hash(salt, pw):
    return hashlib.sha256(bytes.fromhex(salt) + pw).hexdigest()


class User:
    __slots__ = ("login", "salt", "hash", "addr", "sessions", "assocs", "dns_cache")

    def __init__(self, login, salt, hash_, addr):
        self.login, self.salt, self.hash, self.addr = login, salt, hash_, addr
        self.sessions = set()
        self.assocs = set()
        self.dns_cache = {}

    def same(self, o):
        return (self.salt, self.hash, self.addr) == (o.salt, o.hash, o.addr)


def load_users(path):
    with open(path) as f:
        d = json.load(f)
    out = {}
    for login, u in d["users"].items():
        out[login] = User(login, u["salt"], u["hash"], u["addr"])
    return out


class Pump:
    """Одна сторона соединения: src → dst. os.splice через канал или копирование."""
    __slots__ = ("s", "src", "dst", "sfd", "dfd", "rp", "wp", "cap", "n", "eof", "blocked", "buf", "mv", "off",
                 "done", "bytes")

    def __init__(self, s, src, dst, use_splice, pipe_sz):
        self.s, self.src, self.dst = s, src, dst
        self.sfd, self.dfd = src.fileno(), dst.fileno()
        self.n = 0
        self.eof = False
        self.blocked = False
        self.done = False
        self.bytes = 0
        if use_splice:
            self.rp, self.wp = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                self.cap = fcntl.fcntl(self.wp, F_SETPIPE_SZ, pipe_sz)
            except OSError:
                self.cap = 65536
            self.buf = None
        else:
            self.rp = self.wp = -1
            self.buf = bytearray(pipe_sz)
            self.mv = memoryview(self.buf)
            self.off = 0
            self.cap = pipe_sz

    def start(self):
        self.s.loop.add_reader(self.sfd, self.on_read)

    def close(self):
        loop = self.s.loop
        loop.remove_reader(self.sfd)
        if self.blocked:
            loop.remove_writer(self.dfd)
        if self.rp >= 0:
            os.close(self.rp)
            os.close(self.wp)
            self.rp = self.wp = -1

    def on_read(self):
        try:
            if self.buf is None:
                k = os.splice(self.sfd, self.wp, self.cap - self.n, flags=SPLICE_FLAGS)
            else:
                k = self.src.recv_into(self.mv[self.n:], self.cap - self.n)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self.s.close()
            return
        if k == 0:
            self.eof = True
            self.s.loop.remove_reader(self.sfd)
        else:
            self.n += k
            self.bytes += k
        self.flush()

    def flush(self):
        while self.n:
            try:
                if self.buf is None:
                    k = os.splice(self.rp, self.dfd, self.n, flags=SPLICE_FLAGS)
                else:
                    k = self.dst.send(self.mv[self.off:self.off + self.n])
            except (BlockingIOError, InterruptedError):
                if not self.blocked:
                    self.blocked = True
                    if not self.eof:
                        self.s.loop.remove_reader(self.sfd)
                    self.s.loop.add_writer(self.dfd, self.on_write)
                return
            except OSError:
                self.s.close()
                return
            self.n -= k
            if self.buf is not None:
                self.off = self.off + k if self.n else 0
        if self.blocked:
            self.blocked = False
            self.s.loop.remove_writer(self.dfd)
            if not self.eof:
                self.s.loop.add_reader(self.sfd, self.on_read)
        if self.eof and not self.done:
            self.done = True
            try:
                self.dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            self.s.half()

    def on_write(self):
        self.flush()


class Session:
    __slots__ = ("srv", "loop", "cli", "out", "user", "pumps", "closed", "assoc", "halves", "task")

    def __init__(self, srv, cli):
        self.srv, self.loop, self.cli = srv, srv.loop, cli
        self.task = None
        self.out = None
        self.user = None
        self.pumps = ()
        self.closed = False
        self.assoc = None
        self.halves = 0

    def half(self):
        self.halves += 1
        if self.halves >= 2:
            self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        for p in self.pumps:
            p.close()
        if self.assoc is not None:
            self.srv.drop_assoc(self.assoc)
            self.loop.remove_reader(self.cli.fileno())
        if self.task is not None and not self.task.done() and self.task is not asyncio.current_task():
            self.task.cancel()
        for sk in (self.cli, self.out):
            if sk is not None:
                try:
                    fd = sk.fileno()
                    if fd >= 0:
                        self.loop.remove_reader(fd)
                        self.loop.remove_writer(fd)
                    sk.close()
                except OSError:
                    pass
        if self.user is not None:
            self.user.sessions.discard(self)
        self.srv.sessions.discard(self)


class Assoc:
    """UDP ASSOCIATE: адрес клиента (известен после первого пакета) и свой сокет с адреса пользователя."""
    __slots__ = ("srv", "sess", "user", "cip", "cport", "caddr", "out", "ofd", "hdrs", "pkts", "pending")

    def __init__(self, srv, sess, user, cip, cport):
        self.srv, self.sess, self.user = srv, sess, user
        self.cip, self.cport = cip, cport
        self.caddr = None
        self.out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.out.setblocking(False)
        self.out.bind((user.addr, 0))
        self.ofd = self.out.fileno()
        self.hdrs = {}
        self.pkts = 0
        self.pending = []


class Server:
    def __init__(self, a):
        self.a = a
        self.loop = asyncio.get_event_loop()
        self.users = load_users(a.users)
        self.sessions = set()
        self.pre = {}
        self.pre_total = 0
        self.fails = {}
        self.listeners = []
        self.udp = None
        self.udp_fd = -1
        self.assocs = {}          # (ip, port) клиента → Assoc
        self.waiting = {}         # ip клиента → [Assoc без адреса]
        self.dns = (a.dns.rsplit(":", 1)[0], int(a.dns.rsplit(":", 1)[1]))
        self.st = dict(accepted=0, auth_ok=0, auth_fail=0, limited=0, connect=0, connect_fail=0, udp_in=0,
                       udp_out=0, dns_q=0, reloads=0, dropped_by_reload=0)
        self.log = open(a.log, "a", buffering=1) if a.log else None
        self.ubuf = bytearray(65536 + 300)
        self.umv = memoryview(self.ubuf)

    # --- слушающие сокеты ---
    def own_listeners(self):
        host, port = self.a.listen.rsplit(":", 1)
        host = host.strip("[]")
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        t = socket.socket(fam, socket.SOCK_STREAM)
        t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            t.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        t.bind((host, int(port)))
        t.listen(1024)
        u = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            u.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        u.bind((host, int(port)))
        self.set_listeners(t, u)

    def set_listeners(self, t, u):
        for old in self.listeners:
            self.loop.remove_reader(old.fileno())
            old.close()
        if self.udp is not None:
            self.loop.remove_reader(self.udp_fd)
            self.udp.close()
        t.setblocking(False)
        u.setblocking(False)
        try:
            u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            u.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        except OSError:
            pass
        self.listeners = [t]
        self.udp, self.udp_fd = u, u.fileno()
        self.loop.add_reader(t.fileno(), self.on_accept, t)
        self.loop.add_reader(self.udp_fd, self.on_udp_client)
        if self.log:
            self.log.write(f"listeners tcp={t.getsockname()} udp={u.getsockname()}\n")

    async def fd_server(self):
        """Принимает слушающие сокеты от «панели»: одно сообщение — TCP и UDP (SCM_RIGHTS)."""
        path = self.a.fd_sock
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        us.bind(path)
        os.chmod(path, 0o600)
        us.listen(4)
        us.setblocking(False)
        while True:
            c, _ = await self.loop.sock_accept(us)
            c.setblocking(True)
            try:
                msg, fds, _f, _a = socket.recv_fds(c, 1024, 4)
                if len(fds) == 2:
                    t = socket.socket(fileno=fds[0])
                    u = socket.socket(fileno=fds[1])
                    self.set_listeners(t, u)
                    c.sendall(b"ok")
                else:
                    for fd in fds:
                        os.close(fd)
                    c.sendall(b"bad")
            finally:
                c.close()

    # --- TCP ---
    def on_accept(self, lsock):
        for _ in range(64):
            try:
                c, addr = lsock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            ip = norm(addr[0])
            self.st["accepted"] += 1
            if self.pre_total >= PRE_TOTAL or self.pre.get(ip, 0) >= PRE_PER_IP:
                c.close()
                self.st["limited"] += 1
                continue
            c.setblocking(False)
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s = Session(self, c)
            self.sessions.add(s)
            self.pre[ip] = self.pre.get(ip, 0) + 1
            self.pre_total += 1
            s.task = self.loop.create_task(self.handle(s, ip, addr))

    def failed(self, ip):
        now = time.monotonic()
        k1, k2 = fail_keys(ip)
        for k, lim in ((k1, FAIL_MAX), (k2, FAIL_NET_MAX)):
            if k is None:
                continue
            q = self.fails.get(k)
            if q and q[0] < now - FAIL_WINDOW:
                q[:] = [t for t in q if t >= now - FAIL_WINDOW]
            if q and len(q) >= lim:
                return True
        return False

    def note_fail(self, ip):
        now = time.monotonic()
        for k in fail_keys(ip):
            if k is not None:
                self.fails.setdefault(k, []).append(now)

    async def recvn(self, sk, n):
        b = b""
        while len(b) < n:
            part = await self.loop.sock_recv(sk, n - len(b))
            if not part:
                raise ConnectionError("eof")
            b += part
        return b

    async def handle(self, s, ip, addr):
        try:
            try:
                req = await asyncio.wait_for(self.handshake(s, ip, addr), HANDSHAKE_SECS)
            finally:
                self.pre[ip] -= 1
                if not self.pre[ip]:
                    del self.pre[ip]
                self.pre_total -= 1
            if req is None:
                s.close()
                return
            cmd, host, port, atyp = req
            if cmd == 1:
                await self.do_connect(s, host, port, atyp)
            elif cmd == 3:
                self.do_assoc(s, ip, host, port)
            else:
                await self.reply(s, REP_CMD)
                s.close()
        except (asyncio.TimeoutError, OSError, ConnectionError, ValueError, IndexError, struct.error):
            s.close()

    async def handshake(self, s, ip, addr):
        c = s.cli
        ver, nm = await self.recvn(c, 2)
        methods = await self.recvn(c, nm)
        if ver != 5 or 2 not in methods:
            await self.loop.sock_sendall(c, b"\x05\xff")
            return None
        await self.loop.sock_sendall(c, b"\x05\x02")
        v, ul = await self.recvn(c, 2)
        login = (await self.recvn(c, ul)).decode("ascii", "replace") if ul else ""
        (pl,) = await self.recvn(c, 1)
        pw = await self.recvn(c, pl) if pl else b""
        u = self.users.get(login)
        limited = self.failed(ip)
        # неверный и верный пароль считаются одинаково долго: хеш — всегда
        h = pw_hash(u.salt if u else "00" * 16, pw)
        good = u is not None and not limited and hmac.compare_digest(h, u.hash)
        if not good:
            if not limited:
                self.note_fail(ip)
            self.st["auth_fail"] += 1
            if self.log:
                self.log.write(f"auth_fail peer={addr[0]} login={login!r} limited={limited}\n")
            await self.loop.sock_sendall(c, b"\x01\x01")
            return None
        await self.loop.sock_sendall(c, b"\x01\x00")
        self.st["auth_ok"] += 1
        s.user = u
        u.sessions.add(s)
        if self.log:
            self.log.write(f"auth_ok peer={addr[0]} login={login} user_addr={u.addr}\n")
        hdr = await self.recvn(c, 4)
        if hdr[0] != 5:
            return None
        cmd, atyp = hdr[1], hdr[3]
        if atyp == 1:
            host = socket.inet_ntoa(await self.recvn(c, 4))
        elif atyp == 3:
            (ln,) = await self.recvn(c, 1)
            host = (await self.recvn(c, ln)).decode("ascii")
        elif atyp == 4:
            await self.recvn(c, 16)
            host = None
        else:
            return None
        (port,) = struct.unpack("!H", await self.recvn(c, 2))
        return cmd, host, port, atyp

    async def reply(self, s, rep, bnd=("0.0.0.0", 0)):
        ip, port = bnd
        await self.loop.sock_sendall(s.cli, b"\x05" + bytes([rep]) + b"\x00\x01" + socket.inet_aton(ip) +
                                     struct.pack("!H", port))

    async def do_connect(self, s, host, port, atyp):
        u = s.user
        if atyp == 4:
            await self.reply(s, REP_ATYP)
            s.close()
            return
        if atyp == 3:
            try:
                ip = await self.resolve(u, host)
            except LookupError as e:
                await self.reply(s, e.args[0])
                s.close()
                return
        else:
            ip = host
        out = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.out = out
        out.setblocking(False)
        out.setsockopt(socket.IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1)
        out.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        out.bind((u.addr, 0))
        try:
            await asyncio.wait_for(self.loop.sock_connect(out, (ip, port)), CONNECT_SECS)
        except (OSError, asyncio.TimeoutError) as e:
            self.st["connect_fail"] += 1
            rep = REP_REFUSED if getattr(e, "errno", None) == errno.ECONNREFUSED else REP_HOST
            await self.reply(s, rep)
            s.close()
            return
        if s.closed:
            return
        self.st["connect"] += 1
        await self.reply(s, REP_OK, out.getsockname())
        sp = not self.a.copy
        s.pumps = (Pump(s, s.cli, out, sp, self.a.pipe), Pump(s, out, s.cli, sp, self.a.pipe))
        for p in s.pumps:
            p.start()

    # --- имена: с адреса пользователя ---
    async def resolve(self, u, name):
        now = time.monotonic()
        c = u.dns_cache.get(name)
        if c and c[1] > now:
            if c[0] is None:
                raise LookupError(c[2])
            return c[0]
        if len(name) > 253 or not name or any(len(x) > 63 or not x for x in name.rstrip(".").split(".")):
            raise LookupError(REP_HOST)
        a, ttl = await self.query(u, name, 1)
        if a:
            u.dns_cache[name] = (a[0], now + min(max(ttl, 1), 300), 0)
            if len(u.dns_cache) > 512:
                u.dns_cache.pop(next(iter(u.dns_cache)))
            return a[0]
        aaaa, _ = await self.query(u, name, 28)
        rep = REP_ATYP if aaaa else REP_HOST
        u.dns_cache[name] = (None, now + 30, rep)
        raise LookupError(rep)

    async def query(self, u, name, qtype):
        qid = secrets.randbelow(65536)
        q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        for lab in name.rstrip(".").split("."):
            lb = lab.encode("idna") if not lab.isascii() else lab.encode()
            q += bytes([len(lb)]) + lb
        q += b"\x00" + struct.pack("!HH", qtype, 1)
        sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk.setblocking(False)
        try:
            sk.bind((u.addr, 0))
            sk.connect(self.dns)
            self.st["dns_q"] += 1
            for _try in range(2):
                await self.loop.sock_sendall(sk, q)
                try:
                    while True:
                        r = await asyncio.wait_for(self.loop.sock_recv(sk, 4096), DNS_SECS)
                        if len(r) >= 12 and struct.unpack("!H", r[:2])[0] == qid:
                            return self.parse(r, qtype)
                except asyncio.TimeoutError:
                    continue
            raise LookupError(REP_HOST)
        finally:
            sk.close()

    @staticmethod
    def parse(r, qtype):
        flags, qd, an = struct.unpack("!HHH", r[2:8])
        if flags & 0xF:
            return [], 0
        i = 12
        for _ in range(qd):
            while r[i]:
                i += r[i] + 1
            i += 5
        out, ttl = [], 300
        for _ in range(an):
            if r[i] & 0xC0 == 0xC0:
                i += 2
            else:
                while r[i]:
                    i += r[i] + 1
                i += 1
            t, _c, tl, ln = struct.unpack("!HHIH", r[i:i + 10])
            i += 10
            if t == qtype == 1 and ln == 4:
                out.append(socket.inet_ntoa(r[i:i + 4]))
                ttl = min(ttl, tl)
            elif t == qtype == 28 and ln == 16:
                out.append(socket.inet_ntop(socket.AF_INET6, r[i:i + 16]))
            i += ln
        return out, ttl

    # --- UDP ---
    def do_assoc(self, s, ip, host, port):
        u = s.user
        a = Assoc(self, s, u, ip, port if (host and host != "0.0.0.0") or port else 0)
        s.assoc = a
        u.assocs.add(a)
        self.waiting.setdefault(ip, []).append(a)
        self.loop.add_reader(a.ofd, self.on_udp_remote, a)
        lip = norm(s.cli.getsockname()[0])
        uport = self.udp.getsockname()[1]
        bnd = lip if ":" not in lip else "0.0.0.0"
        s.cli.send(b"\x05\x00\x00\x01" + socket.inet_aton(bnd) + struct.pack("!H", uport))
        # управляющее соединение: его закрытие кончает связку
        self.loop.add_reader(s.cli.fileno(), self.on_ctl, s)

    def on_ctl(self, s):
        try:
            d = s.cli.recv(256)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            d = b""
        if not d:
            s.close()

    def drop_assoc(self, a):
        self.loop.remove_reader(a.ofd)
        a.out.close()
        if a.caddr is not None:
            self.assocs.pop(a.caddr[:2], None)
        w = self.waiting.get(a.cip)
        if w and a in w:
            w.remove(a)
            if not w:
                del self.waiting[a.cip]
        a.user.assocs.discard(a)

    def on_udp_client(self):
        buf, mv = self.ubuf, self.umv
        for _ in range(UDP_BATCH):
            try:
                n, addr = self.udp.recvfrom_into(buf)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            key = addr[:2]
            a = self.assocs.get(key)
            if a is None:
                ip = norm(addr[0])
                w = self.waiting.get(ip)
                if not w:
                    continue
                for cand in w:
                    if cand.cport in (0, addr[1]):
                        a = cand
                        break
                if a is None:
                    continue
                w.remove(a)
                if not w:
                    del self.waiting[ip]
                a.caddr = addr
                self.assocs[key] = a
            if n < 10 or buf[2] != 0:
                continue
            at = buf[3]
            if at == 1:
                dst = (socket.inet_ntoa(buf[4:8]), (buf[8] << 8) | buf[9])
                off = 10
            elif at == 3:
                ln = buf[4]
                name = bytes(buf[5:5 + ln]).decode("ascii", "replace")
                port = (buf[5 + ln] << 8) | buf[6 + ln]
                off = 7 + ln
                c = a.user.dns_cache.get(name)
                if c and c[0] and c[1] > time.monotonic():
                    dst = (c[0], port)
                else:
                    a.pending.append((bytes(mv[off:n]), name, port))
                    if len(a.pending) == 1:
                        self.loop.create_task(self.udp_resolve(a))
                    continue
            else:
                continue
            try:
                a.out.sendto(mv[off:n], dst)
                self.st["udp_out"] += 1
            except OSError:
                pass

    async def udp_resolve(self, a):
        while a.pending:
            data, name, port = a.pending[0]
            try:
                ip = await self.resolve(a.user, name)
            except (LookupError, OSError):
                ip = None
            q = [p for p in a.pending if p[1] == name]
            a.pending = [p for p in a.pending if p[1] != name]
            if ip and a.out.fileno() >= 0:
                for d, _n, pt in q:
                    try:
                        a.out.sendto(d, (ip, pt))
                    except OSError:
                        pass

    def on_udp_remote(self, a):
        buf, mv = self.ubuf, self.umv
        for _ in range(UDP_BATCH):
            try:
                n, src = a.out.recvfrom_into(mv[10:])
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if a.caddr is None:
                continue
            h = a.hdrs.get(src)
            if h is None:
                h = b"\x00\x00\x00\x01" + socket.inet_aton(src[0]) + struct.pack("!H", src[1])
                if len(a.hdrs) < 256:
                    a.hdrs[src] = h
            buf[0:10] = h
            try:
                self.udp.sendto(mv[:10 + n], a.caddr)
                self.st["udp_in"] += 1
            except OSError:
                pass

    # --- пользователи на ходу ---
    def reload(self):
        try:
            new = load_users(self.a.users)
        except (OSError, ValueError, KeyError):
            return
        drop = 0
        for login, old in self.users.items():
            n = new.get(login)
            if n is not None and n.same(old):
                n.sessions, n.assocs, n.dns_cache = old.sessions, old.assocs, old.dns_cache
                for s in n.sessions:
                    s.user = n
                for a in n.assocs:
                    a.user = n
                continue
            for s in list(old.sessions):
                s.close()
                drop += 1
        self.users = new
        self.st["reloads"] += 1
        self.st["dropped_by_reload"] += drop

    def dump(self):
        if not self.a.stats:
            return
        d = dict(self.st, sessions=len(self.sessions), users=len(self.users), assocs=len(self.assocs),
                 waiting=sum(map(len, self.waiting.values())), time=time.time())
        tmp = self.a.stats + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, self.a.stats)

    async def run(self):
        self.loop.add_signal_handler(signal.SIGHUP, self.reload)
        self.loop.add_signal_handler(signal.SIGUSR1, self.dump)
        if self.a.fd_sock:
            self.loop.create_task(self.fd_server())
        else:
            self.own_listeners()
        if self.a.ready:
            with open(self.a.ready, "w") as f:
                f.write(str(os.getpid()))
        await asyncio.Event().wait()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--users", required=True)
    p.add_argument("--listen", default="127.0.0.1:1080")
    p.add_argument("--fd-sock", default="")
    p.add_argument("--dns", default="127.0.0.2:53")
    p.add_argument("--copy", action="store_true")
    p.add_argument("--pipe", type=int, default=256 * 1024)
    p.add_argument("--stats", default="")
    p.add_argument("--log", default="")
    p.add_argument("--ready", default="")
    a = p.parse_args()
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    asyncio.set_event_loop(asyncio.new_event_loop())
    srv = Server(a)
    try:
        srv.loop.run_until_complete(srv.run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())
