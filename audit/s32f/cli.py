"""ВРЕМЕННЫЙ стенд этапа 3.2, часть 3г: устройство клиента — всё сразу и без остановки. Метка в каждом запросе: «<устройство>|<вид>|<номер>».
   cli.py <журнал> vpn <метка> <сайт> <сайт по адресу> <сайт по имени> <dns> [fast]
   cli.py <журнал> socks <метка> <сайт> <сайт по адресу> <сайт по имени> <прокси ip:порт> <логин> <пароль> [fast]
Виды: u — «звонок» (один сокет UDP), n — новый сокет UDP, t — новое TCP, l — долгое TCP, d — имя через DNS из конфига, r — сайт правила по
адресу, h — сайт правила по имени (Host). Журнал: «время вид ответ»: ответ — адрес, который увидел сайт, или «-»."""
import os
import socket
import struct
import sys
import threading
import time

LOG = open(sys.argv[1], "a", buffering=1)
MODE, TAG, SITE, RIP, RNAME = sys.argv[2:7]
REST = sys.argv[7:]
FAST = int(REST[-1][5:]) if REST[-1].startswith("fast=") else 0      # во сколько раз реже самого частого
SEQ = {}
LOCK = threading.Lock()


def num(kind):
    with LOCK:
        SEQ[kind] = SEQ.get(kind, 0) + 1
        return f"{TAG}|{kind}|{SEQ[kind]}"


def out(kind, ans):
    LOG.write(f"{time.time():.3f} {kind} {ans}\n")


def loop(kind, every, fn):
    def run():
        while True:
            t = time.time()
            try:
                out(kind, fn() or "-")
            except (OSError, ValueError, IndexError, struct.error):
                out(kind, "-")
            time.sleep(max(0.0, every - (time.time() - t)))
    threading.Thread(target=run, daemon=True).start()


def spray(kind, every, fn):
    """Без ожидания ответа: окно «до правил» — миллисекунды."""
    def run():
        while True:
            try:
                fn()
            except OSError:
                pass
            time.sleep(every)
    threading.Thread(target=run, daemon=True).start()


def query(name):
    return struct.pack("!HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"


def dname(kind="d"):
    a = num(kind).split("|")
    return f"n{a[2]}-{a[0]}.q.t.test"


def http(s, path, host):
    s.sendall(f"GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    b = b""
    while len(b) < 4000:
        d = s.recv(2000)
        if not d:
            break
        b += d
    return b.rsplit(b"\r\n\r\n", 1)[-1].decode("ascii", "replace") if b"\r\n\r\n" in b else ""


# ---------------------------------------------------------------- VPN
def vpn(dns):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1)

    def call():
        u.sendto(num("u").encode(), (SITE, 5353))
        return u.recvfrom(200)[0].decode()

    def new(ip=SITE, kind="n"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            s.sendto(num(kind).encode(), (ip, 5353))
            return s.recvfrom(200)[0].decode()

    def get(ip, kind, host):
        with socket.create_connection((ip, 80), 1.5) as s:
            return http(s, num(kind), host)

    def ask():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.5)
            s.sendto(query(dname()), (dns, 53))
            r = s.recvfrom(600)[0]
            return "ok" if r[3] & 15 == 0 and struct.unpack("!H", r[6:8])[0] else f"rcode{r[3] & 15}"

    def long():
        with socket.create_connection((SITE, 5354), 2) as s:
            s.settimeout(2)
            out("l", "OPEN")
            miss = 0
            while miss < 3:                     # приложение: молчит 6 с — открыть заново
                s.sendall(num("l").encode() + b"\n")
                try:
                    d = s.recv(200)
                    miss = 0
                except socket.timeout:
                    out("l", "-")
                    miss += 1
                    continue
                if not d:
                    return "END"
                out("l", d.decode().split()[0])
                time.sleep(0.3)
    if FAST:
        f = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        f.setblocking(False)
        spray("u", 0.01 * FAST, lambda: f.sendto(num("u").encode(), (SITE, 5353)))
        q = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        q.setblocking(False)
        spray("d", 0.01 * FAST, lambda: q.sendto(query(dname()), (dns, 53)))
        for _ in range(4 if FAST == 1 else 1):       # на 1 ГБ десять потоков Python — уже много
            loop("t", 0.05 * FAST, lambda: get(SITE, "t", "site.test"))
            loop("h", 0.05 * FAST, lambda: get(RNAME, "h", "rule.t.test"))
    else:
        loop("u", 0.1, call)
        loop("n", 0.4, new)
        loop("t", 0.4, lambda: get(SITE, "t", "site.test"))
        loop("d", 0.3, ask)
        loop("l", 0.3, long)
    loop("r", 0.5, lambda: new(RIP, "r"))
    loop("h", 0.5, lambda: get(RNAME, "h", "rule.t.test"))


# ---------------------------------------------------------------- SOCKS5
def hello(addr, login, pw, cmd, dst, port, secs=2.0):
    ip, p = addr.rsplit(":", 1)
    s = socket.create_connection((ip, int(p)), secs)
    try:
        s.settimeout(secs)
        s.sendall(b"\5\1\2")
        if s.recv(2) != b"\5\2":
            raise OSError("method")
        s.sendall(b"\1" + bytes([len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
        if s.recv(2) != b"\1\0":
            raise OSError("auth")
        try:
            a = b"\1" + socket.inet_aton(dst)
        except OSError:
            a = b"\3" + bytes([len(dst)]) + dst.encode()
        s.sendall(b"\5" + bytes([cmd]) + b"\0" + a + struct.pack("!H", port))
        r = b""
        while len(r) < 10:
            d = s.recv(10 - len(r))
            if not d:
                raise OSError("closed")
            r += d
        if r[1]:
            raise OSError(f"reply {r[1]}")
        return s, (socket.inet_ntoa(r[4:8]), struct.unpack("!H", r[8:10])[0])
    except BaseException:
        s.close()
        raise


def socks(addr, login, pw):
    def get(dst, kind, host, port=80):
        s, _ = hello(addr, login, pw, 1, dst, port)
        with s:
            return http(s, num(kind), host)

    def long():
        s, _ = hello(addr, login, pw, 1, SITE, 5354)
        with s:
            out("l", "OPEN")
            miss = 0
            while miss < 3:
                s.sendall(num("l").encode() + b"\n")
                try:
                    d = s.recv(200)
                    miss = 0
                except socket.timeout:
                    out("l", "-")
                    miss += 1
                    continue
                if not d:
                    return "END"
                out("l", d.decode().split()[0])
                time.sleep(0.3)

    def call():
        c, relay = hello(addr, login, pw, 3, "0.0.0.0", 0)
        with c, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(1)
            if relay[0] == "0.0.0.0":
                relay = (addr.rsplit(":", 1)[0], relay[1])
            miss = 0
            while miss < 5:
                u.sendto(b"\0\0\0\1" + socket.inet_aton(SITE) + struct.pack("!H", 5353) + num("u").encode(), relay)
                try:
                    out("u", u.recvfrom(300)[0][10:].decode())
                    miss = 0
                except socket.timeout:
                    out("u", "-")
                    miss += 1
                time.sleep(0.1)

    def byname():
        n = dname()
        return get(n, "t", n)
    n = 4 if FAST == 1 else 1
    e = 0.05 * FAST or 0.4
    for _ in range(n):
        loop("t", e, lambda: get(SITE, "t", "site.test"))
        loop("d", e, byname)
        loop("h", e, lambda: get(RNAME, "h", "rule.t.test"))
    loop("l", 0.3, long)
    loop("u", 0.3, call)


if MODE == "vpn":
    vpn(REST[0])
else:
    socks(*REST[:3])
threading.Event().wait()
