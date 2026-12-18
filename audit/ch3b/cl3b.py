#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3б: клиент SOCKS5 по стадиям протокола.
  tries <прокси> <порт|файл> <логин> <пароль> <свой адрес|-> <куда> <секунд> <раз в с> <журнал> <метка>   — каждый раз новое соединение;
       строка: время начала, стадия, секунд. Стадии: NOCONN (отказ — никто не слушает), SILENT (нет ответа на SYN — файрвол), GCLOSED и
       GSILENT (соединение есть, на приветствие нет ответа), AUTHFAIL, REPxx (логин принят, дальше отказ), CSILENT, SITE <адрес у сайта>;
  long  … то же … — одно соединение, пока живо: START, GAP (тишина > 0,5 с), END;
  uflow … то же … — UDP ASSOCIATE, датаграмма раз в <раз в с>: START, число ответов раз в секунду, END.
Удалить с веткой audit-tmp-ch3b-net."""
import os, socket, struct, sys, threading, time
mode, proxy, port, user, pw, bind, dst, secs, every, out, tag = sys.argv[1:12]
secs, every = float(secs), float(every)
f = open(out, "a", buffering=1)
L = threading.Lock()


def log(s):
    with L:
        f.write(s + "\n")


def prt():
    if port.isdigit():
        return int(port)
    try:
        return int(open(port).read().strip() or 0)
    except (OSError, ValueError):
        return 0


def recvn(s, n):
    b = b""
    while len(b) < n:
        x = s.recv(n - len(b))
        if not x:
            raise ConnectionError("eof")
        b += x
    return b


def addr():
    h, p = dst.rsplit(":", 1)
    if h.replace(".", "").isdigit():
        return b"\x01" + socket.inet_aton(h) + struct.pack("!H", int(p))
    return b"\x03" + bytes([len(h)]) + h.encode() + struct.pack("!H", int(p))


def begin(cmd=1, t=4.0):
    """→ (сокет или None, стадия, ответ); прокси «-» — клиент VPN: сразу к сайту"""
    if proxy == "-":
        h, p = dst.rsplit(":", 1)
        try:
            return socket.create_connection((h, int(p)), 8), "OK", b""
        except OSError as e:
            return None, f"NOCONN:{type(e).__name__}", b""
    s = socket.socket(socket.AF_INET6 if ":" in proxy else socket.AF_INET)
    s.settimeout(t)
    try:
        if bind != "-":
            s.bind((bind, 0))
        s.connect((proxy, prt()))
    except socket.timeout:
        s.close()
        return None, "SILENT", b""
    except OSError as e:
        s.close()
        return None, "NOCONN" if isinstance(e, ConnectionRefusedError) else f"NOCONN:{type(e).__name__}", b""
    st = "GCLOSED"
    try:
        s.sendall(b"\x05\x01\x02")
        st = "GSILENT"
        if recvn(s, 2) != b"\x05\x02":
            return None, "GBAD", b""
        st = "ASILENT"
        s.sendall(bytes([1, len(user)]) + user.encode() + bytes([len(pw)]) + pw.encode())
        if recvn(s, 2)[1]:
            s.close()
            return None, "AUTHFAIL", b""
        st = "CSILENT"
        s.settimeout(12)
        s.sendall(bytes([5, cmd, 0]) + (addr() if cmd == 1 else b"\x01" + bytes(6)))
        r = recvn(s, 10)
        if r[1]:
            s.close()
            return None, f"REP{r[1]:02x}", b""
        return s, "OK", r
    except socket.timeout:
        s.close()
        return None, st, b""
    except OSError:
        s.close()
        return None, {"GSILENT": "GCLOSED", "ASILENT": "ACLOSED", "CSILENT": "CCLOSED"}.get(st, st), b""


def line(s):
    b = b""
    while not b.endswith(b"\n"):
        x = s.recv(1)
        if not x:
            raise ConnectionError("eof")
        b += x
    return b.decode().strip()


def one():
    t0 = time.time()
    s, st, _ = begin()
    if s is not None:
        try:
            s.settimeout(5)
            s.sendall(f"try-{tag}\n".encode())
            st = "SITE " + line(s).split()[-1]
        except OSError as e:
            st = f"SITELOST:{type(e).__name__}"
        s.close()
    log(f"{t0:.3f} {st} {time.time() - t0:.3f}")


end = time.time() + secs
if mode == "tries":
    while time.time() < end:
        t = time.time()
        threading.Thread(target=one, daemon=True).start()
        time.sleep(max(0.0, every - (time.time() - t)))
    time.sleep(6)
elif mode == "long":
    s, st, _ = begin()
    if s is None:
        log(f"{time.time():.3f} NOSTART {st}")
        sys.exit()
    s.settimeout(0.5)
    s.sendall(f"{tag}\n".encode())
    last, n, why = time.time(), 0, "time"
    log(f"{last:.3f} START")
    gap = False
    sent = time.time()
    while time.time() < end:
        try:
            if every and time.time() - sent >= every:
                s.sendall(b"ping\n")
                sent = time.time()
            d = s.recv(65536)
            if not d:
                why = "EOF"
                break
            if gap:
                log(f"{time.time():.3f} BACK after {time.time() - last:.1f}s")
                gap = False
            last = time.time()
            n += len(d)
        except socket.timeout:
            if not gap:
                log(f"{last:.3f} GAP")
                gap = True
        except OSError as e:
            why = type(e).__name__
            break
    log(f"{time.time():.3f} END {why} last={last:.3f} bytes={n}")
elif mode == "uflow":
    s, st, r = begin(3)
    if s is None:
        log(f"{time.time():.3f} NOSTART {st}")
        sys.exit()
    rp = struct.unpack("!H", r[8:10])[0]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if bind != "-":
        u.bind((bind, 0))
    u.setblocking(False)
    log(f"{time.time():.3f} START")
    h = b"\0\0\0" + addr()
    i = got = 0
    sec = int(time.time())
    while time.time() < end:
        i += 1
        try:
            u.sendto(h + f"{tag} {i}".encode(), (proxy, rp))
        except OSError:
            pass
        try:
            while True:
                u.recv(2048)
                got += 1
        except OSError:
            pass
        if int(time.time()) != sec:
            log(f"{sec} REPLIES {got}")
            sec, got = int(time.time()), 0
        time.sleep(every)
    log(f"{time.time():.3f} END sent={i}")
