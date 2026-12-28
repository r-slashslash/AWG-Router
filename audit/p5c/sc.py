#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд части 5в этапа 2.4: свой клиент SOCKS5 для точных проверок входа (итог — одна строка на вызов).

    sc.py tcp   <прокси> <порт> <логин> <пароль> <куда> <порт куда> [--bind A]      CONNECT и запрос HTTP → OK | REP<n> | …
    sc.py udp   <прокси> <порт> <логин> <пароль> <куда> <порт куда> [--bind A] [--n N] [--tag T] [--declare P]
    sc.py guess <прокси> <порт> <логин> <пароль> <раз> [--bind A]                  попытки подряд → коды через пробел
    sc.py hold  <прокси> <порт> <соединений> [--bind A] [--secs S]                 соединения без единого байта
    sc.py long  <прокси> <порт> <логин> <пароль> <куда> <порт куда> <с> [--bind A] долгое соединение: UP, CUT или END
    sc.py raw   <прокси> <порт> <hex>                                             байты → что ответил вход
    sc.py many  <прокси> <порт> <файл: логин пароль> <куда> <порт куда> <с> --binds A,B,… [--conc K]
"""
import argparse
import ipaddress
import socket
import struct
import sys
import threading
import time


def fam(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def conn(proxy, port, bind=None, timeout=10.0):
    s = socket.socket(fam(proxy), socket.SOCK_STREAM)
    s.settimeout(timeout)
    if bind:
        s.bind((bind, 0))
    s.connect((proxy, int(port)))
    return s


def recvn(s, n):
    b = b""
    while len(b) < n:
        p = s.recv(n - len(b))
        if not p:
            raise ConnectionError("eof")
        b += p
    return b


def auth(s, login, pw):
    """→ 'OK' | 'NOAUTH' | 'AUTHFAIL'. Логин «-» — без логина (метод 0: местный вход Xray)."""
    if login == "-":
        s.sendall(b"\x05\x01\x00")
        v, m = recvn(s, 2)
        return "OK" if m == 0 else "NOAUTH"
    s.sendall(b"\x05\x01\x02")
    v, m = recvn(s, 2)
    if m != 2:
        return "NOAUTH"
    lb, pb = login.encode(), pw.encode()
    s.sendall(bytes([1, len(lb)]) + lb + bytes([len(pb)]) + pb)
    v, st = recvn(s, 2)
    return "OK" if st == 0 else "AUTHFAIL"


def addr_part(host):
    try:
        a = ipaddress.ip_address(host)
        return (b"\x01" if a.version == 4 else b"\x04") + a.packed
    except ValueError:
        h = host.encode()
        return b"\x03" + bytes([len(h)]) + h


def request(s, cmd, host, port):
    s.sendall(bytes([5, cmd, 0]) + addr_part(host) + struct.pack("!H", int(port)))
    ver, rep, _, atyp = recvn(s, 4)
    if atyp == 1:
        a = socket.inet_ntoa(recvn(s, 4))
    elif atyp == 4:
        a = socket.inet_ntop(socket.AF_INET6, recvn(s, 16))
    else:
        a = recvn(s, recvn(s, 1)[0]).decode()
    p, = struct.unpack("!H", recvn(s, 2))
    return rep, a, p


def do_tcp(a):
    try:
        s = conn(a.proxy, a.port, a.bind)
        r = auth(s, a.login, a.pw)
        if r != "OK":
            return r
        rep, _, _ = request(s, 1, a.dst, a.dport)
        if rep:
            return f"REP{rep}"
        s.sendall(b"GET /x HTTP/1.0\r\n\r\n")
        d = b""
        while True:
            p = s.recv(4096)
            if not p:
                break
            d += p
        return "OK" if b"SITE-ANSWER" in d else "NOANSWER"
    except socket.timeout:
        return "TIMEOUT"
    except ConnectionRefusedError:
        return "RST"
    except (ConnectionError, OSError) as e:
        return "CLOSED:" + type(e).__name__


def do_udp(a):
    try:
        s = conn(a.proxy, a.port, a.bind)
        r = auth(s, a.login, a.pw)
        if r != "OK":
            return r
        u = socket.socket(fam(a.proxy), socket.SOCK_DGRAM)
        u.bind((a.bind or ("::" if ":" in a.proxy else "0.0.0.0"), 0))
        rep, ba, bp = request(s, 3, "0.0.0.0", a.declare if a.declare is not None else 0)
        if rep:
            return f"REP{rep}"
        u.settimeout(1.0)
        got = 0
        hdr = b"\x00\x00\x00" + addr_part(a.dst) + struct.pack("!H", int(a.dport))
        for i in range(a.n):
            u.sendto(hdr + f"{a.tag}:{i} ".encode(), (a.proxy, bp))
            try:
                d, _ = u.recvfrom(65535)
                if f"{a.tag}:".encode() in d:
                    got += 1
            except socket.timeout:
                pass
        return f"UDP {got}/{a.n} bnd={ba}:{bp}"
    except socket.timeout:
        return "TIMEOUT"
    except (ConnectionError, OSError) as e:
        return "CLOSED:" + type(e).__name__


def do_guess(a):
    out = []
    for i in range(a.times):
        try:
            s = conn(a.proxy, a.port, a.bind, 5)
            # с решений Ч, части 5, повтор той же пары — не новая ошибка: подбор — каждый раз другой пароль
            out.append(auth(s, a.login, a.pw if a.times == 1 or a.same else f"{a.pw}-{i}"))
            s.close()
        except (OSError, ConnectionError) as e:
            out.append("ERR:" + type(e).__name__)
    return " ".join(out)


def do_hold(a):
    socks_, refused = [], 0
    t0 = time.monotonic()
    for _ in range(a.n):
        try:
            socks_.append(conn(a.proxy, a.port, a.bind, 3))
        except OSError:
            refused += 1
    time.sleep(1.0)
    alive = 0
    closed_at = []
    for s in socks_:
        s.setblocking(False)
    end = time.monotonic() + a.secs
    pending = list(socks_)
    first_check = True
    while pending and time.monotonic() < end:
        still = []
        for s in pending:
            try:
                d = s.recv(1)
                if d == b"":
                    closed_at.append(round(time.monotonic() - t0, 1))
                    s.close()
                    continue
            except BlockingIOError:
                pass
            except OSError:
                closed_at.append(round(time.monotonic() - t0, 1))
                s.close()
                continue
            still.append(s)
        if first_check:
            alive = len(still)
            first_check = False
        pending = still
        time.sleep(0.2)
    early = sum(1 for c in closed_at if c < 2.0)
    late = sorted(c for c in closed_at if c >= 2.0)
    for s in pending:
        s.close()
    return (f"HOLD n={a.n} connect_refused={refused} closed_within_2s={early} alive_after_1s={alive} "
            f"closed_later={len(late)} first_late={late[0] if late else '-'} last_late={late[-1] if late else '-'} "
            f"still_open={len(pending)}")


def do_long(a):
    t0 = time.time()
    try:
        s = conn(a.proxy, a.port, a.bind)
        if auth(s, a.login, a.pw) != "OK":
            print("NOAUTH", flush=True)
            return "NOAUTH"
        rep, _, _ = request(s, 1, a.dst, a.dport)
        if rep:
            print(f"REP{rep}", flush=True)
            return f"REP{rep}"
        s.settimeout(2)
        if recvn(s, 5) != b"HOLD\n":
            return "NOHOLD"
        print(f"UP {time.time():.3f}", flush=True)
        i = 0
        while time.time() - t0 < a.secs:
            line = f"ping {i}\n".encode()
            s.sendall(line)
            if recvn(s, len(line)) != line:
                raise ConnectionError("bad echo")
            i += 1
            time.sleep(0.2)
        print(f"END {time.time():.3f}", flush=True)
        return "END"
    except (OSError, ConnectionError) as e:
        print(f"CUT {time.time():.3f} {type(e).__name__}", flush=True)
        return "CUT"


def do_amb(a):
    """Две связки с одного адреса, оба логина «с любого порта» (как два телефона за одним NAT в один миг): второму отвечают,
    когда первый дождался своей датаграммы (очередь, Ч6.09), и работают оба."""
    out = []
    try:
        c1 = conn(a.proxy, a.port, a.bind)
        c2 = conn(a.proxy, a.port, a.bind)
        if auth(c1, a.login, a.pw) != "OK" or auth(c2, a.login2, a.pw2) != "OK":
            return "AMB auth failed"
        r1 = request(c1, 3, "0.0.0.0", 0)
        c2.sendall(b"\x05\x03\x00" + addr_part("0.0.0.0") + b"\x00\x00")
        c2.settimeout(1.0)
        try:
            c2.recv(1, socket.MSG_PEEK)
            out.append("second-opened-AT-ONCE")
        except socket.timeout:
            out.append("second-waits")
        hdr = b"\x00\x00\x00" + addr_part(a.dst) + struct.pack("!H", int(a.dport))

        def ask(name, port):
            u = socket.socket(fam(a.proxy), socket.SOCK_DGRAM)
            u.bind((a.bind, 0))
            u.settimeout(1.5)
            u.sendto(hdr + name.encode() + b" x", (a.proxy, port))
            try:
                u.recvfrom(2048)
                out.append(name + "-answered")
            except socket.timeout:
                out.append(name + "-LOST")
        ask("first", r1[2])
        c2.settimeout(2.0)
        ver, rep, _, _ = recvn(c2, 4)
        recvn(c2, 4)
        p2, = struct.unpack("!H", recvn(c2, 2))
        out.append("second-opened" if rep == 0 else f"second-REP{rep}")
        ask("second", p2)
        c1.close()
        c2.close()
    except (OSError, ConnectionError) as e:
        out.append("ERR:" + type(e).__name__)
    return "AMB " + " ".join(out)


def do_raw(a):
    try:
        s = conn(a.proxy, a.port, None, 5)
        s.sendall(bytes.fromhex(a.hex))
        d = s.recv(256)
        try:
            more = s.recv(1)
            closed = more == b""
        except socket.timeout:
            closed = False
        return f"RAW reply={d.hex() or '-'} closed={'yes' if closed or not d else 'no'}"
    except socket.timeout:
        return "RAW reply=- closed=no(timeout)"
    except (OSError, ConnectionError) as e:
        return "RAW " + type(e).__name__


def do_many(a):
    users = [ln.split() for ln in open(a.file) if ln.strip()]
    binds = a.binds.split(",")
    res = {"ok": 0, "fail": {}}
    lock = threading.Lock()
    held = []
    sem = threading.Semaphore(a.conc)
    t0 = time.monotonic()

    def one(i, login, pw):
        with sem:
            r = "?"
            try:
                s = conn(a.proxy, a.port, binds[i % len(binds)], 20)
                r = auth(s, login, pw)
                if r == "OK":
                    rep, _, _ = request(s, 1, a.dst, a.dport)
                    r = f"REP{rep}" if rep else ("OK" if recvn(s, 5) == b"HOLD\n" else "NOHOLD")
                if r == "OK":
                    with lock:
                        held.append((login, s))
            except (OSError, ConnectionError) as e:
                r = type(e).__name__
            with lock:
                if r == "OK":
                    res["ok"] += 1
                else:
                    res["fail"][r] = res["fail"].get(r, 0) + 1

    ts = [threading.Thread(target=one, args=(i, u[0], u[1])) for i, u in enumerate(users)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    took = round(time.monotonic() - t0, 1)
    print(f"MANY up ok={res['ok']}/{len(users)} fail={res['fail']} took={took}s", flush=True)
    end = time.monotonic() + a.secs
    alive = {lg for lg, _ in held}
    while time.monotonic() < end:
        time.sleep(1)
    dead = []
    for lg, s in held:
        try:
            s.settimeout(3)
            s.sendall(b"x\n")
            if recvn(s, 2) != b"x\n":
                dead.append(lg)
        except (OSError, ConnectionError):
            dead.append(lg)
        s.close()
    return f"MANY end alive={len(alive) - len(dead)}/{len(alive)} dead={sorted(dead)[:10]}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode")
    p.add_argument("rest", nargs="*")
    p.add_argument("--bind")
    p.add_argument("--binds", default="")
    p.add_argument("--n", type=int, default=5)
    p.add_argument("--tag", default="t")
    p.add_argument("--declare", type=int)
    p.add_argument("--same", action="store_true")
    p.add_argument("--secs", type=float, default=12)
    p.add_argument("--conc", type=int, default=64)
    a = p.parse_args()
    r = a.rest
    a.proxy, a.port = r[0], int(r[1])
    if a.mode in ("tcp", "udp"):
        a.login, a.pw, a.dst, a.dport = r[2], r[3], r[4], int(r[5])
        print(do_tcp(a) if a.mode == "tcp" else do_udp(a))
    elif a.mode == "guess":
        a.login, a.pw, a.times = r[2], r[3], int(r[4])
        print(do_guess(a))
    elif a.mode == "hold":
        a.n = int(r[2])
        print(do_hold(a))
    elif a.mode == "long":
        a.login, a.pw, a.dst, a.dport, a.secs = r[2], r[3], r[4], int(r[5]), float(r[6])
        do_long(a)
    elif a.mode == "amb":
        a.login, a.pw, a.login2, a.pw2, a.dst, a.dport = r[2], r[3], r[4], r[5], r[6], int(r[7])
        print(do_amb(a))
    elif a.mode == "raw":
        a.hex = r[2]
        print(do_raw(a))
    elif a.mode == "many":
        a.file, a.dst, a.dport, a.secs = r[2], r[3], int(r[4]), float(r[5])
        print(do_many(a))
    else:
        sys.exit("mode?")


if __name__ == "__main__":
    main()
