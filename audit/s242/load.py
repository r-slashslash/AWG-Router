#!/usr/bin/env python3
"""Клиент нагрузки стенда: SOCKS5 с логином и паролем, TCP и UDP ASSOCIATE.

Режимы (итог — одна строка JSON на stdout):
  up / down   — N потоков TCP на приём (5001) или отдачу (5002) на T секунд, Мбит/с;
  rate        — один поток TCP с заданной скоростью (Мбит/с), для «процессор при той же скорости»;
  udp         — N связок UDP ASSOCIATE, эхо (5004) с окном, пакетов в секунду и потери;
  cps         — новые соединения в секунду: логин, CONNECT к эхо, 64 байта туда и обратно, закрыть;
  hold        — M соединений (по пользователю на каждое), держать до SIGTERM; эхо раз в 10 с;
  live        — пользователь держит TCP (эхо 1 КБ раз в 10 мс) и UDP (100 пакетов в секунду) T секунд:
                наибольший перерыв, ошибки (пока стенд меняет пользователей);
  names       — CONNECT по имени у каждого пользователя из списка; v6only.test и адрес IPv6 — ждём 0x08;
  bad         — неверные пароли подряд с одного адреса: сколько прошло проверок до отказа.
"""
import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import time

BUF = 1 << 20


def recvn(s, n):
    b = b""
    while len(b) < n:
        p = s.recv(n - len(b))
        if not p:
            raise ConnectionError("eof")
        b += p
    return b


def is_ip(h):
    try:
        socket.inet_aton(h)
        return h.count(".") == 3
    except OSError:
        return False


def hello(srv, user, pw, timeout=10.0, src=None):
    s = socket.create_connection(srv, timeout, source_address=src)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x02")
    r = recvn(s, 2)
    if r != b"\x05\x02":
        s.close()
        raise ConnectionError(f"method {r!r}")
    u, p = user.encode(), pw.encode()
    s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
    r = recvn(s, 2)
    if r[1] != 0:
        s.close()
        raise PermissionError("auth")
    return s


def request(s, cmd, host, port):
    if host is None:
        a = b"\x04" + b"\x00" * 16
    elif ":" in host:
        a = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    elif is_ip(host):
        a = b"\x01" + socket.inet_aton(host)
    else:
        h = host.encode()
        a = b"\x03" + bytes([len(h)]) + h
    s.sendall(b"\x05" + bytes([cmd]) + b"\x00" + a + struct.pack("!H", port))
    r = recvn(s, 4)
    rep, at = r[1], r[3]
    if at == 1:
        bnd = socket.inet_ntoa(recvn(s, 4))
    elif at == 4:
        bnd = socket.inet_ntop(socket.AF_INET6, recvn(s, 16))
    elif at == 3:
        bnd = recvn(s, recvn(s, 1)[0]).decode()
    else:
        raise ConnectionError("atyp")
    (bport,) = struct.unpack("!H", recvn(s, 2))
    return rep, (bnd, bport)


def connect(srv, user, pw, host, port, timeout=10.0):
    s = hello(srv, user, pw, timeout)
    rep, _ = request(s, 1, host, port)
    if rep != 0:
        s.close()
        raise ConnectionError(f"rep {rep}")
    return s


def users_of(a):
    with open(a.users) as f:
        d = json.load(f)
    return [(k, v) for k, v in d["plain"].items()]


def pin(a, i):
    cpus = [int(x) for x in a.cpus.split(",") if x != ""]
    if cpus:
        os.sched_setaffinity(0, {cpus[i % len(cpus)]})


def forked(a, n, fn):
    """n процессов fn(i) → список результатов (JSON через канал)."""
    kids = []
    for i in range(n):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            pin(a, i)
            try:
                res = fn(i)
            except Exception as e:     # noqa: BLE001 — итог процесса стенда
                res = {"error": repr(e)}
            os.write(w, json.dumps(res).encode())
            os._exit(0)
        os.close(w)
        kids.append((pid, r))
    out = []
    for pid, r in kids:
        data = b""
        while True:
            part = os.read(r, 65536)
            if not part:
                break
            data += part
        os.close(r)
        os.waitpid(pid, 0)
        out.append(json.loads(data or b'{"error": "empty"}'))
    return out


def m_stream(a, up):
    us = users_of(a) if not a.plain else [("", "")]
    port = 5001 if up else 5002

    def one(i):
        u, p = us[i % len(us)]
        if a.plain:
            s = socket.create_connection((a.dst, port), 10)
        else:
            s = connect(a.srv, u, p, a.dst, port)
        buf = bytearray(BUF)
        mv = memoryview(buf)
        n = 0
        t0 = time.monotonic()
        end = t0 + a.secs
        s.settimeout(1.0)
        while time.monotonic() < end:
            try:
                if up:
                    n += s.send(mv)
                else:
                    k = s.recv_into(buf)
                    if not k:
                        break
                    n += k
            except socket.timeout:
                continue
        dt = time.monotonic() - t0
        s.close()
        return {"bytes": n, "secs": dt}
    res = forked(a, a.n, one)
    errs = [r["error"] for r in res if "error" in r]
    tot = sum(r.get("bytes", 0) for r in res)
    secs = max([r.get("secs", 0) for r in res] or [a.secs])
    return {"mbps": round(tot * 8 / secs / 1e6, 1), "streams": a.n, "errors": errs[:3], "nerr": len(errs)}


def m_rate(a):
    if a.plain:
        s = socket.create_connection((a.dst, 5001), 10)
    else:
        u, p = users_of(a)[0]
        s = connect(a.srv, u, p, a.dst, 5001)
    chunk = 64 * 1024
    buf = b"\x5a" * chunk
    per = chunk * 8 / (a.mbps * 1e6)
    t0 = time.monotonic()
    nxt = t0
    n = 0
    while time.monotonic() - t0 < a.secs:
        s.sendall(buf)
        n += chunk
        nxt += per
        d = nxt - time.monotonic()
        if d > 0:
            time.sleep(d)
    dt = time.monotonic() - t0
    s.close()
    return {"mbps": round(n * 8 / dt / 1e6, 1)}


def assoc(a, u, p, src=None):
    """src — адрес клиента (часть 6в): у каждого процесса UDP свой, иначе связки «с любого порта» разных логинов с одного
    адреса программа панели не различает (udp_ambiguous — так задумано) и датаграммы отбрасывает."""
    c = hello(a.srv, u, p, src=(src, 0) if src else None)
    rep, bnd = request(c, 3, "0.0.0.0", 0)
    if rep != 0:
        raise ConnectionError(f"assoc rep {rep}")
    if bnd[0] in ("0.0.0.0", "::"):
        bnd = (a.srv[0], bnd[1])
    us = socket.socket(socket.AF_INET6 if ":" in bnd[0] else socket.AF_INET, socket.SOCK_DGRAM)
    if src:
        us.bind((src, 0))
    us.connect(bnd)
    us.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    return c, us


def udp_hdr(host, port):
    if is_ip(host):
        return b"\x00\x00\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    h = host.encode()
    return b"\x00\x00\x00\x03" + bytes([len(h)]) + h + struct.pack("!H", port)


def m_udp(a):
    us = users_of(a) if not a.plain else [("", "")]

    def one(i):
        u, p = us[i % len(us)]
        if a.plain:
            c = socket.socket()
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((a.dst, 5004))
            hdr = b""
        else:
            c, s = assoc(a, u, p, f"{a.udp_src}.{i + 1}" if a.udp_src else None)
            hdr = udp_hdr(a.dst, 5004)
        pkt = hdr + b"\x33" * a.size
        s.setblocking(False)
        win = a.window
        sent = got = infl = 0
        t0 = time.monotonic()
        end = t0 + a.secs
        last = t0
        while True:
            now = time.monotonic()
            if now >= end:
                break
            while infl < win:
                try:
                    s.send(pkt)
                except (BlockingIOError, ConnectionRefusedError):
                    break
                sent += 1
                infl += 1
            r, _, _ = select.select([s], [], [], 0.02)
            if r:
                for _ in range(256):
                    try:
                        s.recv(65536)
                    except (BlockingIOError, ConnectionRefusedError):
                        break
                    got += 1
                    infl -= 1
                last = time.monotonic()
            elif time.monotonic() - last > 0.05:
                infl = 0          # потерянные — не ждём
                last = time.monotonic()
        dt = time.monotonic() - t0
        c.close()
        s.close()
        return {"sent": sent, "got": got, "secs": dt}
    res = forked(a, a.n, one)
    errs = [r["error"] for r in res if "error" in r]
    sent = sum(r.get("sent", 0) for r in res)
    got = sum(r.get("got", 0) for r in res)
    secs = max([r.get("secs", 0) for r in res] or [a.secs])
    return {"pps": round(got / secs), "mbps": round(got * a.size * 8 * 2 / secs / 1e6, 1),
            "loss": round(1 - got / sent, 4) if sent else None, "errors": errs[:3], "nerr": len(errs)}


def m_cps(a):
    us = users_of(a)

    def one(i):
        n = bad = 0
        t0 = time.monotonic()
        k = i
        while time.monotonic() - t0 < a.secs:
            u, p = us[k % len(us)]
            k += a.n
            try:
                s = connect(a.srv, u, p, a.dst, 5003, timeout=5)
                s.sendall(b"x" * 64)
                recvn(s, 64)
                s.close()
                n += 1
            except OSError:
                bad += 1
        return {"n": n, "bad": bad, "secs": time.monotonic() - t0}
    res = forked(a, a.n, one)
    n = sum(r.get("n", 0) for r in res)
    secs = max([r.get("secs", 0) for r in res] or [a.secs])
    return {"cps": round(n / secs, 1), "bad": sum(r.get("bad", 0) for r in res),
            "errors": [r["error"] for r in res if "error" in r][:3]}


def m_hold(a):
    us = users_of(a)[a.user:a.user + a.n]
    socks = []
    bad = 0
    for u, p in us:
        try:
            s = connect(a.srv, u, p, a.dst, 5003)
            socks.append(s)
        except OSError:
            bad += 1
    st = {"held": len(socks), "bad": bad}
    if a.status:
        with open(a.status, "w") as f:
            json.dump(st, f)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    alive = len(socks)
    while not stop:
        time.sleep(0.5)
    alive = 0
    for s in socks:
        try:
            s.settimeout(2)
            s.sendall(b"k")
            if s.recv(1) == b"k":
                alive += 1
        except OSError:
            pass
        s.close()
    st["alive_at_end"] = alive
    return st


def m_live(a):
    us = users_of(a)
    u, p = us[a.user]
    t = connect(a.srv, u, p, a.dst, 5003)
    c, s = assoc(a, u, p)
    hdr = udp_hdr(a.dst, 5004)
    t.settimeout(2.0)
    s.settimeout(0.5)
    t0 = time.monotonic()
    last_t = last_u = t0
    gap_t = gap_u = 0.0
    err = []
    tn = un = 0
    nxt = t0
    while time.monotonic() - t0 < a.secs:
        try:
            t.sendall(b"L" * 1024)
            recvn(t, 1024)
            now = time.monotonic()
            gap_t = max(gap_t, now - last_t)
            last_t = now
            tn += 1
        except OSError as e:
            err.append(f"tcp {e!r}")
            break
        if tn % 1 == 0:
            try:
                s.send(hdr + b"u" * 100)
                s.recv(2048)
                now = time.monotonic()
                gap_u = max(gap_u, now - last_u)
                last_u = now
                un += 1
            except socket.timeout:
                pass
            except OSError as e:
                err.append(f"udp {e!r}")
        nxt += 0.01
        d = nxt - time.monotonic()
        if d > 0:
            time.sleep(d)
    now = time.monotonic()
    gap_u = max(gap_u, now - last_u)
    return {"tcp_rounds": tn, "udp_rounds": un, "max_gap_tcp_ms": round(gap_t * 1000, 1),
            "max_gap_udp_ms": round(gap_u * 1000, 1), "errors": err}


def m_names(a):
    us = users_of(a)[a.user:a.user + a.n]
    ok = 0
    errs = []
    for i, (u, p) in enumerate(us):
        try:
            s = connect(a.srv, u, p, f"n{i}.test", 5003)
            s.sendall(b"q")
            recvn(s, 1)
            s.close()
            ok += 1
        except OSError as e:
            errs.append(repr(e))
    res = {"ok": ok, "errors": errs[:3]}
    u, p = us[0]
    for name, host in (("v6only", "v6only.test"), ("ip6", "2001:db8::1"), ("nx", "nx.test")):
        try:
            s = hello(a.srv, u, p)
            rep, _ = request(s, 1, host, 5003)
            s.close()
            res[name] = rep
        except OSError as e:
            res[name] = repr(e)
    # UDP по имени
    try:
        c, s = assoc(a, u, p)
        s.settimeout(3)
        s.send(udp_hdr("udpname.test", 5004) + b"n" * 10)
        r = s.recv(2048)
        res["udp_name"] = len(r) > 10
        c.close()
        s.close()
    except OSError as e:
        res["udp_name"] = repr(e)
    return res


def m_udpshot(a):
    """Короткие связки UDP того же логина с того же адреса (часть 6в; разовый запрос — как DNS через прокси): связка, одна
    датаграмма к эху, ответ, конец связки; n раз через 1,5 с."""
    u, p = users_of(a)[a.user]
    got, errs = 0, []
    for _ in range(a.n):
        try:
            c, s = assoc(a, u, p)
            s.settimeout(2)
            s.send(udp_hdr(a.dst, 5004) + b"s" * 20)
            s.recv(2048)
            got += 1
            c.close()
            s.close()
        except OSError as e:
            errs.append(repr(e))
        time.sleep(1.5)
    return {"shots": a.n, "answered": got, "errors": errs[:3]}


def m_bad(a):
    """С отдельного адреса (127.0.0.9): предел перебора не закрывает остальные сценарии стенда."""
    us = users_of(a)
    u, _p = us[0]
    src = (a.bad_src, 0) if a.bad_src else None
    tried = refused = 0
    for _ in range(a.n):
        try:
            hello(a.srv, u, "wrong-password", timeout=5, src=src).close()
        except PermissionError:
            tried += 1
        except OSError:
            refused += 1
    # верный пароль с того же адреса после перебора
    try:
        hello(a.srv, u, _p, timeout=5, src=src).close()
        after = "ok"
    except PermissionError:
        after = "refused"
    except OSError as e:
        after = repr(e)
    return {"wrong": tried, "other": refused, "right_after": after}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode")
    p.add_argument("--srv", default="127.0.0.1:1080")
    p.add_argument("--dst", default="127.0.0.2")
    p.add_argument("--users", required=True)
    p.add_argument("--n", type=int, default=1)
    p.add_argument("--secs", type=float, default=10)
    p.add_argument("--mbps", type=float, default=50)
    p.add_argument("--size", type=int, default=1200)
    p.add_argument("--window", type=int, default=128)
    p.add_argument("--cpus", default="")
    p.add_argument("--user", type=int, default=0)
    p.add_argument("--status", default="")
    p.add_argument("--plain", action="store_true")
    p.add_argument("--bad-src", default="")
    p.add_argument("--udp-src", default="")
    a = p.parse_args()
    h, port = a.srv.rsplit(":", 1)
    a.srv = (h.strip("[]"), int(port))
    pin(a, 0)
    fn = {"up": lambda: m_stream(a, True), "down": lambda: m_stream(a, False), "rate": lambda: m_rate(a),
          "udp": lambda: m_udp(a), "cps": lambda: m_cps(a), "hold": lambda: m_hold(a), "live": lambda: m_live(a),
          "names": lambda: m_names(a), "bad": lambda: m_bad(a), "udpshot": lambda: m_udpshot(a)}[a.mode]
    t0 = time.time()
    try:
        res = fn()
    except Exception as e:     # noqa: BLE001 — итог стенда
        res = {"error": repr(e)}
    res["mode"] = a.mode
    res["wall"] = round(time.time() - t0, 2)
    print(json.dumps(res), flush=True)


if __name__ == "__main__":
    sys.exit(main())
