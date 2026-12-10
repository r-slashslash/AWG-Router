#!/usr/bin/env python3
"""«Интернет» стенда замера: TCP — приём (5001), отдача (5002), эхо (5003); UDP — эхо (5004); DNS (53).

Несколько процессов (SO_REUSEPORT), каждый на своём ядре. Источники соединений и запросов имён считаются: так видно,
что трафик и имена каждого пользователя пришли с его адреса (файл --report, по SIGUSR1 и в конце).
Имена: *.test → адрес стенда; v6only.test — только AAAA; nx.test — NXDOMAIN.
"""
import argparse
import json
import os
import selectors
import signal
import socket
import struct
import sys
import time

BUF = 1 << 20


def dns_answer(q, addr):
    try:
        qid, flags, qd = struct.unpack("!HHH", q[:6])
        i = 12
        labels = []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
            i += q[i] + 1
        qtype, qclass = struct.unpack("!HH", q[i + 1:i + 5])
        qend = i + 5
    except (IndexError, struct.error):
        return None, None, None
    name = ".".join(labels).lower()
    ans = b""
    rcode = 0
    if name == "nx.test":
        rcode = 3
    elif name == "v6only.test":
        if qtype == 28:
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, "::1")
    elif qtype == 1:
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(addr)
    hdr = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, 1 if ans else 0, 0, 0)
    return hdr + q[12:qend] + ans, name, qtype


def worker(a, idx, cpu):
    if cpu is not None:
        os.sched_setaffinity(0, {cpu})
    sel = selectors.DefaultSelector()
    srcs = {}
    dnslog = []
    buf = bytearray(BUF)
    mv = memoryview(buf)
    out = memoryview(b"\xa5" * BUF)

    def listen(port, kind):
        t = socket.SOCK_STREAM if kind != "udp" and kind != "dns" else socket.SOCK_DGRAM
        s = socket.socket(socket.AF_INET, t)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        if t == socket.SOCK_DGRAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
        s.bind((a.addr, port))
        if t == socket.SOCK_STREAM:
            s.listen(4096)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, ("L", kind, port))

    listen(5001, "discard")
    listen(5002, "source")
    listen(5003, "echo")
    listen(5004, "udp")
    if idx == 0:
        listen(53, "dns")

    def note(port, ip):
        d = srcs.setdefault(port, {})
        d[ip] = d.get(ip, 0) + 1

    def report():
        if not a.report:
            return
        p = f"{a.report}.{idx}"
        with open(p + ".tmp", "w") as f:
            json.dump({"srcs": srcs, "dns": dnslog[-5000:]}, f)
        os.replace(p + ".tmp", p)

    stop = []
    signal.signal(signal.SIGUSR1, lambda *_: report())
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    pend = {}
    while not stop:
        for key, ev in sel.select(1.0):
            tag = key.data
            s = key.fileobj
            if tag[0] == "L":
                kind, port = tag[1], tag[2]
                if kind == "udp":
                    for _ in range(256):
                        try:
                            n, addr = s.recvfrom_into(buf)
                        except BlockingIOError:
                            break
                        note(port, addr[0])
                        try:
                            s.sendto(mv[:n], addr)
                        except OSError:
                            pass
                    continue
                if kind == "dns":
                    try:
                        q, addr = s.recvfrom(4096)
                    except BlockingIOError:
                        continue
                    r, name, qt = dns_answer(q, a.addr)
                    if r:
                        dnslog.append([addr[0], name, qt])
                        note(53, addr[0])
                        s.sendto(r, addr)
                    continue
                for _ in range(64):
                    try:
                        c, addr = s.accept()
                    except BlockingIOError:
                        break
                    note(port, addr[0])
                    c.setblocking(False)
                    ev2 = selectors.EVENT_WRITE if kind == "source" else selectors.EVENT_READ
                    sel.register(c, ev2, ("C", kind))
                continue
            kind = tag[1]
            try:
                if kind == "discard":
                    n = s.recv_into(buf)
                    if n == 0:
                        raise ConnectionError
                elif kind == "source":
                    s.send(out)
                elif kind == "echo":
                    if ev & selectors.EVENT_WRITE:
                        rest = pend.pop(s)
                        k = s.send(rest)
                        if k < len(rest):
                            pend[s] = rest[k:]
                        else:
                            sel.modify(s, selectors.EVENT_READ, tag)
                        continue
                    n = s.recv_into(buf)
                    if n == 0:
                        raise ConnectionError
                    try:
                        k = s.send(mv[:n])
                    except BlockingIOError:
                        k = 0
                    if k < n:
                        pend[s] = bytes(mv[k:n])
                        sel.modify(s, selectors.EVENT_WRITE, tag)
            except BlockingIOError:
                pass
            except OSError:
                sel.unregister(s)
                pend.pop(s, None)
                s.close()
    report()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--addr", default="127.0.0.2")
    p.add_argument("--cpus", default="")
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--report", default="")
    a = p.parse_args()
    cpus = [int(x) for x in a.cpus.split(",") if x != ""]
    kids = []
    for i in range(a.workers):
        pid = os.fork()
        if pid == 0:
            try:
                worker(a, i, cpus[i % len(cpus)] if cpus else None)
            finally:
                os._exit(0)
        kids.append(pid)

    def fwd(sig, _f):
        for k in kids:
            try:
                os.kill(k, sig)
            except ProcessLookupError:
                pass
        if sig == signal.SIGTERM:
            for k in kids:
                os.waitpid(k, 0)
            sys.exit(0)
    signal.signal(signal.SIGTERM, fwd)
    signal.signal(signal.SIGUSR1, fwd)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
