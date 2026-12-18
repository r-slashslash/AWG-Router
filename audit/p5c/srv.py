#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд части 5в этапа 2.4: «сайт» в своей сети (usite).

    srv.py echo <ip> <порт> <журнал>     эхо UDP: ответ — те же байты; в журнал — время и первые 40 байт (метка клиента)
    srv.py hold <ip> <порт>              TCP: приветствие «HOLD», потом эхо строк, пока клиент держит соединение
    srv.py dns <ip> <журнал> имя=A|AAAA:адрес …   DNS :53 (UDP и TCP): A и AAAA из списка, остальное — «нет имени»
"""
import socket
import struct
import sys
import threading
import time


def echo(ip, port, logp):
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, int(port)))
    log = open(logp, "a", buffering=1)
    while True:
        d, a = s.recvfrom(65535)
        log.write(f"{time.time():.3f} {d[:40].decode('latin-1').split()[0] if d.strip() else '-'}\n")
        open(logp + '.src', 'a').write(f"{time.time():.3f} {a[0]} {d[:40].decode('latin-1').split()[0] if d.strip() else '-'}\n")
        s.sendto(d, a)


def hold(ip, port):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ip, int(port)))
    ls.listen(4096)

    def one(c):
        try:
            c.sendall(b"HOLD\n")
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = ls.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def _qname(m, i):
    labels = []
    while m[i]:
        n = m[i]
        labels.append(m[i + 1:i + 1 + n].decode("latin-1"))
        i += 1 + n
    return ".".join(labels).lower(), i + 1


def dns_reply(q, zone):
    qid, flags = struct.unpack("!HH", q[:4])
    name, i = _qname(q, 12)
    qtype, = struct.unpack("!H", q[i:i + 2])
    end = i + 4
    recs = zone.get(name)
    ans = []
    for t, a in recs or ():
        if (t, qtype) in (("A", 1), ("AAAA", 28)):
            data = socket.inet_pton(socket.AF_INET if t == "A" else socket.AF_INET6, a)
            ans.append(b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(data)) + data)
    rcode = 3 if recs is None else 0
    hdr = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(ans), 0, 0)
    return hdr + q[12:end] + b"".join(ans), name, qtype


def dns(ip, logp, entries):
    zone = {}
    for e in entries:
        n, v = e.split("=", 1)
        t, a = v.split(":", 1)
        zone.setdefault(n.lower(), []).append((t, a))
    log = open(logp, "a", buffering=1)
    lock = threading.Lock()

    def note(src, name, qtype):
        with lock:
            log.write(f"{time.time():.3f} {src} {name} {qtype}\n")

    def udp():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((ip, 53))
        while True:
            q, a = s.recvfrom(4096)
            try:
                r, n, t = dns_reply(q, zone)
            except (IndexError, struct.error):
                continue
            note(a[0], n, t)
            s.sendto(r, a)

    def tcp():
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((ip, 53))
        ls.listen(64)
        while True:
            c, a = ls.accept()
            try:
                c.settimeout(5)
                n = struct.unpack("!H", c.recv(2))[0]
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r, nm, t = dns_reply(q, zone)
                note(a[0], nm, t)
                c.sendall(struct.pack("!H", len(r)) + r)
            except (OSError, struct.error, IndexError):
                pass
            c.close()

    threading.Thread(target=udp, daemon=True).start()
    tcp()


if __name__ == "__main__":
    kind = sys.argv[1]
    if kind == "echo":
        echo(*sys.argv[2:5])
    elif kind == "hold":
        hold(*sys.argv[2:4])
    elif kind == "dns":
        dns(sys.argv[2], sys.argv[3], sys.argv[4:])
