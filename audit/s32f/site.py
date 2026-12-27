"""ВРЕМЕННЫЙ стенд этапа 3.2, часть 3г: сайты и сервер DNS. Пишут, что пришло и с какого адреса: «время вид адрес метка».
   site.py <журнал> <ip сайта> <ip сайта правила по адресу> <ip сайта правила по имени> <ip DNS>"""
import os
import socket
import struct
import sys
import threading
import time

LOG = open(sys.argv[1], "a", buffering=1)
SITE, RIP, RNAME, DNS = sys.argv[2:6]
CHUNK = b"\0" * 65536


def log(kind, src, tag):
    LOG.write(f"{time.time():.3f} {kind} {src} {tag}\n")


def udp(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 5353))
    while True:
        try:
            d, a = s.recvfrom(2048)
            log("U", a[0], d.decode("ascii", "replace"))
            s.sendto(a[0].encode(), a)
        except OSError:
            pass


def web_one(c, a):
    try:
        c.settimeout(5)
        q = b""
        while b"\r\n\r\n" not in q and len(q) < 4000:
            d = c.recv(2000)
            if not d:
                break
            q += d
        path = q.split(b" ")[1].decode("ascii", "replace") if q.count(b" ") > 1 else "?"
        if path.startswith("/down"):
            c.settimeout(20)
            c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
            while True:
                c.sendall(CHUNK)
        log("T", a[0], path.lstrip("/"))
        b = a[0].encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(b), b))
    except OSError:
        pass
    finally:
        c.close()


def long_one(c, a):
    try:
        c.settimeout(120)
        while True:
            d = c.recv(200)
            if not d:
                break
            log("L", a[0], d.decode("ascii", "replace").strip().split("\n")[-1])
            c.sendall(a[0].encode() + b"\n")
    except OSError:
        pass
    finally:
        c.close()


def tcp(ip, port, fn):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(256)
    while True:
        c, a = s.accept()
        threading.Thread(target=fn, args=(c, a), daemon=True).start()


def dns_answer(q):
    off, labels = 12, []
    while q[off]:
        labels.append(q[off + 1:off + 1 + q[off]].decode("ascii", "replace").lower())
        off += q[off] + 1
    name = ".".join(labels)
    qtype = struct.unpack("!H", q[off + 1:off + 3])[0]
    quest = q[12:off + 5]
    ip = RNAME if name == "rule.t.test" else SITE if name.endswith(".t.test") else None
    n = 1 if ip and qtype == 1 else 0
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip) if n else b""
    return name, struct.pack("!HHHHHH", struct.unpack("!H", q[:2])[0], 0x8580 | (0 if ip else 3), 1, n, 0, 0) + quest + rr


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((DNS, 53))
    while True:
        try:
            d, a = s.recvfrom(2048)
            name, ans = dns_answer(d)
            log("D", a[0], name)
            s.sendto(ans, a)
        except (OSError, IndexError, struct.error):
            pass


def dns_tcp(c, a):
    try:
        c.settimeout(10)
        while True:
            h = c.recv(2)
            if len(h) < 2:
                break
            d = c.recv(struct.unpack("!H", h)[0])
            name, ans = dns_answer(d)
            log("D", a[0], name)
            c.sendall(struct.pack("!H", len(ans)) + ans)
    except (OSError, IndexError, struct.error):
        pass
    finally:
        c.close()


for ip in (SITE, RIP, RNAME):
    threading.Thread(target=udp, args=(ip,), daemon=True).start()
    threading.Thread(target=tcp, args=(ip, 80, web_one), daemon=True).start()
    threading.Thread(target=tcp, args=(ip, 5354, long_one), daemon=True).start()
threading.Thread(target=tcp, args=(DNS, 53, dns_tcp), daemon=True).start()
print("site", os.getpid(), flush=True)
dns()
