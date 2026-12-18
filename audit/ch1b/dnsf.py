"""Проверка Ч, часть 1б: «DNS устройства» для настоящего Firefox (ff.py) — 10.77.0.1:53, пересылает 1.1.1.1:53; сигнал
use-application-dns.net: nx — «нет такого имени» (как программа DNS панели), fwd — пересылает (как первый сервер DNS, когда
панели нет). Каждое имя — строкой в журнал.   dnsf.py <nx|fwd> <журнал>"""
import socket
import struct
import sys
import threading

mode, log = sys.argv[1], open(sys.argv[2], "a", buffering=1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.77.0.1", 53))


def name_of(q):
    off, parts = 12, []
    while q[off]:
        parts.append(q[off + 1:off + 1 + q[off]].decode(errors="replace").lower())
        off += 1 + q[off]
    return ".".join(parts), off + 5


def handle(q, a):
    try:
        name, end = name_of(q)
    except (IndexError, ValueError):
        return
    log.write(name + "\n")
    if name == "use-application-dns.net" and mode == "nx":
        flags = struct.unpack("!H", q[2:4])[0]
        s.sendto(q[:2] + struct.pack("!HHHHH", 0x8183 | (flags & 0x0100), 1, 0, 0, 0) + q[12:end], a)
        return
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(3)
    try:
        u.sendto(q, ("1.1.1.1", 53))
        s.sendto(u.recv(4096), a)
    except OSError:
        pass
    finally:
        u.close()


while True:
    q, a = s.recvfrom(4096)
    threading.Thread(target=handle, args=(q, a), daemon=True).start()
