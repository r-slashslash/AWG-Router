"""ВРЕМЕННЫЙ стенд этапа 2.5, часть 5б: запись TCP к порту SOCKS5 на сетевой карте VPS (AF_PACKET, без tcpdump) — где теряется
ответ на приветствие, когда клиент из интернета его не получил: не дошло до сервера, сервер не ответил или ответ ушёл, но не
дошёл. Строка на пакет: время, in/out, удалённый адрес, удалённый порт, флаги TCP, длина данных.
    cap.py <интерфейс> <порт> <секунд> <файл>"""
import socket
import struct
import sys
import time

IF, PORT, DUR, OUT = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((IF, 0))
s.settimeout(1)
end = time.time() + DUR
with open(OUT, "w", buffering=1) as f:
    while time.time() < end:
        try:
            pkt = s.recv(65535)
        except socket.timeout:
            continue
        off = 14
        et = pkt[12:14]
        if et == b"\x81\x00":
            et, off = pkt[16:18], 18
        if et == b"\x08\x00":
            if pkt[off + 9] != 6:
                continue
            ihl = (pkt[off] & 15) * 4
            tot = struct.unpack(">H", pkt[off + 2:off + 4])[0]
            src, dst = socket.inet_ntoa(pkt[off + 12:off + 16]), socket.inet_ntoa(pkt[off + 16:off + 20])
            t = off + ihl
            ipl = tot - ihl
        elif et == b"\x86\xdd":
            if pkt[off + 6] != 6:
                continue
            ipl = struct.unpack(">H", pkt[off + 4:off + 6])[0]
            src = socket.inet_ntop(socket.AF_INET6, pkt[off + 8:off + 24])
            dst = socket.inet_ntop(socket.AF_INET6, pkt[off + 24:off + 40])
            t = off + 40
        else:
            continue
        sp, dp = struct.unpack(">HH", pkt[t:t + 4])
        if PORT not in (sp, dp):
            continue
        doff = (pkt[t + 12] >> 4) * 4
        fl = pkt[t + 13]
        inbound = dp == PORT
        f.write(f"{time.time():.3f} {'in' if inbound else 'out'} {src if inbound else dst} {sp if inbound else dp} "
                f"{fl:02x} {ipl - doff}\n")
