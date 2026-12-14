"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3а (Н36): запись TCP порта SOCKS5 на сетевой карте (AF_PACKET, без tcpdump) — на VPS и
у клиента на машине GitHub. В отличие от cap.py части 5б пишет и номера последовательности: соединение у клиента и на сервере
сопоставляется по начальному номеру SYN клиента (облако GitHub подменяет порт отправителя, но не номер).
Строка на пакет: время, c2s|s2c, адрес той стороны, порт той стороны, флаги, seq, ack, длина данных, окно.
    caps.py server <интерфейс> <порты сервера через запятую> <секунд> <файл>
    caps.py client <интерфейс> <порты сервера через запятую> <секунд> <файл> <адрес сервера>
Десятая колонка — порт сервера."""
import socket
import struct
import sys
import time

ROLE, IF, DUR, OUT = sys.argv[1], sys.argv[2], float(sys.argv[4]), sys.argv[5]
PORTS = {int(x) for x in sys.argv[3].split(",")}
SRV = sys.argv[6] if ROLE == "client" else None
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind((IF, 0))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
s.setsockopt(socket.SOL_SOCKET, 35, 1)            # SO_TIMESTAMPNS: время пакета — от ядра (прибор под нагрузкой)
s.settimeout(1)
end = time.time() + DUR
with open(OUT, "w", buffering=1) as f:
    while time.time() < end:
        try:
            pkt, anc, _fl, _a = s.recvmsg(65535, 64)
            if IF == "lo" and _a[2] == socket.PACKET_OUTGOING:
                continue                                # на петле каждый пакет виден дважды
            kt = next((struct.unpack("=qq", d[:16]) for lv, ty, d in anc if lv == socket.SOL_SOCKET and ty == 35), None)
            ts = kt[0] + kt[1] / 1e9 if kt else time.time()
        except socket.timeout:
            continue
        except OSError:
            continue
        off = 14
        et = pkt[12:14]
        if et == b"\x81\x00":
            et, off = pkt[16:18], 18
        try:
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
            sp, dp, seq, ack = struct.unpack(">HHII", pkt[t:t + 12])
            doff = (pkt[t + 12] >> 4) * 4
            fl = pkt[t + 13]
            win = struct.unpack(">H", pkt[t + 14:t + 16])[0]
        except (IndexError, struct.error):
            continue
        if ROLE == "server":
            if dp in PORTS:
                d, peer, pp, lp = "c2s", src, sp, dp
            elif sp in PORTS:
                d, peer, pp, lp = "s2c", dst, dp, sp
            else:
                continue
        else:
            if dp in PORTS and dst == SRV:
                d, peer, pp, lp = "c2s", "c", sp, dp
            elif sp in PORTS and src == SRV:
                d, peer, pp, lp = "s2c", "c", dp, sp
            else:
                continue
        f.write(f"{ts:.4f} {d} {peer} {pp} {fl:02x} {seq} {ack} {ipl - doff} {win} {lp}\n")
