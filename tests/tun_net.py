"""Прибор для юнит-тестов пересылки в настоящем ядре (root, `unshare -n`): вместо туннелей и карт — tun, и что ядро отдало
наружу, то и прочитано, — и чужие пакеты, и ошибки ICMP, которые оно шлёт само. Пакеты — руками; сеть и маршруты — sox_net."""
import fcntl
import os
import select
import socket
import struct

import sox_net

DEV = "/dev/net/tun"


class Tun:
    """Интерфейс этой сети: put — пакет пришёл с той стороны, got — что ядро туда отдало."""

    def __init__(self, name, mtu=1500, addr=None):
        self.name = name
        self.fd = os.open(DEV, os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(self.fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x1001))         # TUNSETIFF: IFF_TUN | IFF_NO_PI
        sox_net.link_up(name, mtu)
        if addr:
            sox_net.addr(name, addr)
        sox_net.sysctl(f"net.ipv4.conf.{name}.rp_filter", 2)

    def put(self, pkt):
        os.write(self.fd, pkt)

    def got(self, wait=0.05):
        out = []
        while select.select([self.fd], [], [], wait)[0]:
            try:
                p = os.read(self.fd, 65536)
            except BlockingIOError:
                break
            if p[0] >> 4 == 4:                  # IPv6 — своё, ядра (MLD)
                out.append(show(p))
            wait = 0.005
        return out

    def close(self):
        os.close(self.fd)


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip(src, dst, proto, body, ttl=60):
    """Пакет с запретом дробления (DF), как у TCP и QUIC."""
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + body


def _l4(src, dst, proto, seg, off):
    c = csum(socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, len(seg)) + seg)
    return seg[:off] + struct.pack("!H", c or 0xFFFF) + seg[off + 2:]


def udp(src, sp, dst, dp, size=1, **kw):
    return ip(src, dst, 17, _l4(src, dst, 17, struct.pack("!HHHH", sp, dp, 8 + size, 0) + bytes(size), 6), **kw)


def tcp(src, sp, dst, dp, flags=2, seq=1, ack=0, size=0, opts=b"", **kw):
    head = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, (5 + len(opts) // 4) << 4, flags, 64240, 0, 0) + opts
    return ip(src, dst, 6, _l4(src, dst, 6, head + bytes(size), 16), **kw)


def too_big(src, pkt, mtu):
    """«Пакет велик» (ICMP 3/4) от src о пакете pkt — его отправителю."""
    body = struct.pack("!BBHHH", 3, 4, 0, 0, mtu) + pkt[:28]
    return ip(src, socket.inet_ntoa(pkt[12:16]), 1, body[:2] + struct.pack("!H", csum(body)) + body[4:])


def show(p):
    """Пакет словами: «UDP a:1->b:2 len 78», «ICMP 3/4 a->b about c->d» (о чём ошибка), у SYN — «mss 1380»."""
    src, dst, proto = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), p[9]
    b = p[(p[0] & 15) * 4:]
    if proto == 1:
        i = b[8:]
        return f"ICMP {b[0]}/{b[1]} {src}->{dst}" + (f" about {socket.inet_ntoa(i[12:16])}->{socket.inet_ntoa(i[16:20])}" if b[0] in (3, 11) else "")
    if proto in (6, 17):
        sp, dp = struct.unpack("!HH", b[:4])
        mss = f" mss {struct.unpack('!H', b[22:24])[0]}" if proto == 6 and b[13] & 2 and b[20:22] == b"\x02\x04" else ""
        return f"{'TCP' if proto == 6 else 'UDP'} {src}:{sp}->{dst}:{dp} len {len(p)}{mss}"
    return f"proto {proto} {src}->{dst}"
