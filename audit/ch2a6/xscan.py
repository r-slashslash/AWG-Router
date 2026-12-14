#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 2а6 (2а.10): что открыто на хосте «снаружи» — полный перебор портов из своей сети.

Запуск: ip netns exec uout python3 xscan.py <метка> <адрес IPv4 хоста> [<адрес IPv6 хоста>]
TCP — все 65535 портов: connect с пределом 1,5 с (открыт = соединение принято); UDP — все 65535: датаграмма на соединённый
сокет, «закрыт» = ICMP «порт недоступен» (ECONNREFUSED), «молчит» = ответа нет (слушает кто-то, кто молчит на мусор, или
файрвол отбросил). Хосту на время перебора снимается предел ICMP (это делает стенд: net.ipv4.icmp_ratelimit=0). Итог — строки
XSCAN <метка> <семейство> tcp-open=[…] udp-silent=[…] (и udp-answered — кто ответил данными)."""
import errno
import resource
import selectors
import socket
import sys
import time

_soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(_hard, 65536), _hard))
except (ValueError, OSError):
    pass
BATCH = max(100, min(2000, resource.getrlimit(resource.RLIMIT_NOFILE)[0] - 200))


def tcp_scan(fam, addr):
    out = []
    ports = list(range(1, 65536))
    for i in range(0, len(ports), BATCH):
        sel = selectors.DefaultSelector()
        socks = {}
        for p in ports[i:i + BATCH]:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.setblocking(False)
            r = s.connect_ex((addr, p))
            if r in (0, errno.EINPROGRESS):
                sel.register(s, selectors.EVENT_WRITE, p)
                socks[p] = s
            else:
                s.close()
        end = time.time() + 1.5
        while socks and time.time() < end:
            for key, _ in sel.select(timeout=max(0.0, end - time.time())):
                s = key.fileobj
                p = key.data
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                    out.append(p)
                sel.unregister(s)
                s.close()
                socks.pop(p, None)
        for s in socks.values():
            s.close()
        sel.close()
    return out


def udp_scan(fam, addr):
    silent, answered = [], []
    ports = list(range(1, 65536))
    for i in range(0, len(ports), BATCH):
        socks = {}
        for p in ports[i:i + BATCH]:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.setblocking(False)
            try:
                s.connect((addr, p))
                s.send(b"\x00" * 8)
            except OSError:
                s.close()
                continue
            socks[p] = s
        time.sleep(0.6)
        for p, s in socks.items():
            try:
                s.recv(2048)
                answered.append(p)
            except BlockingIOError:
                silent.append(p)
            except ConnectionRefusedError:
                pass
            except OSError:
                pass
            s.close()
    return silent, answered


def main():
    label = sys.argv[1]
    targets = [(socket.AF_INET, sys.argv[2])]
    if len(sys.argv) > 3 and sys.argv[3]:
        targets.append((socket.AF_INET6, sys.argv[3]))
    for fam, addr in targets:
        name = "ipv4" if fam == socket.AF_INET else "ipv6"
        t0 = time.time()
        tcp = tcp_scan(fam, addr)
        silent, answered = udp_scan(fam, addr)
        # UDP «молчит» сплошь (больше 2000) — значит файрвол хоста отбрасывает всё: перечислять не надо
        sl = f"ALL-SILENT({len(silent)})" if len(silent) > 2000 else ",".join(map(str, silent))
        print(f"XSCAN {label} {name} tcp-open=[{','.join(map(str, tcp))}] udp-silent=[{sl}] "
              f"udp-answered=[{','.join(map(str, answered))}] in {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
