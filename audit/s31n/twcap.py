"""Стенд этапа 3.1, часть 6в: пакеты обратных выходов на мосту LXD (AF_PACKET, без tcpdump).
    twcap.py run <интерфейс> <порты через запятую> <журнал> <секунд>
        строка на пакет UDP к порту A или с него: «время in|out порт адрес_A адрес_B:порт длина первые_4_байта»
        (in — от B к A, out — от A к B)
    twcap.py sum <журнал> <с> <до> <порт> …
        по каждому порту: сколько пакетов в каждую сторону, у скольких заголовок обычного WireGuard (01/02/03/04 00 00 00),
        каких первых байтов больше всего, к какому адресу A звонили"""
import collections
import socket
import struct
import sys
import time

WG = {"01000000": "init", "02000000": "resp", "03000000": "cookie", "04000000": "data"}


def run(iface, ports, path, secs):
    ports = {int(p) for p in ports.split(",")}
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    s.bind((iface, 0))
    s.settimeout(1)
    end = time.time() + float(secs)
    with open(path, "a", buffering=1) as f:
        while time.time() < end:
            try:
                fr = s.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                time.sleep(1)                       # мост пересоздан (dnsmasq LXD) — открыть заново
                try:
                    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                    s.bind((iface, 0))
                    s.settimeout(1)
                except OSError:
                    pass
                continue
            if len(fr) < 42 or fr[12:14] != b"\x08\x00":
                continue
            ihl = (fr[14] & 15) * 4
            if fr[23] != 17:
                continue
            src, dst = socket.inet_ntoa(fr[26:30]), socket.inet_ntoa(fr[30:34])
            u = 14 + ihl
            sp, dp, ln = struct.unpack("!HHH", fr[u:u + 6])
            pay = fr[u + 8:u + ln]
            if dp in ports:
                f.write(f"{time.time():.3f} in {dp} {dst} {src}:{sp} {len(pay)} {pay[:4].hex()}\n")
            elif sp in ports:
                f.write(f"{time.time():.3f} out {sp} {src} {dst}:{dp} {len(pay)} {pay[:4].hex()}\n")


def summary(path, t0, t1, ports):
    rows = []
    try:
        for ln in open(path):
            x = ln.split()
            if len(x) == 7 and t0 <= float(x[0]) <= t1:
                rows.append(x)
    except OSError:
        pass
    for p in ports:
        mine = [x for x in rows if x[2] == p]
        d = collections.Counter(x[1] for x in mine)
        wg = collections.Counter(f"{x[1]}-{WG[x[6]]}" for x in mine if x[6] in WG)
        busy = {e for e, n in collections.Counter(x[4] for x in mine).items() if n > 2}       # чужие сокеты twjunk.py шлют по 1–2 пакета
        tun = sum(1 for x in mine if x[6] in WG and x[4] in busy)
        other = collections.Counter(x[6] for x in mine if x[6] not in WG)
        to = collections.Counter(x[3] for x in mine if x[1] == "in")
        fr = collections.Counter(x[4] for x in mine if x[1] == "in")
        print(f"port {p}: in={d['in']} out={d['out']} tunnel_packets_with_a_WireGuard_header={tun} all_with_it={sum(wg.values())} "
              f"[{' '.join(f'{k}={v}' for k, v in sorted(wg.items()))}] other_first_bytes={len(other)} kinds, top "
              f"[{' '.join(f'{k}={v}' for k, v in other.most_common(4))}] calls_to [{' '.join(f'{k}={v}' for k, v in sorted(to.items()))}] "
              f"from [{' '.join(f'{k}={v}' for k, v in fr.most_common(3))}]")


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run(*sys.argv[2:6])
    else:
        summary(sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5:])
