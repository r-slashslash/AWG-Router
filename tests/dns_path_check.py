"""Проверка для test_v127_ch2.KernelPathTest (запускается в своей сети: unshare -n; проверка Ч, Ч1б.01, Ч1б.03 и Ч3б.10).

Интерфейс клиентов awg0 — TUN: пакет, записанный в него, приходит «от клиента» и идёт через prerouting, как у настоящего
сервера. Программа DNS панели — 10.8.1.1:53 (панель остановили — её сокет закрыт), сервер DNS «в интернете» — 198.51.100.61:53
на lo. Правила — настоящие: nftgen.generate(dns_to=…), записи соединений — routernet.flush_dns; чужое перенаправление порта 53 —
своя таблица t_dns.
Выход awgr1 — тоже TUN: с него к клиенту проходят только ответы.
Печатает JSON: {случай: кто ответил}."""
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ.pop("DRY_RUN", None)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from app import nftgen, routernet  # noqa: E402

SRV, CLI, D1, FOREIGN = "10.8.1.1", "10.8.1.2", "198.51.100.61", "9.9.9.9"
OTHER = 5353                # не DNS: соединение другой программы клиента


class Host:
    """Цель: команды — в этой же сети."""

    @staticmethod
    def ns(cmd, check=True, timeout=10, input=None):
        return subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout, check=check)


def flags(name, v):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", name.encode(), v, b""))           # SIOCSIFFLAGS


def addr(name, a, mask):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for req, x in ((0x8916, a), (0x891C, mask)):                                    # SIOCSIFADDR, SIOCSIFNETMASK
            fcntl.ioctl(s, req, struct.pack("16sH2s4s8s", name.encode(), socket.AF_INET, b"\0\0", socket.inet_aton(x), b""))


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip_udp(sport, dst, dport, payload, frm=CLI):
    n = 8 + len(payload)
    src, to = socket.inet_aton(frm), socket.inet_aton(dst)
    udp = struct.pack("!HHHH", sport, dport, n, 0) + payload
    udp = udp[:6] + struct.pack("!H", csum(src + to + struct.pack("!BBH", 0, 17, n) + udp) or 0xFFFF) + udp[8:]
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + n, 0, 0x4000, 64, 17, 0, src, to)
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:] + udp


got = []


def serve(a, port, who):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((a, port))

    def run():
        while True:
            try:
                data = s.recvfrom(4096)[0]
            except OSError:
                return
            if data == b"stop":
                s.close()                   # программы нет: порт закрыт, как после остановки панели
                return
            got.append((who, data))
    threading.Thread(target=run, daemon=True).start()


def program(on):
    if on:
        serve(SRV, 53, "program")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"stop", (SRV, 53))
        time.sleep(0.2)


def nft(text):
    p = subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True)
    if p.returncode:
        raise SystemExit("nft: " + p.stderr)


def drop(family, table):
    subprocess.run(["nft", "delete", "table", family, table], capture_output=True)


def tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", name.encode(), 0x1001))             # TUNSETIFF, IFF_TUN | IFF_NO_PI
    return fd


def seen(fd, tag):
    """Пришёл ли на интерфейс пакет с этой отметкой (за полсекунды)."""
    end = time.monotonic() + 0.5
    while time.monotonic() < end:
        try:
            if tag in os.read(fd, 4096):
                return True
        except BlockingIOError:
            time.sleep(0.01)
    return False


def main():
    flags("lo", 0x49)
    fd, ex = tun("awg0"), tun("awgr1")
    addr("awg0", SRV, "255.255.255.0")
    flags("awg0", 0xC1)
    addr("awgr1", "9.9.9.1", "255.255.255.0")                                           # чужой DNS и сайт — за выходом
    flags("awgr1", 0xC1)
    addr("lo:1", D1, "255.255.255.255")
    for k, v in (("conf/all/rp_filter", "0"), ("conf/awg0/rp_filter", "0"), ("conf/awgr1/rp_filter", "0"), ("ip_forward", "1")):
        with open(f"/proc/sys/net/ipv4/{k}", "w") as f:
            f.write(v)
    for a, p, who in ((SRV, 53, "program"), (D1, 53, "internet"), (SRV, OTHER, "old"), (D1, OTHER, "new")):
        serve(a, p, who)
    time.sleep(0.3)
    n = [0]

    def ask(dst, sport, dport=53):
        n[0] += 1
        tag = b"q%d" % n[0]
        os.write(fd, ip_udp(sport, dst, dport, tag))
        end = time.monotonic() + 1.0
        while time.monotonic() < end:
            for who, data in got:
                if data == tag:
                    return who
            time.sleep(0.01)
        return "none"

    pol = {"rules": [], "default": "direct"}
    panel = nftgen.generate("awg0", {}, [], pol, {}, dns_to=SRV)
    foreign = ("table inet t_dns {\n\tchain dns {\n\t\ttype nat hook prerouting priority dstnat + 10; policy accept;\n"
               f'\t\tiifname "awg0" ip daddr {SRV} udp dport 53 dnat ip to {D1}:53\n\t}}\n}}\n')
    # соединение другой программы с того же устройства: его путь задало правило, которого больше нет, — запись жива
    other = ("table ip t_other {\n\tchain c {\n\t\ttype nat hook prerouting priority dstnat - 5; policy accept;\n"
             f"\t\tudp dport {OTHER} dnat to {SRV}\n\t}}\n}}\n")
    other_new = other.replace(f"dnat to {SRV}", f"dnat to {D1}")
    out = {}
    # NAT самого сервера (PostUp), как у людей: он работает и без панели, и записи соединений ядро ведёт
    nft('table ip t_postup {\n\tchain post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n'
        '\t\tip saddr 10.8.1.0/24 oifname "eth0" masquerade\n\t}\n}\n')
    nft(panel)
    out["panel, the server"], out["panel, another DNS"] = ask(SRV, 41001), ask(FOREIGN, 41002)
    nft(foreign)                                                # чужое перенаправление порта 53 рядом с правилами панели
    out["foreign, the server"], out["foreign, another DNS"] = ask(SRV, 42001), ask(FOREIGN, 42002)
    drop("inet", "t_dns")
    # панели нет («Вернуть всё напрямую»): запрос к адресу сервера — в никуда, DNS, вписанный в устройство, — своей дорогой
    drop("ip", "awgr")
    program(False)
    n0 = len([1 for who, _ in got if who == "internet"])
    out["no panel, the server"] = ask(SRV, 43001)
    out["no panel, the server, sent on"] = len([1 for who, _ in got if who == "internet"]) - n0 + int(seen(ex, b""))
    out["one socket, no panel"] = ask(D1, 44001)
    nft(panel)
    program(True)
    out["one socket, panel back, not flushed"] = ask(D1, 44001)
    nft(other)
    out["other program before"] = ask(FOREIGN, 46001, OTHER)
    drop("ip", "t_other")
    nft(other_new)
    routernet.flush_dns(Host, ["10.8.1.0/24"])
    out["one socket, panel back"] = ask(D1, 44001)
    out["other program after"] = ask(FOREIGN, 46001, OTHER)
    out["other program, new socket"] = ask(FOREIGN, 46002, OTHER)
    out["one socket, panel up"] = ask(D1, 45001)
    drop("ip", "awgr")
    program(False)
    out["one socket, panel stopped, not flushed"] = ask(D1, 45001)
    routernet.flush_dns(Host, ["10.8.1.0/24"], timeout=3)
    out["one socket, panel stopped"] = ask(D1, 45001)
    # с выхода к клиенту — только ответы (Ч3б.10): повтор программы выхода после смены пути — не начало нового соединения
    nft(panel)
    os.write(fd, ip_udp(47001, FOREIGN, 4000, b"ask"))
    out["to the site"] = seen(ex, b"ask")
    os.write(ex, ip_udp(4000, CLI, 47001, b"answer", frm=FOREIGN))
    out["its answer"] = seen(fd, b"answer")
    os.write(ex, ip_udp(4000, CLI, 47002, b"again", frm=FOREIGN))
    out["new from the exit"] = seen(fd, b"again")
    print(json.dumps(out))


if __name__ == "__main__":
    main()
