"""Режим хоста 1.27.0 на настоящей сети (этап 2.2, часть 3б): сервер AmneziaWG и служба сервера WireGuard `awg-router-wg`
на этой машине, правила панели — на хосте, проход — настоящий `Engine(Store).reconcile()` от root с
`config.AWG_MODE = "host"` (как `container_e2e.router_mode` в режиме контейнера).

Клиенты — настоящие: WireGuard ядра (два, в своих сетях на хосте, конфиг — тот, что выдала панель) и AmneziaWG
(amneziawg-go). «Сайт» — своя сеть за хостом (TCP 80, 853, 8080, UDP 7; IPv6; DNS), выход — сервер WireGuard на
amneziawg-go в своей сети за хостом, который выпускает трафик к сайту со своего адреса. По ответу сайта видно, каким путём
пришёл клиент: со своего адреса — «Напрямую» (сайт за отдельным интерфейсом, MASQUERADE PostUp его не покрывает), с адреса
выхода — через выход, с адреса хоста — через посредник правил по доменам «Напрямую»; счётчики в сети сайта считают пакеты
к адресу за «Блокировать» и к адресу за выходом не через выход (мимо — должно быть 0).

Проверки (каждая — и «тест видит дорогу»: без защиты пакет прошёл бы):
  * служба WireGuard — после правил панели с awgw0; правила — на оба интерфейса клиентов;
  * выход, «Напрямую», «Блокировать», правила по доменам, DNS на сервере и перехват 53, 853 закрыт, IPv6 клиентов — отказ,
    служебные адреса облака и сети Docker закрыты (опубликованный порт — открыт);
  * у каждого протокола свой адрес DNS на сервере и посредника (этап 2.3, часть 1в): в конфиге WireGuard — адрес awgw0,
    две программы DNS, посредник на обоих адресах; упала программа одного — у другого имена есть; выключатель AmneziaWG —
    клиент WireGuard спрашивает DNS всё окно без потерь, его программа и посредник не перезапускаются;
  * Docker ставит пересылке DROP — клиент ходит (FORWARD из PostUp); сброс правил (`iptables -F`, `nft flush ruleset`) —
    пересылка и NAT возвращаются;
  * клиенты AmneziaWG и WireGuard друг друга не видят; клиенты WireGuard друг друга — по своей настройке;
  * «По умолчанию», правила и «Напрямую» — по протоколам (этап 3.1, часть 2): выход, «Блокировать», резерв, DNS и правило по
    сайтам у клиентов WireGuard свои, у AmneziaWG и пользователей SOCKS5 — свои; со своим основным исходящим адресом;
  * «Готовые правила» (этап 5.1): каскад с правилами страны и «Блокировать сайты проверки IP», сделанными обработчиком панели;
  * скорость по протоколам (этап 2.3, часть 3): своё дерево tc на awgw0 и свой ifb отдачи (awgqw0) по настройкам WireGuard —
    его общий и личный лимит, AmneziaWG не задет; служба перезапущена — дерево снова; сняли — ничего не осталось;
  * сеть за роутером-клиентом (исправления Я, чат 3г) — туда же, куда он сам, и под его пределом скорости;
  * ufw включён — порт открыт; выключатель и смена порта WireGuard под трафиком — клиенты AmneziaWG ничего не замечают;
  * служба без панели — правила «до панели» на оба интерфейса, мимо — 0; без таблицы и файла — не запускается;
    «Вернуть всё напрямую» — запускается, клиенты напрямую;
  * клиент с одним долгим соединением (один сокет UDP) — через перезапуск службы;
  * WireGuard ядра запрещён (модуль выгружен и запрещён, как macvlan в задании veth) — служба на awg-quick
    (amneziawg-go без маскировки), клиент ходит.

Только на одноразовой машине (задание host в net-tests): пишет в /etc/amnezia/amneziawg, /etc/systemd/system и
/usr/local/bin, включает ufw, сбрасывает правила, выгружает модуль wireguard. Нужны root, systemd, Docker, nft, iptables,
ufw, awg, awg-quick, amneziawg-go, wg, wg-quick в PATH.
Запуск: sudo env PATH=<bin>:$PATH PYTHONPATH=. python3 tests/host_e2e.py
"""
import ipaddress
import json
import logging
import random
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import NamedTuple

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-host-data-"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import awgconf, awgserver, config, groups, hostnet, lists, nftgen, protos, socksbox, system, users, wginput  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as ecommon, tunnels  # noqa: E402
from app.store import Store  # noqa: E402

import exit_srv  # noqa: E402
import in_srv  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
DATA = os.environ["DATA_DIR"]
WG_DIR = "/opt/awgr-host-e2e/awg-server/wg"          # папка сервера WireGuard на хосте (как <установка>/awg-server/wg)
AWG_PORT = 47201

SITE_NS, EXIT_NS = "awgrhs", "awgrhx"
WC_NS, WC2_NS, AC_NS = "awgrhw", "awgrhv", "awgrha"
HOST_SITE, SITE6, HOST6 = "198.51.100.1", "fd00:5::80", "fd00:5::1"
HOST2 = "198.51.100.2"          # второй исходящий адрес хоста — основной у WireGuard (этап 3.1, часть 2; Ч2б.03)
S_DIRECT, S_BLOCK, S_EXIT, S_DNS = "198.51.100.80", "198.51.100.81", "198.51.100.82", "198.51.100.53"
S_DNS2 = "198.51.100.54"        # второй DNS «в интернете»: plain.test у него — S_EXIT (свои серверы DNS протокола, этап 2.3, 2б)
# сигнал Firefox (этап 2.4, часть 2г): у «интернета» стенда имя есть (адрес) — «нет такого имени» даёт только DNS на сервере
CANARY = "use-application-dns.net"
HOST_EXIT, EXIT_IP, EXIT_PORT = "203.0.113.1", "203.0.113.2", 51900
EXIT_OUT, SITE_X = "100.64.9.1", "100.64.9.2"       # выход ↔ сайт: сайт видит выход с EXIT_OUT
WC_HOST, WC_IP = "192.0.2.1", "192.0.2.2"           # адрес сервера в конфигах клиентов — WC_HOST
WC2_HOST, WC2_IP = "192.0.3.1", "192.0.3.2"
AC_HOST, AC_IP = "192.0.4.1", "192.0.4.2"
CLI6 = "fd00:e2e::2"
# контейнер Docker для «сети Docker закрыты» — образ стадии wg-tools, который задание уже собрало из Dockerfile (alpine по
# отпечатку, с nc из busybox): чужого образа без отпечатка тест не тянет
DOCK_IMAGE = os.environ.get("E2E_DOCK_IMAGE", "e2e-wg-tools")
DOCK_NAME, DOCK_PUB = "awgr-host-e2e-dock", 18080

SITE = r"""
import socket, sys, threading
ips, ip6 = sys.argv[1].split(","), sys.argv[2]
def drain(c):       # дочитать запрос и закрыть: закрыть с непрочитанным — сброс, и быстрый клиент (WireGuard ядра, без
    try:            # посредника) вместо ответа видит «соединение сброшено»
        c.shutdown(socket.SHUT_WR)
        c.settimeout(3)
        while c.recv(4096):
            pass
    except OSError:
        pass
    c.close()
def tcp(ip, port, fam=socket.AF_INET):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(64)
    while True:
        c, a = s.accept()
        try:
            c.sendall(f"SITE {ip}:{port} from {a[0]}".encode())
        except OSError:
            pass
        threading.Thread(target=drain, args=(c,), daemon=True).start()
def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))
    while True:
        d, a = s.recvfrom(2048)
        s.sendto(f"ECHO {ip} from {a[0]} ".encode() + d[:40], a)
def stream(c):                          # TCP 9000: поток, пока клиент не закроет (замер загрузки)
    buf = b"x" * 65536
    try:
        while True:
            c.sendall(buf)
    except OSError:
        c.close()
def sink(c):                            # TCP 9001: приёмник, после закрытия клиентом — «байт секунд» (замер отдачи)
    import time
    n, t0 = 0, None
    while True:
        d = c.recv(262144)
        if not d:
            break
        if t0 is None:
            t0 = time.monotonic()
        n += len(d)
    c.sendall(f"{n} {time.monotonic() - (t0 or time.monotonic()):.3f}".encode())
    c.close()
def serve(ip, port, fn):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(16)
    while True:
        c, a = s.accept()
        threading.Thread(target=fn, args=(c,), daemon=True).start()
for ip in ips:
    for p in (80, 853, 8080):
        threading.Thread(target=tcp, args=(ip, p), daemon=True).start()
    threading.Thread(target=udp, args=(ip, 7), daemon=True).start()
threading.Thread(target=serve, args=(ips[0], 9000, stream), daemon=True).start()
threading.Thread(target=serve, args=(ips[0], 9001, sink), daemon=True).start()
threading.Thread(target=tcp, args=(ip6, 8080, socket.AF_INET6), daemon=True).start()
threading.Event().wait()
"""

SPEED = r"""
import socket, sys, time
mode, ip = sys.argv[1], sys.argv[2]
s = socket.create_connection((ip, 9000 if mode == "down" else 9001), timeout=5)
if mode == "down":
    f = s.makefile("rb"); t = time.monotonic() + 1.0
    while time.monotonic() < t: f.read1(262144)
    n, t0 = 0, time.monotonic()
    while time.monotonic() - t0 < 3: n += len(f.read1(262144))
    print(round(n * 8 / (time.monotonic() - t0) / 1e6, 2))
else:
    buf = b"y" * 65536; t0 = time.monotonic()
    while time.monotonic() - t0 < 4: s.sendall(buf)
    s.settimeout(60); s.shutdown(socket.SHUT_WR); n, dt = s.recv(100).decode().split()
    print(round(int(n) * 8 / float(dt) / 1e6, 2))
"""

PEER = r"""
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 9000))
s.listen(16)
while True:
    c, a = s.accept()
    try:
        c.sendall(f"PEER {sys.argv[1]} from {a[0]}".encode())
    except OSError:
        pass
    c.close()
"""

PROBE = r"""
import random, socket, struct, sys, time
mode = sys.argv[1]
def done(x):
    print(x)
    sys.exit(0)
try:
    if mode == "tcp":                       # tcp <ip> <port> [<имя для Host> | -] [<срок>]
        ip, port = sys.argv[2], int(sys.argv[3])
        host = sys.argv[4] if len(sys.argv) > 4 else "-"
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
        s.settimeout(float(sys.argv[5]) if len(sys.argv) > 5 else 3)
        s.connect((ip, port))
        if host != "-":
            s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while True:
            b = s.recv(256)
            if not b:
                break
            data += b
        done(data.decode(errors="replace").strip() or "EMPTY")
    if mode == "conn":                      # conn <ip> <port> [<срок>] — только соединение (сервер может молчать)
        s = socket.socket(socket.AF_INET)
        s.settimeout(float(sys.argv[4]) if len(sys.argv) > 4 else 3)
        s.connect((sys.argv[2], int(sys.argv[3])))
        done("CONNECTED")
    if mode == "udp":                       # udp <ip> <port>
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(b"x", (sys.argv[2], int(sys.argv[3])))
        done(s.recvfrom(2048)[0].decode(errors="replace"))
    if mode == "dns":                       # dns <сервер> <имя> — A-записи ответа или rcode
        qid = random.randint(0, 65535)
        q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        q += b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[3].split(".")) + b"\0" + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(4)
        s.sendto(q, (sys.argv[2], 53))
        r = s.recvfrom(4096)[0]
        rcode, an = r[3] & 15, struct.unpack(">H", r[6:8])[0]
        off = 12
        while r[off]:
            off += r[off] + 1
        off += 5
        ips = []
        for _ in range(an):
            if r[off] & 0xC0 == 0xC0:
                off += 2
            else:
                while r[off]:
                    off += r[off] + 1
                off += 1
            typ, _cls, _ttl, ln = struct.unpack(">HHIH", r[off:off + 10])
            off += 10
            if typ == 1 and ln == 4:
                ips.append(socket.inet_ntoa(r[off:off + 4]))
            off += ln
        done(f"DNS rcode={rcode} " + ",".join(ips))
    if mode == "stream":                    # stream <ip> <port> <сек>: один сокет UDP на весь прогон
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        end, n = time.time() + float(sys.argv[4]), 0
        while time.time() < end:
            n += 1
            try:
                s.sendto(str(n).encode(), (sys.argv[2], int(sys.argv[3])))
                while True:
                    d = s.recvfrom(2048)[0]
                    print(f"R {time.time():.2f} {d.decode(errors='replace')}", flush=True)
            except socket.timeout:
                pass
            except OSError as e:
                print(f"E {time.time():.2f} {e}", flush=True)
                time.sleep(0.2)
        done("END")
except Exception as e:
    done(f"FAIL {type(e).__name__}: {e}")
"""

results: list = []


def check(name, good, detail=""):
    results.append((name, bool(good), detail))
    print(("OK   " if good else "FAIL ") + name + ("" if good else f"  {detail}"), flush=True)
    return bool(good)


def note(text):
    print("  … " + text, flush=True)


def sh(*cmd, check=True, **kw):
    kw.setdefault("timeout", 120)
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {(p.stderr or p.stdout)[-500:]}")
    return p


def nx(ns, *cmd, check=True, **kw):
    return sh("ip", "netns", "exec", ns, *cmd, check=check, **kw)


def probe(ns, *args, timeout=15) -> str:
    try:
        return nx(ns, sys.executable, "-c", PROBE, *args, check=False, timeout=timeout).stdout.strip()
    except subprocess.TimeoutExpired:
        return "FAIL timeout"


def wait_probe(ns, want, *args, secs=45) -> str:
    end, got = time.time() + secs, ""
    while time.time() < end:
        got = probe(ns, *args)
        if want(got):
            return got
        time.sleep(0.5)
    return got


def ok_from(addr):
    return lambda g: g.startswith("SITE") and g.endswith(f"from {addr}")


def failed(g):
    return not g.startswith(("SITE", "ECHO", "DNS", "PEER", "DOCK"))


def ns_link(ns, hveth, cveth, host_ip, cli_ip, prefix=24):
    """Кабель стенда. Не «awgr…»: так зовут туннели выходов, и правила панели пускают оттуда только к клиентам."""
    sh("ip", "netns", "add", ns, check=False)
    sh("ip", "link", "add", hveth, "type", "veth", "peer", "name", cveth)
    sh("ip", "link", "set", cveth, "netns", ns)
    sh("ip", "addr", "add", f"{host_ip}/{prefix}", "dev", hveth)
    sh("ip", "link", "set", hveth, "up")
    nx(ns, "ip", "addr", "add", f"{cli_ip}/{prefix}", "dev", cveth)
    nx(ns, "ip", "link", "set", cveth, "up")
    nx(ns, "ip", "link", "set", "lo", "up")


# ------------------------------------------------------------------------------------------ сайт и выход
def site_up() -> list:
    """Сайт — своя сеть за хостом: адреса «Напрямую», «Блокировать», «через выход», DNS и IPv6; счётчики мимо."""
    ns_link(SITE_NS, "e2ehs0", "e2ehs1", HOST_SITE, S_DIRECT)
    for a in (S_BLOCK, S_EXIT, S_DNS, S_DNS2):
        nx(SITE_NS, "ip", "addr", "add", f"{a}/24", "dev", "e2ehs1")
    sh("ip", "-6", "addr", "add", f"{HOST6}/64", "dev", "e2ehs0", "nodad")
    nx(SITE_NS, "ip", "-6", "addr", "add", f"{SITE6}/64", "dev", "e2ehs1", "nodad")
    nx(SITE_NS, "ip", "route", "add", "default", "via", HOST_SITE)
    nx(SITE_NS, "ip", "-6", "route", "add", "default", "via", HOST6)
    nx(SITE_NS, "nft", "-f", "-", input=(
        "table inet e2e {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
        f"  ip daddr {S_BLOCK} counter\n"
        f"  ip daddr {S_EXIT} ip saddr != {EXIT_OUT} counter\n"
        "  ip6 saddr fd00:e2e::/64 counter\n }\n}\n"))
    procs = [subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, "-c", SITE,
                               ",".join((S_DIRECT, S_BLOCK, S_EXIT)), SITE6]),
             subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                               os.path.join(ROOT, "tests", "e2e_servers.py"), "dns", S_DNS,
                               f"dom.test={S_DIRECT}", f"plain.test={S_DIRECT}", f"{CANARY}={S_DIRECT}"]),
             subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable,
                               os.path.join(ROOT, "tests", "e2e_servers.py"), "dns", S_DNS2,
                               f"dom.test={S_DIRECT}", f"plain.test={S_EXIT}", f"{CANARY}={S_DIRECT}"])]
    time.sleep(1)
    return procs


def site_counts() -> list[int]:
    """(к адресу за «Блокировать», к адресу за выходом не через выход, IPv6 клиента) — с начала прогона."""
    p = nx(SITE_NS, "nft", "-j", "list", "table", "inet", "e2e", check=False)
    got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
           for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    return (got + [0, 0, 0])[:3]


class Mark:
    """Счётчики сайта с отметки: сколько пакетов дошло мимо с её момента."""

    def __init__(self):
        self.base = site_counts()

    def leaks(self) -> tuple[int, int]:
        c = site_counts()
        return c[0] - self.base[0], c[1] - self.base[1]

    def v6(self) -> int:
        return site_counts()[2] - self.base[2]


def nothing_past(m: Mark, label: str, wait=0) -> None:
    """«Мимо — 0» чего-то стоит, только если после отметки к этим адресам ходили (Я13б.10): клиенты обоих протоколов — к сайту за
    выходом (через него) и к закрытому (отказ)."""
    got = [(wait_probe(ns, ok_from(EXIT_OUT), "tcp", S_EXIT, "8080", secs=wait or 30), probe(ns, "tcp", S_BLOCK, "8080"))
           for ns in (WC_NS, AC_NS)]
    check(label, all(ok_from(EXIT_OUT)(a) and failed(b) for a, b in got) and m.leaks() == (0, 0), (got, m.leaks()))


def exit_up() -> str:
    """Выход — сервер WireGuard на amneziawg-go в своей сети (не модулем: модуль wireguard этот тест выгружает): к сайту —
    со своего адреса EXIT_OUT. → конфиг выхода для панели."""
    ns_link(EXIT_NS, "e2ehx0", "e2ehx1", HOST_EXIT, EXIT_IP)
    sh("ip", "link", "add", "e2exs0", "type", "veth", "peer", "name", "e2exs1")
    sh("ip", "link", "set", "e2exs0", "netns", EXIT_NS)
    sh("ip", "link", "set", "e2exs1", "netns", SITE_NS)
    nx(EXIT_NS, "ip", "addr", "add", f"{EXIT_OUT}/30", "dev", "e2exs0")
    nx(EXIT_NS, "ip", "link", "set", "e2exs0", "up")
    nx(SITE_NS, "ip", "addr", "add", f"{SITE_X}/30", "dev", "e2exs1")
    nx(SITE_NS, "ip", "link", "set", "e2exs1", "up")
    nx(EXIT_NS, "ip", "route", "add", "default", "via", SITE_X)
    nx(EXIT_NS, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    nx(EXIT_NS, "nft", "-f", "-", input=("table ip e2ex {\n chain post {\n  type nat hook postrouting priority 100;\n"
                                         "  oifname \"e2exs0\" masquerade\n }\n}\n"))
    spriv, cpriv = sh("wg", "genkey").stdout.strip(), sh("wg", "genkey").stdout.strip()
    spub = sh("wg", "pubkey", input=spriv + "\n").stdout.strip()
    cpub = sh("wg", "pubkey", input=cpriv + "\n").stdout.strip()
    log = open("/tmp/awgr-host-exit.log", "w")
    subprocess.Popen(["ip", "netns", "exec", EXIT_NS, "amneziawg-go", "-f", "awgrx"], stdout=log, stderr=log)
    for _ in range(50):
        if os.path.exists("/var/run/amneziawg/awgrx.sock"):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(f"[Interface]\nPrivateKey = {spriv}\nListenPort = {EXIT_PORT}\n\n"
                f"[Peer]\nPublicKey = {cpub}\nAllowedIPs = 10.99.0.2/32\n")
    nx(EXIT_NS, "awg", "setconf", "awgrx", f.name)
    nx(EXIT_NS, "ip", "addr", "add", "10.99.0.1/24", "dev", "awgrx")
    nx(EXIT_NS, "ip", "link", "set", "awgrx", "up")
    return (f"[Interface]\nPrivateKey = {cpriv}\nAddress = 10.99.0.2/32\n\n"
            f"[Peer]\nPublicKey = {spub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {EXIT_IP}:{EXIT_PORT}\n"
            f"PersistentKeepalive = 5\n")


# ------------------------------------------------------------------------------------------ клиенты
def peer_listener(ns):
    return subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", PEER, ns])


def wg_client(ns, hveth, cveth, host_ip, cli_ip, conf, dev="wgc", userspace=False):
    """Клиент WireGuard с конфигом панели: `wg-quick strip` (как wg-quick up) → `wg setconf`; в туннель — весь IPv4
    (0/1 и 128/1), адрес сервера — мимо туннеля. WireGuard ядра или (userspace) amneziawg-go без маскировки."""
    if sh("ip", "netns", "list").stdout.find(ns) < 0:
        ns_link(ns, hveth, cveth, host_ip, cli_ip)
        if host_ip != WC_HOST:
            nx(ns, "ip", "route", "add", f"{WC_HOST}/32", "via", host_ip)
    d = tempfile.mkdtemp()
    path = os.path.join(d, f"{dev}.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    stripped = os.path.join(d, "strip")
    with open(stripped, "w") as f:
        f.write(sh("wg-quick", "strip", path).stdout)
    addr = re.search(r"^Address\s*=\s*([^,\s]+)", conf, re.M).group(1)
    if userspace:
        log = open(f"/tmp/awgr-host-{dev}.log", "w")
        subprocess.Popen(["ip", "netns", "exec", ns, "amneziawg-go", "-f", dev], stdout=log, stderr=log)
        for _ in range(50):
            if os.path.exists(f"/var/run/amneziawg/{dev}.sock"):
                break
            time.sleep(0.1)
        nx(ns, "awg", "setconf", dev, stripped)
    else:
        nx(ns, "ip", "link", "add", dev, "type", "wireguard")
        nx(ns, "wg", "setconf", dev, stripped)
    nx(ns, "ip", "addr", "add", addr, "dev", dev)
    nx(ns, "ip", "link", "set", dev, "mtu", "1420", "up")
    nx(ns, "ip", "route", "add", "0.0.0.0/1", "dev", dev)
    nx(ns, "ip", "route", "add", "128.0.0.0/1", "dev", dev)
    shutil.rmtree(d, ignore_errors=True)
    return addr.split("/")[0]


def awg_client(conf) -> str:
    """Клиент AmneziaWG (amneziawg-go) с конфигом панели (маскировка — как у сервера)."""
    ns_link(AC_NS, "e2eha0", "e2eha1", AC_HOST, AC_IP)
    nx(AC_NS, "ip", "route", "add", f"{WC_HOST}/32", "via", AC_HOST)
    up = awgconf.parse_upstream(conf)
    log = open("/tmp/awgr-host-awgc.log", "w")
    subprocess.Popen(["ip", "netns", "exec", AC_NS, "amneziawg-go", "-f", "awgc"], stdout=log, stderr=log)
    for _ in range(50):
        if os.path.exists("/var/run/amneziawg/awgc.sock"):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(up.setconf)
    nx(AC_NS, "awg", "setconf", "awgc", f.name)
    nx(AC_NS, "ip", "addr", "add", f"{up.address}/32", "dev", "awgc")
    nx(AC_NS, "ip", "link", "set", "awgc", "mtu", str(up.mtu or 1376), "up")
    nx(AC_NS, "ip", "route", "add", "0.0.0.0/1", "dev", "awgc")
    nx(AC_NS, "ip", "route", "add", "128.0.0.0/1", "dev", "awgc")
    return up.address


class Watch:
    """Клиент ходит на сайт каждые 0,3 с, пока идёт действие: сколько раз прошёл и сколько нет."""

    def __init__(self, ns, ip=S_DIRECT, port="8080"):
        self.ns, self.ip, self.port = ns, ip, port
        self.ok, self.fail, self.stop = 0, 0, threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            if probe(self.ns, "tcp", self.ip, self.port).startswith("SITE"):
                self.ok += 1
            else:
                self.fail += 1
            time.sleep(0.3)

    def done(self):
        self.stop.set()
        self.th.join(20)
        return self.ok, self.fail


# ------------------------------------------------------------------------------------------ хост
def unit_state() -> tuple[str, str]:
    return (sh("systemctl", "is-active", system.WG_UNIT, check=False).stdout.strip(),
            sh("systemctl", "is-enabled", system.WG_UNIT, check=False).stdout.strip())


def wg_kind() -> str:
    p = sh("ip", "-d", "-j", "link", "show", config.WG_IFACE, check=False)
    try:
        return ((json.loads(p.stdout or "[]") or [{}])[0].get("linkinfo") or {}).get("info_kind") or "?"
    except ValueError:
        return "?"


def table() -> str:
    return sh("nft", "list", "table", "ip", config.NFT_TABLE, check=False).stdout


def wg_port() -> int:
    return (wginput.read_conf(WG_DIR) or awgserver.ServerConf()).port


def host_reaches(ip, port, secs=3) -> bool:
    """Сама машина достаёт адрес (от root)."""
    try:
        with socket.create_connection((ip, port), timeout=secs):
            return True
    except OSError:
        return False


def forward_rules() -> str:
    return sh("iptables", "-S", "FORWARD", check=False).stdout


def nat_rules() -> str:
    return sh("iptables", "-t", "nat", "-S", "POSTROUTING", check=False).stdout


# ------------------------------------------------------------------------------------------ сценарий
def main() -> int:
    if os.path.exists(f"{config.HOST_AWG_DIR}/awg0.conf"):
        print(f"{config.HOST_AWG_DIR}/awg0.conf already exists: this test needs a clean machine")
        return 2
    logging.basicConfig(level=logging.INFO, format="  log %(name)s: %(message)s")
    config.AWG_MODE = "host"
    config.AWG_INIT_PORT, config.AWG_INIT_SUBNET = AWG_PORT, "10.8.1.0/24"
    config.WG_HOST_DIR = WG_DIR
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    procs: list = []
    try:
        procs += site_up()
        exit_conf = exit_up()
        run(procs, exit_conf)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check(f"сценарий дошёл до конца ({type(e).__name__}: {e})", False)
    finally:
        for p in procs:
            p.kill()
    bad = sum(1 for _, good, _ in results if not good)
    print("\n" + "\n".join(("OK   " if g else "FAIL ") + n for n, g, _ in results))
    print(f"{len(results) - bad}/{len(results)}")
    return 1 if bad else 0


def add_list(st, lid, kind, text, name):
    lst = {"id": lid, "kind": kind, "source": text, "name": name}
    lst.update(lists.refresh(lst))
    st.mutate(lambda s: s["lists"].append(lst))


TLS_SRV = r"""
import socket, ssl, sys
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(sys.argv[2])
s = socket.create_server((sys.argv[1], 443))
while True:
    try:
        k, a = s.accept()
        k.settimeout(5)
        with c.wrap_socket(k, server_side=True) as t:
            t.recv(4096)
            b = f"PANEL from {a[0]}".encode()
            t.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
    except OSError:
        pass
"""


def panel_443(wip, aip):
    """Порт панели 443 (этап 5.1): клиент с правилами по доменам открывает её через VPN. Его TCP 443 идёт в посредник, а посредник подключается
    к адресу этого же сервера; ответ «от» адреса сервера, а не клиента, — значит, шёл через посредник."""
    d = tempfile.mkdtemp()
    pem = os.path.join(d, "p.pem")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=panel.test", "-keyout", pem, "-out", pem + ".crt")
    with open(pem, "a") as f:
        f.write(open(pem + ".crt").read())
    p = subprocess.Popen([sys.executable, "-c", TLS_SRV, HOST_SITE, pem])
    try:
        time.sleep(1)
        for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
            for how, args in (("по адресу", [f"https://{HOST_SITE}/"]), ("по имени", ["--resolve", f"panel.test:443:{HOST_SITE}", "https://panel.test/"])):
                got = nx(ns, "curl", "-sk", "--max-time", "10", *args, check=False).stdout.strip()
                check(f"{who}: порт 443 этого сервера через VPN, {how} — через посредник", got == f"PANEL from {HOST_SITE}", (got, ip))
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(d, ignore_errors=True)


class Events(list):
    """События движка — все: панель хранит последние 100, а сцены смотрят, что было после отметки, по номеру — на сотом событии отметка указывала в
    никуда, и проверка в конце файла краснела от новой сцены в середине."""

    def __setitem__(self, i, x):
        if i != slice(None):
            super().__setitem__(i, x)


def run(procs, exit_conf):
    st = Store(os.path.join(DATA, "state.json"))

    def prep(s):
        # DNS один на все протоколы (этап 2.4, часть 2б): DNS на сервере, без шифрования, к S_DNS — у клиентов обоих
        s["settings"].update({"client_host": WC_HOST, "panel_dns": True, "panel_dns_enc": "plain",
                              "client_dns": [S_DNS]})
        s["upstreams"].append({"id": "ue2e", "name": "Exit", "num": 1, "config": exit_conf, "enabled": True,
                               "fallback": "block", "created": time.time()})
        s["routing"]["rules"] = [
            {"id": "r_dom", "lists": ["ldom"], "outbound": "up:ue2e", "enabled": True, "comment": ""},
            {"id": "r_exit", "lists": ["lexit"], "outbound": "up:ue2e", "enabled": True, "comment": ""},
            {"id": "r_block", "lists": ["lblock"], "outbound": "block", "enabled": True, "comment": ""}]
        s["routing"]["default"] = "direct"
    add_list(st, "ldom", "domains", "dom.test\n", "Dom")
    add_list(st, "lexit", "manual", f"{S_EXIT}/32\n", "ViaExit")
    add_list(st, "lblock", "manual", f"{S_BLOCK}/32\n", "Blocked")
    st.mutate(prep)
    eng = Engine(st)
    eng.events = Events()

    def passes(n=3, gap=1.5, e=None):
        for _ in range(n):
            (e or eng).reconcile()
            time.sleep(gap)

    # ---------------------------------------------------------------- 1. первый запуск: сервер AmneziaWG и служба WireGuard
    passes(4)
    t = eng.target
    check("цель — сервер на хосте, сервер AmneziaWG создан и работает",
          isinstance(t, system.HostTarget) and t.exists and
          sh("systemctl", "is-active", "awg-quick@awg0", check=False).stdout.strip() == "active",
          (type(t).__name__, eng.target_error))
    act, ena = unit_state()
    check("служба awg-router-wg работает и включена (поднимется после перезагрузки)",
          act == "active" and ena == "enabled", (act, ena, eng.events[-5:]))
    check("сервер WireGuard — на WireGuard ядра", wg_kind() == "wireguard", wg_kind())
    # wg и wg-quick панели — в её своей папке, не в /usr/local/bin (проверка Ц, Ц2-03): там они заменяли чужой WireGuard и
    # вставали в PATH впереди дистрибутива. Служба зовёт их оттуда (PATH службы — её папка первой); wg дистрибутива на машине
    # нет — служба поднялась только с wg панели (тест видит дорогу)
    own = [n for n in system.WG_PROGRAMS if os.access(f"{system.WG_BIN_DIR}/{n}", os.X_OK)]
    local = [n for n in system.WG_PROGRAMS if os.path.exists(f"/usr/local/bin/{n}")]
    distro = shutil.which("wg", path="/usr/sbin:/usr/bin:/sbin:/bin")
    check("wg и wg-quick панели — в её своей папке, в /usr/local/bin их нет, служба работает с ними",
          own == list(system.WG_PROGRAMS) and not local and act == "active", (own, local, distro))
    note(f"wg дистрибутива на машине: {distro or 'нет'}")
    check("служба запущена после правил панели с awgw0 (применённый набор — с обоими интерфейсами)",
          config.WG_IFACE in getattr(eng, "_applied_ifaces", ()), getattr(eng, "_applied_ifaces", None))
    tab = table()
    check("правила панели смотрят оба интерфейса клиентов", 'iifname { "awg0", "awgw0" }' in tab, tab[-400:])
    wnet = wginput.subnet(WG_DIR)
    check("подсеть WireGuard — первая свободная после AmneziaWG", wnet == "10.8.2.0/24", wnet)
    fw = forward_rules()
    check("Docker поставил пересылке DROP, PostUp обоих серверов её открывает",
          "-P FORWARD DROP" in fw and "-i awgw0 -j ACCEPT" in fw and "-i awg0 -j ACCEPT" in fw, fw[-600:])
    hold = os.path.join(WG_DIR, system.HOLD_NAME.format(iface=config.WG_IFACE))
    htext = open(hold).read() if os.path.exists(hold) else ""
    check("файл «до панели» службы WireGuard — с обоими интерфейсами", 'iifname { "awg0", "awgw0" }' in htext,
          htext[-300:])

    # ---------------------------------------------------------------- клиенты
    wpk = eng.srv.add_client("wg-e2e", "wg")
    wpk2 = eng.srv.add_client("wg-e2e-2", "wg")
    apk = eng.srv.add_client("awg-e2e")
    passes(2)
    wconf = eng.srv.client_config(wpk)["conf"]
    check("конфиг клиента WireGuard — обычный WireGuard: без маскировки, MTU 1420, адрес и порт службы",
          not re.search(r"^(Jc|Jmin|S1|H1|I1)\s*=", wconf, re.M) and "MTU = 1420" in wconf
          and f"Endpoint = {WC_HOST}:{wg_port()}" in wconf, wconf)
    wip = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, wconf)
    wip2 = wg_client(WC2_NS, "e2ehv0", "e2ehv1", WC2_HOST, WC2_IP, eng.srv.client_config(wpk2)["conf"], dev="wgc2")
    aip = awg_client(eng.srv.client_config(apk)["conf"])
    procs += [peer_listener(WC_NS), peer_listener(WC2_NS), peer_listener(AC_NS)]
    note(f"клиенты: WireGuard {wip}, {wip2}; AmneziaWG {aip}")

    if os.environ.get("LOOP"):
        for ns, ip in ((WC_NS, wip), (AC_NS, aip)):
            print("way", wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=60))
        exit_srv.loop6e(check, eng, passes, SITE_NS, S_DIRECT, {"awg": (AC_NS, "awgc"), "wg": (WC_NS, "wgc")}, HOST2)
        return
    # ---------------------------------------------------------------- 2. пути трафика
    m = Mark()
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=60)
        check(f"{who}: «Напрямую» — сайт видит адрес клиента (Docker с DROP: пересылка из PostUp)",
              ok_from(ip)(got), got)
        got = wait_probe(ns, ok_from(EXIT_OUT), "tcp", S_EXIT, "8080", secs=60)
        check(f"{who}: правило «через выход» — сайт видит адрес выхода", ok_from(EXIT_OUT)(got), got)
        got = probe(ns, "tcp", S_BLOCK, "8080")
        check(f"{who}: правило «Блокировать» — отказ", failed(got), got)
        got = probe(ns, "tcp", S_DIRECT, "80", "dom.test")
        check(f"{who}: правило по доменам — через посредник в выход (сайт видит адрес выхода)",
              ok_from(EXIT_OUT)(got), got)
        got = probe(ns, "tcp", S_DIRECT, "80", "other.test")
        check(f"{who}: сайт не из правила по доменам — посредник «Напрямую» (адрес хоста)", ok_from(HOST_SITE)(got), got)
        got = probe(ns, "dns", "9.9.9.9", "dom.test")
        check(f"{who}: DNS к чужому серверу перехвачен — ответил DNS на сервере", got == f"DNS rcode=0 {S_DIRECT}", got)
        got = probe(ns, "tcp", S_DIRECT, "853")
        check(f"{who}: DoT (853) при «DNS на сервере» закрыт", failed(got), got)
    lk = m.leaks()
    check("мимо выхода и в «Блокировать» — 0 пакетов", lk == (0, 0), lk)
    panel_443(wip, aip)

    # тест видит дорогу: без правил панели «Блокировать» и выход были бы мимо
    sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
    m = Mark()
    got_b = probe(WC_NS, "tcp", S_BLOCK, "8080")
    got_e = probe(WC_NS, "tcp", S_EXIT, "8080")
    lk = m.leaks()
    check("без правил панели клиент WireGuard прошёл бы к «Блокировать» и мимо выхода (тест видит дорогу)",
          got_b.startswith("SITE") and got_e.startswith("SITE") and lk[0] > 0 and lk[1] > 0, (got_b, got_e, lk))
    passes(2)
    m = Mark()
    got = probe(WC_NS, "tcp", S_BLOCK, "8080")
    check("проход панели вернул правила: «Блокировать» снова отказ, мимо — 0", failed(got) and m.leaks() == (0, 0),
          (got, m.leaks()))

    # ---- реальный интернет: «Напрямую» через NAT PostUp (MASQUERADE в интерфейс маршрута по умолчанию)
    inet = host_reaches("1.1.1.1", 443)
    if inet:
        got = wait_probe(WC_NS, lambda g: g == "CONNECTED", "conn", "1.1.1.1", "443", "4", secs=15)
        check("WireGuard: «Напрямую» в настоящий интернет — через NAT PostUp", got == "CONNECTED", got)
    else:
        note("машина не достаёт 1.1.1.1:443 сама — «Напрямую» в интернет не проверено")

    # ---------------------------------------------------------------- IPv6 клиентов
    six(eng, passes, wip)

    # ---------------------------------------------------------------- служебные адреса облака и сети Docker
    cloud(passes)
    docker_nets(passes, st)

    # ---------------------------------------------------------------- 3. клиенты друг к другу
    c2c(eng, st, passes, wip, wip2, aip)

    # ---------------------------------------------------------------- 3а. «По умолчанию» и правила по протоколам (этап 3.1)
    by_proto_host(eng, st, passes, wip, wip2, aip)

    # ---------------------------------------------------------------- 3а'. «Готовые правила» (этап 5.1, часть 2)
    ready_rules_host(eng, st, passes, wip, aip, inet)

    # ---------------------------------------------------------------- 3б. скорость по протоколам (этап 2.3, часть 3)
    # после c2c: перезапуск службы WireGuard здесь — второй клиент WireGuard молчит и до своего keepalive недоступен
    speed_host(eng, st, passes, wpk, wip, aip)

    # ---------------------------------------------------------------- 3в. сеть за роутером-клиентом (исправления Я, чат 3г)
    lan_behind_host(eng, st, passes, wpk, apk, wip, aip)

    # ---------------------------------------------------------------- 4. сброс правил
    flushes(eng, passes, wip, aip, inet)

    # ---------------------------------------------------------------- 5. ufw, выключатель и порт под трафиком
    ufw_switch_port(eng, st, passes, wpk, wip)

    # ---------------------------------------------------------------- 5а. выход SOCKS5 своей программой (этап 3.1, часть 3б)
    # после flushes: `ufw disable` оставляет пересылке ACCEPT вместо DROP от Docker, а там он нужен
    socks_exit_host(eng, st, passes, wip, aip, procs)

    # ---------------------------------------------------------------- 5б. выходы WireGuard и AmneziaWG рядом (этап 3.1, часть 4)
    wg_exit_host(eng, st, passes)

    # ---------------------------------------------------------------- 6. долгое соединение через перезапуск службы
    long_conn(passes, wip)

    # ---------------------------------------------------------------- 6б. DNS клиентов WireGuard, пока awg0 нет
    no_awg0_dns(eng, passes, wpk)

    # ---------------------------------------------------------------- 6в. свой адрес DNS у каждого протокола (этап 2.3, 1в)
    own_dns_host(eng, passes, wpk, apk)

    # ---------------------------------------------------------------- 6в'. свой DNS у каждого протокола (этап 2.3, 2б)
    dns_by_proto_host(eng, passes, wpk, apk)

    # ---------------------------------------------------------------- 6в''. вход SOCKS5 в режиме хоста (этап 2.4, часть 3в2)
    socks_host(eng, st, passes)

    # ---------------------------------------------------------------- 6г. выключатель AmneziaWG (этап 2.3, часть 1б)
    awg_switch_host(eng, passes, wip, aip)
    file_by_hand(eng, passes, wip, aip)

    # ---------------------------------------------------------------- 6д. выключенному — порт и маскировка (этап 2.3, 1г)
    awg_off_changes_host(eng, passes, apk, aip)

    # ---------------------------------------------------------------- 7. служба без панели
    eng = no_panel(eng, st, passes, wip, aip)

    # ---------------------------------------------------------------- 8. WireGuard ядра запрещён
    no_kernel_wg(eng, passes, wpk)

    # ---------------------------------------------------------------- 9. подсеть WireGuard из панели (этап 2.3, часть 1а)
    wg_subnet_host(eng, passes, aip)

    # ---------------------------------------------------------------- 10. копия с сервером WireGuard (этап 2.3, часть 1д)
    wg_backup_host(eng, passes)

    # ---------------------------------------------------------------- 11. удаление с оставленным сервером (этап 2.4, 2д)
    # последним: настоящий app.uninstall снимает службу WireGuard и правила панели — и включённый вход SOCKS5 (часть 3в2)
    socks_on_again(eng, st, passes)
    uninstall_kept_host(eng, st, passes)


def ready_rules_host(eng, st, passes, wip, aip, inet):
    """«Готовые правила» (этап 5.1, часть 2): каскад — «По умолчанию» выход, правило «Россия» и «Блокировать сайты проверки IP», сделанные
    настоящим обработчиком панели, и списки, скачанные как у v2fly — с пометками и «include:». Сайты страны (по имени и по адресу) —
    «Напрямую», остальное через выход, сайты проверки IP не открываются ни по 80, ни по 443, хотя 2ip.ru — тоже «.ru»; правило человека
    про сайт .ru стоит выше правила страны; имена .ru разбирает DNS страны; список обновился по сроку, не скачался — работает прежний.
    И проверка выхода у следующей панели каскада (она — клиент этой) по-прежнему узнаёт IP и страну."""
    from unittest import mock
    from app.api import routing
    print("\n----- «Готовые правила»")
    was, req = st.snapshot(), lambda **b: type("R", (), {"json": lambda self, *a: b})()
    files = {"category-ip-geo-detect": "2ip.ru @ru\nfull:checkip.test\ninclude:ipip\n", "ipip": "# рядом\nipip.test @cn\n"}

    def fetch(url, *a, **kw):
        name = url.rsplit("/", 1)[-1]
        return files[name] if "domain-list-community" in url else f"{S_DIRECT}/32\n"
    names = ("shop.ru", "2ip.ru", "kino.ru", "ipip.test", "checkip.test", "new.test", "other.test")
    dns = [subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, os.path.join(ROOT, "tests", "e2e_servers.py"), "dns", a,
                             *(f"{n}={S_DIRECT}" for n in names if n.endswith(".ru"))]) for a in ("77.88.8.8", "77.88.8.1")
           if nx(SITE_NS, "ip", "addr", "add", a + "/32", "dev", "lo", check=False) and sh("ip", "route", "add", a + "/32", "via", S_DIRECT)]
    d = tempfile.mkdtemp()
    pem = os.path.join(d, "s.pem")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=site.test", "-keyout", pem, "-out", pem + ".crt")
    with open(pem, "a") as f:
        f.write(open(pem + ".crt").read())
    tls = subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, "-c", TLS_SRV, "0.0.0.0", pem])
    who = (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip))

    def web(ns, name) -> tuple[str, str]:
        """Сайт name по 80 и по 443: с какого адреса видит клиента, не открылся — «нет». Сайты .ru — на адресе страны, прочие — нет."""
        at = S_DIRECT if name.endswith(".ru") else S_EXIT
        a = probe(ns, "tcp", at, "80", name)
        b = nx(ns, "curl", "-sk", "--max-time", "8", "--resolve", f"{name}:443:{at}", f"https://{name}/", check=False).stdout.strip()
        return tuple(x.rsplit(" ", 1)[-1] if x.startswith(("SITE", "PANEL")) else "нет" for x in (a, b))

    def wait_web(ns, name, want, secs=30):
        end = time.time() + secs
        while (got := web(ns, name)) != want and time.time() < end:
            time.sleep(1)
        return got

    def ready():
        end = time.time() + 30
        while time.time() < end and any(x.get("busy") or not x.get("count") for x in st.snapshot()["lists"] if x["id"] not in had):
            time.sleep(0.3)
    exit_, direct, shut = (EXIT_OUT, EXIT_OUT), (HOST_SITE, HOST_SITE), ("нет", "нет")
    had = {x["id"] for x in was["lists"]} | {"lkino"}
    fake = mock.patch.object(lists, "_fetch", side_effect=fetch)
    m = Mark()
    try:
        add_list(st, "lkino", "domains", "kino.ru\n", "Kino")
        st.mutate(lambda s: (s["routing"].update(default="up:ue2e", rules=[]), protos.set_route(s, "wg", "up:ue2e"), s["settings"].update(panel_dns=False)))
        passes(3)
        for w, ns, _ in who:
            got = [wait_web(ns, n, exit_) for n in ("shop.ru", "2ip.ru")]
            check(f"5.1: {w}: без правил всё через выход, и 2ip.ru открывается (тест видит дорогу)", got == [exit_, exit_], got)
        with fake, mock.patch.multiple(routing, engine=eng, store=st):
            st.mutate(lambda s: s["routing"]["rules"].append({"id": "r_kino", "lists": ["lkino"], "outbound": "up:ue2e", "enabled": True, "comment": ""}))
            got = [routing.country_preset(req(cc=c, name="IP checkers", confirm=False)) for c in ("ru", "ip", "ru", "ip")]
            ready()
        s1 = st.snapshot()
        check("5.1: «DNS на сервере» включился с правилами страны, один раз", [x.get("dns_on") for x in got] == [True, False, False, False]
              and s1["settings"].get("panel_dns") is True, got)
        order = [(r["lists"][0] if r["lists"][0] in ("ru", "lkino") else r["outbound"], r["outbound"]) for r in s1["routing"]["rules"]]
        check("5.1: порядок правил: сайты проверки IP, правило человека, страна; повторное нажатие копий не сделало",
              order == [("block", "block"), ("lkino", "up:ue2e"), ("direct", "direct"), ("ru", "direct")], order)
        passes(4)
        for w, ns, ip in who:
            got = {n: wait_web(ns, n, x) for n, x in (("shop.ru", direct), ("kino.ru", exit_), ("other.test", exit_))}
            check(f"5.1: {w}: сайт .ru — «Напрямую», свой сайт .ru из правила выше и остальные — через выход",
                  got == {"shop.ru": direct, "kino.ru": exit_, "other.test": exit_}, got)
            got = {n: wait_web(ns, n, shut) for n in ("2ip.ru", "www.2ip.ru", "checkip.test", "ipip.test")}
            check(f"5.1: {w}: сайты проверки IP не открываются — и с пометкой «@ru», и из файла по «include:»", set(got.values()) == {shut}, got)
            got = [probe(ns, "tcp", a, "8080") for a in (S_DIRECT, S_EXIT)]
            check(f"5.1: {w}: адреса страны — «Напрямую», остальные — через выход", ok_from(ip)(got[0]) and ok_from(EXIT_OUT)(got[1]), got)
            got = [wait_probe(ns, lambda g: g == f"DNS rcode=0 {S_DIRECT}", "dns", "9.9.9.9", "shop.ru", secs=15)]
            check(f"5.1: {w}: имя .ru разбирает DNS страны (у обычного такого имени нет)", got == [f"DNS rcode=0 {S_DIRECT}"], got)
        note(f"имя 2ip.ru клиенту: {probe(WC_NS, 'dns', '9.9.9.9', '2ip.ru')}")
        # список обновился по сроку: в файле рядом — новый сайт, в самом — не стало checkip.test
        lid = next(x["id"] for x in s1["lists"] if x["name"] == "IP checkers")
        files.update({"category-ip-geo-detect": "2ip.ru @ru\ninclude:ipip\n", "ipip": "ipip.test @cn\nnew.test\n"})
        old = lambda s: next(x for x in s["lists"] if x["id"] == lid).update(updated=time.time() - 90000, checked=0)  # noqa: E731
        st.mutate(old)
        with fake:
            eng.refresh_lists()
        passes(2)
        got = [wait_web(WC_NS, n, x) for n, x in (("new.test", shut), ("checkip.test", exit_), ("2ip.ru", shut))]
        check("5.1: список обновился по сроку: новый сайт закрыт, убранный открыт", got == [shut, exit_, shut], got)
        files.pop("ipip")               # файл рядом не скачался: прежний список целиком
        st.mutate(old)
        with fake:
            eng.refresh_lists()
        passes(2)
        got = [wait_web(WC_NS, n, x) for n, x in (("new.test", shut), ("2ip.ru", shut), ("shop.ru", direct))]
        x = next(x for x in st.snapshot()["lists"] if x["id"] == lid)
        check("5.1: файл рядом не скачался — работает прежний список, ошибка видна", got == [shut, shut, direct] and x["error"] and x["count"] == 3, (got, x))
        lk = m.leaks()
        check("5.1: мимо выхода — 0 пакетов", lk[1] == 0, lk)
        if inet:                        # каскад: клиент этой панели — следующая панель; её проверка выхода — app/probe.py
            st.mutate(lambda s: (s["routing"].update(default="direct"), protos.set_route(s, "wg", "direct")))
            files.update({"category-ip-geo-detect": "2ip.ru\nipinfo.io\nifconfig.me\n"})
            st.mutate(old)
            with fake:
                eng.refresh_lists()
            passes(3)
            got = json.loads(nx(WC_NS, sys.executable, os.path.join(ROOT, "app", "probe.py"), "0", check=False, timeout=60).stdout or "{}")
            check("5.1: каскад: проверка выхода у следующей панели видит IP и страну, хотя ipinfo.io закрыт", bool(got.get("ok") and got.get("ip") and got.get("cc")), got)
    finally:
        for p in (*dns, tls):
            p.kill()
            p.wait()
        shutil.rmtree(d, ignore_errors=True)
        for a in ("77.88.8.8", "77.88.8.1"):
            sh("ip", "route", "del", a + "/32", check=False)
            nx(SITE_NS, "ip", "addr", "del", a + "/32", "dev", "lo", check=False)
        st.mutate(lambda s: s.update(routing=was["routing"], lists=was["lists"], settings=was["settings"]))
        passes(3)
    got = [wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=30) for _, ns, ip in who]
    check("5.1: прежние правила вернулись — клиенты «Напрямую»", ok_from(wip)(got[0]) and ok_from(aip)(got[1]), got)


def dns_from() -> dict[str, int]:
    """Запросы к серверу DNS «в интернете» с начала прогона: с какого адреса сколько."""
    p = nx(SITE_NS, "nft", "-j", "list", "table", "inet", "e2e_rt", check=False)
    out = {}
    for x in json.loads(p.stdout or "{}").get("nftables", []):
        r = x.get("rule")
        if r and r.get("comment"):
            out[r["comment"]] = next(e["counter"]["packets"] for e in r["expr"] if "counter" in e)
    return out


def by_proto_host(eng, st, passes, wip, wip2, aip):
    """Этап 3.1, часть 2 (Р14, Р16, Ч2б.03): у WireGuard своё «По умолчанию» — выход, «Блокировать», — у AmneziaWG «Напрямую», и
    наоборот; клиенты без личных настроек в правилах не названы: по интерфейсу, как и клиент, о котором панель ещё не знает;
    выход лежит — клиентам WireGuard некуда идти; запросы DNS — тем же путём; правило «только для …» по адресам и по сайтам;
    «Напрямую» WireGuard — со своего основного исходящего адреса: трафик, посредник, DNS."""
    print("\n----- «По умолчанию», правила и «Напрямую» по протоколам")
    was = st.snapshot()
    cnt = [(a, f"ip saddr {a} ip daddr {S_DNS} udp dport 53") for a in (EXIT_OUT, HOST_SITE, HOST2)] + \
        [("wg-past", f"ip saddr {{ {wip}, {wip2} }} ip daddr {S_DIRECT}")]
    nx(SITE_NS, "nft", "-f", "-", input="table inet e2e_rt {\n chain p {\n  type filter hook prerouting priority -300; policy "
       "accept;\n" + "".join(f'  {m} counter comment "{n}"\n' for n, m in cnt) + " }\n}\n")

    def route(awg, wg, rules=None, n=2):
        def fn(s):
            s["routing"]["default"] = awg
            protos.set_route(s, "wg", wg)
            s["routing"]["rules"] = [dict(r) for r in was["routing"]["rules"]] if rules is None else rules
        st.mutate(fn)
        passes(n)

    def asks(ns, name):
        """Клиент спросил имя, которого в кэше нет: с какого адреса ушёл запрос к серверу DNS."""
        a = dns_from()
        probe(ns, "dns", "9.9.9.9", name)
        time.sleep(0.3)
        b = dns_from()
        return sorted(k for k in b if b[k] > a.get(k, 0) and k != "wg-past")
    get = lambda ns, want, ip=S_DIRECT, port="8080", *a: wait_probe(ns, want, "tcp", ip, port, *a, secs=20)  # noqa: E731

    m = Mark()
    route("direct", "up:ue2e")
    k0 = dns_from()["wg-past"]
    for who, ns in (("первый", WC_NS), ("второй", WC2_NS)):
        got = get(ns, ok_from(EXIT_OUT))
        check(f"3.1: «По умолчанию» WireGuard — выход: {who} клиент WireGuard — через выход", ok_from(EXIT_OUT)(got), got)
    got = get(AC_NS, ok_from(aip))
    check("3.1: …а клиент AmneziaWG — «Напрямую»", ok_from(aip)(got), got)
    tab = table()
    body = tab.split("chain c_prerouting")[-1].split("\n\t}")[0]
    check("3.1: клиентов WireGuard в карте личных политик нет — политика по интерфейсу (и у нового клиента)",
          wip not in tab.split("map clients")[-1].split("}")[0] and f'iifname "{config.WG_IFACE}" goto p_' in body, body)
    w, a = asks(WC_NS, "r1.test"), asks(AC_NS, "r2.test")
    check("3.1: запросы DNS — тем же путём: у WireGuard через выход, у AmneziaWG с сервера", (w, a) == ([EXIT_OUT], [HOST_SITE]),
          (w, a))
    st.mutate(lambda s: s["upstreams"][0].update(enabled=False))
    passes(2)
    got = probe(WC_NS, "tcp", S_DIRECT, "8080")
    check("3.1: выход WireGuard выключен (резерв «Блокировать») — его клиенту некуда идти", failed(got), got)
    got = get(AC_NS, ok_from(aip))
    check("3.1: …а клиент AmneziaWG ходит", ok_from(aip)(got), got)
    st.mutate(lambda s: s["upstreams"][0].update(enabled=True))
    passes(3)
    got = get(WC_NS, ok_from(EXIT_OUT))
    check("3.1: выход снова работает — клиент WireGuard через него", ok_from(EXIT_OUT)(got), got)
    n = dns_from()["wg-past"] - k0
    check("3.1: всё это время мимо выхода от клиентов WireGuard — 0 пакетов", n == 0, n)

    route("up:ue2e", "direct")
    gw, ga = get(WC_NS, ok_from(wip)), get(AC_NS, ok_from(EXIT_OUT))
    check("3.1: наоборот: WireGuard — «Напрямую», AmneziaWG — выход", ok_from(wip)(gw) and ok_from(EXIT_OUT)(ga), (gw, ga))
    route("direct", "block")
    gw, ga = probe(WC_NS, "tcp", S_DIRECT, "8080"), get(AC_NS, ok_from(aip))
    check("3.1: WireGuard — «Блокировать», AmneziaWG — «Напрямую»", failed(gw) and ok_from(aip)(ga), (gw, ga))

    # правила «только для …»: по адресам — у WireGuard, по сайтам — у AmneziaWG
    rules = [{"id": "r_dom", "lists": ["ldom"], "outbound": "up:ue2e", "enabled": True, "comment": "", "protos": ["awg"]},
             {"id": "r_exit", "lists": ["lexit"], "outbound": "up:ue2e", "enabled": True, "comment": ""},
             {"id": "r_block", "lists": ["lblock"], "outbound": "block", "enabled": True, "comment": "", "protos": ["wg"]}]
    route("direct", "direct", rules, n=3)
    gw, ga = probe(WC_NS, "tcp", S_BLOCK, "8080"), get(AC_NS, ok_from(aip), S_BLOCK)
    check("3.1: правило «Блокировать» только для WireGuard — у AmneziaWG его нет", failed(gw) and ok_from(aip)(ga), (gw, ga))
    gw, ga = get(WC_NS, ok_from(wip), S_DIRECT, "80", "dom.test"), get(AC_NS, ok_from(EXIT_OUT), S_DIRECT, "80", "dom.test")
    check("3.1: правило по сайтам только для AmneziaWG — у WireGuard сайт напрямую, без посредника",
          ok_from(wip)(gw) and ok_from(EXIT_OUT)(ga), (gw, ga))
    rules[0]["protos"] = ["wg"]
    route("direct", "direct", rules, n=3)
    gw, ga = get(WC_NS, ok_from(EXIT_OUT), S_DIRECT, "80", "dom.test"), get(AC_NS, ok_from(aip), S_DIRECT, "80", "dom.test")
    check("3.1: и наоборот: правило по сайтам только для WireGuard", ok_from(EXIT_OUT)(gw) and ok_from(aip)(ga), (gw, ga))
    gw, ga = asks(WC_NS, "dom.test"), asks(AC_NS, "dom.test")
    check("3.1: имя сайта из него WireGuard спрашивает через выход, AmneziaWG — с сервера", EXIT_OUT not in ga
          and HOST_SITE not in gw, (gw, ga))

    # «Напрямую» WireGuard — со своего основного адреса. Адрес — на интерфейсе к сайту: дорогу «в интернет» ему панель берёт у
    # машины, а сайт стенда — за e2ehs0; проверку адреса настоящим интернетом заменяет ответ «работает»
    wan, pr = eng._wan, eng._addr_probe
    sh("ip", "addr", "add", f"{HOST2}/32", "dev", "e2ehs0", "label", "e2ehs0:aw")
    eng._wan = lambda: {"dev": "e2ehs0", "gw": ""}
    eng._addr_probe = lambda ip, k=None: {"ok": True, "ip": ip, "cc": "ZZ", "latency_ms": 1}
    try:
        rules[0]["outbound"] = "direct"
        st.mutate(lambda s: protos.edit(s, "wg").update(out_hosts=[HOST2], out_main=HOST2))
        eng.addr_rt()[HOST2] = {"state": "ok", "seen": HOST2, "cc": "ZZ", "at": time.time()}
        route("direct", "direct", rules, n=4)
        eng.addr_rt()[HOST2] = {"state": "ok", "seen": HOST2, "cc": "ZZ", "at": time.time()}
        passes(2)
        gw, ga = get(WC_NS, ok_from(HOST2)), get(AC_NS, ok_from(aip))
        check("3.1: у WireGuard свой основной исходящий адрес — его «Напрямую» с него, AmneziaWG — как было",
              ok_from(HOST2)(gw) and ok_from(aip)(ga), (gw, ga, eng.addr_rt(), getattr(eng, "_addr_live", None), eng.events[-5:]))
        route("block", "block", rules, n=3)         # «По умолчанию» — блок: правило по сайтам «Напрямую» и DNS видны отдельно
        gw = get(WC_NS, ok_from(HOST2), S_DIRECT, "80", "dom.test")
        check("3.1: правило по сайтам «Напрямую» (посредник) — тоже с его адреса", ok_from(HOST2)(gw), gw)
        gw, ga = asks(WC_NS, "r3.test"), asks(AC_NS, "r4.test")
        check("3.1: запросы DNS клиентов WireGuard — с его адреса, AmneziaWG — с адреса системы",
              (gw, ga) == ([HOST2], [HOST_SITE]), (gw, ga))
        st.mutate(lambda s: s["upstreams"][0].update(enabled=False, fallback="direct"))
        route("up:ue2e", "up:ue2e", rules, n=3)
        gw, ga = get(WC_NS, ok_from(HOST2)), get(AC_NS, ok_from(aip))
        check("3.1: резерв выхода «Напрямую» — у каждого со своего адреса", ok_from(HOST2)(gw) and ok_from(aip)(ga), (gw, ga))
    finally:
        eng._wan, eng._addr_probe = wan, pr
        st.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        sh("ip", "addr", "del", f"{HOST2}/32", "dev", "e2ehs0", check=False)
        nx(SITE_NS, "nft", "delete", "table", "inet", "e2e_rt", check=False)
    gw, ga = get(WC_NS, ok_from(wip)), get(AC_NS, ok_from(aip))
    check("3.1: вернули — оба «Напрямую» со своих адресов, как было", ok_from(wip)(gw) and ok_from(aip)(ga), (gw, ga))
    check("3.1: к адресу выхода мимо него — 0 пакетов", m.leaks()[1] == 0, m.leaks())
    nothing_past(Mark(), "3.1: вернули — к выходу через него, к закрытому — отказ, мимо — 0")


def socks_exit_host(eng, st, passes, wip, aip, procs):
    """Выход SOCKS5 своей программой (socksout.py; этап 3.1, часть 3б) в режиме хоста, рядом с ufw: клиенты обоих протоколов, TCP и
    UDP — сайт видит адрес прокси, мимо — 0; INPUT сервера открыт только тому, что идёт в программу (порты самого сервера клиентам
    по-прежнему закрыты); программа упала и зависла — отказ, а не мимо, и панель поднимает её сама; прокси не отвечает — резерв;
    «Блокировать» и другой выход обрывают открытое; предел выхода и учёт; выключили — следов нет."""
    print("\n----- выход SOCKS5 своей программой")
    user, pw, was = "px", "p-e2e", st.snapshot()
    srv = os.path.join(ROOT, "tests", "e2e_servers.py")
    proxy = lambda: subprocess.Popen(["ip", "netns", "exec", EXIT_NS, sys.executable, srv, "socks", EXIT_IP, "1080", user, pw,  # noqa: E731
                                      f"dom.test={S_DIRECT}"])
    # цель проверки прокси (socks.check) и выхода AWG; до конца прогона: пропала бы — панель сочла бы, что выход без интернета
    nx(SITE_NS, "ip", "addr", "add", "1.1.1.1/32", "dev", "lo", check=False)
    procs.append(subprocess.Popen(["ip", "netns", "exec", SITE_NS, sys.executable, srv, "http", "CHECK", "1.1.1.1"]))
    said = list(eng.events)                             # журнал — последние 100 строк: следующим проверкам нужны их прежние места
    px = proxy()
    time.sleep(1)
    tcp = lambda ns, ip=S_EXIT: probe(ns, "tcp", ip, "8080")  # noqa: E731
    via = lambda g: g.startswith(("SITE", "ECHO")) and f"from {EXIT_OUT}" in g  # noqa: E731
    up = lambda s: next(u for u in s["upstreams"] if u["id"] == "usox")  # noqa: E731
    pid = lambda: eng.sox.proc.pid if eng.sox else 0  # noqa: E731
    inp = lambda: [x for x in sh("iptables", "-S", "INPUT", check=False).stdout.split("\n") if "0x2000/0xffffff00" in x]  # noqa: E731

    def route(wg="direct", exit_rule="up:usox"):
        """Как человек на вкладке «Маршрутизация» (api.routing.mutate_paths): и обрыв открытого, у которого сменился путь."""
        def fn(s):
            protos.set_route(s, "wg", wg)
            next(x for x in s["routing"]["rules"] if x["id"] == "r_exit")["outbound"] = exit_rule
        old = st.snapshot()
        st.mutate(fn)
        eng.note_change(old, st.snapshot())
        passes(2)

    def back(test, *a, secs=40) -> str:
        """Ответ клиенту, пока панель делает свои проходы."""
        end, got = time.time() + secs, ""
        while time.time() < end:
            got = probe(WC_NS, *a)
            if test(got):
                break
            passes(1, 1)
        return got

    def hold(ns, ip=S_EXIT):
        """Открытое соединение клиента с сайтом (поток 9000 есть только у S_DIRECT): живо ли — по росту принятого."""
        return subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c",
                                 "import socket,sys,time\ns=socket.create_connection((sys.argv[1],9000),5)\nn=0\n"
                                 "try:\n while True:\n  d=s.recv(65536)\n  if not d: break\n  n+=len(d); time.sleep(.01)\n"
                                 "except OSError: pass\nprint('CLOSED',n,flush=True)", ip], stdout=subprocess.PIPE, text=True)

    def ended(p, secs=8) -> bool:
        try:
            p.wait(secs)
            return True
        except subprocess.TimeoutExpired:
            p.kill()
            return False
    m = Mark()
    sh("ufw", "--force", "enable", check=False)
    on = "Status: active" in sh("ufw", "status", check=False).stdout
    if not on:
        note("ufw не включился — рядом с ufw не проверено")
    lst = socket.create_server((HOST_SITE, 8099))       # порт самого сервера, ufw его клиентам не открывал
    try:
        st.mutate(lambda s: s["upstreams"].append({"id": "usox", "name": "Proxy", "num": 2, "enabled": True, "fallback": "block",
                                                   "config": f"socks5://{user}:{pw}@{EXIT_IP}:1080", "created": time.time()}))
        route()
        for who, ns in (("WireGuard", WC_NS), ("AmneziaWG", AC_NS)):
            got = wait_probe(ns, via, "tcp", S_EXIT, "8080", secs=40)
            check(f"SOCKS5 (своя программа): {who}, TCP — сайт видит адрес прокси", via(got), (got, eng.events[-4:]))
            got = wait_probe(ns, via, "udp", S_EXIT, "7", secs=10)
            check(f"SOCKS5 (своя программа): {who}, UDP — тоже", via(got), got)
        got = [x for x in sh("ip", "rule", "show").stdout.split("\n") if x.startswith(f"{config.RULE_PRIO_CLIENTS}:")]
        check("SOCKS5: правила «к клиентам — основная таблица» стоят", got, got)
        if on:
            check("SOCKS5: INPUT сервера открыт пакетам выхода на интерфейсах клиентов, не к самому серверу",
                  len(inp()) >= 2 and all("! --dst-type LOCAL" in x for x in inp()), inp())
            route(wg="up:usox")
            got = probe(WC_NS, "conn", HOST_SITE, "8099")
            check("SOCKS5: закрытый порт самого сервера клиенту не открылся (ufw)", got != "CONNECTED", got)
            route()
            for x in inp():
                sh("iptables", *x.replace("-A", "-D", 1).split(), check=False)
            got = tcp(WC_NS)
            check("без правила INPUT ufw отбросил бы соединение (тест видит дорогу)", failed(got), got)
            eng._sox_input(eng.target, "add")
            got = wait_probe(WC_NS, via, "tcp", S_EXIT, "8080", secs=10)
            check("…вернули — снова ходит", via(got), got)

        # программа упала и зависла: отказ, а не мимо; поднимает её проход
        p0 = pid()
        os.kill(p0, 9)
        time.sleep(0.3)
        got = [tcp(WC_NS), tcp(AC_NS), probe(WC_NS, "udp", S_EXIT, "7")]
        check("программа упала: соединениям отказ, мимо — 0", all(map(failed, got)) and m.leaks()[1] == 0, (got, m.leaks()))
        passes(1)
        got = back(via, "tcp", S_EXIT, "8080")
        check("…следующий проход поднял её — снова через прокси", via(got) and pid() not in (0, p0), (got, p0, pid()))
        failed_n = lambda: sum(getattr(x["msg"], "key", "") == "ev.upstream_failed" for x in eng.events)  # noqa: E731
        p0, sick = pid(), failed_n()
        os.kill(p0, 19)                                  # SIGSTOP: процесс есть, не отвечает
        end = time.time() + 60
        while pid() in (0, p0) and time.time() < end:
            passes(1, 2)
        sick = failed_n() - sick
        got = back(via, "tcp", S_EXIT, "8080")
        check("программа зависла: панель перезапустила её — снова через прокси, на резерв клиентов не уводила",
              via(got) and pid() not in (0, p0) and not sick, (got, p0, pid(), sick))

        # «По умолчанию» WireGuard — выход: предел, учёт, обрыв открытого при смене пути
        route(wg="up:usox")
        st.mutate(lambda s: up(s).update(rate_down=8, rate_up=5))
        passes(2)
        near("SOCKS5: загрузка — предел выхода 8", mbps(WC_NS), 8, lo=0.75)
        near("SOCKS5: отдача — предел выхода 5", mbps(WC_NS, "up"), 5, lo=0.75)
        st.mutate(lambda s: [up(s).pop(k) for k in ("rate_down", "rate_up")])
        passes(2)
        mon = eng.traffic.out_month("usox")
        check("SOCKS5: учёт выхода видит трафик в обе стороны", min(mon) > 1_000_000, mon)
        free = mbps(WC_NS)
        check(f"SOCKS5: без предела — полная скорость: {free} Мбит/с", free > 24, free)
        for what, to in (("«Блокировать»", "block"), ("другой выход", "up:ue2e"), ("«Напрямую»", "direct")):
            route(wg="up:usox")
            wait_probe(WC_NS, via, "tcp", S_DIRECT, "8080", secs=20)
            h = hold(WC_NS, S_DIRECT)
            time.sleep(2)
            live = h.poll() is None
            route(wg=to)
            check(f"SOCKS5: путь сменили на {what} — открытое через выход оборвано", live and ended(h), live)

        # прокси не отвечает — выход не работает, резерв «Блокировать»: мимо — 0; снова отвечает — снова через него
        route(wg="up:usox")
        px.kill()
        px.wait(5)
        end = time.time() + 90
        while (eng.health.get("usox") or {}).get("healthy", True) and time.time() < end:
            passes(1, 2)
        got = tcp(WC_NS)
        check("прокси не отвечает: панель видит, резерв «Блокировать» — отказ", failed(got)
              and not (eng.health.get("usox") or {}).get("healthy", True), (got, eng.health.get("usox")))
        px = proxy()
        end, got = time.time() + 120, ""
        while not via(got) and time.time() < end:
            passes(1, 2)
            got = tcp(WC_NS)
        check("…прокси вернулся — клиенты снова через него", via(got), (got, eng.health.get("usox")))
        check("всё это время к адресу выхода мимо него — 0 пакетов", m.leaks()[1] == 0, m.leaks())

        # выключили: программы, портов, правил INPUT и маршрутов «к клиентам» нет
        st.mutate(lambda s: up(s).update(enabled=False))
        passes(2)
        left = sh("ip", "rule", "show").stdout
        check("выход выключен: программы нет, правил «к клиентам» нет", pid() == 0 and f"{config.RULE_PRIO_CLIENTS}:" not in left, left)
    finally:
        px.kill()
        lst.close()
        st.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(3)
        sh("ufw", "--force", "disable", check=False)
    eng.events[:] = said
    gw, ga = (wait_probe(n, ok_from(a), "tcp", S_DIRECT, "8080", secs=20) for n, a in ((WC_NS, wip), (AC_NS, aip)))
    check("выход SOCKS5 убран — оба «Напрямую» со своих адресов, как было", ok_from(wip)(gw) and ok_from(aip)(ga), (gw, ga))


def wg_exit_host(eng, st, passes):
    """Выходы WireGuard (на WireGuard ядра) и AmneziaWG рядом в режиме хоста (exit_srv.side_by_side) и предел скорости выхода на
    WireGuard ядра — у постоянного выхода стенда: его сервер — amneziawg-go без маскировки (совместимость, С4)."""
    print("\n----- выходы WireGuard и AmneziaWG рядом")
    exit_srv.side_by_side(check, eng, passes, SITE_NS, S_DIRECT, {"awg": (AC_NS, "awgc"), "wg": (WC_NS, "wgc")})
    exit_srv.road_changes(check, eng, passes, SITE_NS, S_DIRECT, {"awg": (AC_NS, "awgc"), "wg": (WC_NS, "wgc")}, HOST2)
    exit_srv.reverse_exits(check, eng, passes, SITE_NS, S_DIRECT, {"awg": (AC_NS, "awgc"), "wg": (WC_NS, "wgc")})
    exit_srv.dial_clients(check, eng, passes, SITE_NS, S_DIRECT)
    exit_srv.devices(check, eng, passes, SITE_NS, S_DIRECT, {"awg": (AC_NS, "awgc"), "wg": (WC_NS, "wgc")}, HOST2)
    exit_srv.new_devices(check, eng, passes, SITE_NS, S_DIRECT)
    in_srv.own_ports(check, eng, passes, SITE_NS, S_DIRECT)
    was = st.snapshot()
    up = lambda s: next(u for u in s["upstreams"] if u["id"] == "ue2e")  # noqa: E731
    try:
        st.mutate(lambda s: (protos.set_route(s, "wg", "up:ue2e"), up(s).update(rate_down=8, rate_up=5)))
        passes(2)
        got = wait_probe(WC_NS, ok_from(EXIT_OUT), "tcp", S_DIRECT, "8080", secs=40)
        k = exit_srv.kind_of(eng.target, eng.rt["ue2e"].iface) if "ue2e" in eng.rt else ""
        check("постоянный выход стенда (сервер — amneziawg-go без маскировки) — на WireGuard ядра", ok_from(EXIT_OUT)(got)
              and k == "wireguard", (got, k))
        near("выход WireGuard: загрузка — предел выхода 8", mbps(WC_NS), 8)
        near("выход WireGuard: отдача — предел выхода 5", mbps(WC_NS, "up"), 5)
    finally:
        st.mutate(lambda s: s.update(routing=was["routing"], upstreams=was["upstreams"], settings=was["settings"]))
        passes(2)


def mbps(ns, mode="down") -> float:
    p = nx(ns, sys.executable, "-c", SPEED, mode, S_DIRECT, check=False, timeout=40)
    try:
        return float(p.stdout.strip())
    except ValueError:
        return 0.0


def near(label, got, want, lo=0.5, hi=1.25):
    check(f"{label}: {got} Мбит/с (ожидалось ≈ {want})", lo * want <= got <= hi * want, got)


def queues() -> tuple[str, str]:
    """(очереди tc хоста, интерфейсы) — что стоит на самом деле."""
    return sh("tc", "qdisc", "show", check=False).stdout, sh("ip", "-o", "link", "show", check=False).stdout


def speed_host(eng, st, passes, wpk, wip, aip):
    """Скорость по протоколам на хосте (этап 2.3, часть 3; Р4, С12): своё дерево tc на awgw0 и свой ifb отдачи (awgqw0) по
    настройкам WireGuard — настоящий проход панели, настоящий клиент WireGuard ядра. До части 3 дерево было только на awg0, и
    клиенты WireGuard на хосте не ограничивались вовсе (ни общим, ни личным лимитом)."""
    H = "htb 7a77:"

    def limits(awg=None, wg=None, own=None):
        def f(s):
            s["settings"].pop("shaping", None)
            if awg:
                s["settings"]["shaping"] = awg
            w = s["settings"].setdefault("wg", {})
            w.pop("shaping", None)
            if wg:
                w["shaping"] = wg
            L = s.setdefault("limits", {}).setdefault(wpk, {})
            L.pop("rate_down", None)
            L.pop("rate_up", None)
            L.update(own or {})
        st.mutate(f)
        passes(2)

    n_ev = len(eng.events)
    wfree, afree = mbps(WC_NS), mbps(AC_NS)
    note(f"скорость без ограничений: WireGuard {wfree}, AmneziaWG {afree} Мбит/с")
    limits(wg={"down": 8, "up": 5})
    q, links = queues()
    check("ограничение WireGuard: дерево на awgw0, его ifb awgqw0, перенаправление входящего awgw0",
          bool(re.search(rf"qdisc {H} dev {config.WG_IFACE} root", q)) and "awgqw0" in links
          and bool(re.search(rf"qdisc ingress ffff: dev {config.WG_IFACE} ", q)), q[-800:])
    check("…на awg0 ничего (у AmneziaWG ограничений нет)", not re.search(rf"qdisc {H} dev awg0 ", q), q[-500:])
    near("WireGuard: загрузка — его общий лимит 8", mbps(WC_NS), 8)
    near("WireGuard: отдача — его общий лимит 5 (ifb awgqw0)", mbps(WC_NS, "up"), 5)
    a = mbps(AC_NS)
    check(f"AmneziaWG лимитом WireGuard не задет: {a} Мбит/с", a > 24, a)
    limits(wg={"down": 8}, own={"rate_down": 3})
    near("WireGuard: личный лимит клиента 3 внутри общего 8", mbps(WC_NS), 3)
    limits(awg={"down": 6}, wg={"down": 8})
    res = {}
    th = [threading.Thread(target=lambda n=n: res.__setitem__(n, mbps(n))) for n in (WC_NS, AC_NS)]
    [x.start() for x in th]
    [x.join() for x in th]
    near("одновременно: WireGuard в своём лимите 8", res.get(WC_NS, 0), 8)
    near("одновременно: AmneziaWG в своём лимите 6", res.get(AC_NS, 0), 6)
    now_speeds(eng, wpk, next((c["public_key"] for c in eng.clients if c.get("ip") == aip and c["public_key"] != wpk), ""))
    # отдача обоих: у каждого свой ifb (awgq0 и awgqw0) — лимит одного не ложится на другой
    limits(awg={"up": 3}, wg={"up": 5})
    near("отдача AmneziaWG — его лимит 3 (ifb awgq0)", mbps(AC_NS, "up"), 3)
    near("отдача WireGuard — его лимит 5 (ifb awgqw0)", mbps(WC_NS, "up"), 5)
    one_client(eng, st, passes, wpk, aip)
    limits(awg={"down": 6}, wg={"down": 8})
    # служба перезапущена — awgw0 новый, без очередей: следующий проход ставит дерево снова
    sh("systemctl", "restart", system.WG_UNIT, timeout=60, check=False)
    passes(3)
    wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
    q, _ = queues()
    check("служба WireGuard перезапущена: дерево на awgw0 снова",
          bool(re.search(rf"qdisc {H} dev {config.WG_IFACE} root", q)), q[-500:])
    near("…и снова 8", mbps(WC_NS), 8)
    limits()
    q, links = queues()
    check("ограничения сняты: наших очередей на awg0 и awgw0 и ifb нет", H not in q and "awgq" not in links,
          (q[-500:], [x for x in links.split("\n") if "awgq" in x]))
    w = mbps(WC_NS)
    check(f"…скорость WireGuard снова полная: {w} Мбит/с", w > 24, w)
    bad = [str(e["msg"]) for e in eng.events[n_ev:] if "shaping" in getattr(e["msg"], "key", "")]
    check("ошибок очередей не было", not bad, bad)


class Lan(NamedTuple):
    """Клиент-роутер и сеть за ним (lan_behind_host): pc — адрес компьютера в ней."""
    who: str
    ns: str
    dev: str
    pk: str
    ip: str
    pc: str
    path: str
    unit: str

    def src(self, ip="") -> None:
        """С какого адреса ходит эта сеть: компьютера или (пусто) самого роутера."""
        for half in ("0.0.0.0/1", "128.0.0.0/1"):
            nx(self.ns, "ip", "route", "replace", half, "dev", self.dev, *(("src", ip) if ip else ()))


def lan_behind_host(eng, st, passes, wpk, apk, wip, aip):
    """Клиент — роутер, на сервере за ним записана его сеть (`AllowedIPs = 10.8.1.6/32, 192.168.77.0/24`), и адресов её он не подменяет
    (Я6б.13, Я14.10): компьютеры из неё идут туда же, куда он сам, — и через правила по сайтам, и к DNS на сервере, и под его пределом
    скорости. Раньше они шли «По умолчанию» мимо «Блокировать» и своего выхода, а с правилами по сайтам не открывалось ничего."""
    both = (Lan("WireGuard", WC_NS, "wgc", wpk, wip, "192.168.77.5", os.path.join(WG_DIR, f"{config.WG_IFACE}.conf"), system.WG_UNIT),
            Lan("AmneziaWG", AC_NS, "awgc", apk, aip, "192.168.78.5", f"{config.HOST_AWG_DIR}/awg0.conf", "awg-quick@awg0"))
    was, files, m = st.snapshot(), {}, Mark()
    try:
        for x in both:
            with open(x.path) as f:
                files[x] = f.read()
            sc = awgserver.parse(files[x])
            sc.peer(x.pk).allowed_ips += f", {x.pc[:-1]}0/24"
            with open(x.path, "w") as f:            # руками, как у людей: панель такого не пишет
                f.write(sc.render())
            sh("systemctl", "restart", x.unit, timeout=60, check=False)
            nx(x.ns, "ip", "addr", "add", f"{x.pc}/32", "dev", "lo")
            x.src(x.pc)
        passes(4)
        for x in both:
            got = wait_probe(x.ns, ok_from(HOST_SITE), "tcp", S_DIRECT, "8080", secs=60)
            check(f"сеть за клиентом {x.who}: общие правила — «Напрямую», с адресом сервера (NAT сервера — только для его подсети)", ok_from(HOST_SITE)(got), got)
            got = wait_probe(x.ns, ok_from(EXIT_OUT), "tcp", S_EXIT, "8080", secs=30), probe(x.ns, "tcp", S_BLOCK, "8080")
            check(f"…{x.who}: правило «через выход» — адрес выхода, «Блокировать» — отказ", ok_from(EXIT_OUT)(got[0]) and failed(got[1]), got)
            got = probe(x.ns, "tcp", S_DIRECT, "80", "dom.test"), probe(x.ns, "tcp", S_DIRECT, "80", "other.test"), probe(x.ns, "dns", "9.9.9.9", "dom.test")
            check(f"…{x.who}: с правилом по сайтам сайты открываются (из правила — через выход), DNS на сервере отвечает",
                  ok_from(EXIT_OUT)(got[0]) and ok_from(HOST_SITE)(got[1]) and got[2] == f"DNS rcode=0 {S_DIRECT}", got)
        for out, name in (("block", "«Блокировать»"), ("up:ue2e", "свой выход")):
            st.mutate(lambda s, out=out: [s.setdefault("clients", {}).setdefault(x.pk, {}).update(outbound=out) for x in both])
            passes(2)
            for x in both:
                got = []
                for ip in ("", x.pc):               # и сам роутер, и компьютер за ним
                    x.src(ip)
                    got.append(probe(x.ns, "tcp", S_DIRECT, "8080"))
                check(f"…{x.who}: {name} роутера — и у компьютера за ним", all(map(failed if out == "block" else ok_from(EXIT_OUT), got)), got)
        st.mutate(lambda s: [(s["clients"].pop(x.pk, None), s.setdefault("limits", {}).setdefault(x.pk, {}).update(rate_down=4, rate_up=3)) for x in both])
        passes(2)
        for x in both:
            near(f"…{x.who}: предел клиента 4 — и у компьютера", mbps(x.ns), 4)
            near(f"…{x.who}: отдача, предел 3", mbps(x.ns, "up"), 3)
        check("…мимо выхода и в «Блокировать» — 0", m.leaks() == (0, 0), m.leaks())
        c = {x.who: eng.traffic.data.get(x.pk, {}).get("by_out", {}) for x in both}
        check("…трафик компьютеров — на счету клиента", all(any("direct" in v for v in months.values()) for months in c.values()), c)
    finally:
        st.mutate(lambda s: (s.clear(), s.update(was)))
        for x in both:
            x.src()
            nx(x.ns, "ip", "addr", "del", f"{x.pc}/32", "dev", "lo", check=False)
            if x in files:
                with open(x.path, "w") as f:
                    f.write(files[x])
                sh("systemctl", "restart", x.unit, timeout=60, check=False)
        passes(4)
        for x in both:
            got = wait_probe(x.ns, ok_from(x.ip), "tcp", S_DIRECT, "8080", secs=60)
            check(f"…файлы как были: {x.who} ходит", ok_from(x.ip)(got), got)


def now_speeds(eng, wpk, apk):
    """Скорость «сейчас» в списке клиентов (Я0.01): качают клиенты обоих серверов — у каждого она своя; до чата 3в была только у AmneziaWG."""
    th = [threading.Thread(target=mbps, args=(n,)) for n in (WC_NS, AC_NS)]
    [x.start() for x in th]
    time.sleep(0.7)
    eng.client_speeds()                                 # скорость — разница двух замеров; загрузка идёт 4 с
    time.sleep(tunnels.CLIENT_SPEED_EVERY + 0.1)
    got = eng.client_speeds()
    [x.join() for x in th]
    near("в списке клиентов: скорость клиента WireGuard — его 8", round(got.get(wpk, [0])[0] * 8 / 1e6, 1), 8)
    near("…и клиента AmneziaWG — его 6", round(got.get(apk, [0])[0] * 8 / 1e6, 1), 6)


def one_client(eng, st, passes, wpk, aip):
    """Клиент из двух устройств (#88; этап 3.2, часть 3б): телефон на AmneziaWG и роутер на WireGuard — на хосте это разные интерфейсы и
    очереди, а предел скорости у клиента один."""
    was, apk = st.snapshot(), next(c["public_key"] for c in eng.clients if c.get("ip") == aip)

    def join(s):
        s["settings"].pop("shaping", None)
        s["settings"].setdefault("wg", {}).pop("shaping", None)
        s.get("limits", {}).pop(wpk, None)
        cid = groups.make(s, apk, "Ivan", "Phone")
        groups.add(s, cid, wpk, "Router")
        s.setdefault("limits", {})[cid] = {"rate_down": 8, "rate_up": 6}
    try:
        st.mutate(join)
        passes(2)
        with exit_srv.Shares(eng):
            near("клиент из двух устройств, предел 8: качает один роутер", mbps(WC_NS), 8, 0.6)
            time.sleep(1)
            res = {}
            th = [threading.Thread(target=lambda n=n: res.__setitem__(n, mbps(n))) for n in (WC_NS, AC_NS)]
            [x.start() for x in th]
            [x.join() for x in th]
            near(f"…качают оба ({res}) — вместе", round(sum(res.values()), 2), 8, 0.6, 1.2)
            check("…и ни одно не осталось без своей доли", min(res.values(), default=0) >= 8 * 0.25, res)
            res.clear()
            th = [threading.Thread(target=lambda n=n: res.__setitem__(n, mbps(n, "up"))) for n in (WC_NS, AC_NS)]
            [x.start() for x in th]
            [x.join() for x in th]
            near(f"…отдают оба, предел 6 ({res}) — вместе", round(sum(res.values()), 2), 6, 0.6, 1.25)
    finally:
        st.mutate(lambda s: (s.clear(), s.update(was)))
        passes(2)


def six(eng, passes, wip):
    """IPv6 клиента WireGuard: сервер и клиент знают его IPv6 (как у чужого скрипта), хост пересылает IPv6 — таблица панели
    ip6 awgr6 отказывает; без неё пакет дошёл бы до сайта."""
    srv_pub = nx(WC_NS, "wg", "show", "wgc", "peers", check=False).stdout.split()
    cpub = nx(WC_NS, "wg", "show", "wgc", "public-key", check=False).stdout.strip()
    if not srv_pub or not cpub:
        check("IPv6: клиент WireGuard на месте", False, (srv_pub, cpub))
        return
    old6 = sh("sysctl", "-n", "net.ipv6.conf.all.forwarding", check=False).stdout.strip() or "0"

    def arm():
        sh("wg", "set", config.WG_IFACE, "peer", cpub, "allowed-ips", f"{wip}/32,{CLI6}/128", check=False)
        sh("ip", "-6", "route", "replace", f"{CLI6}/128", "dev", config.WG_IFACE, check=False)
    try:
        sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
        nx(WC_NS, "wg", "set", "wgc", "peer", srv_pub[0], "allowed-ips", "0.0.0.0/0,::/0")
        nx(WC_NS, "ip", "-6", "addr", "add", f"{CLI6}/64", "dev", "wgc", "nodad")
        nx(WC_NS, "ip", "-6", "route", "add", "fd00:5::/64", "dev", "wgc")
        arm()
        m = Mark()
        got = probe(WC_NS, "tcp", SITE6, "8080")
        t6 = sh("nft", "list", "table", "ip6", "awgr6", check=False).stdout
        check("IPv6 клиента WireGuard — отказ (таблица ip6 awgr6 на обоих интерфейсах)",
              failed(got) and m.v6() == 0 and "awgw0" in t6 and "awg0" in t6, (got, m.v6(), t6[-300:]))
        sh("nft", "delete", "table", "ip6", "awgr6", check=False)
        m = Mark()
        got = probe(WC_NS, "tcp", SITE6, "8080")
        check("без таблицы ip6 awgr6 IPv6 клиента дошёл бы до сайта (тест видит дорогу)", m.v6() > 0, (got, m.v6()))
        passes(1)
        arm()
        m = Mark()
        got = probe(WC_NS, "tcp", SITE6, "8080")
        check("проход панели вернул ip6 awgr6: IPv6 клиента снова отказ", failed(got) and m.v6() == 0, (got, m.v6()))
    except Exception as e:  # noqa: BLE001
        check(f"IPv6: шаги сценария ({e})", False)
    finally:
        sh("sysctl", "-qw", f"net.ipv6.conf.all.forwarding={old6}", check=False)


def cloud(passes):
    """Служебные адреса облака (машины GitHub — ВМ Azure: WireServer и данные машины отвечают root и пересылаемым)."""
    for ip in ("168.63.129.16", "169.254.169.254"):
        host = host_reaches(ip, 80)
        got = probe(WC_NS, "conn", ip, "80", "3")
        check(f"WireGuard: служебный адрес облака {ip} закрыт", got != "CONNECTED", got)
        if not host:
            note(f"{ip}:80 не отвечает и самой машине — дорога без правил не проверена")
            continue
        sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
        got2 = wait_probe(WC_NS, lambda g: g == "CONNECTED", "conn", ip, "80", "3", secs=10)
        passes(1)
        check(f"без правил панели {ip} ответил бы клиенту (тест видит дорогу)", got2 == "CONNECTED", got2)


def docker_nets(passes, st=None):
    """Сети Docker этого сервера закрыты клиентам (Л1.08), опубликованный порт — открыт (ct status dnat). Галочка «Клиенты
    видят контейнеры Docker» — у каждого протокола своя (1.27.0, этап 2.3, С10): у AmneziaWG — видит, у WireGuard без неё
    — нет, и наоборот."""
    p = sh("docker", "run", "-d", "--name", DOCK_NAME, "-p", f"{DOCK_PUB}:8080", DOCK_IMAGE, "sh", "-c",
           "while true; do echo DOCK | nc -l -p 8080; done", check=False, timeout=300)
    if not check("контейнер Docker для проверки запущен", p.returncode == 0, p.stderr[-300:]):
        return
    try:
        ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", DOCK_NAME).stdout.strip()
        time.sleep(1)
        passes(1)                                       # сети Docker панель перечитывает по запуску контейнера (Т8)
        got = probe(WC_NS, "tcp", ip, "8080", "-", "3")
        check(f"WireGuard: сеть Docker ({ip}) закрыта", failed(got), got)
        got = wait_probe(WC_NS, lambda g: g.startswith("DOCK"), "tcp", WC_HOST, str(DOCK_PUB), "-", "3", secs=10)
        check("WireGuard: опубликованный порт Docker открыт", got.startswith("DOCK"), got)
        # Docker 28+ сам закрывает адрес контейнера не со своего моста (raw PREROUTING … ! -i docker0 -j DROP), Docker до 28
        # — нет: там закрывает только панель. Дорогу без панели тест видит, убрав и правило Docker на время
        raw = [r for r in sh("iptables", "-t", "raw", "-S", "PREROUTING", check=False).stdout.splitlines()
               if f"-d {ip}/32" in r and "-j DROP" in r]
        for r in raw:
            sh("iptables", "-t", "raw", *r.replace("-A ", "-D ", 1).split(), check=False)
        sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
        got = wait_probe(WC_NS, lambda g: g.startswith("DOCK"), "tcp", ip, "8080", "-", "3", secs=8)
        passes(1)
        check("без правил панели клиент дошёл бы до контейнера (тест видит дорогу)" +
              (" — правило Docker 28 на время убрано" if raw else ""), got.startswith("DOCK"), got)
        if st is not None:
            got = probe(AC_NS, "tcp", ip, "8080", "-", "3")
            check(f"AmneziaWG: сеть Docker ({ip}) закрыта", failed(got), got)
            # галочка у каждого протокола (С10): у одного — видит, у другого (без неё) — по-прежнему нет
            for on, off, (who_on, ns_on), (who_off, ns_off) in (
                    ("awg", "wg", ("AmneziaWG", AC_NS), ("WireGuard", WC_NS)),
                    ("wg", "awg", ("WireGuard", WC_NS), ("AmneziaWG", AC_NS))):
                st.mutate(lambda s: (protos.edit(s, on).__setitem__("docker_visible", True),
                                     protos.edit(s, off).pop("docker_visible", None)))
                passes(2)
                got = wait_probe(ns_on, lambda g: g.startswith("DOCK"), "tcp", ip, "8080", "-", "3", secs=10)
                check(f"«Клиенты видят контейнеры Docker» у {who_on}: его клиент видит контейнер", got.startswith("DOCK"),
                      got)
                got = probe(ns_off, "tcp", ip, "8080", "-", "3")
                check(f"…а клиент {who_off} без галочки — нет", failed(got), got)
            st.mutate(lambda s: [protos.edit(s, p).pop("docker_visible", None) for p in protos.PROTOS])
            passes(2)
            got = probe(WC_NS, "tcp", ip, "8080", "-", "3")
            check("галочки сняты — WireGuard снова закрыт", failed(got), got)
        for r in raw:
            sh("iptables", "-t", "raw", *r.split(), check=False)
    finally:
        sh("docker", "rm", "-f", DOCK_NAME, check=False)


def c2c(eng, st, passes, wip, wip2, aip):
    got = probe(WC_NS, "tcp", aip, "9000")
    check("клиент WireGuard не видит клиента AmneziaWG", failed(got), got)
    got = probe(AC_NS, "tcp", wip, "9000")
    check("клиент AmneziaWG не видит клиента WireGuard", failed(got), got)
    got = probe(WC_NS, "tcp", wip2, "9000")
    check("клиенты WireGuard друг друга не видят (по умолчанию «нет»)", failed(got), got)
    st.mutate(lambda s: s["settings"].setdefault("wg", {}).__setitem__("client_to_client", True))
    passes(2)
    got = wait_probe(WC_NS, lambda g: g.startswith("PEER"), "tcp", wip2, "9000", secs=10)
    check("«Клиенты WireGuard видят друг друга» включено — видят", got.startswith("PEER"), got)
    got = probe(WC_NS, "tcp", aip, "9000")
    check("…а клиента AmneziaWG — по-прежнему нет", failed(got), got)
    st.mutate(lambda s: s["settings"]["wg"].__setitem__("client_to_client", False))
    passes(2)
    got = probe(WC_NS, "tcp", wip2, "9000")
    check("выключили — снова не видят", failed(got), got)


def input_rules() -> list[str]:
    """Разрешения панели во входящих: посредник, DNS на сервере, программы выходов — с интерфейсов серверов."""
    return sorted(x for x in sh("iptables", "-S", "INPUT", check=False).stdout.splitlines() if re.search(r"-i awg\w+ ", x))


def forwarding_off(eng, passes, wip, aip):
    """Пересылку пакетов выключили (настройка «усиления безопасности», чужой скрипт) — следующий проход включает её снова и говорит (Я1б.05)."""
    sh("sysctl", "-qw", "net.ipv4.ip_forward=0")
    got = probe(WC_NS, "tcp", S_DIRECT, "8080")
    check("пересылка пакетов выключена — клиент WireGuard не ходит (тест видит дорогу)", failed(got), got)
    n0 = len(eng.events)
    passes(1)
    with open(hostnet.FORWARD) as f:
        now = f.read().strip()
    check("…проход включил её снова и сказал об этом",
          now == "1" and [getattr(e["msg"], "key", "") for e in eng.events[n0:]].count("ev.forward_back") == 1,
          (now, [str(e["msg"]) for e in eng.events[n0:]][-5:]))
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=20)
        check(f"…{who} снова ходит", ok_from(ip)(got), got)


def flushes(eng, passes, wip, aip, inet):
    """Сброс правил: `iptables -F` (пересылка PostUp пропала, Docker держит DROP) и `nft flush ruleset` (всё)."""
    forwarding_off(eng, passes, wip, aip)
    inp = input_rules()
    sh("iptables", "-F")
    sh("iptables", "-t", "nat", "-F", "POSTROUTING")
    fw = forward_rules()
    got = probe(WC_NS, "tcp", S_DIRECT, "8080")
    check("после iptables -F пересылки из PostUp нет — клиент WireGuard не ходит (тест видит дорогу)",
          "-i awgw0 -j ACCEPT" not in fw and failed(got), (got, fw[-300:]))
    n0, end = len(eng.events), time.time() + 80          # проверка — раз в HOST_NAT_EVERY, без сброса таблицы панели
    while time.time() < end and not ("-i awgw0 -j ACCEPT" in forward_rules() and "-i awg0 -j ACCEPT" in forward_rules()):
        passes(1, gap=3)
    fw, nat = forward_rules(), nat_rules()
    check("после iptables -F (таблица панели на месте) проход вернул пересылку и NAT PostUp обоих серверов",
          "-i awgw0 -j ACCEPT" in fw and "-i awg0 -j ACCEPT" in fw and "-s 10.8.2.0/24" in nat and "-s 10.8.1.0/24" in nat,
          (fw[-300:], nat[-300:]))
    check("…и разрешения во входящих (посредник, DNS на сервере) — те же, каждое один раз (Я1б.13)", inp and input_rules() == inp,
          (inp, input_rules()))
    check("…и сказал об этом (событие «правила сброшены»)",
          any(getattr(e["msg"], "key", "") == "ev.host_nat_back" for e in eng.events[n0:]),
          [str(e["msg"]) for e in eng.events[n0:]][-5:])
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=20)
        check(f"после iptables -F проход панели вернул пересылку: {who} ходит", ok_from(ip)(got), (got, fw[-400:]))
    sh("nft", "flush", "ruleset")
    passes(3)
    tab, fw, nat = table(), forward_rules(), nat_rules()
    check("после nft flush ruleset правила панели снова на обоих интерфейсах", 'iifname { "awg0", "awgw0" }' in tab,
          tab[-300:])
    check("…пересылка PostUp обоих серверов вернулась", "-i awgw0 -j ACCEPT" in fw and "-i awg0 -j ACCEPT" in fw,
          fw[-400:])
    check("…NAT PostUp обоих серверов вернулся", "-s 10.8.2.0/24" in nat and "-s 10.8.1.0/24" in nat, nat[-400:])
    check("…и разрешения во входящих — в том же проходе", input_rules() == inp, (inp, input_rules()))
    acct = sh("nft", "list", "table", "ip", nftgen.ACCT_TABLE, check=False)
    check("…учёт трафика (awgr_acct) снова на месте, с обоими интерфейсами",
          acct.returncode == 0 and "awgw0" in acct.stdout, (acct.returncode, acct.stdout[-300:]))
    m = Mark()
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=30)
        check(f"…{who} ходит «Напрямую»", ok_from(ip)(got), got)
        got = probe(ns, "tcp", S_BLOCK, "8080")
        check(f"…{who}: «Блокировать» — отказ", failed(got), got)
    if inet:
        got = wait_probe(WC_NS, lambda g: g == "CONNECTED", "conn", "1.1.1.1", "443", "4", secs=15)
        check("…WireGuard: «Напрямую» в настоящий интернет — NAT вернулся", got == "CONNECTED", got)
    check("…мимо — 0", m.leaks() == (0, 0), m.leaks())
    sh("systemctl", "restart", "docker", check=False, timeout=300)   # цепочки Docker после flush ruleset
    passes(2)


def ufw_switch_port(eng, st, passes, wpk, wip):
    """ufw включён (входящие — запрет): порт WireGuard открывает панель — при запуске службы и смене порта. Выключатель и
    смена порта — под трафиком клиента AmneziaWG: он ничего не замечает."""
    have = sh("ufw", "--force", "enable", check=False)
    if have.returncode != 0:
        note(f"ufw не включился ({have.stderr[-200:]}) — проверка ufw пропущена")
    w = Watch(AC_NS)
    try:
        # выключатель (С7)
        eng.srv.update_wg({"on": False})
        passes(3)
        act, ena = unit_state()
        got = probe(WC_NS, "tcp", S_DIRECT, "8080")
        check("выключили WireGuard: служба остановлена и не включена, awgw0 нет, клиенту никуда",
              act != "active" and ena != "enabled" and wg_kind() == "?" and failed(got), (act, ena, wg_kind(), got))
        check("…событие «WireGuard выключен»", any(getattr(e["msg"], "key", "") == "ev.wg_off_host"
                                                    for e in eng.events), [str(e["msg"]) for e in eng.events[-5:]])
        tab = table()
        check("…awgw0 в правилах закрыт", re.search(r'iifname "awgw0" reject', tab), tab[-300:])
        # выключенный, а службу запустили руками (С7): до следующего прохода клиенты никуда, а не мимо правил
        sh("systemctl", "start", system.WG_UNIT, timeout=60, check=False)
        m = Mark()
        got = wait_probe(WC_NS, lambda g: not failed(g), "tcp", S_BLOCK, "8080", secs=20)
        got2 = probe(WC_NS, "tcp", S_DIRECT, "8080")
        check("выключенный, службу запустили руками: клиенту WireGuard никуда (и не к «Блокировать»), мимо — 0",
              unit_state()[0] == "active" and failed(got) and failed(got2) and m.leaks() == (0, 0),
              (unit_state(), got, got2, m.leaks()))
        passes(2)
        check("…следующий проход остановил её снова", unit_state()[0] != "active", unit_state())
        eng.srv.update_wg({"on": True})
        passes(3)
        act, ena = unit_state()
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
        check("включили: служба работает и включена, клиент WireGuard ходит", act == "active" and ena == "enabled"
              and ok_from(wip)(got), (act, ena, got))
        if have.returncode == 0:
            ufw = sh("ufw", "status", check=False).stdout
            check("ufw: порт WireGuard открыт панелью при запуске службы", f"{wg_port()}/udp" in ufw, ufw[-400:])
            # входящие ufw закрыты: DNS на сервере и посредник правил по доменам — правилами INPUT панели и с awgw0
            got = probe(WC_NS, "dns", "9.9.9.9", "dom.test")
            check("ufw: клиенту WireGuard отвечает DNS на сервере", got == f"DNS rcode=0 {S_DIRECT}", got)
            got = probe(WC_NS, "tcp", S_DIRECT, "80", "dom.test")
            check("ufw: правило по доменам у клиента WireGuard работает", ok_from(EXIT_OUT)(got), got)
        # смена порта (С9)
        old = wg_port()
        new = next(p for p in range(5310, 5400) if p not in (old, AWG_PORT))
        eng.srv.update_wg({"port": new})
        passes(2)
        check("смена порта WireGuard: в конфиге и у службы новый порт",
              wg_port() == new and str(new) in sh("wg", "show", config.WG_IFACE, "listen-port", check=False).stdout,
              (wg_port(), sh("wg", "show", config.WG_IFACE, "listen-port", check=False).stdout))
        nx(WC_NS, "ip", "link", "del", "wgc", check=False)
        wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, eng.srv.client_config(wpk)["conf"])
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
        check("клиент с новым конфигом (новый порт) ходит", ok_from(wip)(got), got)
        if have.returncode == 0:
            ufw = sh("ufw", "status", check=False).stdout
            check("ufw: новый порт WireGuard открыт панелью", f"{new}/udp" in ufw, ufw[-400:])
            sh("ufw", "delete", "allow", f"{new}/udp", check=False)
            nx(WC_NS, "wg", "set", "wgc", "listen-port", "40999")         # новое соединение: прежнее ufw пустил бы
            time.sleep(1)
            got = probe(WC_NS, "tcp", S_DIRECT, "8080")
            got = probe(WC_NS, "tcp", S_DIRECT, "8080") if got.startswith("SITE") else got
            hs = nx(WC_NS, "wg", "show", "wgc", "latest-handshakes", check=False).stdout
            sh("ufw", "allow", f"{new}/udp", check=False)
            check("без правила ufw новое подключение не прошло бы (тест видит дорогу)", failed(got), (got, hs))
            nx(WC_NS, "wg", "set", "wgc", "listen-port", "41999")
            got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
            check("правило ufw вернули — клиент снова ходит", ok_from(wip)(got), got)
    finally:
        ok, fail = w.done()
        check("клиент AmneziaWG за выключатель и смену порта WireGuard ничего не заметил", ok > 0 and fail == 0, (ok, fail))
        sh("ufw", "--force", "disable", check=False)


def conf_dns(conf: str) -> str | None:
    """Первый DNS из конфига клиента."""
    m = re.search(r"^DNS\s*=\s*([^,\s]+)", conf, re.M)
    return m.group(1) if m else None


def awg_addr(eng) -> str:
    """Адрес сервера AmneziaWG в туннеле — из его конфига (так он был и в конфигах клиентов WireGuard до части 1в)."""
    return users.panel_dns_addr(awgserver.parse(system.server_of(eng.target).read_file(eng.target.conf_path) or ""))


def no_awg0_dns(eng, passes, wpk):
    """Сервер AmneziaWG упал (awg0 нет), панель ещё не подняла его: запросы DNS клиента WireGuard к адресу в подсети
    AmneziaWG (так был его конфиг до этапа 2.3, части 1в: DNS на сервере слушал адрес AmneziaWG) не уходят с хоста наружу —
    до исправлений по проверке Ц (Ц2-02) они шли по маршруту по умолчанию в сеть хостинга открытым текстом. С части 1в их
    перехват ведёт к DNS на сервере WireGuard. Счётчик — после всех правил (postrouting), пакеты к подсети AmneziaWG не в
    awg0."""
    dns = awg_addr(eng)
    awg_net = system._client_net(system.server_of(eng.target))
    sh("nft", "-f", "-", input=(
        "table ip h2e_out {\n chain post {\n  type filter hook postrouting priority 300; policy accept;\n"
        f'  ip daddr {awg_net} oifname != "awg0" counter\n }}\n}}\n'))

    def out() -> int:
        p = sh("nft", "-j", "list", "table", "ip", "h2e_out", check=False)
        got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
        return (got + [0])[0]

    def ask(secs):
        end = time.time() + secs
        while time.time() < end:
            probe(WC_NS, "dns", dns, "dom.test", timeout=3)
    try:
        got = wait_probe(WC_NS, lambda g: g.startswith("DNS rcode=0"), "dns", dns, "dom.test", secs=30)
        check("WireGuard: DNS клиента к адресу AmneziaWG (прежний конфиг) — отвечает DNS на сервере",
              got.startswith("DNS rcode=0"), got)
        sh("ip", "link", "del", "awg0")             # amneziawg-go упал: интерфейса нет, панель поднимет не сразу
        b0 = out()
        ask(3)
        n = out() - b0
        check("без awg0 запросы DNS клиента WireGuard не уходят с хоста наружу (Ц2-02)", n == 0, n)
        sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
        b0 = out()
        ask(2)
        n = out() - b0
        check("без правил панели они ушли бы наружу (тест видит дорогу)", n > 0, n)
    finally:
        sh("nft", "delete", "table", "ip", "h2e_out", check=False)
        sh("systemctl", "restart", "awg-quick@awg0", check=False, timeout=60)
        passes(3)
    got = wait_probe(WC_NS, lambda g: g.startswith("DNS rcode=0"), "dns", dns, "dom.test", secs=45)
    check("awg0 снова: DNS клиента WireGuard отвечает", got.startswith("DNS rcode=0"), got)
    # служба AmneziaWG перезапустилась, пока таблицы панели не было, — загрузила свой файл «до панели» (выходы в блок, у
    # выхода нет подмены адреса). Проход панели ставит свой набор и при том же своём тексте (по отметке правил «до панели»):
    # раньше выходы и DNS через выход стояли до любой смены правил (стенд части 1в этапа 2.3)
    tab = table()
    check("служба загрузила правила «до панели» без таблицы панели — проход поставил свой набор (у выхода — подмена адреса)",
          nftgen.HOLD_MARK not in tab and 'oifname "awgr1" snat to' in tab, tab[-400:])
    name = f"n{random.randint(1, 10 ** 6)}.dom.test"
    got = wait_probe(WC_NS, lambda g: g.startswith("DNS rcode=3"), "dns", "9.9.9.9", name, secs=20)
    check("…новое имя из правила по доменам — через выход, сервер DNS ответил (NXDOMAIN, а не SERVFAIL)",
          got.startswith("DNS rcode=3"), got)


def listening(port: int, proto: str) -> dict[str, set]:
    """Кто слушает порт на хосте: {адрес: {номера процессов}} (ss)."""
    p = sh("ss", "-Hlnp" + ("u" if proto == "udp" else "t"), f"sport = :{port}", check=False)
    out: dict[str, set] = {}
    for line in p.stdout.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        addr = f[3].rsplit(":", 1)[0]
        out.setdefault(addr, set()).update(int(x) for x in re.findall(r"pid=(\d+)", line))
    return out


class DnsWatch:
    """Клиент спрашивает DNS каждые 0,3 с, пока идёт действие: сколько раз ответили и сколько нет."""

    def __init__(self, ns, server="9.9.9.9"):
        self.ns, self.server = ns, server
        self.ok, self.fail, self.bad, self.stop = 0, 0, [], threading.Event()
        self.th = threading.Thread(target=self._run, daemon=True)
        self.th.start()

    def _run(self):
        while not self.stop.is_set():
            got = probe(self.ns, "dns", self.server, "dom.test", timeout=8)
            if got == f"DNS rcode=0 {S_DIRECT}":
                self.ok += 1
            else:
                self.fail += 1
                self.bad.append(got)
            time.sleep(0.3)

    def done(self):
        self.stop.set()
        self.th.join(30)
        return self.ok, self.fail


def own_dns_host(eng, passes, wpk, apk):
    """Этап 2.3, часть 1в (владелец 2026-12-07: «оба протокола не зависимы друг от друга должны быть») и этап 2.4, часть 2б
    (владелец 2026-12-10 12:29: один DNS на все протоколы): DNS на сервере — одна программа на адресах обоих протоколов,
    посредник правил по доменам — один на оба. В конфиге клиента WireGuard — адрес awgw0, AmneziaWG — awg0; программа упала —
    панель поднимает её снова; AmneziaWG выключили и включили — клиент WireGuard спрашивает DNS всё окно без единой потери,
    программа DNS и посредник те же (у программы сменился только набор адресов); прежний конфиг WireGuard (DNS — адрес
    AmneziaWG) при выключенном AmneziaWG работает перехватом."""
    from app.engine import dns as dns_mod

    def addr(dev):
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", sh("ip", "-4", "addr", "show", dev, check=False).stdout)
        return m.group(1) if m else None
    ok_dns = lambda g: g == f"DNS rcode=0 {S_DIRECT}"      # noqa: E731
    waddr, aaddr = addr(config.WG_IFACE), addr("awg0")
    wdns = conf_dns(eng.srv.client_config(wpk)["conf"])
    adns = conf_dns(eng.srv.client_config(apk)["conf"])
    check("конфиги: DNS клиента WireGuard — адрес awgw0, клиента AmneziaWG — адрес awg0",
          wdns == waddr and adns == aaddr and waddr != aaddr, (wdns, waddr, adns, aaddr))
    # этап 2.4, часть 2г (Chrome): в строке DNS — только адрес DNS на сервере (дважды), ни одного сервера из настроек
    lines = [re.search(r"^DNS\s*=\s*(.*)$", eng.srv.client_config(pk)["conf"], re.M).group(1) for pk in (wpk, apk)]
    check("…в строке DNS только адрес DNS на сервере — дважды, без серверов из настроек",
          lines == [f"{waddr}, {waddr}", f"{aaddr}, {aaddr}"], lines)
    u53, t53, sni = listening(53, "udp"), listening(53, "tcp"), listening(config.SNI_PROXY_PORT, "tcp")
    progs = {n: d.proc.pid for n, d in eng.dns_procs.items()}
    pid = progs.get(dns_mod.NAME)
    check("DNS на сервере — одна программа на адресах обоих протоколов (UDP и TCP)",
          list(progs) == [dns_mod.NAME] and u53.get(aaddr) == u53.get(waddr) == {pid}
          and t53.get(aaddr) == t53.get(waddr) == {pid}, (progs, u53, t53))
    check("посредник правил по доменам — один, слушает оба адреса",
          sni.get(aaddr) and sni.get(aaddr) == sni.get(waddr) == {eng.sni.proc.pid}, (sni, eng.sni and eng.sni.proc.pid))
    for who, ns, a in (("WireGuard", WC_NS, wdns), ("AmneziaWG", AC_NS, adns)):
        got = wait_probe(ns, ok_dns, "dns", a, "dom.test", secs=30)
        check(f"{who}: DNS на сервере на адресе своего протокола отвечает", ok_dns(got), got)
    # программа упала — панель поднимает её снова: проработала дольше DNS_LIVED — сразу, без паузы в 60 с (Ч1а.02)
    time.sleep(max(0.0, dns_mod.DNS_LIVED + 1 - (time.time() - eng.dns.started)))
    p = eng.dns.proc
    p.kill()
    p.wait(10)
    got_w = probe(WC_NS, "dns", "9.9.9.9", "dom.test", timeout=8)
    check("программа DNS упала: клиенту WireGuard имён нет (тест видит дорогу)", not got_w.startswith("DNS rcode=0"), got_w)
    passes(2)
    got_w = wait_probe(WC_NS, ok_dns, "dns", "9.9.9.9", "dom.test", secs=30)
    got_a = wait_probe(AC_NS, ok_dns, "dns", "9.9.9.9", "dom.test", secs=30)
    check("…панель подняла её снова: имена у клиентов обоих протоколов",
          ok_dns(got_w) and ok_dns(got_a) and eng.dns.proc.pid != pid, (got_w, got_a, eng.dns_procs))
    # выключатель AmneziaWG: у программы меняется только набор адресов — клиент WireGuard ничего не замечает
    pid, spid = eng.dns.proc.pid, eng.sni.proc.pid
    w = DnsWatch(WC_NS)
    try:
        eng.srv.update_server({"awg_on": False})
        passes(3)
        got = wait_probe(WC_NS, ok_dns, "dns", aaddr, "dom.test", secs=20)
        check("AmneziaWG выключен: прежний конфиг WireGuard (DNS — адрес AmneziaWG, awg0 нет) работает перехватом",
              ok_dns(got) and addr("awg0") is None, got)
        got = wait_probe(WC_NS, ok_from(EXIT_OUT), "tcp", S_DIRECT, "80", "dom.test", secs=20)
        check("…правило по доменам у клиента WireGuard — через посредник в выход", ok_from(EXIT_OUT)(got), got)
        u53 = listening(53, "udp")
        check("…адрес AmneziaWG программа больше не слушает, адрес WireGuard — та же программа",
              aaddr not in u53 and u53.get(waddr) == {pid} and eng.dns.proc.pid == pid, (u53, pid, eng.dns_procs))
        eng.srv.update_server({"awg_on": True})
        passes(3)
        got = wait_probe(AC_NS, ok_dns, "dns", adns, "dom.test", secs=60)
        check("включили AmneziaWG: его клиенту DNS на сервере снова отвечает", ok_dns(got), got)
        u53 = listening(53, "udp")
        check("…та же программа снова слушает оба адреса", u53.get(aaddr) == u53.get(waddr) == {pid}, (u53, pid))
    finally:
        ok, fail = w.done()
        if system.awg_off_load():
            eng.srv.update_server({"awg_on": True})
            passes(3)
    check("клиент WireGuard спрашивал DNS всё время выключения и включения AmneziaWG — ни одной потери",
          ok > 10 and fail == 0, (ok, fail, w.bad[:3]))
    check("…программа DNS и посредник — те же процессы (ни перезапуска)",
          eng.dns.proc.pid == pid and eng.sni.proc.pid == spid, (pid, eng.dns.proc.pid, spid, eng.sni.proc.pid))


def dns_by_proto_host(eng, passes, wpk, apk):
    """Этап 2.4, часть 2б (владелец 2026-12-10 12:29): DNS один на все протоколы — серверы DNS, «DNS на сервере» и шифрование
    общие. Сменили серверы (S_DNS2: plain.test — S_EXIT) — та же программа спрашивает их у клиентов обоих; «DNS на сервере»
    выключили — программы нет, запросы клиентов обоих к чужому DNS не перехвачены, 853 открыт, в конфигах — общие серверы;
    включили — перехват с каждого интерфейса к адресу его сервера, 853 закрыт обоим; поля DNS в блоке WireGuard ничего не
    значат."""
    from app.engine import dns as dns_mod
    plain = lambda ip: (lambda g: g == f"DNS rcode=0 {ip}")    # noqa: E731
    asked = lambda g: g in (f"DNS rcode=0 {S_EXIT}", f"DNS rcode=0 {S_DIRECT}")    # noqa: E731
    pid = eng.dns.proc.pid
    m = Mark()
    eng.srv.update_wg({"client_dns": S_DNS2, "panel_dns": False})      # блок WireGuard DNS не пишет
    passes(2)
    got_w = wait_probe(WC_NS, plain(S_DIRECT), "dns", "9.9.9.9", "plain.test", secs=30)
    check("поля DNS в блоке WireGuard ничего не значат: его клиенту — DNS на сервере, общие серверы",
          plain(S_DIRECT)(got_w) and list(eng.dns_procs) == [dns_mod.NAME], (got_w, list(eng.dns_procs)))
    eng.srv.update_server({"client_dns": S_DNS2})
    passes(2)
    got_w = wait_probe(WC_NS, plain(S_EXIT), "dns", "9.9.9.9", "plain.test", secs=30)
    got_a = wait_probe(AC_NS, plain(S_EXIT), "dns", "9.9.9.9", "plain.test", secs=30)
    check("общие серверы сменили: клиентам обоих протоколов отвечает новый, программа та же (перечитала настройки)",
          plain(S_EXIT)(got_w) and plain(S_EXIT)(got_a) and eng.dns.proc.pid == pid, (got_w, got_a, eng.dns_procs))
    eng.srv.update_server({"panel_dns": False})
    passes(3)
    check("«DNS на сервере» выключен: программы нет, в конфигах клиентов обоих протоколов — общие серверы",
          eng.dns_procs == {} and conf_dns(eng.srv.client_config(wpk)["conf"]) == S_DNS2
          and conf_dns(eng.srv.client_config(apk)["conf"]) == S_DNS2,
          (list(eng.dns_procs), conf_dns(eng.srv.client_config(wpk)["conf"])))
    for who, ns in (("WireGuard", WC_NS), ("AmneziaWG", AC_NS)):
        got = probe(ns, "dns", "9.9.9.9", "plain.test", timeout=8)
        check(f"…запрос клиента {who} к чужому DNS не перехвачен (не ответ DNS на сервере)", not asked(got), got)
        got = probe(ns, "tcp", S_DIRECT, "853")
        check(f"…DoT (853) клиенту {who} не закрыт", got.startswith("SITE"), got)
    got = probe(WC_NS, "dns", S_DNS2, "plain.test")
    check("…сервер DNS из конфига отвечает клиенту напрямую", plain(S_EXIT)(got), got)
    tab = table()
    check("…в правилах перехвата нет", "dnat to" not in tab.split("chain c_dns {")[-1].split("chain ")[0], tab[-900:])
    got = probe(AC_NS, "dns", S_DNS2, CANARY)
    check("…use-application-dns.net — адрес от сервера «в интернете» (тест видит дорогу без перехвата)",
          plain(S_DIRECT)(got), got)
    # как было: включён, серверы — S_DNS
    eng.srv.update_server({"panel_dns": True, "client_dns": S_DNS})
    passes(3)
    got_w = wait_probe(WC_NS, plain(S_DIRECT), "dns", "9.9.9.9", "plain.test", secs=30)
    got_a = wait_probe(AC_NS, plain(S_DIRECT), "dns", "9.9.9.9", "plain.test", secs=30)
    check("вернули: обоим — DNS на сервере, одна программа",
          plain(S_DIRECT)(got_w) and plain(S_DIRECT)(got_a) and list(eng.dns_procs) == [dns_mod.NAME],
          (got_w, got_a, list(eng.dns_procs)))
    for who, ns in (("WireGuard", WC_NS), ("AmneziaWG", AC_NS)):
        got = probe(ns, "tcp", S_DIRECT, "853")
        check(f"…клиенту {who} DoT (853) закрыт", failed(got), got)
        # Firefox (этап 2.4, часть 2г): use-application-dns.net — «нет такого имени» от DNS на сервере, к какому бы серверу
        # клиент ни обратился (у «интернета» стенда у имени есть адрес)
        got = probe(ns, "dns", S_DNS2, CANARY)
        check(f"…клиенту {who} на {CANARY} — «нет такого имени» (сигнал Firefox: свой DoH не включать)",
              got.startswith("DNS rcode=3"), got)
    tab = table()
    check("…перехват — с каждого интерфейса к адресу его сервера, 853 — обоим",
          'iifname "awg0" udp dport 53 dnat to' in tab and f'iifname "{config.WG_IFACE}" udp dport 53 dnat to' in tab
          and f'iifname {{ "awg0", "{config.WG_IFACE}" }} tcp dport 853' in tab, tab[-900:])
    nothing_past(m, "мимо выхода и в «Блокировать» — 0")


def long_conn(passes, wip):
    """Один сокет UDP на весь прогон («звонок»): к сайту «Напрямую» и через выход — через перезапуск службы WireGuard."""
    streams = {}
    for name, ip in (("direct", S_DIRECT), ("exit", S_EXIT)):
        streams[name] = subprocess.Popen(["ip", "netns", "exec", WC_NS, sys.executable, "-c", PROBE, "stream", ip, "7",
                                          "60"], stdout=subprocess.PIPE, text=True)
    time.sleep(4)
    m = Mark()
    t0 = time.time()
    sh("systemctl", "restart", system.WG_UNIT, timeout=60)
    passes(10, gap=4)
    for name, p in streams.items():
        out = p.communicate(timeout=120)[0]
        times = [float(x.split()[1]) for x in out.splitlines() if x.startswith("R ")]
        before = [x for x in times if x < t0]
        after = [x for x in times if x > t0]
        frm = [x for x in out.splitlines() if x.startswith("R ")][-1:] or [""]
        want = EXIT_OUT if name == "exit" else wip
        check(f"долгое соединение ({name}): тот же сокет снова получает ответы после перезапуска службы",
              before and after and f"from {want}" in frm[0], (len(before), len(after), frm,
                                                              round(after[0] - t0, 1) if after else None))
    check("…мимо — 0", m.leaks() == (0, 0), m.leaks())


def awg_unit() -> tuple[str, str]:
    return (sh("systemctl", "is-active", "awg-quick@awg0", check=False).stdout.strip(),
            sh("systemctl", "is-enabled", "awg-quick@awg0", check=False).stdout.strip())


def awg_switch_host(eng, passes, wip, aip):
    """Этап 2.3, часть 1б: выключатель AmneziaWG в режиме хоста (Р3, С7). Выключен — его служба остановлена до ответа API и
    не включена, awg0 нет, в правилах awg0 закрыт, его клиенту никуда; клиент WireGuard ходит всеми путями (и DNS на
    сервере, и правила по доменам — у WireGuard свои адрес DNS и посредника, этап 2.3, часть 1в) и ничего не замечает. Службу запустили руками —
    его клиенту никуда (и не к «Блокировать»), мимо — 0, проход останавливает снова. Включили — служба после правил с awg0,
    его клиент ходит."""
    w = Watch(WC_NS)
    try:
        res = eng.srv.update_server({"awg_on": False})
        act, ena = awg_unit()
        up = sh("ip", "link", "show", "awg0", check=False).returncode == 0
        got = probe(AC_NS, "tcp", S_DIRECT, "8080")
        check("выключили AmneziaWG: служба остановлена до ответа и не включена, awg0 нет, его клиенту никуда",
              res.get("awg_on") is False and act != "active" and ena != "enabled" and not up and failed(got),
              (res, act, ena, up, got))
        passes(3)
        tab = table()
        check("…awg0 в правилах закрыт, правила клиентов — на awgw0, проход службу не запустил",
              'iifname "awg0" reject' in tab and 'iifname "awgw0"' in tab and awg_unit()[0] != "active",
              (tab[-400:], awg_unit()))
        check("…событие «AmneziaWG выключен»", any(getattr(e["msg"], "key", "") == "ev.awg_off_host"
                                                   for e in eng.events), [str(e["msg"]) for e in eng.events[-5:]])
        m = Mark()
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
        check("AmneziaWG выключен: клиент WireGuard «Напрямую»", ok_from(wip)(got), got)
        got = wait_probe(WC_NS, ok_from(EXIT_OUT), "tcp", S_EXIT, "8080", secs=30)
        check("…через выход", ok_from(EXIT_OUT)(got), got)
        got = probe(WC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» — отказ", failed(got), got)
        got = wait_probe(WC_NS, lambda g: g == f"DNS rcode=0 {S_DIRECT}", "dns", "9.9.9.9", "dom.test", secs=30)
        check("…DNS на сервере отвечает ему (своя программа на адресе awgw0)", got == f"DNS rcode=0 {S_DIRECT}", got)
        got = wait_probe(WC_NS, ok_from(EXIT_OUT), "tcp", S_DIRECT, "80", "dom.test", secs=30)
        check("…правило по доменам — через посредник в выход", ok_from(EXIT_OUT)(got), got)
        check("…мимо выхода и в «Блокировать» — 0", m.leaks() == (0, 0), m.leaks())
        # выключенный, а службу запустили руками: до следующего прохода его клиенту никуда (awg0 закрыт), не мимо правил
        sh("systemctl", "start", "awg-quick@awg0", timeout=60, check=False)
        m = Mark()
        # клиент после перезапуска сервера «слеп» до 15 с: окно длиннее (Ц1-08), иначе проверка не видела бы дорогу
        got = wait_probe(AC_NS, lambda g: not failed(g), "tcp", S_BLOCK, "8080", secs=30)
        got2 = probe(AC_NS, "tcp", S_DIRECT, "8080")
        check("выключенный AmneziaWG, службу запустили руками: его клиенту никуда (и не к «Блокировать»), мимо — 0",
              awg_unit()[0] == "active" and failed(got) and failed(got2) and m.leaks() == (0, 0),
              (awg_unit(), got, got2, m.leaks()))
        passes(2)
        check("…следующий проход остановил её снова", awg_unit()[0] != "active", awg_unit())
        res = eng.srv.update_server({"awg_on": True})
        passes(3)
        act, ena = awg_unit()
        got = wait_probe(AC_NS, ok_from(aip), "tcp", S_DIRECT, "8080", secs=60)
        check("включили AmneziaWG: служба работает и включена (после правил с awg0), его клиент ходит, запись убрана",
              act == "active" and ena == "enabled" and ok_from(aip)(got) and system.awg_off_load() == {}
              and 'iifname "awg0" reject' not in table(), (act, ena, got, system.awg_off_load()))
        m = Mark()
        got = probe(AC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» у клиента AmneziaWG снова отказ, мимо — 0", failed(got) and m.leaks() == (0, 0),
              (got, m.leaks()))
    finally:
        ok, fail = w.done()
        check("клиент WireGuard за выключение и включение AmneziaWG ничего не заметил", ok > 0 and fail == 0, (ok, fail))
        if system.awg_off_load():
            eng.srv.update_server({"awg_on": True})       # не оставлять выключенным следующим проверкам
            passes(3)


def file_by_hand(eng, passes, wip, aip):
    """Файл сервера правят руками, а порт занимают другие программы (исправления Я, чат 3а). Подпись не в UTF-8: клиенты и их правила на
    месте (Я6а.12). Сервер слушает чужой порт — так amneziawg-go изредка поднимается на занятом: панель видит это и поднимает его сама;
    порт держит другая программа — говорит об этом один раз, а как освободился — сразу (Я6а.16)."""
    path = f"{config.HOST_AWG_DIR}/awg0.conf"
    with open(path, "rb") as f:
        old = f.read()
    port = awgserver.port_of(old.decode())
    lp = lambda: sh("awg", "show", "awg0", "listen-port", check=False).stdout.strip()  # noqa: E731
    keys = lambda n0: [getattr(e["msg"], "key", "") for e in eng.events[n0:]]  # noqa: E731
    n0, n, m = len(eng.events), len(eng.clients), Mark()
    with open(path, "wb") as f:
        f.write("# сервер Васи\n".encode("cp1251") + old)
    eng.target = None                       # как после перезапуска панели
    eng.clients, eng._listed = [], False
    passes(3)
    check("подпись не в UTF-8 в awg0.conf, панель запущена заново: все клиенты на месте, ошибки нет",
          len(eng.clients) == n and eng.target_error is None and "ev.clients_failed" not in keys(n0), (len(eng.clients), n, eng.target_error, keys(n0)))
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=40)
        check(f"…{who} ходит", ok_from(ip)(got), got)
        got = probe(ns, "tcp", S_BLOCK, "8080")
        check(f"…{who}: «Блокировать» — отказ", failed(got), got)
    with open(path, "wb") as f:
        f.write(old)
    sh("awg", "set", "awg0", "listen-port", "47999")
    passes(2)
    check("awg0 слушает чужой порт: «не работает», но не перезапуск с первого взгляда (служба могла только запускаться)",
          eng._srv_up is False and lp() == "47999" and eng.servers_now(eng.target, eng.store.snapshot()).get("awg") == "down", (eng._srv_up, lp()))
    eng._srv_down -= 30
    passes(3)
    check("…через полминуты панель подняла его на своём порту", eng._srv_up and lp() == str(port), (lp(), port, keys(n0)))
    n0, s = len(eng.events), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sh("systemctl", "stop", "awg-quick@awg0", check=False, timeout=60)
        s.bind(("0.0.0.0", port))
        passes(4)
        said = [str(e["msg"]) for e in eng.events[n0:]]
        check("порт сервера заняла другая программа: причина названа, и один раз",
              len([x for x in said if "srv.port_busy" in x]) == 1 and "ev.server_iface_gone" not in keys(n0) and eng._srv_up is False, said)
    finally:
        s.close()
    passes(3)
    check("…порт свободен — сервер поднят сразу, не дожидаясь следующей попытки", eng._srv_up and lp() == str(port), (lp(), keys(n0)))
    got = wait_probe(AC_NS, ok_from(aip), "tcp", S_DIRECT, "8080", secs=60)
    check("…и его клиент ходит", ok_from(aip)(got), got)
    check("…мимо выхода и в «Блокировать» — 0", m.leaks() == (0, 0), m.leaks())


def awg_client_reconf(conf) -> None:
    """Тот же клиент AmneziaWG — с новым конфигом панели (порт, маскировка)."""
    up = awgconf.parse_upstream(conf)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(up.setconf)
    nx(AC_NS, "awg", "setconf", "awgc", f.name)


def new_s1(eng) -> str:
    """Другое S1 (маскировка на стороне сервера), которое проверка панели принимает."""
    params = eng.srv.server_view()["params"]
    s1 = int(params.get("S1") or 0)
    for d in (8, 16, 24, 32):
        try:
            awgserver.validate_params({**params, "S1": str(s1 + d)})
            return str(s1 + d)
        except Exception:  # noqa: BLE001
            continue
    return str(s1 + 8)


def awg_off_changes_host(eng, passes, apk, aip):
    """Этап 2.3, часть 1г («3. дорогой вариант» владельца 2026-12-07 08:38) — режим хоста на настоящем systemd: выключенному
    AmneziaWG порт и маскировку можно менять — на диск, служба стоит; включили — служба с новыми, новый порт в ufw, клиент
    с новым конфигом ходит, мимо — 0. Включение с портом, который к этому времени занят, — служба с прежними портом и
    маскировкой обратно, событие, клиент с прежним конфигом ходит. Клиент WireGuard ничего не замечает."""
    old_port = eng.srv.server_view()["port"]
    newp, busyp = old_port + 11, old_port + 13
    have = sh("ufw", "--force", "enable", check=False)
    if have.returncode != 0:
        note(f"ufw не включился ({have.stderr[-200:]}) — новый порт в ufw не проверен")
    w = Watch(WC_NS)
    blocker = None
    try:
        eng.srv.update_server({"awg_on": False})
        passes(3)
        s1 = new_s1(eng)
        res = eng.srv.update_server({"port": newp, "params": {"S1": s1}})
        check("1г: выключенному — новый порт и маскировка на диск, служба стоит, «последний рабочий» в записи",
              res.get("pending") is True and awg_unit()[0] != "active" and eng.srv.server_view()["port"] == newp
              and (system.awg_off_last() or awgserver.ServerConf()).port == old_port,
              (res, awg_unit(), system.awg_off_load().keys()))
        n0 = len(eng.events)
        eng.srv.update_server({"awg_on": True})
        passes(3)
        awg_client_reconf(eng.srv.client_config(apk)["conf"])
        m = Mark()
        got = wait_probe(AC_NS, ok_from(aip), "tcp", S_DIRECT, "8080", secs=60)
        lp = sh("awg", "show", "awg0", "listen-port", check=False).stdout.strip()
        ufw = sh("ufw", "status", check=False).stdout
        keys = [getattr(e["msg"], "key", "") for e in eng.events[n0:]]
        check("1г: включили — служба с новым портом, новый порт в ufw, клиент с новым конфигом ходит, запись убрана, "
              "событие «включён»", lp == str(newp) and (have.returncode != 0 or f"{newp}/udp" in ufw)
              and ok_from(aip)(got) and system.awg_off_load() == {} and "ev.awg_on" in keys
              and "ev.awg_on_back" not in keys, (lp, ufw[-300:], got, system.awg_off_load(), keys))
        got = probe(AC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» — отказ, мимо — 0", failed(got) and m.leaks() == (0, 0), (got, m.leaks()))
        # новый порт, который ко включению занят: прежние обратно
        eng.srv.update_server({"awg_on": False})
        passes(3)
        res = eng.srv.update_server({"port": busyp, "params": {"S1": new_s1(eng)}})
        blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blocker.bind(("0.0.0.0", busyp))
        n0 = len(eng.events)
        eng.srv.update_server({"awg_on": True})
        passes(3)
        m = Mark()
        got = wait_probe(AC_NS, ok_from(aip), "tcp", S_DIRECT, "8080", secs=60)
        lp = sh("awg", "show", "awg0", "listen-port", check=False).stdout.strip()
        view = eng.srv.server_view()
        keys = [getattr(e["msg"], "key", "") for e in eng.events[n0:]]
        ufw = sh("ufw", "status", check=False).stdout
        check("1г: включили с занятым портом — служба с прежними портом и маскировкой, событие «вернула прежние», запись "
              "убрана, клиент с прежним конфигом ходит, занятый порт в ufw не открыт",
              res.get("pending") is True and lp == str(newp) and view["port"] == newp and view["params"].get("S1") == s1
              and "ev.awg_on_back" in keys and system.awg_off_load() == {} and ok_from(aip)(got)
              and f"{busyp}/udp" not in ufw and awg_unit()[0] == "active",
              (lp, view.get("port"), keys, system.awg_off_load(), got, awg_unit()))
        nothing_past(m, "…мимо — 0")
    finally:
        if blocker is not None:
            blocker.close()
        ok, fail = w.done()
        check("1г: клиент WireGuard за смену порта выключенному AmneziaWG ничего не заметил", ok > 0 and fail == 0, (ok, fail))
        if system.awg_off_load():
            eng.srv.update_server({"awg_on": True})
            passes(3)
        try:
            eng.srv.update_server({"port": old_port})       # прежний порт стенда — включённому (обычная смена)
            passes(2)
            awg_client_reconf(eng.srv.client_config(apk)["conf"])
        except Exception as e:  # noqa: BLE001
            note(f"прежний порт AmneziaWG не вернулся: {e}")
        if have.returncode == 0:
            sh("ufw", "--force", "disable", check=False)


def wg_subnet_host(eng, passes, aip):
    """Этап 2.3, часть 1а — на настоящем systemd: подсеть WireGuard из панели (пока у него нет клиентов) — служба на новой
    подсети, MASQUERADE прежней ушёл, новой — стоит; клиент WireGuard с новым конфигом ходит; клиент AmneziaWG не заметил.
    Подсеть AmneziaWG — ошибка у поля."""
    for ns, dev in ((WC_NS, "wgc"), (WC_NS, "awgwc"), (WC2_NS, "wgc2")):
        nx(ns, "ip", "link", "del", dev, check=False)
    old = wginput.subnet(WG_DIR)
    for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg"]:
        eng.srv.delete_client(c["public_key"])
    try:
        eng.srv.update_wg({"address": "10.8.1.0/24"})
        busy = None
    except users.UserError as e:
        busy = e.msg.key
    check("подсеть WireGuard на подсеть AmneziaWG — ошибка у поля", busy == "srv.subnet_proto", busy)
    w = Watch(AC_NS)
    try:
        new = "10.8.7.0/24"
        res = eng.srv.update_wg({"address": new})
        passes(3)
        addr = sh("ip", "-4", "addr", "show", config.WG_IFACE, check=False).stdout
        nat = nat_rules()
        check("подсеть WireGuard из панели: служба на новой подсети, MASQUERADE прежней ушёл, новой — стоит",
              res.get("configs") is True and "10.8.7.1/24" in addr and f"-s {new}" in nat and f"-s {old}" not in nat
              and unit_state()[0] == "active", (res, addr, nat[-500:], unit_state()))
        pk = eng.srv.add_client("wg-e2e-new", "wg")
        wip = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, eng.srv.client_config(pk)["conf"])
        m = Mark()
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=60)
        check("клиент WireGuard с новым конфигом (новая подсеть) ходит «Напрямую»", wip.startswith("10.8.7.")
              and ok_from(wip)(got), (wip, got))
        got = probe(WC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» — отказ, мимо — 0", failed(got) and m.leaks() == (0, 0), (got, m.leaks()))
    finally:
        ok, fail = w.done()
        check("клиент AmneziaWG за смену подсети WireGuard ничего не заметил", ok > 0 and fail == 0, (ok, fail))


def wg_backup_host(eng, passes):
    """Этап 2.3, часть 1д (С16) — на настоящем systemd: копия с сервером WireGuard. После копии у сервера WireGuard другие
    подсеть, порт и клиенты; восстановление с галочкой WireGuard (настоящий restore_backup) — служба перезапущена на порту и
    подсети из копии, MASQUERADE подсети после копии ушёл, подсети из копии — стоит, порт из копии — в ufw; клиент из копии
    со своим прежним конфигом ходит, клиент, добавленный после копии, — нет, мимо — 0; клиент AmneziaWG не заметил."""
    from unittest import mock
    from app.api import backup
    R = lambda body: type("R", (), {"json": lambda self, *a: body})()
    net0 = wginput.subnet(WG_DIR)
    port0 = wg_port()
    pk = next(c["public_key"] for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg")
    conf = eng.srv.client_config(pk)["conf"]
    have = sh("ufw", "--force", "enable", check=False)
    w = Watch(AC_NS)
    try:
        with mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store), \
                mock.patch.object(eng, "refresh_lists"):
            b = backup.make_backup()
            sw = b.get("server_wg") or {}
            check("копия несёт сервер WireGuard (раздел server_wg: конфиг с ключом и клиентами, имена)",
                  pk in (sw.get("files") or {}).get("awgw0.conf", "") and "clientsTable" in (sw.get("files") or {}),
                  sorted(sw))
            for c in [c for c in eng.srv.list_clients(eng.target) if c["proto"] == "wg"]:
                eng.srv.delete_client(c["public_key"])
            port1 = wginput.pick_port(avoid=[port0, awgserver.parse(eng.target.read_file(eng.target.conf_path) or "").port])
            eng.srv.update_wg({"address": "10.8.9.0/24", "port": port1})
            passes(2)
            pk2 = eng.srv.add_client("wg-e2e-after", "wg")
            conf2 = eng.srv.client_config(pk2)["conf"]
            sh("ufw", "delete", "allow", f"{port0}/udp", check=False)
            nx(WC_NS, "ip", "link", "del", "wgc", check=False)
            wip = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, conf)
            got = probe(WC_NS, "tcp", S_DIRECT, "8080")
            check("после копии клиента из копии на сервере нет — не ходит (тест видит дорогу)", failed(got), got)
            res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": True}))
            passes(3)
        addr = sh("ip", "-4", "addr", "show", config.WG_IFACE, check=False).stdout
        nat = nat_rules()
        sc = wginput.read_conf(WG_DIR)
        check("восстановление: служба на порту и подсети из копии, клиенты из копии, MASQUERADE подсети после копии ушёл, "
              "подсети из копии — стоит",
              res.get("restarted") is True and unit_state()[0] == "active" and wg_port() == port0
              and net0.replace(".0/", ".1/") in addr and [p.public_key for p in sc.peers] == [pk]
              and f"-s {net0}" in nat and "-s 10.8.9.0/24" not in nat,
              (res, unit_state(), wg_port(), port0, addr, nat[-500:]))
        if have.returncode == 0:
            ufw = sh("ufw", "status", check=False).stdout
            check("ufw: порт WireGuard из копии открыт панелью", f"{port0}/udp" in ufw, ufw[-400:])
        nx(WC_NS, "ip", "link", "del", "wgc", check=False)
        wip = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, conf)
        m = Mark()
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=60)
        check("клиент из копии со своим прежним конфигом ходит «Напрямую»", ok_from(wip)(got), (wip, got))
        got = probe(WC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» — отказ, мимо — 0", failed(got) and m.leaks() == (0, 0), (got, m.leaks()))
        nx(WC_NS, "ip", "link", "del", "wgc", check=False)
        wip2 = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, conf2)
        got = probe(WC_NS, "tcp", S_DIRECT, "8080")
        check("клиент, добавленный после копии, после восстановления не ходит", failed(got), (wip2, got))
    finally:
        ok, fail = w.done()
        check("клиент AmneziaWG за восстановление сервера WireGuard ничего не заметил", ok > 0 and fail == 0, (ok, fail))
        sh("ufw", "--force", "disable", check=False)


def no_panel(eng, st, passes, wip, aip):
    """Панель остановлена: служба WireGuard после перезапуска ставит правила «до панели» на оба интерфейса сама; без
    таблицы и файла — не запускается; «Вернуть всё напрямую» — запускается, клиенты напрямую. → новая панель."""
    eng.shutdown()
    sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)       # как после перезагрузки
    sh("systemctl", "restart", system.WG_UNIT, timeout=60, check=False)
    act, _ = unit_state()
    tab = table()
    check("панель остановлена, таблицы нет: служба WireGuard поставила правила «до панели» (оба интерфейса) и работает",
          act == "active" and 'iifname { "awg0", "awgw0" }' in tab, (act, tab[-300:]))
    m = Mark()
    for who, ns, ip in (("WireGuard", WC_NS, wip), ("AmneziaWG", AC_NS, aip)):
        got = wait_probe(ns, ok_from(ip), "tcp", S_DIRECT, "8080", secs=40)
        check(f"без панели {who}: «Напрямую» работает", ok_from(ip)(got), got)
        got = probe(ns, "tcp", S_EXIT, "8080")
        check(f"без панели {who}: выход — блок (ждёт панель)", failed(got), got)
        got = probe(ns, "tcp", S_BLOCK, "8080")
        check(f"без панели {who}: «Блокировать» — отказ", failed(got), got)
        got = probe(ns, "tcp", S_DIRECT, "80", "dom.test")
        check(f"без панели {who}: веб клиентов с правилами по доменам — блок (З2)", failed(got), got)
        got = probe(ns, "dns", "9.9.9.9", "plain.test")
        check(f"без панели {who}: DNS не уходит мимо (перехват стоит, ответа нет)", not got.startswith("DNS"), got)
    check("без панели мимо — 0", m.leaks() == (0, 0), m.leaks())
    # без таблицы и без файла — не запускается
    hold = os.path.join(WG_DIR, system.HOLD_NAME.format(iface=config.WG_IFACE))
    os.rename(hold, hold + ".e2e")
    try:
        sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
        r = sh("systemctl", "restart", system.WG_UNIT, timeout=60, check=False)
        act, _ = unit_state()
        check("без правил панели и без файла «до панели» служба не запускается, awgw0 нет",
              r.returncode != 0 and act != "active" and wg_kind() == "?", (r.returncode, act, wg_kind()))
    finally:
        os.rename(hold + ".e2e", hold)
    # «Вернуть всё напрямую»
    eng2 = Engine(st)
    passes(4, e=eng2)
    got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
    check("панель снова запущена: служба WireGuard запущена ею, клиент ходит", unit_state()[0] == "active"
          and ok_from(wip)(got), (unit_state(), got))
    st.mutate(lambda s: s["settings"].__setitem__("on_stop", "restore"))
    passes(2, e=eng2)
    htext = open(hold).read()
    check("«Вернуть всё напрямую»: файл «до панели» службы — без правил (одни комментарии)",
          htext == wginput.HOLD_RESTORE, htext[:200])
    waddr, aaddr = wg_addr(), awg_addr(eng2)
    eng2.shutdown()
    r = sh("systemctl", "restart", system.WG_UNIT, timeout=60, check=False)
    got = wait_probe(WC_NS, ok_from(wip), "tcp", S_BLOCK, "8080", secs=40)
    check("«Вернуть всё напрямую», панели нет: служба запускается, клиент WireGuard идёт напрямую (и к «Блокировать»)",
          r.returncode == 0 and table() == "" and ok_from(wip)(got), (r.returncode, got))
    no_panel_no_names(((WC_NS, waddr, "WireGuard"), (AC_NS, aaddr, "AmneziaWG")), "панель остановлена")
    # и службы, запущенные без панели (как после перезагрузки)
    for unit in (system.WG_UNIT, "awg-quick@awg0"):
        r = sh("systemctl", "restart", unit, timeout=60, check=False)
        check(f"3.2, 7: {unit} запускается без панели", r.returncode == 0, r.stderr[-300:])
    no_panel_no_names(((WC_NS, waddr, "WireGuard"), (AC_NS, aaddr, "AmneziaWG")), "службы запущены без панели")
    st.mutate(lambda s: s["settings"].pop("on_stop", None))
    eng3 = Engine(st)
    passes(4, e=eng3)
    got = probe(WC_NS, "tcp", S_BLOCK, "8080")
    check("панель снова: «Блокировать» — отказ", failed(got), got)
    for who, ns in (("WireGuard", WC_NS), ("AmneziaWG", AC_NS)):
        got = wait_probe(ns, lambda g: g == f"DNS rcode=0 {S_DIRECT}", "dns", "9.9.9.9", "plain.test", secs=30)
        check(f"3.2, 7: панель снова — DNS {who} снова перехвачен её программой", got == f"DNS rcode=0 {S_DIRECT}", got)
    return eng3


def uninstall_kept_host(eng, st, passes) -> None:
    """Удаление панели (настоящий app.uninstall) с оставленным сервером AmneziaWG: в конфигах его клиентов с «DNS на сервере»
    только адрес сервера, программы больше нет — запросы к нему не отвечаются и никуда не уходят, и после перезапуска службы без
    панели (этап 3.2, часть 7); удаление говорит, что вписать. Новая установка (проход панели) — DNS снова у её программы."""
    import contextlib
    import io
    from app import uninstall
    want = f"DNS rcode=0 {S_DIRECT}"
    st.mutate(lambda s: s["settings"].update({"panel_dns": True, "client_dns": [S_DNS], "panel_dns_enc": "plain"}))
    st.mutate(lambda s: s["settings"].pop("on_stop", None))
    aaddr = users.panel_dns_addr(awgserver.parse(open(f"{config.HOST_AWG_DIR}/awg0.conf").read()))
    os.environ["AWGR_DROP"] = "0"
    # установщик сначала останавливает панель (`docker compose down`): её программа DNS больше не отвечает
    eng.shutdown()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = uninstall.main()
    print(out.getvalue())
    # вход SOCKS5 (этап 2.4, часть 3в2): удаление убирает его первым — контейнер, кабель, пересылку и NAT его подсети
    sk = socks_left()
    check("2.4, 3в2: удаление в режиме хоста — контейнера входа SOCKS5, его кабеля, пересылки и NAT на хосте нет",
          not any(sk.values()) and "SOCKS5 input" in out.getvalue(), sk)
    said = f"{aaddr} in the clients' configs answers no DNS queries any more"
    check("3.2, 7: удаление с оставленным сервером — правил панели нет, сказано, что нужен другой DNS",
          rc == 0 and table() == "" and out.getvalue().count(said) == 1, (rc, table()[-200:], out.getvalue()[-600:]))
    no_panel_no_names(((AC_NS, aaddr, "AmneziaWG"),), "панель удалена, сервер оставлен")
    r = sh("systemctl", "restart", "awg-quick@awg0", timeout=60, check=False)
    check("3.2, 7: оставленный сервер перезапускается (как после перезагрузки)", r.returncode == 0, r.stderr[-300:])
    no_panel_no_names(((AC_NS, aaddr, "AmneziaWG"),), "оставленный сервер перезапущен")
    eng4 = Engine(st)                       # новая установка
    passes(4, e=eng4)
    got = wait_probe(AC_NS, lambda g: g == want, "dns", "9.9.9.9", "plain.test", secs=45)
    check("3.2, 7: панель снова — DNS клиента AmneziaWG перехвачен её программой", got == want, got)
    # проверка Ч, Ч1б.01: чужое перенаправление порта 53 рядом с правилами панели — на запрос к адресу сервера отвечает программа
    # (сигнал Firefox — «нет такого имени»), а не тот, к кому ведёт чужая таблица, прямо с хоста, мимо выхода клиента
    sh("nft", "-f", "-", input="table inet awgr_e2e_nat {\n chain dns {\n  type nat hook prerouting priority dstnat + 10; policy accept;\n"
       f'  iifname "awg0" ip daddr {aaddr} udp dport 53 dnat ip to {S_DNS}:53\n }}\n}}\n')
    try:
        got = [probe(AC_NS, "dns", a, CANARY) for a in (aaddr, "9.9.9.9")]
        check("Ч1б.01: чужое перенаправление при правилах панели — DNS клиента у её программы",
              all(g.startswith("DNS rcode=3") for g in got), got)
        sh("nft", "delete", "table", "ip", config.NFT_TABLE, check=False)
        got = wait_probe(AC_NS, lambda g: g == want, "dns", aaddr, CANARY, secs=8)
        check("…без правил панели ту же таблицу клиент видит (тест видит дорогу)", got == want, got)
    finally:
        sh("nft", "delete", "table", "inet", "awgr_e2e_nat", check=False)


def wg_addr() -> str:
    """Адрес сервера WireGuard в туннеле — из его конфига (его пишут клиенты WireGuard в конфигах с «DNS на сервере»)."""
    return users.panel_dns_addr(wginput.read_conf(WG_DIR) or awgserver.ServerConf())


# сколько запросов DNS дошло до «интернета» стенда — в его сети: к любому адресу, порт 53
ASKED = ("table inet awgr_e2e_q {\n chain i {\n  type filter hook input priority -10; policy accept;\n"
         "  meta l4proto { udp, tcp } th dport 53 counter\n }\n}\n")


def asked() -> int:
    p = nx(SITE_NS, "nft", "-j", "list", "table", "inet", "awgr_e2e_q", check=False)
    return sum(e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule") or {}).get("expr", []) if "counter" in e)


def no_panel_no_names(who, when) -> None:
    """Этап 3.2, часть 7 (владелец 2026-12-23: «ничего мимо правил никогда не уходит»): панели нет, а клиенты работают — в их
    конфигах с «DNS на сервере» только адрес сервера, и на нём не отвечает никто: ни ответа, ни одного запроса в «интернет»
    (раньше ядро отдавало их первому серверу DNS без шифрования). Тест видит дорогу: тот же сервер DNS, спрошенный самим
    устройством, отвечает — трафик с «Вернуть всё напрямую» и у оставленного сервера идёт напрямую."""
    nx(SITE_NS, "nft", "-f", "-", input=ASKED)
    try:
        for ns, a, name in who:
            want = f"DNS rcode=0 {S_DIRECT}"
            got = wait_probe(ns, lambda g: g == want, "dns", S_DNS, "plain.test", secs=45)
            n = asked()
            check(f"3.2, 7: {when} — {name}: DNS, вписанный в устройство, отвечает (тест видит дорогу)", got == want and n > 0, (got, n))
            got = [probe(ns, "dns", a, f"n{i}.plain.test", timeout=8) for i in range(3)]
            check(f"3.2, 7: {when} — {name}: на адрес сервера ({a}) не отвечает никто, в «интернет» — ни одного запроса",
                  not any(g.startswith("DNS") for g in got) and asked() == n, (got, asked() - n))
        left = re.findall(r".*dport 53\b.*dnat.*", sh("nft", "list", "ruleset", check=False).stdout)
        check(f"3.2, 7: {when} — перенаправления порта 53 на хосте нет", not left, left)
    finally:
        nx(SITE_NS, "nft", "delete", "table", "inet", "awgr_e2e_q", check=False)


def no_kernel_wg(eng, passes, wpk):
    """WireGuard ядра запрещён (как macvlan в задании veth): служба — на awg-quick (amneziawg-go без маскировки); выход с обычным
    конфигом WireGuard — на движке AmneziaWG (этап 3.1, часть 4)."""
    for ns, dev in ((WC_NS, "wgc"), (WC2_NS, "wgc2")):
        nx(ns, "ip", "link", "del", dev, check=False)
    eng._stop_all()                         # туннель выхода держит модуль; что ядро больше не умеет, панель узнаёт сама
    sh("systemctl", "stop", system.WG_UNIT, timeout=60, check=False)
    r = sh("modprobe", "-r", "wireguard", check=False)
    builtin = "builtin" in sh("modinfo", "-F", "filename", "wireguard", check=False).stdout
    if r.returncode != 0 or builtin:
        note(f"модуль wireguard не выгрузить ({(r.stderr or '').strip()[-200:]}; встроен: {builtin}) — "
             "служба без WireGuard ядра не проверена")
        return
    with open("/etc/modprobe.d/awgr-e2e-no-wireguard.conf", "w") as f:
        f.write("install wireguard /bin/false\n")
    try:
        probe_link = sh("ip", "link", "add", "awgr-e2e-wg", "type", "wireguard", check=False)
        check("WireGuard ядра запрещён (ip link add … type wireguard — отказ)", probe_link.returncode != 0,
              probe_link.stdout)
        passes(4)
        act, _ = unit_state()
        check("служба WireGuard поднялась на awg-quick (amneziawg-go): awgw0 — не wireguard",
              act == "active" and wg_kind() not in ("wireguard", "?"), (act, wg_kind(),
                                                                         sh("journalctl", "-u", system.WG_UNIT, "-n",
                                                                            "20", "--no-pager", check=False).stdout))
        conf = eng.srv.client_config(wpk)["conf"]
        wip = wg_client(WC_NS, "e2ehw0", "e2ehw1", WC_HOST, WC_IP, conf, dev="awgwc", userspace=True)
        m = Mark()
        got = wait_probe(WC_NS, ok_from(wip), "tcp", S_DIRECT, "8080", secs=40)
        check("без WireGuard ядра клиент WireGuard ходит «Напрямую»", ok_from(wip)(got), got)
        for _ in range(12):                 # первый запуск — отказ ядра и пауза 10 с, второй — уже на движке AmneziaWG
            if "ue2e" in eng.rt:
                break
            passes(1)
        got = wait_probe(WC_NS, ok_from(EXIT_OUT), "tcp", S_EXIT, "8080", secs=30)
        k = exit_srv.kind_of(eng.target, eng.rt["ue2e"].iface) if "ue2e" in eng.rt else ""
        check("…через выход — он теперь на движке AmneziaWG", ok_from(EXIT_OUT)(got) and k in ("tun", "amneziawg"), (got, k))
        got = probe(WC_NS, "tcp", S_BLOCK, "8080")
        check("…«Блокировать» — отказ, мимо — 0", failed(got) and m.leaks() == (0, 0), (got, m.leaks()))
        passes(2)
        mine = [c for c in eng.clients if c.get("public_key") == wpk and c.get("proto") == "wg"]
        check("панель видит клиента WireGuard и его рукопожатие (читает сервер через awg)",
              bool(mine) and bool(mine[0].get("live")) and system.WgHostTarget(WG_DIR).awg_bin == "awg",
              (mine[:1], len(eng.clients)))
    finally:
        os.unlink("/etc/modprobe.d/awgr-e2e-no-wireguard.conf")
        sh("modprobe", "wireguard", check=False)


# ------------------------------------------------------------------- этап 2.4, часть 3в2: вход SOCKS5 в режиме хоста
SK_NS, SK_HOST, SK_IP = "awgrhk", "192.0.5.1", "192.0.5.2"      # клиент SOCKS5 (Telegram, браузер) — своя сеть на хосте
SOCKS_IMAGE = "awgr-socks-e2e"
# клиент SOCKS5 (RFC 1928/1929): логин, CONNECT к адресу или имени, при четвёртом аргументе — запрос HTTP с этим Host;
# что ответил «сайт» — или почему нет
SOCKS_GET = r"""
import socket, struct, sys
host, port, login, pw, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
hh = sys.argv[7] if len(sys.argv) > 7 else ""
try:
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02")
    if s.recv(2) != b"\x05\x02":
        print("NOAUTH"); sys.exit()
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL"); sys.exit()
    try:
        req = b"\x05\x01\x00\x01" + socket.inet_aton(dst)
    except OSError:
        req = b"\x05\x01\x00\x03" + bytes([len(dst)]) + dst.encode()
    s.sendall(req + struct.pack(">H", dport))
    r = b""
    while len(r) < 10:
        part = s.recv(10 - len(r))
        if not part:
            break
        r += part
    if len(r) < 2 or r[1] != 0:
        print("REFUSED", r[1:2].hex()); sys.exit()
    if hh:
        s.sendall(f"GET / HTTP/1.1\r\nHost: {hh}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while len(data) < 200:
        b = s.recv(200)
        if not b:
            break
        data += b
    print(data.decode(errors="replace").strip() or "EMPTY")
except OSError as e:
    print("FAIL", e)
"""
SOCKS_UDP = r"""
import socket, struct, sys
host, port, login, pw, dst, dport = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6])
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("0.0.0.0", 0))
    u.settimeout(6)
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL"); sys.exit()
    s.sendall(b"\x05\x03\x00\x01" + socket.inet_aton("0.0.0.0") + struct.pack(">H", u.getsockname()[1]))
    r = s.recv(10)
    if len(r) < 10 or r[1] != 0:
        print("REFUSED", r[1:2].hex()); sys.exit()
    bnd = (socket.inet_ntoa(r[4:8]), struct.unpack(">H", r[8:10])[0])
    if bnd[0] == "0.0.0.0":
        bnd = (host, bnd[1])
    for _ in range(3):
        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport) + b"ping", bnd)
        try:
            data, _ = u.recvfrom(2048)
            print(data[10:].decode(errors="replace")); sys.exit()
        except socket.timeout:
            continue
    print("NOREPLY")
except OSError as e:
    print("FAIL", e)
"""
SOCKS_LONG = r"""
import socket, struct, sys, time
host, port, login, pw, dst, dport, secs = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], \
    int(sys.argv[6]), float(sys.argv[7])
try:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
    s.settimeout(8)
    s.connect((host, port))
    s.sendall(b"\x05\x01\x02")
    s.recv(2)
    s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
    if s.recv(2) != b"\x01\x00":
        print("AUTHFAIL", time.time()); sys.exit()
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack(">H", dport))
    r = s.recv(10)
    if len(r) < 2 or r[1] != 0:
        print("REFUSED", time.time()); sys.exit()
    print("UP", time.time(), flush=True)
    s.settimeout(0.5)
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            if not s.recv(65536):
                print("CLOSED", time.time()); sys.exit()
            time.sleep(0.05)
        except socket.timeout:
            continue
    print("OPEN", time.time())
except OSError as e:
    print("CLOSED", time.time(), e)
"""


def socks_image() -> None:
    """Образ входа SOCKS5 для стенда (как container_e2e.socks_image): основа образа панели (та же строка FROM), nft, ip и код
    панели — то, что нужно socksstart и программе входа (образ панели целиком net-tests не собирают)."""
    with open(os.path.join(ROOT, "Dockerfile")) as f:
        base = next(x for x in f if x.startswith("FROM python:"))
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "Dockerfile"), "w") as f:
        f.write(base + "RUN apk add --no-cache iproute2 nftables\nWORKDIR /opt/awg-router\nCOPY app ./app\n"
                "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n")
    print(sh("docker", "build", "-q", "-t", SOCKS_IMAGE, "-f", os.path.join(d, "Dockerfile"), ROOT, timeout=600)
          .stdout.strip())
    shutil.rmtree(d, ignore_errors=True)


def sget(port, login, pw, dst, dport=8080, hh="") -> str:
    return nx(SK_NS, sys.executable, "-c", SOCKS_GET, SK_HOST, str(port), login, pw, dst, str(dport),
              *([hh] if hh else []), check=False, timeout=40).stdout.strip()


def swait(port, login, pw, dst, want, dport=8080, hh="", secs=40) -> str:
    end, got = time.time() + secs, ""
    while time.time() < end:
        got = sget(port, login, pw, dst, dport, hh)
        if want(got):
            return got
        time.sleep(1)
    return got


def slong(port, login, pw, dst, dport, secs) -> subprocess.Popen:
    return subprocess.Popen(["ip", "netns", "exec", SK_NS, sys.executable, "-c", SOCKS_LONG, SK_HOST, str(port), login,
                             pw, dst, str(dport), str(secs)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def slong_end(p) -> tuple[str, float]:
    out = p.communicate(timeout=90)[0]
    for line in reversed(out.splitlines()):
        w = line.split()
        if w and w[0] in ("CLOSED", "OPEN", "AUTHFAIL", "REFUSED"):
            try:
                return w[0], float(w[1])
            except (IndexError, ValueError):
                return w[0], 0.0
    return out.strip()[:120], 0.0


def socks_info() -> dict:
    return system.docker_get(f"/containers/{config.SOCKS_NAME}/json") or {}


def in_socks(*cmd, check=False):
    pid = (socks_info().get("State") or {}).get("Pid")
    if not pid:
        return None
    return sh("nsenter", "-t", str(pid), "-n", "--", *cmd, check=check)


def socks_left() -> dict:
    """Что осталось от входа SOCKS5 на хосте: контейнер, кабель, пересылка с него, NAT его подсети."""
    sc = socksbox.read_conf(config.SOCKS_HOST_DIR) if config.SOCKS_HOST_DIR else None
    net = str(sc.network.network) if sc and sc.network else "-"
    return {"container": bool(socks_info()), "cable": os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}"),
            "forward": f"-i {config.SOCKS_IFACE} -j ACCEPT" in forward_rules(), "nat": f"-s {net} " in nat_rules()}


def sk_counts() -> list[int]:
    """Счётчики стенда: на хосте — имена с адреса пользователя c, что-то с кабеля не с адреса пользователя, TCP 8080 от c; в
    сети сайта — пакеты от пользователя a («Блокировать»)."""
    def read(cmd):
        p = sh(*cmd, check=False)
        return [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
                for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    h = read(["nft", "-j", "list", "table", "inet", "e2e_sk"]) + [0, 0, 0]
    site = read(["ip", "netns", "exec", SITE_NS, "nft", "-j", "list", "table", "inet", "e2e_sk"]) + [0]
    return h[:3] + site[:1]


def socks_wait(passes, port, secs=60) -> bool:
    end = time.time() + secs
    while time.time() < end:
        passes(1, gap=0.5)
        if listening(port, "tcp") and listening(port, "udp"):
            return True
    return False


def socks_host(eng, st, passes) -> None:
    """Вход SOCKS5 в режиме хоста (этап 2.4, часть 3в2): хост — маршрутизатор. Тот же контейнер из образа панели без сети
    Docker, кабель — пара veth от панели (awgs0 на хосте), страж только в кабель к адресу хоста, порт — после правил с awgs0;
    пользователи через API — каждый отдельный клиент правил хоста: «Блокировать» и выход по правилам и личные, DNS на сервере
    (адрес хоста в кабеле) с адреса пользователя, правило по доменам через посредник, UDP, обрыв под долгим соединением;
    Docker ставит пересылке DROP — пересылка и NAT его подсети от панели (и после сброса — снова); дорога входа мимо адреса
    хоста — страж не пускает; скорость — своё дерево на awgs0 и ifb; выключили — кабель, пересылка, NAT и порт прочь."""
    from app import checks
    S = config.SOCKS_IFACE
    config.SOCKS_HOST_DIR, config.SOCKS_IMAGE = tempfile.mkdtemp(prefix="awgr-socks-"), SOCKS_IMAGE
    socks_image()
    hd = config.SOCKS_HOST_DIR
    # пересылка — DROP, как ставит Docker на чистой машине: после nft flush ruleset и перезапуска Docker (ip_forward уже 1)
    # её нет — без этого проверка «без пересылки с кабеля пользователь никуда» ничего не проверяет; в конце — как было
    pol = "DROP" if "-P FORWARD DROP" in forward_rules() else "ACCEPT"
    sh("iptables", "-P", "FORWARD", "DROP", check=False)
    passes(1)
    check("2.4, 3в2: SOCKS5 по умолчанию выключен — ни контейнера, ни кабеля, правила без awgs0",
          not socks_info() and not os.path.isdir(f"/sys/class/net/{S}") and S not in table(), socks_left())
    ns_link(SK_NS, "e2ehk0", "e2ehk1", SK_HOST, SK_IP)
    st.mutate(lambda s: s["settings"].update({"socks": {"on": True}, "panel_dns": True, "client_dns": [S_DNS],
                                              "panel_dns_enc": "plain"}))
    passes(2)
    sc = socksbox.read_conf(hd)
    net, port = (str(sc.network.network), sc.port) if sc else ("?", 0)
    up = socks_wait(passes, port)
    t = eng.target
    lay = getattr(t, "socks_lay", None) or {}
    i = socks_info()
    hc = i.get("HostConfig") or {}
    check("2.4, 3в2: включили — контейнер входа без сети Docker и опубликованных портов, с меткой режима хоста",
          (i.get("State") or {}).get("Running") and hc.get("NetworkMode") == "none" and not hc.get("PortBindings")
          and (i.get("Config", {}).get("Labels") or {}).get(socksbox.MODE_LABEL) == "host", (i.get("State"), hc.get(
              "NetworkMode"), eng.target_error))
    haddr = sh("ip", "-j", "-4", "addr", "show", "dev", S, check=False).stdout
    route = sh("ip", "-4", "route", "show", net, check=False).stdout
    inner = in_socks("ip", "-j", "-4", "addr")
    check("2.4, 3в2: кабель — awgs0 с адресом хоста, во входе awlink0 с адресом входа, маршрут к пользователям через него",
          lay.get("router") and f'"{lay["router"]}"' in haddr and inner is not None and f'"{lay["socks"]}"' in inner.stdout
          and f"via {lay['socks']} dev {S}" in route, (lay, haddr[-200:], route))
    g = in_socks("nft", "list", "table", "inet", "awgr_sguard")
    check("2.4, 3в2: страж входа — от пользователей только в кабель к адресу хоста",
          g is not None and f"rt ip nexthop {lay.get('router')}" in g.stdout and f"ip saddr {net}" in g.stdout,
          g.stdout[-300:] if g else "no pid")
    tab = table()
    check("2.4, 3в2: правила хоста — awgs0 среди интерфейсов клиентов; применены раньше порта",
          f'"{S}"' in tab and S in getattr(eng, "_applied_ifaces", ()), tab[-300:])
    fw, nat = forward_rules(), nat_rules()
    check("2.4, 3в2: пересылка с кабеля и NAT подсети пользователей — от панели (Docker ставит пересылке DROP)",
          f"-i {S} -j ACCEPT" in fw and f"-s {net} " in nat and "MASQUERADE" in nat, (fw[-300:], nat[-300:]))
    check("2.4, 3в2: порт открыт панелью и передан программе — TCP и UDP", up, (port, eng.events[-5:]))

    # ---- пользователи через API
    def creds(pk):
        c = eng.srv.client_config(pk)
        return c["login"], c["password"]
    a, b, c, d, e = (eng.srv.add_client(n, "socks") for n in ("sk-a", "sk-b", "sk-c", "sk-d", "sk-e"))
    (la, pa), (lb, pb), (lc, pc), (ld, pd), (le, pe) = (creds(x) for x in (a, b, c, d, e))
    rows = socksbox.read_conf(hd)
    ips = {x: rows.peer(x).ip for x in (a, b, c, d, e)}
    note(f"пользователи SOCKS5: {ips}, кабель {lay.get('subnet')}, порт {port}")
    sh("nft", "-f", "-", input=(
        "table inet e2e_sk {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
        f'  iifname "{S}" ip saddr {ips[c]} udp dport 53 counter\n'
        f'  iifname "{S}" ip saddr != {net} counter\n'
        f'  iifname "{S}" ip saddr {ips[c]} tcp dport 8080 counter\n }}\n}}\n'))
    nx(SITE_NS, "nft", "-f", "-", input=(
        "table inet e2e_sk {\n chain p {\n  type filter hook prerouting priority -300; policy accept;\n"
        f"  ip saddr {ips[a]} counter\n }}\n}}\n"))

    def setup(s):
        s["clients"][a] = {**checks.client_policy(s, {"outbound": "block"}), "name": "sk-a"}
        s["clients"][b] = {**checks.client_policy(s, {"outbound": "up:ue2e"}), "name": "sk-b"}
    st.mutate(setup)
    passes(2)
    m = Mark()
    got = swait(port, lc, pc, S_DIRECT, ok_from(ips[c]))
    check("2.4, 3в2: пользователь SOCKS5 «Напрямую» — сайт видит его адрес (с кабеля через правила и пересылку хоста)",
          ok_from(ips[c])(got), got)
    got = swait(port, lc, pc, S_EXIT, ok_from(EXIT_OUT))
    check("2.4, 3в2: правило «через выход» — сайт видит адрес выхода", ok_from(EXIT_OUT)(got), got)
    got = sget(port, lc, pc, S_BLOCK)
    check("2.4, 3в2: правило «Блокировать» — отказ", not got.startswith("SITE"), got)
    k0 = sk_counts()
    got = swait(port, lc, pc, "dom.test", ok_from(EXIT_OUT), dport=80, hh="dom.test")
    k1 = sk_counts()
    check("2.4, 3в2: по имени — DNS на сервере (адрес хоста в кабеле) с адреса пользователя, правило по доменам через "
          "посредник в выход", ok_from(EXIT_OUT)(got) and k1[0] > k0[0], (got, k0, k1))
    s0 = sk_counts()
    got = sget(port, la, pa, S_DIRECT)
    s1 = sk_counts()
    check("2.4, 3в2: личное «Блокировать» пользователя — отказ, до сайта ни пакета",
          not got.startswith("SITE") and s1[3] == s0[3], (got, s0, s1))
    got = swait(port, lb, pb, S_DIRECT, ok_from(EXIT_OUT))
    check("2.4, 3в2: личный выход пользователя — сайт видит выход", ok_from(EXIT_OUT)(got), got)
    # «По умолчанию» SOCKS5 — своё (этап 3.1, часть 2): пользователь без личных настроек — через выход, без него — никуда
    st.mutate(lambda s: protos.set_route(s, "socks", "up:ue2e"))
    passes(2)
    got = swait(port, lc, pc, S_DIRECT, ok_from(EXIT_OUT))
    ga = wait_probe(AC_NS, lambda g: g.startswith("SITE") and EXIT_OUT not in g, "tcp", S_DIRECT, "8080", secs=20)
    check("3.1: «По умолчанию» SOCKS5 — выход: пользователь через выход, клиент AmneziaWG — «Напрямую»",
          ok_from(EXIT_OUT)(got) and ga.startswith("SITE") and EXIT_OUT not in ga, (got, ga))
    st.mutate(lambda s: protos.set_route(s, "socks", "block"))
    passes(2)
    got = sget(port, lc, pc, S_DIRECT)
    check("3.1: «По умолчанию» SOCKS5 — «Блокировать»: отказ", not got.startswith("SITE"), got)
    st.mutate(lambda s: protos.drop_route(s, "socks"))
    passes(2)
    got = swait(port, lc, pc, S_DIRECT, ok_from(ips[c]))
    check("3.1: своей записи нет — снова туда же, куда AmneziaWG («Напрямую»)", ok_from(ips[c])(got), got)
    got = nx(SK_NS, sys.executable, "-c", SOCKS_UDP, SK_HOST, str(port), lc, pc, S_DIRECT, "7", check=False,
             timeout=40).stdout.strip()
    check("2.4, 3в2: UDP ASSOCIATE (звонки) — эхо отвечает адресу пользователя", got.startswith("ECHO")
          and f"from {ips[c]}" in got, got)
    lk, k = m.leaks(), sk_counts()
    check("2.4, 3в2: мимо выхода и в «Блокировать» — 0 пакетов; с кабеля — ничего не с адреса пользователя",
          lk == (0, 0) and k[1] == 0, (lk, k))

    # ---- обрыв под долгим соединением: выключенный и удалённый — сразу, остальные — нет
    pd_, pe_, pc_ = (slong(port, lg, pw, S_DIRECT, 9000, 14) for lg, pw in ((ld, pd), (le, pe), (lc, pc)))
    time.sleep(4)
    t_off = time.time()
    eng.srv.update_client(d, enabled=False)
    time.sleep(3)
    t_del = time.time()
    eng.srv.delete_client(e)
    ed, ee, ec = slong_end(pd_), slong_end(pe_), slong_end(pc_)
    check("2.4, 3в2: выключенный пользователь — его открытое соединение оборвано сразу",
          ed[0] == "CLOSED" and 0 <= ed[1] - t_off < 3, (ed, t_off))
    check("2.4, 3в2: удалённый пользователь — его открытое соединение оборвано сразу",
          ee[0] == "CLOSED" and 0 <= ee[1] - t_del < 3, (ee, t_del))
    check("2.4, 3в2: остальные пользователи обрывов не заметили", ec[0] == "OPEN", ec)

    # ---- дорога входа мимо адреса хоста: страж не пускает; следующий проход чинит. Второй адрес хоста в кабеле — чтобы
    # дорога была: без стража пакет через него дошёл бы до хоста (тест видит дорогу)
    pid = (socks_info().get("State") or {}).get("Pid")
    other = lay.get("awg") or "10.255.255.243"
    sh("ip", "addr", "add", f"{other}/{lay.get('prefix', 28)}", "dev", S, check=False)
    sh("nsenter", "-t", str(pid), "-n", "--", "ip", "rule", "del", "pref", "7000", check=False)
    sh("nsenter", "-t", str(pid), "-n", "--", "ip", "route", "replace", "default", "via", other, "dev", "awlink0",
       "onlink", check=False)
    k0 = sk_counts()
    got = sget(port, lc, pc, S_DIRECT)
    k1 = sk_counts()
    sh("ip", "addr", "del", f"{other}/{lay.get('prefix', 28)}", "dev", S, check=False)
    check("2.4, 3в2: правило стража стёрто, дорога мимо адреса хоста — страж не выпускает ни пакета",
          not got.startswith("SITE") and k1[2] == k0[2], (got, k0, k1))
    passes(2)
    got = swait(port, lc, pc, S_DIRECT, ok_from(ips[c]), secs=30)
    check("2.4, 3в2: следующий проход вернул правило стража — пользователь ходит снова", ok_from(ips[c])(got), got)

    # ---- сброс пересылки (iptables) — тест видит дорогу, взгляд раз в минуту возвращает
    sh("iptables", "-D", "FORWARD", "-i", S, "-j", "ACCEPT", check=False)
    got = sget(port, lc, pc, S_DIRECT)
    check("2.4, 3в2: без пересылки с кабеля (Docker: DROP) пользователь никуда (тест видит дорогу)",
          not got.startswith("SITE") and "-P FORWARD DROP" in forward_rules(), (got, forward_rules()[-400:]))
    eng._nat_watch_at = 0.0
    passes(1)
    got = swait(port, lc, pc, S_DIRECT, ok_from(ips[c]), secs=30)
    check("2.4, 3в2: взгляд на пересылку вернул её — пользователь ходит, событие сказано",
          ok_from(ips[c])(got) and any(getattr(x.get("msg"), "key", "") == "ev.host_nat_back" for x in eng.events[-10:]),
          (got, eng.events[-5:]))

    # ---- скорость: своё дерево на awgs0 и ifb отдачи
    st.mutate(lambda s: s["settings"]["socks"].update({"shaping": {"down": 7, "up": 5}}))
    passes(2)
    q = sh("tc", "qdisc", "show", "dev", S, check=False).stdout
    ifb = sh("ip", "link", "show", "awgqs0", check=False).returncode == 0
    check("2.4, 3в2: общий лимит SOCKS5 — своё дерево tc на awgs0, входящее awgs0 — в ifb отдачи awgqs0",
          "htb 7a77:" in q and "ingress" in q and ifb, (q, ifb))
    st.mutate(lambda s: s["settings"]["socks"].pop("shaping", None))

    # ---- выключили: кабель, пересылка и NAT прочь, контейнер остановлен, порт закрыт, долгое соединение оборвано
    port = socks_fw_host(eng, passes, port, lc, pc)
    socks_backup_host(eng, passes, port, (a, la, pa), (c, lc, pc), ips)
    pl = slong(port, lc, pc, S_DIRECT, 9000, 20)
    time.sleep(4)
    t_off = time.time()
    st.mutate(lambda s: s["settings"]["socks"].update({"on": False}))
    passes(2)
    el = slong_end(pl)
    left = socks_left()
    i = socks_info()
    check("2.4, 3в2: выключили — контейнер остановлен (без автозапуска), кабеля, пересылки и NAT нет, правила без awgs0",
          not (i.get("State") or {}).get("Running") and ((i.get("HostConfig") or {}).get("RestartPolicy") or {}).get(
              "Name") == "no" and not left["cable"] and not left["forward"] and not left["nat"] and f'"{S}"' not in table(),
          (left, i.get("State")))
    check("2.4, 3в2: выключили — порт закрыт (TCP и UDP), долгое соединение оборвано",
          not listening(port, "tcp") and not listening(port, "udp") and el[0] == "CLOSED" and el[1] - t_off < 8,
          (el, t_off))
    fw = fw_left()
    check("2.4, часть 4: выключили — файрвол порта прочь (правил INPUT с пометкой и таблицы нет)", not any(fw.values()), fw)
    sh("nft", "delete", "table", "inet", "e2e_sk", check=False)
    sh("iptables", "-P", "FORWARD", pol, check=False)


def fw_left() -> dict:
    """Что на хосте от файрвола порта SOCKS5: правила INPUT с пометкой (iptables, ip6tables) и таблица inet awgr_sport."""
    return {"v4": [x for x in sh("iptables", "-S", "INPUT", check=False).stdout.splitlines() if "awgr-socks-" in x],
            "v6": [x for x in sh("ip6tables", "-S", "INPUT", check=False).stdout.splitlines() if "awgr-socks-" in x],
            "table": sh("nft", "list", "table", "inet", "awgr_sport", check=False).returncode == 0}


def socks_fw_host(eng, passes, port, login, pw) -> int:
    """Файрвол порта SOCKS5 в режиме хоста (этап 2.4, часть 4) при включённом ufw (входящие — запрет): порт открывает
    панель — своими правилами INPUT с пометкой (раньше ufw): клиент «из интернета» (192.0.5.x) входит без единого правила
    ufw; правило стёрли — новое подключение не проходит (тест видит дорогу), проход по факту ставит снова; одна «Из
    локальной сети» — снаружи порт молчит, сам сервер (127.0.0.1) входит; смена порта через API — входят на новый, правила
    прежнего прочь. → порт после смены."""
    have = sh("ufw", "--force", "enable", check=False)
    if have.returncode != 0:
        note(f"ufw не включился ({have.stderr[-200:]}) — проверка файрвола SOCKS5 с ufw пропущена")
        return port
    try:
        ufw = sh("ufw", "status", check=False).stdout
        got = swait(port, login, pw, S_DIRECT, lambda g: g.startswith("SITE"), secs=20)
        check("2.4, часть 4: ufw включён — клиент «из интернета» входит: порт открыт правилами INPUT панели, не ufw",
              got.startswith("SITE") and str(port) not in ufw, (got, ufw[-300:], fw_left()))
        rule = next((x for x in fw_left()["v4"] if "-p tcp " in x), "")
        if rule:
            sh("iptables", *rule.replace("-A ", "-D ", 1).split(), check=False)
        gone = sget(port, login, pw, S_DIRECT)
        eng._socks_fw_at = 0                    # раз в HOST_NAT_EVERY — здесь сразу
        passes(1)
        back = swait(port, login, pw, S_DIRECT, lambda g: g.startswith("SITE"), secs=20)
        check("2.4, часть 4: правило INPUT стёрли — с ufw не войти (тест видит дорогу); проход по факту ставит снова",
              rule and gone.startswith("FAIL") and back.startswith("SITE"), (rule, gone, back))
        eng.srv.update_socks({"accept": {"internet": False, "local": True}})
        out = sget(port, login, pw, S_DIRECT)
        here = sh(sys.executable, "-c", SOCKS_GET, "127.0.0.1", str(port), login, pw, S_DIRECT, "8080", check=False,
                  timeout=40).stdout.strip()
        check("2.4, часть 4: одна «Из локальной сети» — снаружи порт молчит, сам сервер (127.0.0.1) входит",
              out.startswith("FAIL") and "timed out" in out and here.startswith("SITE"), (out, here, fw_left()))
        eng.srv.update_socks({"accept": {"internet": True, "local": True}})
        new = next(p for p in range(port + 1, port + 9) if not listening(p, "tcp"))      # один из запасных: UDP его уже у программы
        eng.srv.update_socks({"port": new})
        up = socks_wait(passes, new)
        got = swait(new, login, pw, S_DIRECT, lambda g: g.startswith("SITE"), secs=30)
        fw = fw_left()
        check("2.4, часть 4: новый порт через API при ufw — входят на новый, правила только нового порта",
              up and got.startswith("SITE") and fw["v4"] and all(f"awgr-socks-{new}-" in x for x in fw["v4"] + fw["v6"])
              and not listening(port, "tcp"), (got, fw))
        return new
    finally:
        sh("ufw", "--force", "disable", check=False)


def socks_backup_host(eng, passes, port, ua, uc, ips) -> None:
    """Копия с пользователями SOCKS5 в режиме хоста (этап 2.4, часть 4в, С32): после копии — другие пользователи, порт и
    подсеть; восстановление с галочкой SOCKS5 (настоящий restore_backup) — кабель, пересылка и NAT подсети, что была после
    копии, ушли (host_down — раньше записи файла), вход сделан заново на порту и подсети из копии, NAT — подсети из копии;
    пользователь из копии со своим логином ходит «Напрямую» со своим прежним адресом, личное «Блокировать» другого (из
    состояния копии) — отказ, до сайта ни пакета, мимо — 0; добавленный после копии — не входит."""
    from unittest import mock
    from app.api import backup
    R = lambda body: type("R", (), {"json": lambda self, *a: body})()  # noqa: E731
    hd = config.SOCKS_HOST_DIR
    a, la, pa = ua
    c, lc, pc = uc
    net0 = socksbox.subnet(hd)
    ids0 = [p.public_key for p in socksbox.read_conf(hd).peers]
    with mock.patch.multiple(backup, engine=eng, store=eng.store), mock.patch.multiple(backup.routing, engine=eng, store=eng.store), \
            mock.patch.object(eng, "refresh_lists"):
        b = backup.make_backup()
        conf = ((b.get("server_socks") or {}).get("files") or {}).get("socks.conf", "")
        check("2.4, 4в: копия несёт вход SOCKS5 (файл панели с номерами, логинами и паролями; имена)",
              c in conf and f"Login = {lc}" in conf and f"Password = {pc}" in conf
              and "clientsTable" in ((b.get("server_socks") or {}).get("files") or {}), sorted(b.get("server_socks") or {}))
        for x in [x for x in eng.srv.list_clients(eng.target) if x["proto"] == "socks"]:
            eng.srv.delete_client(x["public_key"])
        n = eng.srv.add_client("sk-after", "socks")
        cn = eng.srv.client_config(n)
        port1 = next(p for p in range(port + 300, port + 600) if socksbox.port_free(p))
        busy = [ipaddress.ip_network(x) for x in [net0, *map(str, eng.srv._other_nets("socks"))] if x]
        net1 = next(f"10.8.{i}.0/24" for i in range(120, 250)
                    if not any(ipaddress.ip_network(f"10.8.{i}.0/24").overlaps(x) for x in busy))
        eng.srv.update_socks({"port": port1, "address": net1})
        up1 = socks_wait(passes, port1)
        got_old = sget(port1, lc, pc, S_DIRECT)
        got_new = swait(port1, cn["login"], cn["password"], S_DIRECT, lambda g: g.startswith("SITE"), secs=40)
        check("2.4, 4в: после копии пользователя из копии нет — не входит (тест видит дорогу), новый входит; NAT новой подсети",
              up1 and got_old == "AUTHFAIL" and got_new.startswith("SITE") and f"-s {net1} " in nat_rules(),
              (got_old, got_new, nat_rules()[-300:]))
        cid = socks_info().get("Id")
        res = backup.restore_backup(R({"backup": b, "server": False, "server_wg": False, "server_socks": True}))
        up = socks_wait(passes, port)
    sc = socksbox.read_conf(hd)
    nat, left = nat_rules(), socks_left()
    check("2.4, 4в: восстановление — вход заново (другой контейнер) на порту и подсети из копии, пользователи из копии; NAT "
          "подсети, что была после копии, ушёл, подсети из копии — стоит; кабель и пересылка на месте",
          res.get("restarted") is True and up and socks_info().get("Id") != cid and sc.port == port
          and str(sc.network.network) == net0
          and [p.public_key for p in sc.peers] == ids0 and f"-s {net1} " not in nat and f"-s {net0} " in nat
          and left["cable"] and left["forward"] and not listening(port1, "tcp"), (res, up, sc.port, nat[-400:], left))
    m = Mark()
    got = swait(port, lc, pc, S_DIRECT, ok_from(ips[c]), secs=60)
    check("2.4, 4в: пользователь из копии со своим логином и паролем ходит «Напрямую» со своим прежним адресом",
          ok_from(ips[c])(got), got)
    s0 = sk_counts()
    got = sget(port, la, pa, S_DIRECT)
    s1 = sk_counts()
    check("2.4, 4в: личное «Блокировать» пользователя из копии — отказ, до сайта ни пакета; мимо — 0",
          not got.startswith("SITE") and s1[3] == s0[3] and m.leaks() == (0, 0), (got, s0, s1, m.leaks()))
    got = sget(port, cn["login"], cn["password"], S_DIRECT)
    check("2.4, 4в: добавленный после копии не входит", got == "AUTHFAIL", got)


def socks_on_again(eng, st, passes) -> None:
    """Перед удалением: вход SOCKS5 снова включён и работает — удаление должно убрать его целиком (часть 3в2)."""
    if not config.SOCKS_HOST_DIR:
        return
    st.mutate(lambda s: s["settings"].setdefault("socks", {}).update({"on": True}))
    sc = socksbox.read_conf(config.SOCKS_HOST_DIR)
    up = socks_wait(passes, sc.port if sc else 0)
    left = socks_left()
    check("2.4, 3в2: SOCKS5 снова включён — тот же порт и подсеть, кабель и пересылка на месте",
          up and left["cable"] and left["forward"] and left["nat"], left)


if __name__ == "__main__":
    sys.exit(main())
