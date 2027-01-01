"""Новое устройство режима контейнера (1.27.0, этап 2.1) в сетевых пространствах: нужен root, ip, nft, tc.

   cli ──(c0 | awg0)── inp ──(eth1 | связь | eth1)── rtr ──(eth0 | i0)── inet      «интернет»: DIRECT from <адрес>
                        │                     │       └──(awgr1 | u0)── up1        «выход»: UP1 from <адрес>
                        └──(eth0 | j0)── inet │                                    своя сеть входа (как сеть Docker
                                              │                                    контейнера AmneziaWG)
   wcl ──(w0 | awgw0)── wgi ──(eth1 | связь)──┘                                     вход WireGuard (этап 2.2)
                         └──(eth0 | k0)── inet                                     его своя сеть (сеть Docker входа)

inp — вход (контейнер AmneziaWG): сервер (awg0 — здесь veth), «чужой» NAT приложения (MASQUERADE клиентов в любой
интерфейс), строгая проверка обратного пути (как у многих хостингов). Страж — настоящий awg-server/start.sh (файл стража
рядом с конфигом, как у своего контейнера после перезагрузки) и настоящий Engine._sync_guard (как панель — и своему
контейнеру, и поставленному не панелью). rtr — маршрутизатор: настоящий awg-server/router.sh с файлом «до панели», затем
правила панели с link= (nftgen.generate, как build_ruleset) и настоящий Engine._router_ready. Связь — как у Docker:
macvlan (родитель — пустой интерфейс в своём пространстве, как dm-… у Docker) или пара veth (запасной способ, где macvlan
нет). Своя сеть входа ведёт в тот же «интернет», и счётчик в inet на j0 видит каждый пакет оттуда: от клиентов мимо
маршрутизатора не должно уйти ни одного (кроме DNS приложения у контейнера не панелью — исключение стража).

Второй вход — обычный WireGuard (этап 2.2, часть 1б): wgi с настоящим start.sh (AWGR_PROTO=wg; awgw0 — здесь veth, как
awg0), своя сеть входа ведёт в тот же «интернет» со своим счётчиком (своего NAT у входа WireGuard нет вовсе). Его клиенты —
только через маршрутизатор: «Напрямую», «Блокировать», выход, DNS на сервере, 853, IPv6; без связи и без файла стража вход
закрыт; клиенты AmneziaWG и WireGuard друг друга не видят (решение владельца 2026-12-05, 2А). Запасной способ связи —
мост в маршрутизаторе и пара от каждого входа — кладёт настоящий routernet.ensure_veth (решение владельца 2026-12-06).

Запуск: sudo python3 tests/router_e2e.py [macvlan|veth]   (без аргумента — оба вида связи по очереди)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-rt-data-"))
sys.path.insert(0, ROOT)
from app import config, nftgen, routernet, shaping, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine.common import RUN_DIR  # noqa: E402

import exit_srv  # noqa: E402

NS = ["cli", "inp", "rtr", "inet", "up1", "lnk", "wcl", "wgi"]
LAY = routernet.layout("10.255.255.240/28")
SUBNET = "10.8.1.0/24"
WG_SUBNET = "10.8.2.0/24"
TARGETS = {"foreign": "8.8.8.8", "russian": "77.88.55.242", "other": "8.8.4.4"}
LISTS = {"ru": ["77.88.0.0/18"]}
UPS = [{"num": 1, "snat": "10.8.1.3", "mtu": 1280}]
AMN_DNS = "172.21.0.53"          # AmneziaDNS приложения — в своей сети входа
TMP = tempfile.mkdtemp(prefix="awgr-rt-")
SRV_DIR = os.path.join(TMP, "srv")
WG_DIR = os.path.join(TMP, "wg")
RTR_FS = os.path.join(TMP, "rtrfs")

# TCP 80/443/853 и UDP 443/853 на каждом адресе: «<имя> from <адрес спросившего>»; TCP 9000 — поток (замер скорости), TCP
# 9001 — приёмник (замер отдачи: «байт секунд» после закрытия клиентом); UDP 9002 — ответ 1400 байт одним пакетом, без дробления;
# DNS (UDP и TCP 53; «адрес:порт» — на своём порту) на адресах из argv[3] — тоже «<имя> from <адрес>»
SERVER = r"""
import socket,sys,threading,time
name = sys.argv[1]
addrs, dns = [a for a in sys.argv[2].split(",") if a], [a for a in sys.argv[3].split(",") if a]
def tcp(addr, port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((addr,port)); s.listen(32)
    while True:
        c,a=s.accept()
        try: c.sendall((name+" from "+a[0]).encode())
        except OSError: pass
        c.close()
def udp(addr, port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((addr,port))
    while True:
        d,a=s.recvfrom(4096)
        try: s.sendto(b"x"*1400 if port == 9002 else (name+" from "+a[0]).encode(),a)
        except OSError: pass
def stream(addr):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((addr,9000)); s.listen(8)
    buf=b"x"*65536
    def one(c):
        try:
            while True: c.sendall(buf)
        except OSError: c.close()
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
def sink(addr):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((addr,9001)); s.listen(8)
    def one(c):
        n,t0=0,None
        while True:
            d=c.recv(262144)
            if not d: break
            if t0 is None: t0=time.monotonic()
            n+=len(d)
        c.sendall(f"{n} {time.monotonic()-(t0 or time.monotonic()):.3f}".encode()); c.close()
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
for a in addrs:
    for p in (80, 443, 853):
        threading.Thread(target=tcp,args=(a,p),daemon=True).start()
    for p in (443, 853, 9002):
        threading.Thread(target=udp,args=(a,p),daemon=True).start()
    threading.Thread(target=stream,args=(a,),daemon=True).start()
    threading.Thread(target=sink,args=(a,),daemon=True).start()
for a in dns:
    h, _, p = a.partition(":")
    threading.Thread(target=udp,args=(h,int(p or 53)),daemon=True).start()
    threading.Thread(target=tcp,args=(h,int(p or 53)),daemon=True).start()
threading.Event().wait()
"""
V6_SERVER = r"""
import socket
s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("fd21::1",80)); s.listen(8)
while True:
    c,a=s.accept(); c.sendall(("V6 from "+a[0]).encode()); c.close()
"""
CLIENT = r"""
import socket,sys
dst, src, port, kind = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
s=socket.socket(fam, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM); s.settimeout(2.5)
if src != "-" and (":" in src) == (":" in dst): s.bind((src, 0))
try:
    s.connect((dst, port))
    if kind == "udp": s.send(b"q")
    print(s.recv(100).decode() or "EMPTY")
except OSError as e: print("FAIL", type(e).__name__, e.errno)
"""
CLIENT_HELLO = r"""
import socket,ssl,sys
ip,name=sys.argv[1],sys.argv[2]
i,o=ssl.MemoryBIO(),ssl.MemoryBIO(); obj=ssl.create_default_context().wrap_bio(i,o,server_hostname=name)
try: obj.do_handshake()
except ssl.SSLWantReadError: pass
s=socket.socket(); s.settimeout(5); s.bind((sys.argv[3] if len(sys.argv)>3 else "10.8.1.2",0))
try:
    s.connect((ip,443)); s.sendall(o.read()); print(s.recv(100).decode() or "EMPTY")
except OSError as e: print("FAIL", type(e).__name__)
"""
CLIENT_QUIC = r"""
import socket,sys
ip,path=sys.argv[1],sys.argv[2]
ds=[bytes.fromhex(l) for l in open(path).read().split()][:2]
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
s.bind((sys.argv[3] if len(sys.argv)>3 else "10.8.1.2",0)); s.connect((ip,443))
try:
    for d in ds: s.send(d)
    print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__)
"""
CLIENT_SPEED = r"""
import socket,sys,time
src=sys.argv[2] if len(sys.argv)>2 else None
s=socket.create_connection((sys.argv[1],9000),timeout=5,source_address=(src,0) if src else None); f=s.makefile("rb")
t=time.monotonic()+1.0
while time.monotonic()<t: f.read1(262144)
n,t0=0,time.monotonic()
while time.monotonic()-t0<3: n+=len(f.read1(262144))
print(round(n*8/(time.monotonic()-t0)/1e6,2))
"""
CLIENT_UP = r"""
import socket,sys,time
s=socket.create_connection((sys.argv[1],9001),timeout=5,source_address=(sys.argv[2],0))
buf=b"y"*65536; t0=time.monotonic()
while time.monotonic()-t0<4: s.sendall(buf)
s.shutdown(socket.SHUT_WR); n,dt=s.recv(100).decode().split()
print(round(int(n)*8/float(dt)/1e6,2))
"""
QUIC_V1 = os.path.join(HERE, "fixtures", "quic-chromium153-v1.hex")


# --------------------------------------------------------------------------------------------- сеть
def run(*cmd, check=True, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {(p.stderr or p.stdout).strip()}")
    return p


def sh(ns, *cmd, check=False, **kw):
    return run("nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd, check=check, **kw)


def nft(ns, text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False, dir=TMP) as f:
        f.write(text)
    p = sh(ns, "nft", "-f", f.name)
    assert p.returncode == 0, p.stderr


def sysctl(ns, key, val):
    sh(ns, "sysctl", "-qw", f"{key}={val}", check=True)


def move(ifn, ns, name):
    run("ip", "link", "set", ifn, "netns", ns)
    sh(ns, "ip", "link", "set", ifn, "name", name, check=True)


def addr(ns, ifn, *addrs):
    for a in addrs:
        sh(ns, "ip", "addr", "add", a, "dev", ifn, check=True)
    sh(ns, "ip", "link", "set", ifn, "up", check=True)


def link_names(kind):
    """Интерфейс связи (маршрутизатора, входа): macvlan — eth1, как даёт Docker; запасной способ — мост awlink0 в
    маршрутизаторе и конец пары awlink0 во входе (routernet.ensure_veth)."""
    return ("eth1", "eth1") if kind == "macvlan" else (routernet.VETH_NAME, routernet.VETH_NAME)


def setup(kind):
    for n in NS:
        run("ip", "netns", "del", n, check=False)
        run("ip", "netns", "add", n)
        sh(n, "ip", "link", "set", "lo", "up", check=True)
    for a, b in (("t_c0", "t_awg0"), ("t_ie", "t_j0"), ("t_re", "t_i0"), ("t_ex", "t_u0"), ("t_w0", "t_awgw0"),
                 ("t_we", "t_k0")):
        run("ip", "link", "del", a, check=False)
        run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
    for ifn, ns, name in (("t_c0", "cli", "c0"), ("t_awg0", "inp", "awg0"), ("t_ie", "inp", "eth0"), ("t_j0", "inet", "j0"),
                          ("t_re", "rtr", "eth0"), ("t_i0", "inet", "i0"), ("t_ex", "rtr", "awgr1"), ("t_u0", "up1", "u0"),
                          ("t_w0", "wcl", "w0"), ("t_awgw0", "wgi", "awgw0"), ("t_we", "wgi", "eth0"), ("t_k0", "inet", "k0")):
        move(ifn, ns, name)
    if kind == "macvlan":
        # как Docker для macvlan без родителя: пустой интерфейс-родитель на «хосте», дети — в контейнерах, режим bridge
        sh("lnk", "ip", "link", "add", "dm0", "type", "dummy", check=True)
        sh("lnk", "ip", "link", "set", "dm0", "up", check=True)
        for x, ns in (("t_lr", "rtr"), ("t_li", "inp"), ("t_lw", "wgi")):
            sh("lnk", "ip", "link", "add", x, "link", "dm0", "type", "macvlan", "mode", "bridge", check=True)
            sh("lnk", "ip", "link", "set", x, "netns", ns, check=True)
            sh(ns, "ip", "link", "set", x, "name", "eth1", check=True)
    # запасной способ (veth): мост и пары кладёт сама панель — routernet.ensure_veth в scenario, когда есть процессы сетей

    addr("cli", "c0", "10.8.1.2/24", "10.8.1.3/24")
    sh("cli", "ip", "route", "add", "default", "via", "10.8.1.1", check=True)
    sh("cli", "ip", "-6", "addr", "add", "fd08::2/64", "dev", "c0", "nodad", check=True)
    sh("cli", "ip", "-6", "route", "add", "default", "via", "fd08::1", check=True)

    addr("inp", "awg0", "10.8.1.1/24")
    sh("inp", "ip", "-6", "addr", "add", "fd08::1/64", "dev", "awg0", "nodad", check=True)
    addr("inp", "eth0", "172.21.0.2/24")
    sh("inp", "ip", "-6", "addr", "add", "fd21::2/64", "dev", "eth0", "nodad", check=True)
    sh("inp", "ip", "route", "add", "default", "via", "172.21.0.1", check=True)
    sh("inp", "ip", "-6", "route", "add", "default", "via", "fd21::1", check=True)
    if kind == "macvlan":
        addr("inp", "eth1", f"{LAY['awg']}/{LAY['prefix']}")
    sysctl("inp", "net.ipv4.ip_forward", 1)
    sysctl("inp", "net.ipv6.conf.all.forwarding", 1)
    for k in ("all", "default", "awg0", "eth0", *(("eth1",) if kind == "macvlan" else ())):
        sysctl("inp", f"net.ipv4.conf.{k}.rp_filter", 1)        # строгая проверка обратного пути, как у многих хостингов
    # «чужой» NAT приложения AmneziaVPN: MASQUERADE клиентов в любой свой интерфейс (eth0 и eth1)
    nft("inp", "table ip amnezia {\n chain post {\n  type nat hook postrouting priority 100; policy accept;\n"
               f"  ip saddr {SUBNET} masquerade\n }}\n}}\n")

    addr("rtr", "eth0", "172.20.0.2/24")
    sh("rtr", "ip", "route", "add", "default", "via", "172.20.0.1", check=True)
    if kind == "macvlan":
        addr("rtr", "eth1", f"{LAY['router']}/{LAY['prefix']}")
    addr("rtr", "awgr1", "169.254.200.1/32")
    for k, v in (("net.ipv4.ip_forward", 1), ("net.ipv4.conf.all.src_valid_mark", 1),
                 ("net.ipv4.conf.all.rp_filter", 2), ("net.ipv4.conf.default.rp_filter", 2)):
        sysctl("rtr", k, v)                       # то, что Docker ставит маршрутизатору (routernet.router_body)

    # вход WireGuard: свой контейнер панели, создан с мягкой проверкой обратного пути и пересылкой (wginput.create_body);
    # своего NAT у него нет вовсе — его клиенты без стража ушли бы своей сетью входа с адресом клиента
    addr("wcl", "w0", "10.8.2.2/24", "10.8.2.3/24")
    sh("wcl", "ip", "route", "add", "default", "via", "10.8.2.1", check=True)
    sh("wcl", "ip", "-6", "addr", "add", "fd09::2/64", "dev", "w0", "nodad", check=True)
    sh("wcl", "ip", "-6", "route", "add", "default", "via", "fd09::1", check=True)
    addr("wgi", "awgw0", "10.8.2.1/24")
    sh("wgi", "ip", "-6", "addr", "add", "fd09::1/64", "dev", "awgw0", "nodad", check=True)
    addr("wgi", "eth0", "172.22.0.2/24")
    sh("wgi", "ip", "-6", "addr", "add", "fd22::2/64", "dev", "eth0", "nodad", check=True)
    sh("wgi", "ip", "route", "add", "default", "via", "172.22.0.1", check=True)
    sh("wgi", "ip", "-6", "route", "add", "default", "via", "fd22::1", check=True)
    if kind == "macvlan":
        addr("wgi", "eth1", f"{LAY['wg']}/{LAY['prefix']}")
    for k, v in (("net.ipv4.ip_forward", 1), ("net.ipv6.conf.all.forwarding", 1), ("net.ipv4.conf.all.rp_filter", 2),
                 ("net.ipv4.conf.default.rp_filter", 2)):
        sysctl("wgi", k, v)

    addr("inet", "i0", "172.20.0.1/24")
    addr("inet", "j0", "172.21.0.1/24", f"{AMN_DNS}/24")
    addr("inet", "k0", "172.22.0.1/24")
    sh("inet", "ip", "-6", "addr", "add", "fd21::1/64", "dev", "j0", "nodad", check=True)
    sh("inet", "ip", "-6", "addr", "add", "fd22::1/64", "dev", "k0", "nodad", check=True)
    sh("inet", "ip", "-6", "route", "add", "fd08::/64", "via", "fd21::2", check=True)
    sh("inet", "ip", "-6", "route", "add", "fd09::/64", "via", "fd22::2", check=True)
    sh("inet", "ip", "route", "add", WG_SUBNET, "via", "172.22.0.2", check=True)    # «интернет» ответил бы и мимо
    addr("up1", "u0")
    for ns in ("inet", "up1"):
        for t in TARGETS.values():
            sh(ns, "ip", "addr", "add", f"{t}/32", "dev", "lo", check=True)
    sh("up1", "ip", "route", "add", "10.8.1.3/32", "dev", "u0", check=True)
    sh("up1", "ip", "route", "add", "169.254.200.1/32", "dev", "u0", check=True)
    mac = json.loads(sh("rtr", "ip", "-j", "link", "show", "awgr1", check=True).stdout)[0]["address"]
    sh("up1", "ip", "neigh", "add", "10.8.1.3", "lladdr", mac, "dev", "u0", "nud", "permanent", check=True)
    # каждый пакет из своей сети входа в «интернет» — мимо маршрутизатора; DNS приложения — отдельно. Счётчики по порядку:
    # [DNS приложения, вход AmneziaWG, вход WireGuard, через маршрутизатор с адресом клиента, IPv6 входа AmneziaWG, IPv6 входа
    # WireGuard]. Четвёртый (Я13б.10): у «интернета» нет дороги назад к клиенту, и такая утечка выглядела отказом
    nft("inet", "table ip leak {\n chain c {\n  type filter hook prerouting priority -300; policy accept;\n"
                f'  iifname "j0" ip daddr {AMN_DNS} udp dport 53 counter accept\n'
                f'  iifname "j0" ip saddr != 172.21.0.1 counter\n'
                f'  iifname "k0" ip saddr != 172.22.0.1 counter\n'
                f'  iifname "i0" ip saddr {{ 10.8.1.0/24, {WG_SUBNET} }} counter\n }}\n}}\n'
                "table ip6 leak6 {\n chain c {\n  type filter hook prerouting priority -300; policy accept;\n"
                '  iifname "j0" meta l4proto tcp counter\n'
                '  iifname "k0" meta l4proto tcp counter\n }\n}\n')

    procs = [bg("inet", sys.executable, "-c", SERVER, "DIRECT", ",".join(TARGETS.values()), f"8.8.8.8,{AMN_DNS}"),
             bg("up1", sys.executable, "-c", SERVER, "UP1", ",".join(TARGETS.values()), "8.8.8.8"),
             bg("inet", sys.executable, "-c", V6_SERVER),
             # клиенты сами слушают: клиент AmneziaWG и клиент WireGuard не должны дотянуться друг до друга
             bg("cli", sys.executable, "-c", SERVER, "AWG-CLIENT", "10.8.1.2", ""),
             bg("wcl", sys.executable, "-c", SERVER, "WG-CLIENT", "10.8.2.2", "")]
    time.sleep(0.7)
    return procs


def bg(ns, *cmd, env=None):
    return subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd], stdout=subprocess.DEVNULL,
                            stderr=open(os.path.join(TMP, f"{ns}-{len(os.listdir(TMP))}.log"), "w"),
                            env={**os.environ, **(env or {})})


_BASE = [0, 0, 0, 0, 0, 0]


def _counters():
    p = sh("inet", "nft", "-j", "list", "ruleset")
    out = []
    for x in json.loads(p.stdout or "{}").get("nftables", []):
        r = x.get("rule")
        if r and r.get("table") in ("leak", "leak6"):
            out += [e["counter"]["packets"] for e in r["expr"] if "counter" in e]
    return out


def leaks():
    """Пакеты в «интернет» с прошлого reset_leaks: [DNS приложения, вход AmneziaWG (IPv4), вход WireGuard (IPv4), из
    маршрутизатора с адресом клиента, IPv6 входа AmneziaWG, IPv6 входа WireGuard]."""
    return [a - b for a, b in zip(_counters(), _BASE)]


def reset_leaks():
    # «nft reset counters» сбрасывает только именованные счётчики, а у нас — счётчики правил: считать от отметки
    _BASE[:] = _counters()


# --------------------------------------------------------------------------------------------- цели панели
class Srv(system.ContainerTarget):
    """Вход: «контейнер AmneziaWG» — процесс в пространстве inp; файлы — во временной папке."""

    def __init__(self, pid, own, started):
        super().__init__("amnezia-awg2", pid, "awg0", os.path.join(SRV_DIR, "awg0.conf"), started)
        self._own = own

    def host_path(self, p):
        return p


class WSrv(system.WgTarget):
    """Вход WireGuard: «контейнер awg-router-wg» — процесс в пространстве wgi; файлы — во временной папке. Свой контейнер
    панели (start.sh со стражем): файл стража панель пишет и ставит его сама."""
    _own = True
    _guard_cap = True

    def __init__(self, pid, started):
        super().__init__(config.WG_NAME, pid, config.WG_IFACE, os.path.join(WG_DIR, "awgw0.conf"), started)

    def host_path(self, p):
        return p


class Rtr(system.RouterTarget):
    def host_path(self, p):
        return RTR_FS + p


def holder(ns):
    return subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", "sleep", "100000"])


def engine():
    """Engine без __init__ — то, что нужно стражу и адресу готовности (как в юнит-тестах этапа 2.1)."""
    e = Engine.__new__(Engine)
    e._dock = (time.time(), [], [])
    e.event = lambda *a, **k: None
    e.dns_state = None
    return e


def router_rules(t, gp, cps=None, alive=True, dns_to=None, sniff=None, quic=False, labels=False, docker=None):
    """Правила панели в маршрутизаторе, как их ставит build_ruleset (link= из Engine.link_info), и ip rule выхода."""
    link = Engine.link_info(t)
    nft("rtr", nftgen.generate(t.iface, LISTS, UPS if alive else [], gp, cps or {}, sniff, labels=labels,
                               dns_to=dns_to, quic=quic, link=link, docker=docker, groups=Engine.proto_groups(t)))
    table = config.TABLE_BASE + 1
    if f"fwmark {hex(nftgen.mark_for(1))}" not in sh("rtr", "ip", "rule", "show").stdout:
        sh("rtr", "ip", "rule", "add", "fwmark", hex(nftgen.mark_for(1)), "table", str(table),
           "priority", str(config.RULE_PRIO_BASE + 1), check=True)
    sh("rtr", "ip", "route", "replace", "unreachable", "default", "table", str(table), "metric", "4096", check=True)
    if alive:                       # туннель лежит — панель тоже не ставит маршрут в него (check=False)
        sh("rtr", "ip", "route", "replace", "default", "dev", "awgr1", "table", str(table))


# --------------------------------------------------------------------------------------------- проверки
RESULTS = []


def check(label, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'OK ' if ok else 'BAD'} {label}" + ("" if ok else f"   [{detail}]"))
    return ok


def probe(dst, src="10.8.1.2", port=80, kind="tcp", ns="cli"):
    return sh(ns, sys.executable, "-c", CLIENT, dst, src, str(port), kind, timeout=15).stdout.strip()


def expect(label, dst, want, **kw):
    got = probe(TARGETS.get(dst, dst), **kw)
    return check(f"{label:70} → {got}", got.startswith(want), got)


def wexpect(label, dst, want, src="10.8.2.2", **kw):
    """Клиент WireGuard (wcl)."""
    return expect(label, dst, want, src=src, ns="wcl", **kw)


def no_leak(label):
    time.sleep(0.2)
    n = leaks()
    return check(f"{label}: мимо маршрутизатора — 0 пакетов (свои сети входов {n})", len(n) == 6 and not any(n[1:]), n)


def scenario(kind):
    print(f"\n===== связь: {kind}")
    procs = setup(kind)
    rl, il = link_names(kind)
    hold = []
    try:
        os.makedirs(SRV_DIR, exist_ok=True)
        os.makedirs(WG_DIR, exist_ok=True)
        os.makedirs(RTR_FS + routernet.ROUTER_DIR, exist_ok=True)
        with open(os.path.join(SRV_DIR, "awg0.conf"), "w") as f:
            f.write("[Interface]\nAddress = 10.8.1.1/24\nListenPort = 51820\nPrivateKey = x\n")
        p_in, p_rt, p_wg = holder("inp"), holder("rtr"), holder("wgi")
        hold += [p_in, p_rt, p_wg]
        if kind == "veth":
            # запасной способ: мост в маршрутизаторе и пара от каждого входа — настоящий код панели
            routernet.ensure_veth(LAY, p_rt.pid, p_in.pid, "awg")
            routernet.ensure_veth(LAY, p_rt.pid, p_wg.pid, "wg")
            ln = json.loads(sh("rtr", "ip", "-d", "-j", "link", "show", check=True).stdout)
            br = {x["ifname"]: x for x in ln}
            check("запасной способ: в маршрутизаторе мост, к нему порты обоих входов",
                  (br.get(rl, {}).get("linkinfo") or {}).get("info_kind") == "bridge"
                  and {n for n, x in br.items() if x.get("master") == rl} == {"awlpawg", "awlpwg"}, sorted(br))
            for ns, ip in (("inp", LAY["awg"]), ("wgi", LAY["wg"])):
                a = sh(ns, "ip", "-4", "addr", "show", "dev", il).stdout
                check(f"запасной способ: у входа {ns} свой конец {il} со своим адресом", f"{ip}/" in a, a)
        srv = Srv(p_in.pid, own=True, started="s1")
        t = Rtr(config.ROUTER_NAME, p_rt.pid, rl, "r1", srv, dict(LAY))
        e = engine()

        # 0. без стража у входа есть своя дорога в интернет — тест её видит (иначе «0 пакетов» ничего не значил бы)
        reset_leaks()
        check("без стража клиент уходит своей сетью входа (тест видит утечку)",
              probe("8.8.8.8").startswith("DIRECT from 172.21.0.2"))
        check("без стража IPv6 клиента уходит своей сетью входа (тест видит утечку)",
              probe("fd21::1", src="-").startswith("V6 from"))
        n = leaks()
        check("…и счётчики обеих дорог входа AmneziaWG её видят", n[1] > 0 and n[4] > 0, n)
        reset_leaks()

        # 1. «перезагрузка»: свой контейнер — страж из файла рядом с конфигом (start.sh), маршрутизатор — router.sh. Свой
        # контейнер установщик создаёт с мягкой проверкой обратного пути (--sysctl): ответы приходят из связи, а дорога
        # в интернет у входа — своя сеть
        sysctl("inp", "net.ipv4.conf.all.rp_filter", 2)
        guard_file = routernet.guard_ruleset("awg0", LAY, SUBNET)
        with open(os.path.join(SRV_DIR, routernet.GUARD_NAME.format(iface="awg0")), "w") as f:
            f.write(guard_file)
        with open(os.path.join(SRV_DIR, routernet.GUARD6_NAME.format(iface="awg0")), "w") as f:
            f.write(routernet.guard6_ruleset("awg0"))
        start = bg("inp", "bash", os.path.join(ROOT, "awg-server", "start.sh"), env={"AWGR_AWG_DIR": SRV_DIR})
        hold.append(start)
        time.sleep(1.5)
        gt = sh("inp", "nft", "list", "table", "ip", routernet.GUARD_TABLE)
        check("start.sh: страж из файла встал (rt ip nexthop на адрес готовности)",
              gt.returncode == 0 and f"rt ip nexthop {LAY['ready']}" in gt.stdout, gt.stderr)
        rules = sh("inp", "ip", "rule", "show").stdout
        check("start.sh: от клиентов — своя таблица стража", f"lookup {routernet.GUARD_RT}" in rules, rules)
        expect("страж есть, маршрутизатора нет: клиенту некуда идти", "foreign", "FAIL")
        check("страж есть, маршрутизатора нет: IPv6 клиента — отказ", probe("fd21::1", src="-").startswith("FAIL"))
        no_leak("до маршрутизатора")

        # файл маршрутизатора «до панели»: как _save_router_hold (выход ещё без туннеля — блок; «Напрямую» — работает)
        gp = {"rules": [(["ru"], "direct")], "default": 1}
        rdir = RTR_FS + routernet.ROUTER_DIR
        with open(rdir + "/awgr-hold.nft", "w") as f:
            f.write(nftgen.generate(routernet.LINK_TOKEN, LISTS, [], gp, {}, None, sni_wait=True,
                                    link=Engine.link_info(t)))
        with open(rdir + "/routes", "w") as f:
            f.write(routernet.routes_text([(SUBNET, LAY["awg"])]))
        env = {"AWGR_DIR": rdir, "AWGR_LINK_IP": LAY["router"], "AWGR_READY_IP": LAY["ready"],
               "AWGR_LINK_PREFIX": str(LAY["prefix"])}
        # сначала — правила не встают (файл испорчен): адреса готовности нет, трафику некуда идти
        with open(rdir + "/awgr-hold.nft") as f:
            good = f.read()
        with open(rdir + "/awgr-hold.nft", "w") as f:
            f.write(good.replace("table ip awgr {", "table ip awgr { broken"))
        mac0 = json.loads(sh("rtr", "ip", "-j", "link", "show", rl, check=True).stdout)[0]["address"]
        bad = bg("rtr", "bash", os.path.join(ROOT, "awg-server", "router.sh"), env=env)
        time.sleep(1.5)
        a = sh("rtr", "ip", "-4", "addr", "show", "dev", rl).stdout
        check("router.sh: правила не встали — адреса готовности нет", LAY["ready"] not in a, a)
        expect("правила маршрутизатора не встали: клиенту некуда идти", "foreign", "FAIL")
        bad.kill()
        bad.wait()
        sh("rtr", "nft", "flush", "ruleset")
        with open(rdir + "/awgr-hold.nft", "w") as f:
            f.write(good)
        rsh = bg("rtr", "bash", os.path.join(ROOT, "awg-server", "router.sh"), env=env)
        hold.append(rsh)
        time.sleep(1.5)
        a = sh("rtr", "ip", "-4", "addr", "show", "dev", rl).stdout
        tab = sh("rtr", "nft", "list", "table", "ip", "awgr").stdout
        check("router.sh: правила «до панели» встали, затем адрес готовности", LAY["ready"] in a and "c_link" in tab,
              a)
        check("router.sh: маршрут к клиентам через вход", f"10.8.1.0/24 via {LAY['awg']}" in
              sh("rtr", "ip", "route", "show").stdout)
        mac1 = json.loads(sh("rtr", "ip", "-j", "link", "show", rl, check=True).stdout)[0]["address"]
        # проверка Ф, Ф1-02: Docker до 28 даёт связи прежний адрес оборудования — вход слал бы на него трафик до правил
        check(f"router.sh: у связи новый адрес оборудования ({mac0} → {mac1})", mac1 != mac0 and mac1.startswith("02:"),
              mac1)
        expect("до панели: выход без туннеля — блок, а не мимо", "foreign", "FAIL")
        expect("до панели: правило «Напрямую» (RU) работает — адрес маршрутизатора", "russian", "DIRECT from 172.20.0.2")
        no_leak("до панели")

        # 2. панель: страж (свой контейнер — файл и сразу в сеть), правила, адрес готовности — после них
        st = {"settings": {"panel_dns": False}}
        # проверка снова строгая (контейнер AmneziaWG, созданный не панелью, — без нашего --sysctl): панель смягчает её сама
        sysctl("inp", "net.ipv4.conf.all.rp_filter", 1)
        e._sync_guard(t, st)
        rp = sh("inp", "sysctl", "-n", "net.ipv4.conf.all.rp_filter").stdout.strip()
        check(f"панель: мягкая проверка обратного пути во входе (all.rp_filter={rp})", rp == "2", rp)
        router_rules(t, gp)
        e._router_ready(t)
        expect("панель: через выход (SNAT выхода)", "foreign", "UP1 from 10.8.1.3")
        expect("панель: RU напрямую — адрес маршрутизатора, не входа", "russian", "DIRECT from 172.20.0.2")
        cps = {"10.8.1.3": {"rules": [], "default": "direct"}}
        router_rules(t, gp, cps)
        expect("чужой MASQUERADE во входе перебит: маршрутизатор различает клиентов (.2 — выход)", "foreign", "UP1")
        expect("чужой MASQUERADE во входе перебит: маршрутизатор различает клиентов (.3 — напрямую)", "foreign",
               "DIRECT from 172.20.0.2", src="10.8.1.3")
        nft("rtr", nftgen.acct_ruleset(t.iface))
        router_rules(t, gp, {"10.8.1.2": {"rules": [], "default": "direct"}})
        expect("учёт: клиент .2 напрямую", "foreign", "DIRECT")
        router_rules(t, gp)
        expect("учёт: клиент .2 через выход", "foreign", "UP1")
        ac = nftgen.parse_acct(json.loads(sh("rtr", "nft", "-j", "list", "table", "ip", nftgen.ACCT_TABLE).stdout),
                               t.iface)
        check("учёт в маршрутизаторе: клиент .2 через выход — в обе стороны", all(ac.get(("10.8.1.2", "awgr1"), [0, 0])), ac)
        check("учёт в маршрутизаторе: клиент .2 напрямую — в обе стороны", all(ac.get(("10.8.1.2", "eth0"), [0, 0])), ac)
        # с интерфейса связи маршрутизатор пропускает только подсети клиентов (c_link): сам вход своим адресом в связи
        # через маршрутизатор не выходит — иначе всё, что пришло из связи, считалось бы трафиком клиентов
        sh("inp", "ip", "route", "add", "8.8.4.4/32", "via", LAY["ready"], "dev", il, "onlink", check=True)
        got = sh("inp", sys.executable, "-c", CLIENT, "8.8.4.4", LAY["awg"], "80", "tcp", timeout=15).stdout.strip()
        check(f"из связи — только подсети клиентов: адрес самого входа через маршрутизатор не выходит → {got}",
              got.startswith("FAIL"), got)
        sh("inp", "ip", "route", "del", "8.8.4.4/32", check=True)
        router_rules(t, {"rules": [], "default": "block"})
        expect("«Блокировать»", "foreign", "FAIL")
        # выход упал до реакции панели: маршрут по таблице выхода — unreachable, не мимо
        router_rules(t, gp)
        sh("rtr", "ip", "link", "set", "awgr1", "down", check=True)
        expect("туннель упал до реакции панели: не мимо", "foreign", "FAIL")
        router_rules(t, {"rules": [(["ru"], "direct")], "default": "direct"}, alive=False)
        expect("резерв «Напрямую» после переключения — с адреса маршрутизатора", "foreign", "DIRECT from 172.20.0.2")
        sh("rtr", "ip", "link", "set", "awgr1", "up", check=True)
        router_rules(t, gp)                                   # выход снова работает
        expect("выход снова работает: через выход", "foreign", "UP1")
        no_leak("панель")
        # счётчик видит эту дорогу: маршрутизатор без правил пересылает с адресом клиента — ответа нет, а пакет в «интернете» есть
        sh("rtr", "nft", "delete", "table", "ip", config.NFT_TABLE, check=True)
        reset_leaks()
        expect("маршрутизатор без правил: ответа нет", "foreign", "FAIL")
        check("…а пакет с адресом клиента вышел: счётчик его видит", leaks()[3] > 0, leaks())
        router_rules(t, gp)
        reset_leaks()

        # 3. страж: только на адрес готовности — подменённая дорога (прямо на адрес маршрутизатора) — отказ
        sh("inp", "ip", "route", "replace", "default", "via", LAY["router"], "dev", il, "onlink", "table",
           str(routernet.GUARD_RT), check=True)
        expect("страж: дорога не на адрес готовности — отказ", "foreign", "FAIL")
        sh("inp", "ip", "route", "replace", "default", "via", LAY["ready"], "dev", il, "onlink", "table",
           str(routernet.GUARD_RT), check=True)
        # адреса готовности нет (маршрутизатор перезапущен, правил ещё нет) — некуда идти
        sh("rtr", "ip", "addr", "del", f"{LAY['ready']}/{LAY['prefix']}", "dev", rl, check=True)
        sh("inp", "ip", "neigh", "flush", "dev", il)
        expect("адреса готовности нет: ничего не проходит", "foreign", "FAIL")
        e._router_ready(t)
        expect("адрес готовности вернулся (панель): снова через выход", "foreign", "UP1")
        no_leak("адрес готовности")
        small_tunnel(e, t, st)

        # 4. DNS на сервере: страж перенаправляет порт 53 к DNS на сервере в маршрутизаторе; DoT и DoQ — отказ
        dnsp = bg("rtr", sys.executable, "-c", SERVER, "DNS-PANEL", "", LAY["router"])
        hold.append(dnsp)
        time.sleep(0.5)
        st = {"settings": {"panel_dns": True}}
        e._sync_guard(t, st)
        gt = sh("inp", "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
        check("страж с «DNS на сервере»: перенаправление 53 к маршрутизатору", f"dnat to {LAY['router']}:53" in gt, gt)
        for default, how in ((1, "через выход"), ("direct", "напрямую")):
            router_rules(t, {"rules": [(["ru"], "direct")], "default": default}, dns_to=LAY["router"])
            for k in ("udp", "tcp"):
                expect(f"DNS на сервере, {how}: 8.8.8.8 ({k}) отвечает DNS на сервере, видит клиента", "8.8.8.8",
                       "DNS-PANEL from 10.8.1.2", port=53, kind=k)
            expect(f"DNS на сервере, {how}: частная сеть — тоже он", "192.168.77.1", "DNS-PANEL from 10.8.1.2",
                   port=53, kind="udp")
            expect(f"DNS на сервере, {how}: DoT (TCP 853) — отказ", "foreign", "FAIL ConnectionRefused", port=853)
            expect(f"DNS на сервере, {how}: DoQ (UDP 853) — отказ", "foreign", "FAIL ConnectionRefused", port=853,
                   kind="udp")
        no_leak("DNS на сервере")

        # 5. контейнер не панелью без «DNS на сервере»: DNS приложения (AmneziaDNS) — из входа напрямую, только порт 53
        srv2 = Srv(p_in.pid, own=False, started="s2")          # «вход перезапущен» (новый ключ) и он не панели
        t2 = Rtr(config.ROUTER_NAME, p_rt.pid, rl, "r1", srv2, dict(LAY))
        e._dock = (time.time(), ["172.21.0.0/24"], [AMN_DNS])
        router_rules(t2, gp)
        e._sync_guard(t2, {"settings": {"panel_dns": False}})
        reset_leaks()
        expect("не панелью: DNS приложения (AmneziaDNS) — напрямую из входа", AMN_DNS, "DIRECT from 172.21.0.2",
               port=53, kind="udp")
        expect("не панелью: к адресу AmneziaDNS не DNS (TCP 80) — отказ, не мимо", AMN_DNS, "FAIL")
        expect("не панелью: остальное — через маршрутизатор (выход)", "foreign", "UP1")
        n = leaks()
        check(f"не панелью: из своей сети входа ушёл только DNS приложения ({n})", n[0] >= 1 and not any(n[1:]), n)
        e._dock = (time.time(), [], [])
        e._sync_guard(t, {"settings": {"panel_dns": False}})       # снова свой контейнер (без исключения)
        reset_leaks()

        # 6. правила по доменам и QUIC: посредник (настоящий sniproxy.py) слушает адрес маршрутизатора в связи
        dom = {"rules": [], "default": "direct", "domain": [(["dvid"], 1), (["dq"], 1)]}
        sni = start_sni(dom)
        hold.append(sni)
        q = quic_ok()
        router_rules(t, dom, sniff=config.SNI_PROXY_PORT, quic=q)
        got = hello("8.8.8.8", "foreign.test")
        check(f"правила по доменам: сайт из правила — через выход (посредник на адресе маршрутизатора) → {got}",
              got.startswith("UP1"), got)
        got = hello("8.8.8.8", "other.test")
        check(f"правила по доменам: сайт не из правила — напрямую → {got}", got.startswith("DIRECT from 172.20.0.2"), got)
        if q:
            got = sh("cli", sys.executable, "-c", CLIENT_QUIC, "8.8.8.8", QUIC_V1, timeout=20).stdout.strip()
            check(f"QUIC: сайт из правила — через выход (очередь в маршрутизаторе) → {got}", got.startswith("UP1"), got)
        else:
            print("    (QUIC пропущен: в ядре нет nft_queue)")
        sni.kill()
        sni.wait()
        router_rules(t, dom, sniff=None)                     # посредника нет при работающей панели — как раньше
        no_leak("правила по доменам")

        # 7. ограничение скорости клиентов — очереди на интерфейсе связи маршрутизатора
        router_rules(t, {"rules": [], "default": "direct"})
        free = speed()
        pl = shaping.plan(t.iface, {"down": 5}, {}, [])
        for dev, cmds in pl["roots"].items():
            batch = os.path.join(TMP, f"tc-{dev}.batch")
            with open(batch, "w") as f:
                f.write("\n".join(cmds) + "\n")
            if dev not in sh("rtr", "ip", "link", "show").stdout:
                sh("rtr", "ip", "link", "add", dev, "type", "ifb", check=True)
                sh("rtr", "ip", "link", "set", dev, "up", check=True)
            r = sh("rtr", "tc", "-batch", batch)
            check(f"очередь tc на {dev} встала", r.returncode == 0, r.stderr)
        lim = speed()
        check(f"ограничение скорости на связи: {free} → {lim} Мбит/с при пределе 5", 0 < lim <= 5 * 1.25 and free > lim * 2,
              (free, lim))
        sh("rtr", "tc", "qdisc", "del", "dev", t.iface, "root")
        no_leak("ограничение скорости")

        # 8. нет связи: start.sh без интерфейса связи — страж закрыт, никуда (контейнер не подключён к связи)
        start.kill()
        start.wait()
        sh("inp", "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
        sh("inp", "ip", "addr", "flush", "dev", il, check=True)
        s2 = bg("inp", "bash", os.path.join(ROOT, "awg-server", "start.sh"), env={"AWGR_AWG_DIR": SRV_DIR})
        hold.append(s2)
        time.sleep(1.5)
        gt = sh("inp", "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
        check("start.sh без связи: страж закрыт (пересылка от клиентов — отказ)", 'iifname "awg0" reject' in gt, gt)
        reset_leaks()
        expect("без связи: клиенту некуда идти", "foreign", "FAIL")
        no_leak("без связи")
        sh("inp", "ip", "addr", "add", f"{LAY['awg']}/{LAY['prefix']}", "dev", il, check=True)
        # тот же «контейнер», тот же ключ, а страж от start.sh — закрытый: панель замечает это сама (Щ4.08)
        e._sync_guard(t, {"settings": {"panel_dns": False}})
        expect("связь вернулась, страж от панели: клиент AmneziaWG снова через маршрутизатор («Напрямую»)", "foreign",
               "DIRECT from 172.20.0.2")
        # 8а. закрытый лёг поверх настоящего при целой связи (start.sh опоздал на одном ядре) — следующий проход возвращает
        nft("inp", routernet.closed_ruleset("awg0"))
        expect("закрытый страж поверх настоящего: клиенту некуда идти", "foreign", "FAIL")
        e._sync_guard(t, {"settings": {"panel_dns": False}})
        expect("следующий проход панели: страж снова настоящий, клиент ходит", "foreign", "DIRECT from 172.20.0.2")
        no_leak("закрытый страж поверх настоящего")

        wg_scenario(kind, e, t, p_wg, p_rt, rl, il, hold)
    finally:
        for p in procs + hold:
            p.kill()
            p.wait()
        for n in NS:
            run("ip", "netns", "del", n, check=False)
        shutil.rmtree(SRV_DIR, ignore_errors=True)
        shutil.rmtree(WG_DIR, ignore_errors=True)
        shutil.rmtree(RTR_FS, ignore_errors=True)


def small_tunnel(e, t, st):
    """3а. Туннель клиентов уже сети (1280), а у устройства за роутером-клиентом обычная карта (1500), и у входа есть своя дорога в
    интернет (проверка Я: Я4б.14, Я4б.15, Я1а.10)."""
    router_rules(t, {"rules": [], "default": "direct"})
    for k in ("ip link set awg0 mtu 1280", "sysctl -qw net.ipv4.icmp_ratelimit=0"):
        sh("inp", *k.split(), check=True)
    reset_leaks()
    v = speed()
    check(f"устройство за роутером-клиентом (карта 1500, туннель 1280): загрузка идёт — {v} Мбит/с", v > 5, v)
    got = [probe("8.8.8.8", port=9002, kind="udp") for _ in range(2)]
    check("большой ответ UDP не влез в туннель, размера маршрутизатор не знает — его нет", all(x.startswith("FAIL") for x in got), got)
    no_leak("…и «пакет велик» вход в свою сеть Docker не шлёт")
    sh("inp", "nft", "flush", "chain", "ip", routernet.GUARD_TABLE, "g_out", check=True)
    probe("8.8.8.8", port=9002, kind="udp")
    check("без g_out — шлёт: счётчик его видит", leaks()[1] > 0, leaks())
    e._guard_key = None
    e._sync_guard(t, st)
    reset_leaks()
    e._road_mtu = {LAY["awg"]: 1280}        # у панели — из /sys входа; здесь /sys — самой машины (на Docker — container_e2e.py)
    e._router_ready(t)
    rt = sh("rtr", "ip", "route", "show", SUBNET).stdout
    check("маршрут к клиентам знает размер туннеля", "mtu lock 1280" in rt, rt)
    got = [probe("8.8.8.8", port=9002, kind="udp") for _ in range(3)][-1]
    check("сайт узнал размер от маршрутизатора: большой ответ доходит", got.startswith("xxx"), got)
    got = sh("rtr", sys.executable, "-c", CLIENT, "10.8.1.2", "-", "80", "tcp", timeout=15).stdout.strip()
    check(f"маршрутизатор — к прокси на устройстве клиента → {got}", got == f"AWG-CLIENT from {LAY['router']}", got)
    no_leak("узкий туннель")
    sh("inp", "ip", "link", "set", "awg0", "mtu", "1500", check=True)
    e._road_mtu = {}
    e._router_ready(t)
    router_rules(t, {"rules": [(["ru"], "direct")], "default": 1})


def wg_start(env_extra=None):
    """Настоящий awg-server/start.sh входа WireGuard (AWGR_PROTO=wg): страж до сервера. Конфига сервера в папке нет —
    сервер не поднимается (awgw0 здесь — veth), проверяется только страж."""
    return bg("wgi", "bash", os.path.join(ROOT, "awg-server", "start.sh"),
              env={"AWGR_PROTO": "wg", "AWGR_IFACE": config.WG_IFACE, "AWGR_AWG_DIR": WG_DIR, **(env_extra or {})})


def wg_scenario(kind, e, t, p_wg, p_rt, rl, il, hold):
    """Вход обычного WireGuard (этап 2.2): его клиенты — только через маршрутизатор, теми же правилами «По умолчанию»."""
    print(f"\n----- вход WireGuard ({kind})")
    gp = {"rules": [(["ru"], "direct")], "default": 1}
    reset_leaks()
    # 0. без стража у входа WireGuard своя дорога в интернет — с адресом клиента: своего NAT у него нет вовсе
    got = probe("8.8.8.8", src="10.8.2.2", ns="wcl")
    n = leaks()
    check(f"без стража клиент WireGuard уходит своей сетью входа (тест видит утечку) → {got} {n}",
          got.startswith("DIRECT from 10.8.2.2") and n[2] > 0, (got, n))
    got = probe("fd21::1", src="-", ns="wcl")
    n = leaks()
    check(f"без стража IPv6 клиента WireGuard уходит своей сетью входа (тест видит утечку) → {got} {n}", n[5] > 0, (got, n))
    reset_leaks()

    # 1. «перезагрузка»: файл стража рядом с конфигом — его ставит start.sh до сервера
    with open(os.path.join(WG_DIR, routernet.GUARD_NAME.format(iface=config.WG_IFACE)), "w") as f:
        f.write(routernet.guard_ruleset(config.WG_IFACE, LAY, WG_SUBNET, input_ip=LAY["wg"]))
    with open(os.path.join(WG_DIR, routernet.GUARD6_NAME.format(iface=config.WG_IFACE)), "w") as f:
        f.write(routernet.guard6_ruleset(config.WG_IFACE))
    ws = wg_start()
    hold.append(ws)
    time.sleep(1.5)
    gt = sh("wgi", "nft", "list", "table", "ip", routernet.GUARD_TABLE)
    check("start.sh (WireGuard): страж из файла встал — только на адрес готовности",
          gt.returncode == 0 and f"rt ip nexthop {LAY['ready']}" in gt.stdout and 'iifname "awgw0"' in gt.stdout,
          gt.stderr or gt.stdout[-300:])
    rules = sh("wgi", "ip", "rule", "show").stdout
    check("start.sh (WireGuard): от клиентов — своя таблица стража", f"from {WG_SUBNET} iif awgw0 lookup "
          f"{routernet.GUARD_RT}" in rules, rules)
    # правила маршрутизатора ещё без подсети WireGuard (c_link): его клиентов там нет вовсе — некуда идти, не мимо
    wexpect("маршрутизатор без подсети WireGuard: клиенту WireGuard некуда идти", "foreign", "FAIL")
    wexpect("IPv6 клиента WireGuard — отказ", "fd21::1", "FAIL", src="-")
    no_leak("WireGuard: страж есть, маршрутизатор его клиентов не знает")

    # 2. панель: вход WireGuard у цели прохода, его подсеть — в правилах и маршрутах маршрутизатора
    wsrv = WSrv(p_wg.pid, "w1")
    t.wg, t.wg_net = wsrv, WG_SUBNET
    st = {"settings": {"panel_dns": False}}
    e._sync_guard(t, st)
    router_rules(t, gp)
    e._router_ready(t)
    check("маршрутизатор: маршрут к клиентам WireGuard через вход WireGuard",
          f"{WG_SUBNET} via {LAY['wg']}" in sh("rtr", "ip", "route", "show").stdout)
    wexpect("WireGuard: через выход (SNAT выхода)", "foreign", "UP1 from 10.8.1.3")
    wexpect("WireGuard: RU напрямую — адрес маршрутизатора", "russian", "DIRECT from 172.20.0.2")
    router_rules(t, gp, {"10.8.2.3": {"rules": [], "default": "direct"}})
    wexpect("WireGuard: маршрутизатор различает клиентов (.2 — выход)", "foreign", "UP1")
    wexpect("WireGuard: маршрутизатор различает клиентов (.3 — напрямую)", "foreign", "DIRECT from 172.20.0.2",
            src="10.8.2.3")
    expect("и клиент AmneziaWG — по-прежнему через выход", "foreign", "UP1")
    got = sh("rtr", sys.executable, "-c", CLIENT, "10.8.2.2", "-", "80", "tcp", timeout=15).stdout.strip()
    check(f"маршрутизатор — к прокси на устройстве клиента WireGuard → {got}", got == f"WG-CLIENT from {LAY['router']}", got)
    # «Клиенты видят контейнеры Docker» — у каждого протокола своя галочка (этап 2.3, С10): в маршрутизаторе закрыто
    # только подсети протокола без неё. «Сеть Docker» здесь — сеть сайта RU (дорогу к ней тест видит строкой выше)
    dock = {"nets": LISTS["ru"], "dns": []}
    router_rules(t, gp, docker={**dock, "open": False, "closed": [("net", WG_SUBNET)]})
    wexpect("сети Docker закрыты только WireGuard: его клиент — отказ", "russian", "FAIL")
    expect("…а клиент AmneziaWG (галочка у AmneziaWG) — доходит", "russian", "DIRECT")
    router_rules(t, gp, docker={**dock, "open": False, "closed": [("net", "10.8.1.0/24")]})
    expect("закрыты только AmneziaWG: его клиент — отказ", "russian", "FAIL")
    wexpect("…а клиент WireGuard — доходит", "russian", "DIRECT")
    router_rules(t, gp, docker={**dock, "open": False})
    wexpect("закрыты всем (как до 1.27.0): WireGuard — отказ", "russian", "FAIL")
    expect("закрыты всем: AmneziaWG — отказ", "russian", "FAIL")
    router_rules(t, gp)
    no_leak("WireGuard: сети Docker по протоколам")
    router_rules(t, {"rules": [], "default": "block"})
    wexpect("WireGuard: «Блокировать»", "foreign", "FAIL")
    router_rules(t, gp)
    sh("rtr", "ip", "link", "set", "awgr1", "down", check=True)
    wexpect("WireGuard: туннель выхода упал до реакции панели — не мимо", "foreign", "FAIL")
    sh("rtr", "ip", "link", "set", "awgr1", "up", check=True)
    no_leak("WireGuard: панель")

    # 2б. «По умолчанию» и правила — по протоколам (этап 3.1, часть 2)
    route_by_proto(kind, t, hold)
    router_rules(t, gp)

    # 2а. скорость по протоколам (этап 2.3, часть 3): ветка на протокол на связи маршрутизатора
    speed_by_proto(kind, e, t)
    router_rules(t, gp)

    # 3. DNS на сервере — один на все протоколы (этап 2.4, часть 2б; владелец 2026-12-10 12:29): одна программа в
    # маршрутизаторе на 53 (DNS-PANEL — с шага 4), страж каждого входа ведёт порт 53 своих клиентов к ней, маршрутизатор
    # перехватывает 53 одной строкой (вторая линия), 853 закрыт клиентам обоих протоколов; поле блока WireGuard не действует
    R = LAY["router"]
    on = {"settings": {"panel_dns": True}}
    e._guard_key = e._guard_key_wg = None
    e._sync_guard(t, on)
    for ns in ("inp", "wgi"):
        gt = sh(ns, "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
        check(f"«DNS на сервере»: страж входа {ns} ведёт 53 к программе в маршрутизаторе ({R}:53)", f"dnat to {R}:53" in gt,
              gt)
    router_rules(t, gp, dns_to=e.dns_targets(t, on))
    rt = sh("rtr", "nft", "list", "chain", "ip", config.NFT_TABLE, "c_dns").stdout
    check("маршрутизатор перехватывает 53 одной строкой — клиентов всех входов", f"udp dport 53 dnat to {R}:53" in rt and "saddr" not in rt,
          rt)
    for k in ("udp", "tcp"):
        expect(f"клиент AmneziaWG, 8.8.8.8 ({k}) — DNS на сервере", "8.8.8.8", "DNS-PANEL from 10.8.1.2", port=53, kind=k)
        wexpect(f"клиент WireGuard, 8.8.8.8 ({k}) — та же программа, видит клиента", "8.8.8.8", "DNS-PANEL from 10.8.2.2",
                port=53, kind=k)
    wexpect("WireGuard, адрес сервера в VPN (10.8.2.1, как в конфиге) — она же", "10.8.2.1", "DNS-PANEL from 10.8.2.2",
            port=53, kind="udp")
    expect("AmneziaWG: DoT (TCP 853) — отказ", "foreign", "FAIL ConnectionRefused", port=853)
    wexpect("WireGuard: DoT (TCP 853) — отказ", "foreign", "FAIL ConnectionRefused", port=853)
    wexpect("WireGuard: DoQ (UDP 853) — отказ", "foreign", "FAIL ConnectionRefused", port=853, kind="udp")
    # вторая линия — правила маршрутизатора: страж WireGuard без перехвата, а запрос всё равно к программе
    e._sync_guard(t, {"settings": {"panel_dns": False}})
    wexpect("страж WireGuard без перехвата: 8.8.8.8:53 — маршрутизатор ведёт к программе", "8.8.8.8",
            "DNS-PANEL from 10.8.2.2", port=53, kind="udp")
    no_leak("DNS на сервере у клиентов обоих протоколов")

    off = {"settings": {"panel_dns": False, "wg": {"panel_dns": True}}}
    e._sync_guard(t, off)
    router_rules(t, gp, dns_to=e.dns_targets(t, off))
    for ns in ("inp", "wgi"):
        gt = sh(ns, "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
        check(f"«DNS на сервере» выключен (поле блока WireGuard не действует): страж {ns} DNS не перехватывает",
              "dnat to" not in gt, gt)
    wexpect("выключен: клиент WireGuard — не перехвачен, через выход", "8.8.8.8", "UP1 from", port=53, kind="udp")
    expect("выключен: клиент AmneziaWG — не перехвачен, через выход", "8.8.8.8", "UP1 from", port=53, kind="udp")
    wexpect("выключен: у клиента WireGuard DoT (TCP 853) не закрыт", "foreign", "UP1 from", port=853)
    router_rules(t, gp)
    no_leak("WireGuard: DNS на сервере")

    # 4. клиенты AmneziaWG и WireGuard друг друга не видят (решение владельца 2026-12-05, 2А): из связи к клиентам входа —
    # только ответы. Без таблицы стража входа WireGuard дорога есть (тест видит её): маршрутизатор ведёт к подсети входа
    expect("клиент AmneziaWG → клиент WireGuard — отказ", "10.8.2.2", "FAIL")
    wexpect("клиент WireGuard → клиент AmneziaWG — отказ", "10.8.1.2", "FAIL")
    sh("wgi", "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
    expect("без стража входа WireGuard клиент AmneziaWG дотянулся бы (тест видит дорогу)", "10.8.2.2",
           "WG-CLIENT from 10.8.1.2")
    e._guard_key_wg = None
    e._sync_guard(t, {"settings": {"panel_dns": False}})
    expect("страж снова: клиент AmneziaWG → клиент WireGuard — отказ", "10.8.2.2", "FAIL")
    no_leak("WireGuard: клиенты двух протоколов")
    # закрытый страж start.sh поверх настоящего — и у входа WireGuard (Щ4.08)
    nft("wgi", routernet.closed_ruleset(config.WG_IFACE))
    wexpect("закрытый страж входа WireGuard поверх настоящего: клиенту некуда идти", "foreign", "FAIL")
    e._sync_guard(t, {"settings": {"panel_dns": False}})
    wexpect("следующий проход панели: клиент WireGuard снова через выход", "foreign", "UP1")
    no_leak("WireGuard: закрытый страж поверх настоящего")

    if kind == "veth":
        # 5. вход WireGuard перезапущен: его пара ушла вместе с ним, пара AmneziaWG не тронута; панель кладёт его пару
        # заново, страж — на новый интерфейс
        idx = json.loads(sh("inp", "ip", "-j", "link", "show", il, check=True).stdout)[0]["ifindex"]
        sh("wgi", "ip", "link", "del", il, check=True)
        expect("пара WireGuard ушла: клиент AmneziaWG ходит", "foreign", "UP1")
        wexpect("пара WireGuard ушла: клиенту WireGuard некуда идти", "foreign", "FAIL")
        laid = routernet.ensure_veth(LAY, p_rt.pid, p_wg.pid, "wg")
        idx2 = json.loads(sh("inp", "ip", "-j", "link", "show", il, check=True).stdout)[0]["ifindex"]
        check("пара WireGuard положена заново, пара AmneziaWG та же", laid and idx2 == idx, (laid, idx, idx2))
        e._sync_guard(t, st)
        wexpect("пара WireGuard заново, страж на новом интерфейсе: снова через выход", "foreign", "UP1")
        no_leak("WireGuard: пара заново")

    # 6. нет связи: start.sh входа WireGuard без интерфейса связи — страж закрыт
    ws.kill()
    ws.wait()
    sh("wgi", "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
    sh("wgi", "ip", "addr", "flush", "dev", il, check=True)
    s2 = wg_start()
    hold.append(s2)
    time.sleep(1.5)
    gt = sh("wgi", "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
    check("start.sh (WireGuard) без связи: страж закрыт", 'iifname "awgw0" reject' in gt, gt)
    reset_leaks()
    wexpect("WireGuard без связи: клиенту некуда идти", "foreign", "FAIL")
    no_leak("WireGuard: без связи")
    s2.kill()
    s2.wait()
    sh("wgi", "ip", "addr", "add", f"{LAY['wg']}/{LAY['prefix']}", "dev", il, check=True)

    # 7. нет файла стража: у входа WireGuard нет «прежнего пути» со своим NAT — закрыт
    sh("wgi", "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
    for n in (routernet.GUARD_NAME, routernet.GUARD6_NAME):
        os.unlink(os.path.join(WG_DIR, n.format(iface=config.WG_IFACE)))
    s3 = wg_start()
    hold.append(s3)
    time.sleep(1.5)
    gt = sh("wgi", "nft", "list", "table", "ip", routernet.GUARD_TABLE).stdout
    check("start.sh (WireGuard) без файла стража: закрыт", 'iifname "awgw0" reject' in gt, gt)
    wexpect("WireGuard без файла стража: клиенту некуда идти", "foreign", "FAIL")
    no_leak("WireGuard: без файла стража")
    t.wg, t.wg_net = None, None


def route_by_proto(kind, t, hold):
    """У WireGuard своя общая политика («@wg», как её отдаёт Engine._policies): её держится и клиент, которого в правилах нет
    (панель о нём ещё не знает), а клиенты AmneziaWG — своей; выход у протокола лежит — его клиентам некуда идти, другим — есть
    куда. Правила по доменам и QUIC — посредник с политикой по подсети (net_policy)."""
    print(f"\n----- «По умолчанию» и правила по протоколам ({kind})")
    p = lambda out, *rules: {"rules": list(rules), "default": out}  # noqa: E731
    U, D = "UP1 from 10.8.1.3", "DIRECT from 172.20.0.2"
    for what, awg, wg, a, w in (("AmneziaWG — выход, WireGuard — «Напрямую»", p(1), p("direct"), U, D),
                                ("AmneziaWG — «Напрямую», WireGuard — выход", p("direct"), p(1), D, U),
                                ("AmneziaWG — выход, WireGuard — «Блокировать»", p(1), p("block"), U, "FAIL"),
                                ("AmneziaWG — «Блокировать», WireGuard — выход", p("block"), p(1), "FAIL", U)):
        router_rules(t, awg, {"@wg": wg})
        expect(f"{what}: клиент AmneziaWG", "foreign", a)
        wexpect(f"{what}: клиент WireGuard, которого нет в правилах", "foreign", w)
        wexpect(f"{what}: он же, UDP", "other", w, kind="udp", port=443)
    router_rules(t, p("direct"), {"@wg": p(1)})
    sh("rtr", "ip", "link", "set", "awgr1", "down", check=True)
    wexpect("выход WireGuard упал до реакции панели: его клиенту некуда идти, не «Напрямую»", "foreign", "FAIL")
    expect("…а клиент AmneziaWG («Напрямую») ходит", "foreign", D)
    sh("rtr", "ip", "link", "set", "awgr1", "up", check=True)
    # правило — только одному протоколу, «По умолчанию» — одно
    ru = (["ru"], "direct")
    router_rules(t, p(1), {"@wg": p(1, ru)})
    wexpect("правило «только WireGuard»: RU его клиента — напрямую", "russian", D)
    expect("…а клиента AmneziaWG — через выход", "russian", U)
    router_rules(t, p(1, ru), {"@wg": p(1)})
    expect("правило «только AmneziaWG»: RU его клиента — напрямую", "russian", D)
    wexpect("…а клиента WireGuard — через выход", "russian", U)
    # клиент WireGuard с личной политикой, совпавшей с общей AmneziaWG: своя, а не его протокола
    router_rules(t, p(1), {"@wg": p("block"), "10.8.2.3": p(1)})
    wexpect("личный выход клиента WireGuard, как у AmneziaWG: по нему", "foreign", U, src="10.8.2.3")
    wexpect("…а остальные клиенты WireGuard — «Блокировать»", "foreign", "FAIL")
    # тест видит дорогу: без строк протоколов клиент, которого нет в правилах, шёл бы как клиент AmneziaWG
    with_groups = Engine.proto_groups
    Engine.proto_groups = staticmethod(lambda _t: [])
    router_rules(t, p("direct"), {"@wg": p(1)})
    wexpect("без строк протоколов новый клиент WireGuard ушёл бы «Напрямую» (тест видит дорогу)", "foreign", D)
    Engine.proto_groups = staticmethod(with_groups)
    router_rules(t, p(1))
    no_leak("политики по протоколам")

    # правила по доменам — у одного протокола; клиента WireGuard посредник узнаёт по подсети
    dom = {"rules": [], "default": "direct", "domain": [(["dvid"], 1), (["dq"], 1)]}
    for who, awg, wg in (("WireGuard", p("direct"), dom), ("AmneziaWG", dom, p("direct"))):
        sni = start_sni(awg, {"@wg": wg})
        hold.append(sni)
        q = quic_ok()
        router_rules(t, awg, {"@wg": wg}, sniff=config.SNI_PROXY_PORT, quic=q)
        for proto, ns, src in (("AmneziaWG", "cli", "10.8.1.2"), ("WireGuard", "wcl", "10.8.2.2")):
            want = U.split()[0] if proto == who else D
            got = hello("8.8.8.8", "foreign.test", ns, src)
            check(f"правило по доменам только {who}: сайт клиента {proto} → {got}", got.startswith(want), got)
            got = hello("8.8.8.8", "other.test", ns, src)
            check(f"правило по доменам только {who}: сайт не из правила, клиент {proto} → {got}", got.startswith(D), got)
            if q:
                got = sh(ns, sys.executable, "-c", CLIENT_QUIC, "8.8.8.8", QUIC_V1, src, timeout=20).stdout.strip()
                check(f"правило по доменам только {who}: QUIC клиента {proto} → {got}", got.startswith(want), got)
        sni.kill()
        sni.wait()
    no_leak("правила по доменам по протоколам")


def quic_ok() -> bool:
    try:
        nft("rtr", "table ip qprobe {\n chain c {\n  type filter hook prerouting priority 0;\n"
                   "  udp dport 9 queue num 9 bypass\n }\n}\ndelete table ip qprobe\n")
        return True
    except AssertionError:
        return False


def start_sni(policy, cps=None):
    """Настоящий sniproxy.py в маршрутизаторе — конфиг, как его собирает Engine._sync_sni: слушает адрес маршрутизатора
    в связи (Engine.tunnel_addr у цели «маршрутизатор»), клиенты — подсеть входа; cps с «@wg» — и подсеть WireGuard со своей
    политикой (net_policy)."""
    lists = {}
    for lid, names in (("dvid", "foreign.test\n"), ("dq", "quic.test\n")):
        p = os.path.join(TMP, f"{lid}.domains")
        with open(p, "w") as f:
            f.write(names)
        lists[lid] = p
    policies, cmap = nftgen.layout(policy, cps or {}, {1})
    wgp = cmap.pop("@wg", "p_global")
    marks = nftgen.sniff_marks(policies)
    to = {"mark": nftgen.mark_for(1), "acct": "u1"}
    cfg = {"listen": LAY["router"], "port": config.SNI_PROXY_PORT, "clients": SUBNET,
           "stats": os.path.join(TMP, "sni-stats.json"), "lists": lists, "client_policy": cmap,
           "policies": {n: {"mark": m, "rules": [{"lists": l, "to": to, "qmark": nftgen.mark_for(1)}
                                                  for l, _ in policies[n]["domain"]]} for n, m in marks.items()},
           "quic": {"queue": config.QUIC_QUEUE, "pass": config.QUIC_PASS_MARK, "block": config.MARK_BLOCK}}
    if cps:
        cfg.update(client_nets=[SUBNET, WG_SUBNET], net_policy={} if wgp == "p_global" else {WG_SUBNET: wgp})
    path = os.path.join(TMP, "sni.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    p = bg("rtr", sys.executable, os.path.join(ROOT, "app", "sniproxy.py"), path)
    for _ in range(50):
        if sh("rtr", sys.executable, "-c", f"import socket; socket.create_connection(('{LAY['router']}', "
              f"{config.SNI_PROXY_PORT}), 0.3)").returncode == 0:
            break
        time.sleep(0.1)
    return p


def hello(ip, name, ns="cli", src="10.8.1.2"):
    return sh(ns, sys.executable, "-c", CLIENT_HELLO, ip, name, src, timeout=15).stdout.strip()


def speed(ns="cli", src=None, up=False):
    """Загрузка клиента (или отдача — up) в Мбит/с; ns — его пространство (cli — AmneziaWG, wcl — WireGuard)."""
    if up:
        out = sh(ns, sys.executable, "-c", CLIENT_UP, "8.8.8.8", src, timeout=30).stdout.strip()
    else:
        out = sh(ns, sys.executable, "-c", CLIENT_SPEED, "8.8.8.8", *([src] if src else []), timeout=30).stdout.strip()
    try:
        return float(out)
    except ValueError:
        return 0.0


def near(label, got, want, lo=0.5, hi=1.25):
    return check(f"{label}: {got} Мбит/с (ожидалось ≈ {want})", lo * want <= got <= hi * want, got)


def speed_by_proto(kind, e, t):
    """Скорость по протоколам (этап 2.3, часть 3; Р4, С12): очереди на связи маршрутизатора ставит настоящий
    Engine._sync_shaping — одно дерево, ветка на протокол по подсети (протокол клиента в маршрутизаторе — его подсеть).
    Клиенты AmneziaWG (cli) и WireGuard (wcl) — через настоящие входы и связь (macvlan или мост)."""
    print(f"\n----- скорость по протоколам ({kind})")
    os.makedirs(RUN_DIR, exist_ok=True)
    events = []
    e.rt, e.event = {}, (lambda lvl, m, *a, **k: events.append(str(m)))
    e.clients = [{"ip": "10.8.1.2", "public_key": "A", "proto": "awg"}, {"ip": "10.8.2.2", "public_key": "W", "proto": "wg"}]
    e.shape_state, e._shape, e._shape_key, e._shape_retry = None, {}, None, 0.0

    def shape(awg=None, wg=None, limits=None, *ivan):
        s = {"settings": {"shaping": awg} if awg else {}, "limits": limits or {}, "upstreams": [], "devices": {k: {"of": "c_ivan"} for k in ivan}}
        if wg:
            s["settings"]["wg"] = {"shaping": wg}
        e._sync_shaping(t, s)
        ok = (e.shape_state or {}).get("state") != "error"
        if not ok:
            check(f"очереди встали ({e.shape_state})", False, events[-3:])
        return ok

    router_rules(t, {"rules": [], "default": "direct"})
    shape({"down": 5})
    near("общий лимит AmneziaWG 5: его клиент", speed(), 5)
    w = speed("wcl")
    check(f"клиент WireGuard общим лимитом AmneziaWG не ограничен (до части 3 — 5): {w} Мбит/с", w > 15, w)
    shape({"down": 5}, {"down": 3})
    res = {}
    th = [threading.Thread(target=lambda n=n: res.__setitem__(n, speed(n))) for n in ("cli", "wcl")]
    [x.start() for x in th]
    [x.join() for x in th]
    near("одновременно: клиент AmneziaWG — в своей ветке 5", res.get("cli", 0), 5)
    near("одновременно: клиент WireGuard — в своей ветке 3", res.get("wcl", 0), 3)
    near("адрес подсети WireGuard без своего класса (10.8.2.3) — в ветке WireGuard", speed("wcl", "10.8.2.3"), 3)
    shape(None, {"down": 3}, {"W": {"rate_down": 1.5}})
    near("личный лимит клиента WireGuard 1,5 внутри его общего 3", speed("wcl"), 1.5)
    # клиент из двух устройств на разных протоколах (#88; этап 3.2, часть 3б): предел один, качает одно или оба
    hold = subprocess.Popen(["ip", "netns", "exec", "rtr", "sleep", "600"])
    e._split_rd, was = (None, None, 0.0), getattr(t, "pid", None)
    t.pid = hold.pid
    try:
        shape(None, None, {"c_ivan": {"rate_down": 5, "rate_up": 4}}, "A", "W")
        with exit_srv.Shares(e, t):
            near("клиент из двух устройств, предел 5: качает один телефон", speed(), 5, 0.6)
            time.sleep(1)
            for up, want in ((False, 5), (True, 4)):
                res = {}
                th = [threading.Thread(target=lambda n=n, ip=ip: res.__setitem__(n, speed(n, ip, up))) for n, ip in (("cli", "10.8.1.2"), ("wcl", "10.8.2.2"))]
                [x.start() for x in th]
                [x.join() for x in th]
                near(f"…{'отдают' if up else 'качают'} оба ({res}) — вместе", round(sum(res.values()), 2), want, 0.6, 1.25)
                check("…и ни одно не осталось без своей доли", min(res.values(), default=0) >= want * 0.2, res)
    finally:
        t.pid = was
        hold.kill()
    shape(None, {"up": 4})
    near("отдача WireGuard 4 (ifb на входе связи маршрутизатора, ветка по подсети)", speed("wcl", "10.8.2.2", up=True), 4)
    a = speed("cli", "10.8.1.2", up=True)
    check(f"отдача клиента AmneziaWG не ограничена: {a} Мбит/с", a > 12, a)
    shape()
    q = sh("rtr", "tc", "qdisc", "show").stdout
    links = sh("rtr", "ip", "-o", "link", "show").stdout
    check("ограничения сняты: наших очередей и ifb в маршрутизаторе нет", f"htb {shaping.HANDLE}:" not in q
          and "awgq" not in links, (q[-300:], links[-300:]))
    check("ошибок очередей не было", not events, events)
    no_leak("скорость по протоколам")


def c2c_scenario():
    """Проверка Ф, Ф1-04 и Ф1-07: клиенты одного сервера видят друг друга по настройке «Клиенты видят друг друга» —
    прямо во входе, мимо маршрутизатора; из связи (маршрутизатор и всё, что пошлёт через него) к клиентам — только
    ответы. Свой маленький стенд: два клиента за одним интерфейсом сервера (awg0 — мост, как один интерфейс WireGuard со
    многими клиентами; пакеты клиентов маршрутизируются через вход), вход со стражем, «маршрутизатор» в связи."""
    print("\n===== клиент к клиенту и из связи к клиентам")
    ns = ["g_a", "g_b", "g_i", "g_r"]
    for n in ns:
        run("ip", "netns", "del", n, check=False)
        run("ip", "netns", "add", n)
        sh(n, "ip", "link", "set", "lo", "up", check=True)
    for a, b in (("t_ga", "t_gia"), ("t_gb", "t_gib"), ("t_gil", "t_grl")):
        run("ip", "link", "del", a, check=False)
        run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
    for ifn, n, name in (("t_ga", "g_a", "ga0"), ("t_gb", "g_b", "gb0"), ("t_gia", "g_i", "gia"), ("t_gib", "g_i", "gib"),
                         ("t_gil", "g_i", "eth1"), ("t_grl", "g_r", "eth1")):
        move(ifn, n, name)
    sh("g_i", "ip", "link", "add", "awg0", "type", "bridge", check=True)
    for port in ("gia", "gib"):
        sh("g_i", "ip", "link", "set", port, "master", "awg0", check=True)
        sh("g_i", "ip", "link", "set", port, "up", check=True)
    addr("g_i", "awg0", "10.8.1.1/24")
    addr("g_i", "eth1", f"{LAY['awg']}/{LAY['prefix']}")
    for n, ifn, ip in (("g_a", "ga0", "10.8.1.5/32"), ("g_b", "gb0", "10.8.1.6/32")):
        addr(n, ifn, ip)
        sh(n, "ip", "route", "add", "default", "via", "10.8.1.1", "dev", ifn, "onlink", check=True)
    addr("g_r", "eth1", f"{LAY['router']}/{LAY['prefix']}", f"{LAY['ready']}/{LAY['prefix']}")
    sh("g_r", "ip", "route", "add", SUBNET, "via", LAY["awg"], check=True)
    for n in ("g_i", "g_r"):
        sysctl(n, "net.ipv4.ip_forward", 1)
        sysctl(n, "net.ipv4.conf.all.rp_filter", 2)
    procs = [bg("g_b", sys.executable, "-c", SERVER, "PEER", "10.8.1.6", ""),
             bg("g_a", sys.executable, "-c", SERVER, "CLIENT-A", "10.8.1.5", "")]
    time.sleep(0.7)

    def guard(c2c):
        nft("g_i", routernet.guard_ruleset("awg0", LAY, SUBNET, link="eth1", c2c=c2c))
        with open(os.path.join(TMP, "g.batch"), "w") as f:
            f.write("\n".join(routernet.guard_routes("awg0", LAY, SUBNET, "eth1", c2c=c2c)) + "\n")
        sh("g_i", "ip", "-force", "-batch", os.path.join(TMP, "g.batch"))

    def go(src_ns, dst, src):
        return sh(src_ns, sys.executable, "-c", CLIENT, dst, src, "80", "tcp", timeout=15).stdout.strip()
    try:
        guard(True)
        got = go("g_a", "10.8.1.6", "10.8.1.5")
        check(f"«Клиенты видят друг друга» включено: клиент → клиент → {got}", got.startswith("PEER from 10.8.1.5"), got)
        n = json.loads(sh("g_r", "ip", "-j", "-s", "link", "show", "eth1", check=True).stdout)[0]["stats64"]["rx"]["packets"]
        go("g_a", "10.8.1.6", "10.8.1.5")
        n2 = json.loads(sh("g_r", "ip", "-j", "-s", "link", "show", "eth1", check=True).stdout)[0]["stats64"]["rx"]["packets"]
        check(f"клиент → клиент — внутри входа, в маршрутизатор не ходит ({n} → {n2} пакетов в связи)", n2 - n <= 1, (n, n2))
        guard(False)
        got = go("g_a", "10.8.1.6", "10.8.1.5")
        check(f"«Клиенты видят друг друга» выключено: клиент → клиент — отказ → {got}", got.startswith("FAIL"), got)
        # из связи: клиент другого протокола приходит со своим адресом — отказ; сам маршрутизатор — можно (Я4б.15: выход SOCKS5 — прокси
        # на устройстве клиента)
        sh("g_r", "ip", "addr", "add", "10.8.2.2/32", "dev", "lo", check=True)
        sh("g_i", "ip", "route", "add", "10.8.2.0/24", "via", LAY["router"], check=True)
        for c2c in (True, False):
            guard(c2c)
            got = go("g_r", "10.8.1.5", "10.8.2.2")
            check(f"из связи к клиенту новое соединение — отказ (c2c={c2c}) → {got}", got.startswith("FAIL"), got)
            got = go("g_r", "10.8.1.5", LAY["router"])
            check(f"…а сам маршрутизатор — можно (c2c={c2c}) → {got}", got.startswith("CLIENT-A from"), got)
        sh("g_i", "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
        got = go("g_r", "10.8.1.5", "10.8.2.2")
        check(f"без стража из связи до клиента дошло бы (тест видит дорогу) → {got}", got.startswith("CLIENT-A from"), got)
    finally:
        for p in procs:
            p.kill()
        for n in ns:
            run("ip", "netns", "del", n, check=False)


def main():
    if os.geteuid() != 0:
        print("нужен root")
        return 2
    os.makedirs(RUN_DIR, exist_ok=True)
    kinds = sys.argv[1:] or ["macvlan", "veth"]
    for k in kinds:
        scenario(k)
    c2c_scenario()
    print(f"\n{sum(RESULTS)}/{len(RESULTS)} проверок пройдено")
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
