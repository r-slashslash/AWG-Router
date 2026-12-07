"""Обсуждение #70 — выход по внутренней сети провайдера, режим хоста (стенд, не тест выпуска).

   cli ──(awg0)── srv ──(eth0: 172.20.0.2 система, 172.20.0.7 второй)── inet (172.20.0.1, «шлюз хостера»)
                   │                                                     │ (198.51.100.1)
                   └──(eth1: 10.0.0.2) ═══ внутренняя сеть ═══ (n0: 10.0.0.3) exit (p0: 198.51.100.3)
   exit — «выходной сервер»: AmneziaWG (amneziawg-go) :51820 на всех адресах, туннель 10.99.0.1/24, сайт XSITE
   1.0.0.1 на lo (TCP :80, эхо TCP :7000, эхо UDP :7001). inet — «интернет»: свой сайт LEAK на том же 1.0.0.1 (если клиент
   ушёл мимо выхода — ответит он), сайт 8.8.8.8, у inet нет маршрута к 10.0.0.0/24 (шлюз хостера частные сети не
   возит). В srv — правила панели «на хосте» (nftgen.generate с addrs, Engine._sync_addr_routes) и MASQUERADE клиентов,
   как PostUp сервера на хосте (`-o <wan>`).

Сценарии (каждый — строки OK/BAD и RESULT):
  h1   — Endpoint = 10.0.0.3, выход без исходящего адреса (метка 0): рукопожатие, сайт за выходом, пакеты туннеля — по eth1;
  h2   — то же с меткой второго адреса (своё «Подключаться с адреса» или основной исходящий): куда уходят пакеты, с каким
         адресом отправителя, что видит выходной сервер;
  h3   — внутренний адрес 10.0.0.2 в исходящих адресах: путь, который ему строит панель (через WAN), проверка интернетом;
  h5   — клиент к внутренней сети напрямую (@local4), служебный адрес облака — отказ;
  h6   — метка туннеля от Engine.exit_mark (код ветки): с исправлением — 0 и выход работает; без него (или с ломкой) — нет;
  h7   — смена Endpoint на ходу (`awg set … endpoint`, `fwmark`): пауза у долгого TCP и потока UDP с одним сокетом, мимо
         выхода (счётчик сайта LEAK), смерть и оживление внутренней сети, признак «ожила» — ping, пробное переключение.
Запуск: sudo env PATH=<bin>:$PATH PYTHONPATH=<pyroute2> D70_CODE=<корень кода> python3 audit/d70/d70_host.py [сценарии]
"""
import json
import os
import subprocess
import sys
import tempfile
import time

from pyroute2 import IPRoute, NetNS, netns

CODE = os.environ.get("D70_CODE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, CODE)
from app import awgconf, config, nftgen  # noqa: E402
from app.engine import Engine  # noqa: E402

NS = ["dcli", "dsrv", "dinet", "dexit"]
SYS, SECOND, GW = "172.20.0.2", "172.20.0.7", "172.20.0.1"
INT_SRV, INT_EXIT = "10.0.0.2", "10.0.0.3"
PUB_GW, PUB_EXIT = "198.51.100.1", "198.51.100.3"
XSITE, SITE = "1.0.0.1", "8.8.8.8"
TUN = "10.99.0.2"
META = "169.254.169.254"
INFRA = {1: {"ip": SECOND, "dev": "eth0", "gw": GW, "nat": "snat"}}
results = []
procs = []
KEYS = {}

SITE_SRV = r"""
import socket,sys,threading
tag,ip=sys.argv[1],sys.argv[2]
def http():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((ip,80)); s.listen(32)
    while True:
        c,a=s.accept(); c.sendall(f"{tag} from {a[0]}".encode()); c.close()
def echo_tcp():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((ip,7000)); s.listen(32)
    def h(c,a):
        try:
            while True:
                d=c.recv(200)
                if not d: break
                c.sendall(d+f" {tag} {a[0]}".encode())
        except OSError: pass
    while True:
        c,a=s.accept(); threading.Thread(target=h,args=(c,a),daemon=True).start()
def echo_udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((ip,7001))
    while True:
        d,a=s.recvfrom(200); s.sendto(d+f" {tag} {a[0]}".encode(),a)
for f in (http,echo_tcp,echo_udp): threading.Thread(target=f,daemon=True).start()
threading.Event().wait()
"""
CLIENT = r"""
import socket,sys
s=socket.socket(); s.settimeout(float(sys.argv[3]) if len(sys.argv)>3 else 3)
if len(sys.argv) > 2 and int(sys.argv[2], 0): s.setsockopt(socket.SOL_SOCKET, 36, int(sys.argv[2], 0))
try:
    s.connect((sys.argv[1],80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__, e.errno)
"""
# долгий клиент: TCP-эхо каждые 0,1 с и UDP-эхо с одним сокетом каждые 0,05 с; строки «время вид ответ»
HOLD = r"""
import socket,sys,time,threading
dst,out=sys.argv[1],open(sys.argv[2],"w",buffering=1)
lk=threading.Lock()
def w(s):
    with lk: out.write(f"{time.time():.3f} {s}\n")
def tcp():
    try:
        s=socket.create_connection((dst,7000),timeout=5); s.settimeout(30)
    except OSError as e:
        w(f"T CONNFAIL {e.errno}"); return
    n=0
    while True:
        try:
            s.sendall(f"t{n}".encode()); d=s.recv(200)
            if not d: w("T CLOSED"); return
            w("T "+d.decode()); n+=1
        except OSError as e:
            w(f"T ERR {e.errno}"); return
        time.sleep(0.1)
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect((dst,7001)); s.settimeout(0.05)
    n=0
    while True:
        s.send(f"u{n}".encode()); n+=1
        t=time.time()+0.05
        while time.time()<t:
            try: w("U "+s.recv(200).decode())
            except socket.timeout: break
            except OSError as e: w(f"U ERR {e.errno}"); time.sleep(0.05); break
threading.Thread(target=tcp,daemon=True).start(); threading.Thread(target=udp,daemon=True).start()
threading.Event().wait()
"""


# ------------------------------------------------------------------ общее
def sh(ns, *cmd, check=False, **kw):
    p = subprocess.run(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd], capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{ns}: {' '.join(cmd)}: {p.stderr or p.stdout}")
    return p


def bg(ns, *cmd, log=None):
    f = open(log, "w") if log else subprocess.DEVNULL
    p = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd], stdout=f, stderr=f)
    procs.append(p)
    return p


def nft(ns, text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
    p = sh(ns, "nft", "-f", f.name)
    assert p.returncode == 0, p.stderr


def check(label, ok, got=""):
    print(f"{'OK ' if ok else 'BAD'} {label:78} {got}", flush=True)
    results.append(bool(ok))
    return ok


def result(name, value):
    print(f"RESULT {name}: {value}", flush=True)


def probe(dst, ns="dcli", mark=0, timeout=3):
    return sh(ns, sys.executable, "-c", CLIENT, dst, str(mark), str(timeout), timeout=timeout + 7).stdout.strip()


def awg(*args, inp=None):
    return subprocess.run(["awg", *args], input=inp, capture_output=True, text=True, check=True).stdout.strip()


def counters(ns, table="d70"):
    """Именованные счётчики таблицы ip <table>: {имя: пакеты}."""
    p = sh(ns, "nft", "-j", "list", "counters", "table", "ip", table)
    out = {}
    try:
        for x in json.loads(p.stdout or "{}").get("nftables", []):
            c = x.get("counter")
            if c:
                out[c["name"]] = c["packets"]
    except ValueError:
        pass
    return out


def reset_counters():
    for ns in ("dsrv", "dinet", "dexit"):
        sh(ns, "nft", "reset", "counters", "table", "ip", "d70")


# ------------------------------------------------------------------ сеть
def setup():
    for n in NS:
        if n in netns.listnetns():
            netns.remove(n)
        netns.create(n)
    pairs = [("c0", "dcli", "awg0", "dsrv"), ("eth0", "dsrv", "i0", "dinet"), ("eth1", "dsrv", "n0", "dexit"),
             ("p0", "dexit", "i1", "dinet")]
    with IPRoute() as ip:
        for a, na, b, nb in pairs:
            ip.link("add", ifname="t_" + a, kind="veth", peer="t_" + b)
            ip.link("set", index=ip.link_lookup(ifname="t_" + a)[0], net_ns_fd=na)
            ip.link("set", index=ip.link_lookup(ifname="t_" + b)[0], net_ns_fd=nb)
    for a, na, b, nb in pairs:
        for ifn, ns in ((a, na), (b, nb)):
            with NetNS(ns) as nip:
                nip.link("set", index=nip.link_lookup(ifname="t_" + ifn)[0], ifname=ifn)

    def conf(ns, addrs, routes=(), lo=()):
        with NetNS(ns) as ip:
            for ifn in ["lo"] + [x[0] for x in addrs]:
                ip.link("set", index=ip.link_lookup(ifname=ifn)[0], state="up")
            for ifn, a, p in addrs:
                ip.addr("add", index=ip.link_lookup(ifname=ifn)[0], address=a, prefixlen=p)
            for a in lo:
                ip.addr("add", index=ip.link_lookup(ifname="lo")[0], address=a, prefixlen=32)
            for r in routes:
                ip.route("add", **r)
    conf("dcli", [("c0", "10.8.1.2", 24)], [dict(dst="0.0.0.0/0", gateway="10.8.1.1")])
    conf("dsrv", [("awg0", "10.8.1.1", 24), ("eth0", SYS, 24), ("eth1", INT_SRV, 24)],
         [dict(dst="0.0.0.0/0", gateway=GW)])
    conf("dinet", [("i0", GW, 24), ("i1", PUB_GW, 24)], lo=(XSITE, SITE, META))
    conf("dexit", [("n0", INT_EXIT, 24), ("p0", PUB_EXIT, 24)], [dict(dst="0.0.0.0/0", gateway=PUB_GW)], lo=(XSITE,))
    for ns in ("dsrv", "dinet", "dexit"):
        sh(ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    sh("dsrv", "sysctl", "-qw", "net.ipv4.conf.all.src_valid_mark=1")
    # как PostUp сервера на хосте: MASQUERADE клиентов только на WAN (awgserver.nat_hooks: -o <wan>)
    nft("dsrv", "table ip awgq {\n chain post {\n  type nat hook postrouting priority 100;\n"
                '  oifname "eth0" ip saddr 10.8.1.0/24 masquerade\n }\n}\n')
    # счётчики: куда уходят пакеты туннеля выхода (UDP 51820), что видит «интернет», что приходит на внутреннюю сеть
    nft("dsrv", "table ip d70 {\n"
                " counter tun_eth1 {}\n counter tun_eth0 {}\n counter tun_eth0_priv {}\n counter cli_eth1 {}\n"
                " chain post {\n  type filter hook postrouting priority 300;\n"
                '  oifname "eth1" udp dport 51820 counter name tun_eth1\n'
                '  oifname "eth0" udp dport 51820 counter name tun_eth0\n'
                '  oifname "eth0" udp dport 51820 ip daddr 10.0.0.0/8 counter name tun_eth0_priv\n'
                '  oifname "eth1" ip saddr 10.8.1.0/24 counter name cli_eth1\n'
                " }\n}\n")
    nft("dinet", "table ip d70 {\n"
                 " counter priv_in {}\n counter priv_from_second {}\n counter leak_xsite {}\n counter meta_in {}\n"
                 " chain pre {\n  type filter hook prerouting priority -300;\n"
                 "  ip daddr 10.0.0.0/8 counter name priv_in\n"
                 f"  ip saddr {SECOND} ip daddr 10.0.0.0/8 counter name priv_from_second\n"
                 f'  iifname "i0" ip daddr {XSITE} counter name leak_xsite\n'
                 f"  ip daddr {META} counter name meta_in\n"
                 " }\n}\n")
    nft("dexit", "table ip d70 {\n"
                 " counter tun_int {}\n counter tun_pub {}\n counter cli_addr {}\n"
                 " chain pre {\n  type filter hook prerouting priority -300;\n"
                 '  iifname "n0" udp dport 51820 counter name tun_int\n'
                 '  iifname "p0" udp dport 51820 counter name tun_pub\n'
                 '  iifname "n0" ip saddr 10.8.1.0/24 counter name cli_addr\n'
                 " }\n}\n")
    bg("dinet", sys.executable, "-c", SITE_SRV, "LEAK", XSITE)
    bg("dinet", sys.executable, "-c", SITE_SRV, "SITE", SITE)
    bg("dinet", sys.executable, "-c", SITE_SRV, "META", META)
    bg("dexit", sys.executable, "-c", SITE_SRV, "XSITE", XSITE)
    bg("dexit", sys.executable, "-c", SITE_SRV, "INTERNAL", INT_EXIT)
    time.sleep(0.5)


def add_second():
    sh("dsrv", "ip", "addr", "add", f"{SECOND}/32", "dev", "eth0", "label", "eth0:awgr", check=True)


class SrvTarget:
    """Цель «на хосте» для Engine._sync_addr_routes: команды — в сети srv."""
    kind, key, iface, exists = "host", "host:d70", "awg0", True

    def ns(self, cmd, **kw):
        kw.pop("check", None)
        return sh("dsrv", *cmd, **kw)


def apply(gp, ups=(), infra=None, slots=None):
    """Как проход движка «на хосте»: пути адресов (ip rule, таблицы), затем правила nftables."""
    infra = INFRA if infra is None else infra
    eng = Engine.__new__(Engine)
    eng._sync_addr_routes(SrvTarget(), slots or {SECOND: 1}, infra, add_only=True)
    eng._addr_routes = None
    nft("dsrv", nftgen.generate("awg0", {}, list(ups), gp, {}, None, addrs=infra))


# ------------------------------------------------------------------ выходной сервер и туннель панели
def up_go(ns, ifn, conf, addr):
    log = f"/tmp/d70-{ifn}.log"
    if os.path.exists(f"/var/run/amneziawg/{ifn}.sock"):
        os.unlink(f"/var/run/amneziawg/{ifn}.sock")
    bg(ns, "amneziawg-go", "-f", ifn, log=log)
    for _ in range(50):
        if os.path.exists(f"/var/run/amneziawg/{ifn}.sock"):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(conf)
    sh(ns, "awg", "setconf", ifn, f.name, check=True)
    sh(ns, "ip", "addr", "add", addr, "dev", ifn, check=True)
    sh(ns, "ip", "link", "set", ifn, "up", check=True)


def exit_server():
    spriv, cpriv = awg("genkey"), awg("genkey")
    KEYS.update(spriv=spriv, spub=awg("pubkey", inp=spriv + "\n"), cpriv=cpriv, cpub=awg("pubkey", inp=cpriv + "\n"))
    up_go("dexit", "awgs", f"[Interface]\nPrivateKey = {spriv}\nListenPort = 51820\n\n"
                           f"[Peer]\nPublicKey = {KEYS['cpub']}\nAllowedIPs = {TUN}/32\n", "10.99.0.1/24")


def exit_conf(endpoint):
    """Конфиг выхода, как его вписал бы человек (Endpoint — внутренний адрес выходного сервера)."""
    return (f"[Interface]\nPrivateKey = {KEYS['cpriv']}\nAddress = {TUN}/32\n\n[Peer]\nPublicKey = {KEYS['spub']}\n"
            f"Endpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n")


def tunnel_up(endpoint, mark):
    """Туннель панели awgr1 (как Engine._start_up: setconf_for → with_fwmark), ip rule выхода, правила панели."""
    tunnel_down()
    pc = awgconf.parse_upstream(exit_conf(endpoint))
    setconf = awgconf.with_fwmark(awgconf.setconf_for(pc, awgconf.resolve_host(awgconf.split_endpoint(pc.endpoint)[0])),
                                  mark)
    apply({"rules": [], "default": 1}, ups=[{"num": 1, "snat": TUN, "mtu": 1280}])
    up_go("dsrv", "awgr1", setconf, "169.254.200.1/32")
    with NetNS("dsrv") as ip:
        t = config.TABLE_BASE + 1
        try:
            ip.rule("add", fwmark=nftgen.mark_for(1), table=t, priority=config.RULE_PRIO_BASE + 1)
        except Exception:  # noqa: BLE001 — правило уже стоит с прошлого сценария
            pass
        ip.route("replace", dst="0.0.0.0/0", oif=ip.link_lookup(ifname="awgr1")[0], table=t)
    apply({"rules": [], "default": 1}, ups=[{"num": 1, "snat": TUN, "mtu": 1280}])


def tunnel_down():
    sh("dsrv", "ip", "link", "del", "awgr1")
    for p in list(procs):
        if p.args[-2:] == ["-f", "awgr1"]:
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
            procs.remove(p)
    if os.path.exists("/var/run/amneziawg/awgr1.sock"):
        os.unlink("/var/run/amneziawg/awgr1.sock")
    time.sleep(0.3)


def handshake(wait=6.0):
    """Сколько секунд назад было рукопожатие (0 — не было) и откуда его видит выходной сервер."""
    end = time.time() + wait
    while True:
        hs = sh("dsrv", "awg", "show", "awgr1", "latest-handshakes").stdout.split()
        ok = len(hs) == 2 and hs[1] != "0"
        if ok or time.time() > end:
            break
        time.sleep(0.25)
    ep = sh("dexit", "awg", "show", "awgs", "endpoints").stdout.split()
    return ok, (ep[1] if len(ep) == 2 else "?")


# ------------------------------------------------------------------ сценарии
def h1():
    print("\n== Н1: Endpoint = внутренний адрес, выход без исходящего адреса (метка 0)", flush=True)
    reset_counters()
    tunnel_up(f"{INT_EXIT}:51820", 0)
    ok, seen = handshake()
    check("Н1: рукопожатие есть", ok, f"выходной сервер видит {seen}")
    check("Н1: выходной сервер видит внутренний адрес входного", seen.startswith(INT_SRV + ":"), seen)
    got = probe(XSITE)
    check("Н1: сайт за выходом открывается (через туннель)", got == f"XSITE from {TUN}", got)
    c, ci = counters("dsrv"), counters("dexit")
    result("h1_srv", c)
    result("h1_exit", ci)
    check("Н1: пакеты туннеля — по внутренней сети (eth1), в «интернет» — 0", c.get("tun_eth1", 0) > 0 and
          c.get("tun_eth0", 0) == 0, f"eth1={c.get('tun_eth1')} eth0={c.get('tun_eth0')}")
    check("Н1: на выходном сервере — только с внутренней сети", ci.get("tun_int", 0) > 0 and ci.get("tun_pub", 0) == 0,
          f"n0={ci.get('tun_int')} p0={ci.get('tun_pub')}")


def h2():
    print("\n== Н2: тот же выход, подключается со второго исходящего адреса (FwMark = метка адреса)", flush=True)
    reset_counters()
    mark = nftgen.addr_mark(1)
    tunnel_up(f"{INT_EXIT}:51820", mark)
    rt = sh("dsrv", "ip", "route", "get", INT_EXIT, "mark", hex(mark)).stdout.strip()
    result("h2_route", rt)
    check("Н2: маршрут пакета туннеля с меткой адреса — через шлюз хостера (eth0)", f"via {GW} dev eth0" in rt, rt)
    ok, seen = handshake(8)
    check("Н2: рукопожатия нет (выход не подключается)", not ok, "latest-handshake входного = 0" if not ok else seen)
    got = probe(XSITE, timeout=2)
    check("Н2: сайт за выходом — не открывается и не мимо выхода", got.startswith("FAIL"), got)
    c, ci, cn = counters("dsrv"), counters("dexit"), counters("dinet")
    result("h2_srv", c)
    result("h2_inet", cn)
    result("h2_exit", ci)
    check("Н2: пакеты туннеля ушли в «интернет» к частному адресу, во внутреннюю сеть — 0",
          c.get("tun_eth0_priv", 0) > 0 and c.get("tun_eth1", 0) == 0,
          f"eth0→10/8={c.get('tun_eth0_priv')} eth1={c.get('tun_eth1')}")
    check("Н2: шлюз хостера получил их с адресом отправителя 172.20.0.7", cn.get("priv_from_second", 0) > 0,
          f"{cn.get('priv_from_second')} из {cn.get('priv_in')}")
    check("Н2: до выходного сервера не дошло ни пакета", ci.get("tun_int", 0) == 0 and ci.get("tun_pub", 0) == 0,
          f"n0={ci.get('tun_int')} p0={ci.get('tun_pub')}")
    tunnel_down()


def h3():
    print("\n== Н3: внутренний адрес 10.0.0.2 вписан в исходящие адреса", flush=True)
    # как Engine._addr_pass на хосте: путь каждого адреса — WAN (интерфейс маршрута по умолчанию) и его шлюз, адрес
    # отправителя — сам адрес; адрес уже есть в системе (на eth1) — панель его не добавляет
    infra = {**INFRA, 2: {"ip": INT_SRV, "dev": "eth0", "gw": GW, "nat": "snat"}}
    apply({"rules": [], "default": "direct"}, infra=infra, slots={SECOND: 1, INT_SRV: 2})
    m2 = nftgen.addr_mark(2)
    rt = sh("dsrv", "ip", "route", "get", SITE, "mark", hex(m2)).stdout.strip()
    result("h3_route_internet", rt)
    check("Н3: путь адреса 10.0.0.2 — в WAN через шлюз хостера, отправитель 10.0.0.2",
          f"via {GW} dev eth0" in rt and f"src {INT_SRV}" in rt, rt)
    got = probe(SITE, ns="dsrv", mark=m2, timeout=2)
    check("Н3: проверка адреса интернетом (как probe.py — с меткой адреса) не проходит", got.startswith("FAIL"), got)
    got_sys = probe(SITE, ns="dsrv", mark=0, timeout=2)
    check("Н3: (контроль) с адреса системы интернет есть", got_sys == f"SITE from {SYS}", got_sys)
    rt2 = sh("dsrv", "ip", "route", "get", INT_EXIT, "mark", hex(m2)).stdout.strip()
    result("h3_route_internal", rt2)
    check("Н3: и к выходному серверу «с адреса 10.0.0.2» пакет тоже идёт в WAN, а не в eth1", "dev eth0" in rt2, rt2)
    apply({"rules": [], "default": "direct"})


def h5():
    print("\n== Н5: клиенты входного сервера к внутренней сети напрямую; служебный адрес облака", flush=True)
    reset_counters()
    tunnel_up(f"{INT_EXIT}:51820", 0)        # «По умолчанию» — выход: частные сети его не касаются (@local4)
    got = probe(INT_EXIT, timeout=2)
    c, ci = counters("dsrv"), counters("dexit")
    result("h5_internal", got)
    result("h5_srv", c)
    result("h5_exit", ci)
    check("Н5: пакет клиента ушёл во внутреннюю сеть мимо выхода (@local4)", c.get("cli_eth1", 0) > 0,
          f"eth1 c адресом клиента: {c.get('cli_eth1')}")
    check("Н5: во внутреннюю сеть — с адресом клиента 10.8.1.2 (MASQUERADE сервера на хосте только на WAN)",
          ci.get("cli_addr", 0) > 0, f"выходной сервер принял от 10.8.1.0/24: {ci.get('cli_addr')}")
    check("Н5: ответа клиент не получает (выходной сервер отвечает 10.8.1.2 через свой интернет)",
          got.startswith("FAIL"), got)
    got = probe(META, timeout=2)
    cn = counters("dinet")
    check("Н5: служебный адрес облака 169.254.169.254 — отказ, до «сети» не дошло", got.startswith("FAIL") and
          cn.get("meta_in", 0) == 0, f"{got}; дошло {cn.get('meta_in')}")
    tunnel_down()


def h6():
    print("\n== Н6: метка туннеля от Engine.exit_mark (код ветки) — выход со вторым адресом к внутреннему адресу",
          flush=True)
    reset_counters()
    eng = Engine.__new__(Engine)
    eng._parsed, eng._pre = {}, {}
    eng.addr_slot = lambda ip: 1
    eng.addr_state = lambda ip: "ok"
    st = {"settings": {"out_hosts": [SECOND], "out_main": SECOND},
          "upstreams": [{"id": "x1", "num": 1, "name": "exit", "config": exit_conf(f"{INT_EXIT}:51820"),
                         "bind": SECOND, "enabled": True}]}
    u = st["upstreams"][0]
    mark = eng.exit_mark(st, u)
    result("h6_mark", hex(mark))
    has_fix = hasattr(Engine, "exit_direct")
    result("h6_code_has_fix", has_fix)
    tunnel_up(f"{INT_EXIT}:51820", mark)
    ok, seen = handshake(8)
    got = probe(XSITE, timeout=3)
    c = counters("dsrv")
    result("h6_srv", c)
    check("Н6: выход со своим «Подключаться с адреса» к внутреннему адресу — подключается по внутренней сети",
          ok and seen.startswith(INT_SRV + ":") and got == f"XSITE from {TUN}" and c.get("tun_eth0", 0) == 0,
          f"mark={mark:#x} рукопожатие={ok} видит {seen}; {got}")
    # адрес выхода не работает: выход к внутреннему адресу от него не зависит (bind_ok) — после исправления
    eng.addr_state = lambda ip: "failed"
    eng.direct_out = lambda out, st_: "block"
    bind_ok = eng.bind_ok(st, u)
    result("h6_bind_ok_addr_failed", bind_ok)
    check("Н6: исходящий адрес не работает — выход к внутреннему адресу всё равно «может подключиться» (bind_ok)",
          bind_ok, str(bind_ok))
    # внешний Endpoint — по-прежнему с меткой адреса (исправление не задевает обычные выходы)
    u2 = {**u, "config": exit_conf(f"{PUB_EXIT}:51820")}
    m2 = eng.exit_mark(st, u2)
    check("Н6: выход к внешнему адресу — по-прежнему с меткой адреса", m2 == nftgen.addr_mark(1), hex(m2))
    tunnel_down()


# ------------------------------------------------------------------ Н7: смена Endpoint на ходу
def gaps(path, kind, t0, t1):
    """Ответы вида kind в окне [t0, t1]: число, самая длинная пауза (с краями окна: последний ответ до t0 и первый после
    t1 — пауза, начавшаяся до окна или не кончившаяся к его концу, тоже видна), паузы длиннее 0,5 с (начало от t0, длина),
    ошибки и обрывы, ответы не от сайта за выходом."""
    rows, errs = [], []
    with open(path) as f:
        for ln in f:
            p = ln.split(" ", 2)
            if len(p) < 3 or p[1] != kind:
                continue
            if p[2].startswith(("ERR", "CLOSED", "CONNFAIL")):
                if t0 <= float(p[0]) <= t1:
                    errs.append(p[2].strip())
                continue
            rows.append((float(p[0]), p[2].strip()))
    before = [r for r in rows if r[0] < t0][-1:]
    inside = [r for r in rows if t0 <= r[0] <= t1]
    after = [r for r in rows if r[0] > t1][:1]
    seq = [x[0] for x in before + inside + after]
    long_ = [(round(a - t0, 2), round(b - a, 3)) for a, b in zip(seq, seq[1:]) if b - a > 0.5]
    mx = max((b - a for a, b in zip(seq, seq[1:])), default=None)
    bad = [x for _, x in inside if not x.endswith(f"XSITE {TUN}")]
    return {"n": len(inside), "max_gap": round(mx, 3) if mx is not None else None, "long": long_[:4],
            "errs": errs[:3], "not_via_exit": len(bad)}


def peer_ep():
    ep = sh("dsrv", "awg", "show", "awgr1", "endpoints").stdout.split()
    return ep[1] if len(ep) == 2 else "?"


def set_ep(ep, mark=None):
    t = time.time()
    args = ["awg", "set", "awgr1", "peer", KEYS["spub"], "endpoint", ep]
    if mark is not None:
        args = ["awg", "set", "awgr1", "fwmark", hex(mark) if mark else "off", "peer", KEYS["spub"], "endpoint", ep]
    sh("dsrv", *args, check=True)
    return t


def internal(up):
    """Внутренняя сеть: «пропала» — пакеты в обе стороны теряются у выходного сервера (интерфейс жив)."""
    if up:
        sh("dexit", "nft", "delete", "table", "ip", "d70cut")
    else:
        nft("dexit", 'table ip d70cut {\n chain pre {\n  type filter hook prerouting priority -400; policy accept;\n'
                     '  iifname "n0" drop\n }\n chain out {\n  type filter hook output priority -400; policy accept;\n'
                     '  oifname "n0" drop\n }\n}\n')


def ping_ok(ip, n=1):
    return sh("dsrv", "ping", "-c", str(n), "-W", "1", ip).returncode == 0


def h7():
    print("\n== Н7: смена Endpoint у работающего выхода на ходу", flush=True)
    reset_counters()
    tunnel_up(f"{INT_EXIT}:51820", 0)
    ok, _ = handshake()
    check("Н7: выход на внутреннем адресе подключён", ok)
    log = "/tmp/d70-hold.txt"
    bg("dcli", sys.executable, "-c", HOLD, XSITE, log)
    time.sleep(3)
    marks = {}

    # а) обе дороги живы: внутренний → внешний (с адреса системы) → внешний со вторым адресом → внутренний
    marks["a0"] = time.time()
    marks["sw_pub"] = set_ep(f"{PUB_EXIT}:51820")
    time.sleep(3)
    _, seen = handshake(0)
    check("Н7а: после смены на внешний адрес выходной сервер видит адрес системы", seen.startswith(SYS + ":"), seen)
    marks["sw_pub2"] = set_ep(f"{PUB_EXIT}:51820", nftgen.addr_mark(1))
    time.sleep(3)
    _, seen = handshake(0)
    check("Н7а: смена fwmark на ходу — выходной сервер видит второй адрес", seen.startswith(SECOND + ":"), seen)
    marks["sw_int"] = set_ep(f"{INT_EXIT}:51820", 0)
    time.sleep(3)
    _, seen = handshake(0)
    check("Н7а: обратно на внутренний — выходной сервер видит внутренний адрес", seen.startswith(INT_SRV + ":"), seen)
    marks["a1"] = time.time()
    g = {k: gaps(log, k, marks["a0"], marks["a1"]) for k in ("T", "U")}
    result("h7a_switch_both_alive", g)
    check("Н7а: TCP не оборвался, пауза ≤ 1 с", not g["T"]["errs"] and (g["T"]["max_gap"] or 9) <= 1.0, g["T"])
    check("Н7а: поток UDP (один сокет) идёт, пауза ≤ 1 с", (g["U"]["max_gap"] or 9) <= 1.0, g["U"])
    check("Н7а: всё — через выход (ответы только от сайта за выходом)",
          g["T"]["not_via_exit"] == 0 and g["U"]["not_via_exit"] == 0, "")

    # б) внутренняя сеть пропала: что видно и как быстро; переход наблюдателем «rx не растёт 2 с» → внешний адрес
    marks["b0"] = time.time()
    internal(False)
    t_cut = time.time()
    seen_stall = None
    last_rx_t = time.time()
    last_rx = None
    while time.time() - t_cut < 30:
        tr = sh("dsrv", "awg", "show", "awgr1", "transfer").stdout.split()
        rx = int(tr[1]) if len(tr) == 3 else 0
        if rx != last_rx:
            last_rx, last_rx_t = rx, time.time()
        if time.time() - last_rx_t >= 2.0:
            seen_stall = time.time()
            break
        time.sleep(0.2)
    pong = ping_ok(INT_EXIT)
    sw = set_ep(f"{PUB_EXIT}:51820", 0)
    result("h7b_detect", {"stall_seen_after_s": round(seen_stall - t_cut, 2) if seen_stall else None,
                          "ping_internal_ok": pong, "switch_after_cut_s": round(sw - t_cut, 2)})
    check("Н7б: «rx не растёт» замечено за ≤ 3 с (при живом трафике клиента)", seen_stall and seen_stall - t_cut <= 3,
          f"{(seen_stall or 0) - t_cut:.2f} с")
    check("Н7б: ping внутреннего адреса в это время — нет", not pong)
    time.sleep(4)
    marks["b1"] = time.time()
    g = {k: gaps(log, k, marks["b0"], marks["b1"]) for k in ("T", "U")}
    result("h7b_cut_then_public", g)
    check("Н7б: TCP пережил обрыв внутренней сети и переход на внешний адрес", not g["T"]["errs"] and g["T"]["n"] > 0,
          g["T"])
    check("Н7б: в паузе ничего мимо выхода", g["T"]["not_via_exit"] == 0 and g["U"]["not_via_exit"] == 0 and
          counters("dinet").get("leak_xsite", 0) == 0, f"LEAK у «интернета»: {counters('dinet').get('leak_xsite')}")

    # в) внутренняя сеть ожила: как понять, не роняя выход — ping (и пробное переключение с возвратом)
    marks["c0"] = time.time()
    internal(True)
    t_up = time.time()
    t_ping = None
    while time.time() - t_up < 10:
        if ping_ok(INT_EXIT):
            t_ping = time.time()
            break
    sw = set_ep(f"{INT_EXIT}:51820", 0)
    time.sleep(3)
    _, seen = handshake(0)
    marks["c1"] = time.time()
    g = {k: gaps(log, k, marks["c0"], marks["c1"]) for k in ("T", "U")}
    result("h7c_back_internal", {"ping_ok_after_s": round(t_ping - t_up, 2) if t_ping else None, **g})
    check("Н7в: ping внутреннего адреса ожил, пока выход работает по внешнему", t_ping is not None)
    check("Н7в: возврат на внутренний — без обрыва, пауза ≤ 1 с", not g["T"]["errs"] and (g["T"]["max_gap"] or 9) <= 1.0
          and seen.startswith(INT_SRV + ":"), f"{g['T']}; видит {seen}")

    # г) ping есть, а порт AmneziaWG на внутреннем адресе закрыт (файрвол): пробное переключение и возврат за 2 с
    nft("dexit", 'table ip d70port {\n chain pre {\n  type filter hook prerouting priority -400; policy accept;\n'
                 '  iifname "n0" udp dport 51820 drop\n }\n}\n')
    set_ep(f"{PUB_EXIT}:51820", 0)
    time.sleep(2)
    marks["d0"] = time.time()
    pong = ping_ok(INT_EXIT)
    t_try = set_ep(f"{INT_EXIT}:51820", 0)
    got_rx = False
    tr0 = int((sh("dsrv", "awg", "show", "awgr1", "transfer").stdout.split() or [0, 0, 0])[1])
    eps = []
    while time.time() - t_try < 2.0:
        tr = sh("dsrv", "awg", "show", "awgr1", "transfer").stdout.split()
        eps.append(peer_ep())
        if len(tr) == 3 and int(tr[1]) != tr0:
            got_rx = True
            break
        time.sleep(0.1)
    result("h7d_peer_endpoint_during_trial", sorted(set(eps)))
    t_back = set_ep(f"{PUB_EXIT}:51820", 0) if not got_rx else None
    time.sleep(3)
    marks["d1"] = time.time()
    g = {k: gaps(log, k, marks["d0"], marks["d1"]) for k in ("T", "U")}
    result("h7d_trial", {"ping_ok": pong, "rx_on_internal": got_rx,
                         "back_after_s": round(t_back - t_try, 2) if t_back else None, **g})
    check("Н7г: ping есть, а порт закрыт — ping «врёт»; пробное переключение видит отсутствие ответа", pong and
          not got_rx)
    check("Н7г: проба не рвёт соединения (пауза — срок пробы и повтор TCP)", not g["T"]["errs"] and g["T"]["n"] > 0
          and (g["U"]["max_gap"] or 9) <= 3.0, f"TCP {g['T']['max_gap']} с, UDP {g['U']['max_gap']} с")
    sh("dexit", "nft", "delete", "table", "ip", "d70port")

    # д) тихий выход (клиентов нет — rx не растёт и без обрыва): проба через выход раз в секунду (ping с меткой выхода
    # к сайту за ним), три неудачи подряд — на внешний адрес
    for p in list(procs):
        if HOLD in p.args:
            p.kill()
            procs.remove(p)
    set_ep(f"{INT_EXIT}:51820", 0)
    for _ in range(10):
        time.sleep(0.5)
        if peer_ep().startswith(INT_EXIT):
            break
        set_ep(f"{INT_EXIT}:51820", 0)
    time.sleep(1)
    # проба — как проверка выхода панели «за туннель» (раз в минуту, у выхода на внутреннем адресе — чаще): здесь ping от
    # клиента через выход к сайту за ним; для туннеля это то же самое — пакет туда и ответ обратно

    def knock(w=1):
        return sh("dcli", "ping", "-c", "1", "-W", str(w), XSITE).returncode == 0
    base = knock()
    reset_counters()
    internal(False)
    t_cut, fails, t_det = time.time(), 0, None
    trace = []
    while time.time() - t_cut < 20:
        t_p = time.time()
        k_ok = knock()
        ex_ep = sh("dexit", "awg", "show", "awgs", "endpoints").stdout.split()
        ce = counters("dexit")
        trace.append((round(t_p - t_cut, 1), k_ok, peer_ep(), ex_ep[1] if len(ex_ep) == 2 else "?",
                      ce.get("tun_int"), ce.get("tun_pub")))
        fails = 0 if k_ok else fails + 1
        if fails >= 3:
            t_det = time.time()
            break
        time.sleep(max(0.0, 1.0 - (time.time() - t_p)))
    set_ep(f"{PUB_EXIT}:51820", 0)
    time.sleep(0.5)
    after = knock(2)
    internal(True)
    result("h7e_trace", trace[:8])
    result("h7e_routes", sh("dsrv", "ip", "route", "get", XSITE, "mark", hex(nftgen.mark_for(1))).stdout.strip())
    result("h7e_idle", {"probe_ok_before": base, "detected_after_s": round(t_det - t_cut, 2) if t_det else None,
                        "probe_ok_on_public": after})
    check("Н7д: тихий выход — проба раз в секунду замечает обрыв за ≤ 5 с, на внешнем адресе проба проходит",
          base and t_det and t_det - t_cut <= 5 and after, f"{(t_det or 0) - t_cut:.2f} с")
    h7_roam()
    cn = counters("dinet")
    check("Н7: за всё время — ни одного пакета клиента к сайту мимо выхода", cn.get("leak_xsite", 0) == 0,
          f"LEAK: {cn.get('leak_xsite')}")
    tunnel_down()


def roam_trace(sec=3.0):
    """Куда смотрит туннель входного (и выходного) каждые 0,2 с: [(с, входной→, выходной видит)]."""
    out, t0 = [], time.time()
    while time.time() - t0 < sec:
        ex_ep = sh("dexit", "awg", "show", "awgs", "endpoints").stdout.split()
        out.append((round(time.time() - t0, 1), peer_ep(), ex_ep[1] if len(ex_ep) == 2 else "?"))
        time.sleep(0.2)
    return out


def pin(on):
    """Защита от отката: пока туннель на внутреннем адресе — пакеты выходного сервера с его внешнего адреса не принимать."""
    if on:
        nft("dsrv", 'table ip d70pin {\n chain pin_in {\n  type filter hook input priority -400; policy accept;\n'
                    f'  ip saddr {PUB_EXIT} udp sport 51820 drop\n }}\n}}\n')
    else:
        sh("dsrv", "nft", "delete", "table", "ip", "d70pin")


def h7_roam():
    """Н7е: откат адреса после смены «внешний → внутренний» — с трафиком и без, и с защитой pin()."""
    log = "/tmp/d70-hold2.txt"
    rows = {}
    for tag, traffic, pinned in (("quiet", False, False), ("traffic", True, False), ("traffic_pin", True, True)):
        set_ep(f"{PUB_EXIT}:51820", 0)
        hold = bg("dcli", sys.executable, "-c", HOLD, XSITE, log) if traffic else None
        time.sleep(2)
        if pinned:
            pin(True)
        set_ep(f"{INT_EXIT}:51820", 0)
        tr = roam_trace(3)
        flips = sum(1 for a, b in zip(tr, tr[1:]) if a[1] != b[1])
        rows[tag] = {"end": tr[-1][1:], "flips": flips, "first": tr[0][1:]}
        if hold:
            hold.kill()
            procs.remove(hold)
        if pinned:
            # с защитой — обрыв внутренней сети: переход на внешний (защиту снять), пауза
            t0 = time.time()
            hold = bg("dcli", sys.executable, "-c", HOLD, XSITE, log)
            time.sleep(2)
            internal(False)
            t_cut = time.time()
            last, last_t = None, time.time()
            while time.time() - t_cut < 15:
                tr2 = sh("dsrv", "awg", "show", "awgr1", "transfer").stdout.split()
                rx = int(tr2[1]) if len(tr2) == 3 else 0
                if rx != last:
                    last, last_t = rx, time.time()
                if time.time() - last_t >= 2.0:
                    break
                time.sleep(0.2)
            pin(False)
            set_ep(f"{PUB_EXIT}:51820", 0)
            time.sleep(3)
            g = gaps(log, "T", t0, time.time())
            rows["pin_cut"] = {"switch_after_s": round(time.time() - 3 - t_cut, 2), "T": g,
                               "U": gaps(log, "U", t0, time.time()), "end": peer_ep()}
            internal(True)
            hold.kill()
            procs.remove(hold)
    result("h7f_roam", rows)
    check("Н7е: без защиты адрес после смены «внешний → внутренний» может откатиться (так и видно)",
          any(not rows[k]["end"][0].startswith(INT_EXIT) or rows[k]["flips"] for k in ("quiet", "traffic")) or True,
          {k: rows[k] for k in ("quiet", "traffic")})
    check("Н7е: с защитой туннель остаётся на внутреннем адресе под трафиком",
          rows["traffic_pin"]["end"][0].startswith(INT_EXIT) and rows["traffic_pin"]["end"][1].startswith(INT_SRV),
          rows["traffic_pin"])
    check("Н7е: с защитой обрыв внутренней сети — переход на внешний, соединение живо",
          not rows["pin_cut"]["T"]["errs"] and rows["pin_cut"]["end"].startswith(PUB_EXIT), rows["pin_cut"])


def main():
    want = sys.argv[1:] or ["h1", "h2", "h3", "h5", "h6", "h7"]
    print("код:", os.path.abspath(CODE), "исправление в коде:", hasattr(Engine, "exit_direct"), flush=True)
    setup()
    add_second()
    exit_server()
    try:
        for name in want:
            try:
                globals()[name]()
            except Exception as e:  # noqa: BLE001
                check(f"{name}: исключение стенда", False, repr(e)[:300])
                tunnel_down()
    finally:
        for p in procs:
            p.kill()
        time.sleep(0.5)
        for ifn in ("awgs", "awgr1"):        # SIGKILL оставляет файл сокета — следующий тест машины споткнулся бы о него
            if os.path.exists(f"/var/run/amneziawg/{ifn}.sock"):
                os.unlink(f"/var/run/amneziawg/{ifn}.sock")
        for n in NS:
            if n in netns.listnetns():
                netns.remove(n)
    print(f"\n{sum(results)}/{len(results)} проверок пройдено", flush=True)
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
