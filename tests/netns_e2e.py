"""Сквозная проверка схемы маршрутизации в сетевых пространствах (нужен root, nft, pyroute2).

   cli ──(awg0)── amz ──(eth0)── inet      «интернет напрямую»  → отвечает DIRECT
                   └──(awgr1)── up1        «выходной сервер»     → отвечает UP1

В amz применяются ровно те правила nftables, ip rule и маршруты, что создаёт панель.
Туннель AWG заменён veth — для маршрутизации разницы нет.
Запуск: PYTHONPATH=<pyroute2>:. python3 tests/netns_e2e.py
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

from pyroute2 import IPRoute, NetNS, netns

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import config, nftgen, routernet, web  # noqa: E402

NS = ["cli", "amz", "inet", "up1"]
TARGETS = {"foreign": "8.8.8.8", "russian": "77.88.55.242", "metadata": "169.254.169.254", "azure": "168.63.129.16"}
SERVER = r"""
import socket,sys,threading
def tcp(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",port)); s.listen(16)
    while True:
        c,a=s.accept(); c.sendall((sys.argv[1]+" from "+a[0]).encode()); c.close()
def udp(addr,port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((addr,port))
    while True:
        d,a=s.recvfrom(512); s.sendto((sys.argv[1]+" from "+a[0]).encode(),a)
for port in (443, 853):
    threading.Thread(target=tcp,args=(port,),daemon=True).start()
for addr in sys.argv[2:]:
    for port in (443, 853):
        threading.Thread(target=udp,args=(addr,port),daemon=True).start()
tcp(80)
"""
# DNS (UDP и TCP 53): отвечает своим именем и адресом спросившего — видно, кто ответил (П5 полной проверки 1.25.0)
# UDP — на самом адресе сайта: сокет на 0.0.0.0 ответил бы с адреса интерфейса (172.20.0.1), и ответ не нашёл бы
# своего соединения в conntrack сервера
DNS_SERVER = r"""
import socket,sys,threading
def udp(addr):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((addr,53))
    while True:
        d,a=s.recvfrom(512); s.sendto((sys.argv[1]+" from "+a[0]).encode(),a)
def tcp(addr):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((addr,53)); s.listen(16)
    while True:
        c,a=s.accept(); c.sendall((sys.argv[1]+" from "+a[0]).encode()); c.close()
for addr in sys.argv[2].split(","):
    threading.Thread(target=udp,args=(addr,),daemon=True).start()
    threading.Thread(target=tcp,args=(addr,),daemon=True).start()
threading.Event().wait()
"""
DNS_CLIENT = r"""
import socket,sys
kind, dst = sys.argv[1], sys.argv[2]
try:
    if kind == "udp":
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.bind(("10.8.1.2",0))
        s.sendto(b"q",(dst,53)); print(s.recv(100).decode())
    else:
        s=socket.socket(); s.settimeout(2); s.bind(("10.8.1.2",0)); s.connect((dst,53)); print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__)
"""
# П31 полной проверки 1.25.0: DoH «в интернете» (inet) — 8.8.8.8 (имя dns.google, свой сертификат), на имена из argv[3]
# отвечает через 7 с. Печатает порт, в файл argv[4] пишет, сколько рукопожатий TLS прошло (видно, что «замерзание» —
# после рукопожатия, а не на нём).
DOH_SERVER = r"""
import os,sys,time
sys.path.insert(0, os.getcwd())
from tests.test_doh_http import H2Server
s = H2Server(sys.argv[1], sys.argv[2], "8.8.8.8")
s.slow = {n: 7.0 for n in sys.argv[3].split(",") if n}
print(s.port, flush=True)
while True:
    with open(sys.argv[4] + ".tmp", "w") as f:
        f.write(str(s.conns))
    os.replace(sys.argv[4] + ".tmp", sys.argv[4])
    time.sleep(0.1)
"""
# запросы к dnsproxy.py в amz по очереди: кто ответил (shared — DoH, SF — SERVFAIL) и за сколько
DNS_ASK = r"""
import json,os,socket,struct,sys,time
out = []
for name in sys.argv[2].split(","):
    q = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) \
        + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(25); s.bind(("10.8.1.1", 0))
    t0 = time.monotonic(); s.sendto(q, ("10.8.1.1", int(sys.argv[1])))
    try:
        r = s.recv(4096)
        who = "SF" if r[3] & 0xF == 2 else "shared" if socket.inet_aton("203.0.113.9") in r else "rc%d" % (r[3] & 0xF)
    except OSError:
        who = "TIMEOUT"
    out.append([who, round(time.monotonic() - t0, 3)])
print(json.dumps(out))
"""
# dnsproxy.py (argv[1], настройки argv[2]) со счётчиками раз в 0,3 с, а не в STATS_EVERY (15 с): по ним видно, что решила
# проверка пути — «Серверы DNS не отвечают напрямую» на «Сервере» (dns_view: direct_fail_at > direct_ok_at)
RUN_PROXY = r"""
import asyncio,runpy,sys
g = runpy.run_path(sys.argv[1], run_name="dnsproxy_e2e")
g["main"].__globals__["STATS_EVERY"] = 0.3
asyncio.run(g["main"](sys.argv[2]))
"""
# #65 (1.27.0): обычный DNS на addr:port — на всё адрес argv[3] (по нему видно, кто ответил); в файл argv[4] пишет,
# сколько запросов имён пришло (видно, что мимо выхода не ушло ничего). «. NS» проверки пути (П31: с сервера напрямую, всем
# серверам, имён клиентов в нём нет) не считается
DNS_COUNTED = r"""
import os,socket,sys
sys.path.insert(0, os.getcwd())
from tests.test_v115 import a_reply
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
n = 0
with open(sys.argv[4], "w") as f:
    f.write("0")
while True:
    d, a = s.recvfrom(4096)
    if d[12:13] == b"\0":
        s.sendto(a_reply(d, []), a)
        continue
    n += 1
    with open(sys.argv[4] + ".tmp", "w") as f:
        f.write(str(n))
    os.replace(sys.argv[4] + ".tmp", sys.argv[4])
    s.sendto(a_reply(d, [sys.argv[3]]), a)
"""
# сервер DoT: сертификат — на имя (dns.test); сколько имён и сколько контрольных «. NS» пришло — в файл argv[4]
DNS_TLS = r"""
import json,os,socketserver,ssl,struct,sys,threading
sys.path.insert(0, os.getcwd())
from tests.test_v115 import a_reply
host, port, ip, path, cert, key = sys.argv[1:]
n, lock = {"names": 0, "checks": 0}, threading.Lock()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
def save():
    with open(path + ".tmp", "w") as f:
        json.dump(n, f)
    os.replace(path + ".tmp", path)
class H(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with ctx.wrap_socket(self.request, server_side=True) as c:
                f = c.makefile("rb")
                while True:
                    head = f.read(2)
                    if len(head) < 2:
                        return
                    d = f.read(struct.unpack("!H", head)[0])
                    dot = d[12:13] == b"\0"
                    with lock:
                        n["checks" if dot else "names"] += 1
                        save()
                    r = a_reply(d, [] if dot else [ip])
                    c.sendall(struct.pack("!H", len(r)) + r)
        except OSError:
            pass
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
s = S((host, int(port)), H)
save()
s.serve_forever()
"""
# запросы к dnsproxy.py в amz: кто ответил — по адресу в ответе (argv[3]: {адрес: кто}), REFUSED, другой код
DNS_WHO = r"""
import json,socket,struct,sys
who_of = json.loads(sys.argv[3])
out = []
for name in sys.argv[2].split(","):
    q = struct.pack("!6H", 9, 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) \
        + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(15); s.bind(("10.8.1.1", 0))
    s.sendto(q, ("10.8.1.1", int(sys.argv[1])))
    try:
        r = s.recv(4096)
        rc = r[3] & 0xF
        who = "REFUSED" if rc == 5 else next((w for a, w in who_of.items() if socket.inet_aton(a) in r), "rc%d" % rc)
    except OSError:
        who = "TIMEOUT"
    out.append(who)
print(json.dumps(out))
"""
CLIENT = r"""
import socket,sys
port = int(sys.argv[3]) if len(sys.argv) > 3 else 80
udp = len(sys.argv) > 4
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM); s.settimeout(2)
if len(sys.argv) > 2: s.bind((sys.argv[2], 0))
try:
    s.connect((sys.argv[1],port))
    if udp: s.send(b"q")
    print(s.recv(100).decode())
except OSError as e: print("FAIL", type(e).__name__, e.errno)
"""


def sh(ns, *cmd, **kw):
    return subprocess.run(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd],
                          capture_output=True, text=True, **kw)


def sysctl(ns, key, val):
    sh(ns, "sh", "-c", f"echo {val} > /proc/sys/{key.replace('.', '/')}")


def setup():
    for n in NS:
        if n in netns.listnetns():
            netns.remove(n)
        netns.create(n)
    with IPRoute() as ip:
        # временные имена (в корневом пространстве eth0 уже есть), затем переименование
        for a, b in (("c0", "awg0"), ("eth0", "i0"), ("awgr1", "u0")):
            ip.link("add", ifname="t_" + a, kind="veth", peer="t_" + b)
        moves = {"c0": "cli", "awg0": "amz", "eth0": "amz", "i0": "inet", "awgr1": "amz", "u0": "up1"}
        for ifn, ns in moves.items():
            ip.link("set", index=ip.link_lookup(ifname="t_" + ifn)[0], net_ns_fd=ns)
    for ifn, ns in moves.items():
        with NetNS(ns) as nip:
            nip.link("set", index=nip.link_lookup(ifname="t_" + ifn)[0], ifname=ifn)

    def conf(ns, addrs, routes=()):
        with NetNS(ns) as ip:
            for ifn in ["lo"] + [x[0] for x in addrs]:
                ip.link("set", index=ip.link_lookup(ifname=ifn)[0], state="up")
            for ifn, a, p in addrs:
                if a:
                    ip.addr("add", index=ip.link_lookup(ifname=ifn)[0], address=a, prefixlen=p)
            for r in routes:
                ip.route("add", **r)

    conf("cli", [("c0", "10.8.1.2", 24)], [dict(dst="0.0.0.0/0", gateway="10.8.1.1")])
    with NetNS("cli") as ip:  # второй клиент с тем же адресом, что у нас на выходном сервере
        ip.addr("add", index=ip.link_lookup(ifname="c0")[0], address="10.8.1.3", prefixlen=24)
    conf("amz", [("awg0", "10.8.1.1", 24), ("eth0", "172.20.0.2", 24), ("awgr1", "169.254.200.1", 32)],
         [dict(dst="0.0.0.0/0", gateway="172.20.0.1")])
    for ns, ifn in (("inet", "i0"), ("up1", "u0")):
        addrs = [(ifn, "172.20.0.1", 24)] if ns == "inet" else [(ifn, None, 0)]
        conf(ns, addrs)
        with NetNS(ns) as ip:
            lo = ip.link_lookup(ifname="lo")[0]
            for t in TARGETS.values():
                ip.addr("add", index=lo, address=t, prefixlen=32)
    with NetNS("up1") as ip:
        u0 = ip.link_lookup(ifname="u0")[0]
        ip.route("add", dst="10.8.1.3/32", oif=u0)  # адрес «нашего клиента» на выходном сервере
        # Обратный путь к адресу туннеля в amz. Настоящему туннелю AWG он не нужен (там нет ARP), а veth,
        # которым туннель здесь заменён, нужен: без него up1 не отвечал на ARP от 169.254.200.1 (так было
        # на машинах GitHub, ядро 7.0), и пакеты в выход падали с «host unreachable».
        ip.route("add", dst="169.254.200.1/32", oif=u0)
        with NetNS("amz") as ip2:
            mac = ip2.get_links(ip2.link_lookup(ifname="awgr1")[0])[0].get_attr("IFLA_ADDRESS")
        ip.neigh("add", dst="10.8.1.3", lladdr=mac, ifindex=u0, state=0x80)
    sysctl("amz", "net.ipv4.ip_forward", 1)
    # как у Docker по умолчанию — строгая проверка источника; панель переключает на «loose»
    for k in ("all", "awgr1", "eth0", "awg0"):
        sysctl("amz", f"net.ipv4.conf.{k}.rp_filter", 1)
    # имитация iptables Amnezia: MASQUERADE клиентов через eth0
    nft("amz", "table ip amnezia {\n chain c_post {\n  type nat hook postrouting priority 100;\n"
               "  oifname \"eth0\" ip saddr 10.8.1.0/24 masquerade\n }\n}\n")
    procs = []
    for ns, name in (("inet", "DIRECT"), ("up1", "UP1")):
        # UDP 443 — на самих адресах сайтов (как DNS ниже): ответ с адреса интерфейса conntrack сервера не узнал бы
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--",
                                       sys.executable, "-c", SERVER, name, *TARGETS.values()]))
    for ns, name, addr in (("inet", "DNS-INET", "8.8.8.8"), ("up1", "DNS-UP1", "8.8.8.8"), ("amz", "DNS-PANEL", "10.8.1.1")):
        procs.append(subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--",
                                       sys.executable, "-c", DNS_SERVER, name, addr]))
    time.sleep(0.5)
    return procs


def nft(ns, text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
    p = sh(ns, "nft", "-f", f.name)
    assert p.returncode == 0, p.stderr


DNS_TO = [None]         # «DNS на сервере» в прошлом применении


def panel_apply(global_policy, clients, upstream_alive=True, labels=False, balance=frozenset(), dns_to=None, **kw):
    """То, что делает engine.reconcile() внутри контейнера Amnezia. labels — учёт трафика по правилам (1.24.0)."""
    for k in ("all", "default", "awgr1"):
        sysctl("amz", f"net.ipv4.conf.{k}.rp_filter", 2)
    ups = [{"num": 1, "snat": "10.8.1.3", "mtu": 1280}] if upstream_alive else []
    nft("amz", nftgen.generate("awg0", {"ru": ["77.88.0.0/18", "5.3.0.0/16"]}, ups,
                               global_policy, clients, None, balance, labels=labels, dns_to=dns_to, **kw))
    if dns_to != DNS_TO[0]:
        # сменился тот, кто отвечает на DNS, — старые записи conntrack прочь, как у панели (routernet.flush_dns): NAT решён один раз
        # на соединение, и запрос, которому случайно достался недавний порт, получал ответ прежнего (net-tests 50570280482)
        DNS_TO[0] = dns_to
        p = sh("amz", sys.executable, routernet.CTFLUSH, input=json.dumps({"subnets": ["10.8.1.0/24"], "dport": 53}))
        assert p.returncode == 0, p.stderr
    with NetNS("amz") as ip:
        table = config.TABLE_BASE + 1
        if not ip.get_rules(priority=config.RULE_PRIO_BASE + 1):
            ip.rule("add", fwmark=nftgen.mark_for(1), table=table, priority=config.RULE_PRIO_BASE + 1)
        ip.route("replace", dst="0.0.0.0/0", type="unreachable", table=table, priority=4096)
        idx = ip.link_lookup(ifname="awgr1")
        if idx:
            try:
                ip.route("replace", dst="0.0.0.0/0", oif=idx[0], table=table)
            except Exception as e:  # интерфейс лежит — панель тоже игнорирует (check=False)
                if upstream_alive:  # а когда выход жив, это ошибка самого теста: не прятать её
                    raise RuntimeError(f"route to awgr1 in table {table}: {e!r}") from e


def acct():
    """Счётчики таблицы учёта трафика по выходам в amz."""
    p = sh("amz", "nft", "-j", "list", "table", "ip", nftgen.ACCT_TABLE)
    assert p.returncode == 0, p.stderr
    return nftgen.parse_acct(json.loads(p.stdout), "awg0")


def racct():
    """Счётчики таблицы учёта трафика по правилам в amz (1.24.0)."""
    p = sh("amz", "nft", "-j", "list", "table", "ip", nftgen.RACCT_TABLE)
    assert p.returncode == 0, p.stderr
    return nftgen.parse_racct(json.loads(p.stdout), "awg0")


def check(label, ok):
    print(f"{'OK ' if ok else 'BAD'} {label}")
    return ok


def probe(target, src="10.8.1.2", port=80, udp=False):
    return sh("cli", sys.executable, "-c", CLIENT, TARGETS[target], src, str(port), *(["udp"] if udp else []),
              timeout=10).stdout.strip()


def expect_dns(label, kind, dst, want):
    got = sh("cli", sys.executable, "-c", DNS_CLIENT, kind, dst, timeout=10).stdout.strip()
    ok = got.startswith(want)
    print(f"{'OK ' if ok else 'BAD'} {label:58} {kind} {dst} → {got}")
    return ok


def expect(label, target, want, src="10.8.1.2", port=80, udp=False):
    got = probe(target, src, port, udp)
    ok = got.startswith(want)
    print(f"{'OK ' if ok else 'BAD'} {label:58} {target:8} → {got}")
    return ok


def web_without_handler():
    """З2 проверки З: посредника нет, потому что нет панели (правила до туннелей, «до панели», остановка панели). У
    клиента с правилом по доменам через выход («По умолчанию» — напрямую) TCP 80/443 и QUIC — отказ сразу, в основной
    интерфейс не уходит ни пакета; остальной его трафик и клиент без правил по доменам — как раньше. Код до З2: сайт
    из правила ответил бы напрямую (DIRECT)."""
    res = []
    nft("amz", "table ip z2 {\n chain p {\n  type filter hook postrouting priority 0; policy accept;\n"
               '  oifname "eth0" ip saddr 10.8.1.2 tcp dport { 80, 443 } counter\n'
               '  oifname "eth0" ip saddr 10.8.1.2 udp dport 443 counter\n }\n}\n')
    dg = {"rules": [], "default": "direct", "domain": [(["yt"], 1)]}
    panel_apply(dg, {"10.8.1.3": {"rules": [], "default": "direct"}}, sni_wait=True)
    res += [expect("без посредника: TCP 80 клиента с правилом по доменам — отказ", "foreign", "FAIL OSError 113"),
            expect("без посредника: TCP 443 — отказ", "foreign", "FAIL OSError 113", port=443),
            expect("без посредника: QUIC (UDP 443) — не отвечает", "foreign", "FAIL", port=443, udp=True),
            expect_dns("без посредника: остальное (DNS) — как раньше, напрямую", "udp", "8.8.8.8",
                       "DNS-INET from 172.20.0.2"),
            expect("без посредника: клиент без правил по доменам — TCP 80 напрямую", "foreign", "DIRECT",
                   src="10.8.1.3"),
            expect("без посредника: клиент без правил по доменам — TCP 443 напрямую", "foreign", "DIRECT",
                   src="10.8.1.3", port=443)]
    p = sh("amz", "nft", "-j", "list", "table", "ip", "z2")
    pk = [r["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
          for r in (x.get("rule", {}).get("expr") or []) if "counter" in r]
    res.append(check(f"без посредника: в основной интерфейс от клиента с правилом по доменам — 0 пакетов ({pk})",
                     pk == [0, 0]))
    assert sh("amz", "nft", "delete", "table", "ip", "z2").returncode == 0
    # прежнее поведение — посредник упал при работающей панели (sni_wait нет): правила по доменам не действуют
    panel_apply(dg, {})
    res.append(expect("посредник упал при работающей панели: как раньше — по «По умолчанию»", "foreign", "DIRECT"))
    return res


def docker_ports():
    """Т3 проверки Т: сеть Docker сервера закрыта клиентам (Л1.08), а опубликованный порт открыт, как всем в интернете.
    «Контейнер» — inet (172.20.0.1:80), «сеть Docker» — 172.20.0.0/24, публикация — DNAT 172.20.0.2:8080 → 172.20.0.1:80,
    как ставит Docker для `-p 8080:80` на хосте. Код до Т3 (`ct status != dnat`) отказывал и опубликованному."""
    def go(addr, port):
        return sh("cli", sys.executable, "-c", CLIENT, addr, "10.8.1.2", str(port), timeout=10).stdout.strip()
    nft("amz", "table ip dk {\n chain pre {\n  type nat hook prerouting priority dstnat; policy accept;\n"
               "  ip daddr 172.20.0.2 tcp dport 8080 dnat to 172.20.0.1:80\n }\n}\n")
    res = []
    for how, dock in (("закрыты", {"nets": ["172.20.0.0/24"], "dns": []}), ("видны (галочка)", None)):
        panel_apply({"rules": [], "default": "direct"}, {}, docker=dock)
        pub, closed = go("172.20.0.2", 8080), go("172.20.0.1", 80)
        res += [check(f"сети Docker {how}: опубликованный порт открыт ({pub})", pub.startswith("DIRECT")),
                check(f"сети Docker {how}: служба контейнера без публикации — {'отказ' if dock else 'открыта'} ({closed})",
                      closed.startswith("FAIL" if dock else "DIRECT"))]
    assert sh("amz", "nft", "delete", "table", "ip", "dk").returncode == 0
    # У6 проверки У: сервер на хосте, опубликованный порт на внешнем адресе сервера (DNAT Docker к контейнеру). Метку выхода
    # политика ставила раньше подмены адреса, и соединение клиента с «По умолчанию» — выход уходило в туннель выхода с
    # адресом контейнера — служба не открывалась (так было и в 1.25.0). «Блокировать» — по-прежнему отказ
    with NetNS("amz") as ip:
        lo = ip.link_lookup(ifname="lo")[0]
        ip.addr("add", index=lo, address="203.0.113.5", prefixlen=32)
    nft("amz", "table ip dk {\n chain pre {\n  type nat hook prerouting priority dstnat; policy accept;\n"
               "  ip daddr 203.0.113.5 tcp dport 8080 dnat to 172.20.0.1:80\n }\n}\n")
    for how, dock in (("закрыты", {"nets": ["172.20.0.0/24"], "dns": []}),
                      ("видны (галочка)", {"nets": ["172.20.0.0/24"], "dns": [], "open": True})):
        panel_apply({"rules": [], "default": 1}, {}, docker=dock)
        pub = go("203.0.113.5", 8080)
        res.append(check(f"сети Docker {how}: клиент через выход — опубликованный порт на адресе сервера открыт ({pub})",
                         pub.startswith("DIRECT")))
    panel_apply({"rules": [], "default": "block"}, {}, docker={"nets": ["172.20.0.0/24"], "dns": []})
    blk = go("203.0.113.5", 8080)
    res.append(check(f"«Блокировать»: опубликованный порт на адресе сервера — отказ ({blk})", blk.startswith("FAIL")))
    assert sh("amz", "nft", "delete", "table", "ip", "dk").returncode == 0
    with NetNS("amz") as ip:
        ip.addr("del", index=lo, address="203.0.113.5", prefixlen=32)
    return res


def panel_dual_stack():
    """Панель слушает «все адреса» одним сокетом IPv6 и отвечает и по IPv4, и по IPv6 (issue #20).
    Здесь, а не в юнит-тестах: юнит-тесты на ветке идут и там, где IPv6 в ядре нет."""
    app = web.App()

    @app.get("/ping")
    def ping(req):
        return {"ip": req.client_ip}

    srv = app.serve("0.0.0.0", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def get(host):
        try:
            c = http.client.HTTPConnection(host, srv.server_address[1], timeout=5)
            c.request("GET", "/ping")
            return json.loads(c.getresponse().read())["ip"]
        except OSError as e:
            return f"FAIL {e}"
    try:
        v4, v6 = get("127.0.0.1"), get("::1")
        return [check("панель: один сокет IPv6 на все адреса", srv.address_family == socket.AF_INET6),
                check(f"панель по IPv4: {v4}", v4 == "127.0.0.1"),
                check(f"панель по IPv6, адрес сетью /64: {v6}", v6 == "::/64")]
    finally:
        srv.shutdown()
        srv.server_close()


def dns_path_check():
    """П31 полной проверки 1.25.0 без запасного DNS (убран в 1.27.0, этап 2.3, часть 2): проверка пути «напрямую» на
    настоящих сокетах и сроках, блокировки — правилами nftables «в интернете» (inet): dnsproxy.py в amz, DoH 8.8.8.8 в
    inet. Одно медленное имя — само без ответа, следующие у DoH сразу, «Серверы DNS не отвечают напрямую» нет; настоящая
    блокировка (SYN, RST после ClientHello, ClientHello, «замерзание» после рукопожатия) — каждое имя ждёт не дольше
    одного срока ответа и получает SERVFAIL, проверка пути одна и решает «не отвечают». P31_DNSPROXY — dnsproxy.py
    другого кода (сравнить до и после); печатает время каждого имени."""
    from tests.test_doh_http import cert
    d = tempfile.mkdtemp()
    crt, key = cert(d, "dns.google")
    conns = os.path.join(d, "conns")
    stats = os.path.join(d, "stats.json")
    srv = subprocess.Popen(["nsenter", "--net=/var/run/netns/inet", "--", sys.executable, "-c", DOH_SERVER, crt, key,
                            "slow.example.", conns], stdout=subprocess.PIPE, text=True)
    port = int(srv.stdout.readline())

    def handshakes():
        time.sleep(0.3)
        with open(conns) as f:
            return int(f.read() or 0)
    proxy_py = os.path.abspath(os.environ.get("P31_DNSPROXY") or
                               os.path.join(os.path.dirname(__file__), "..", "app", "dnsproxy.py"))
    results = []

    def start():
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.8.1.1", "port": 5300, "clients": "10.8.1.0/24", "upstreams": ["8.8.8.8"],
                       "encrypt": "doh", "default": {"mark": 0, "tcp": False}, "stats": stats,
                       "routes": {}, "ca_file": crt, "upstream_port": port}, f)
        if os.path.exists(stats):
            os.unlink(stats)
        p = subprocess.Popen(["nsenter", "--net=/var/run/netns/amz", "--", sys.executable, "-I", "-c", RUN_PROXY,
                              proxy_py, conf], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        for _ in range(50):
            if sh("amz", sys.executable, "-c", "import socket; socket.create_connection(('10.8.1.1', 5300), 0.3)"
                  ).returncode == 0:
                break
            time.sleep(0.1)
        return p

    def path():
        """→ (проверок пути, прошло, «не отвечают»): счётчики dnsproxy.py, записанные после конца проверки."""
        time.sleep(0.8)
        try:
            with open(stats) as f:
                st = json.load(f)
        except (OSError, ValueError):
            return None, None, None
        return st.get("checks", 0), st.get("checks_ok", 0), st.get("direct_fail_at", 0) > st.get("direct_ok_at", 0)

    def ask(*names):
        return json.loads(sh("amz", sys.executable, "-c", DNS_ASK, "5300", ",".join(names), timeout=180).stdout)

    def block(text):
        sh("inet", "nft", "delete", "table", "ip", "p31")
        if text:
            nft("inet", "table ip p31 {\n chain c_in {\n  type filter hook input priority 0;\n  " + text + "\n }\n}\n")

    def show(label, got):
        print(f"    {label:44} " + ", ".join(f"{w} {t:.2f} с" for w, t in got))

    # ложная тревога: DoH в порядке, одно имя он разбирает 7 с
    block("")
    p = start()
    try:
        got = ask("a.example") + ask("slow.example")
        time.sleep(0.5)                                     # проверка пути контрольным запросом — доли секунды
        got += ask("n1.example", "n2.example", "n3.example")
        checks, ok, down = path()
    finally:
        p.terminate()
        p.wait(10)
    show("медленное имя: a, slow, затем три имени", got)
    print(f"    {'':44} проверок пути: {checks}, прошло: {ok}, «не отвечают»: {down}")
    results += [check("П31: одно медленное имя — само без ответа", got[1][0] == "SF"),
                check("П31: следующие имена — у DoH сразу", all(w == "shared" and t < 0.5 for w, t in got[2:])),
                check("П31: медленное имя — одна проверка пути, прошла, «не отвечают» нет",
                      (checks, ok, down) == (1, 1, False))]

    # настоящая блокировка в пути
    for label, rule in (("SYN отбрасывается", "tcp flags & (syn|ack) == syn drop"),
                        ("RST после ClientHello", "ip length > 120 reject with tcp reset"),
                        ("ClientHello отбрасывается", "ip length > 120 drop"),
                        # Отбрасываются пакеты dnsproxy.py, в которых начинается запись TLS с данными (тип 0x17): в TLS 1.3
                        # это всё после рукопожатия — начало HTTP/2, запросы, контрольный «. NS». ClientHello (0x16),
                        # ChangeCipherSpec с Finished (0x14 в начале пакета) и пустые подтверждения TCP проходят, поэтому
                        # рукопожатие доходит. Прежний порог «байты рукопожатия + 200» зависел от числа подтверждений TCP и
                        # пропускал короткий «. NS» на новом соединении: проверка проходила, и следующее имя отвечал DoH
                        # (красный 4 раза из 40 на машинах GitHub, проверка Ж4)
                        ("замерзание после рукопожатия", "@ih,0,8 0x17 drop")):
        block(f"ip daddr 8.8.8.8 tcp dport {port} {rule}")
        p = start()
        was = handshakes()
        try:
            got = ask(("x" * 50 + ".") * 4 + "first.example", "n1.example")
            checks, ok, down = path()
        finally:
            p.terminate()
            p.wait(10)
        hs_done = handshakes() - was
        show(label, got)
        print(f"    {'':44} рукопожатий TLS у DoH: {hs_done}; проверок пути: {checks}, прошло: {ok}, «не отвечают»: {down}")
        if label.startswith("замерзание"):
            results += [check("П31, замерзание: рукопожатие проходит, ответа нет", hs_done >= 1)]
        elif label.startswith(("SYN", "ClientHello")):
            results += [check(f"П31, {label}: рукопожатие не проходит", hs_done == 0)]
        results += [check(f"П31, {label}: каждое имя — SERVFAIL не дольше одного срока ответа",
                          all(w == "SF" and t < 11 for w, t in got)),
                    check(f"П31, {label}: одна проверка пути — «Серверы DNS не отвечают напрямую»",
                          (checks, ok, down) == (1, 0, True))]
    block("")
    srv.kill()
    srv.wait()
    return results


def dns_block():
    """#65 (1.27.0): у клиента с «По умолчанию — Блокировать» DNS на сервере ищет имена тем путём, которым правила вели бы
    трафик к серверу DNS, — путь считает настоящий Engine.dns_routes, запросы — настоящий dnsproxy.py в amz на настоящих
    сокетах с меткой пути. Обычный DNS 8.8.8.8 «в интернете» (inet) отвечает 203.0.113.1, за выходом (up1) — 203.0.113.2;
    77.88.8.8 (в списке «ru») — 203.0.113.3 и 203.0.113.4; каждый считает запросы. Правило «Напрямую» для своей страны
    (8.8.8.8 в нём нет) — имена с сервера; правило с 8.8.8.8 через выход — через выход; временный блок (выход подключается)
    — отказ, и мимо выхода не уходит ничего. Этап 2.3, часть 2в — у каждого сервера свой путь: 77.88.8.8 («Напрямую»)
    молчит — 8.8.8.8 спрашивается своим путём, через выход (раньше — путём первого, напрямую мимо выхода); сервер, трафик к
    которому правило блокирует, не спрашивается; временный блок у второго сервера — дальше никого. Часть 2д — молчащий
    77.88.8.8 после своей проверки спрашивается последним: следующие имена — сразу 8.8.8.8 через выход."""
    from tests.test_v127_dns import engine, state      # тот же Engine без __init__ и те же списки, что в юнит-тестах
    d = tempfile.mkdtemp()
    up_port, port = 5353, 5301
    who = {"203.0.113.1": "direct", "203.0.113.2": "exit", "203.0.113.3": "direct-77", "203.0.113.4": "exit-77"}
    for ns in ("inet", "up1"):                              # второй сервер DNS «в интернете» и за выходом
        with NetNS(ns) as ip:
            ip.addr("add", index=ip.link_lookup(ifname="lo")[0], address="77.88.8.8", prefixlen=32)
    places = (("inet", "8.8.8.8", "203.0.113.1"), ("up1", "8.8.8.8", "203.0.113.2"),
              ("inet", "77.88.8.8", "203.0.113.3"), ("up1", "77.88.8.8", "203.0.113.4"))
    files = [os.path.join(d, f"{ns}-{addr}") for ns, addr, _ in places]
    srvs = [subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", DNS_COUNTED,
                              addr, str(up_port), ip, f]) for (ns, addr, ip), f in zip(places, files)]
    for _ in range(50):                                     # серверы готовы — их счётчики записаны
        if all(os.path.exists(f) for f in files):
            break
        time.sleep(0.1)
    proxy_py = os.environ.get("P31_DNSPROXY") or os.path.join(os.path.dirname(__file__), "..", "app", "dnsproxy.py")
    # ip rule и маршрут выхода 1 (в Engine из юнит-тестов выход de — номер 1), правила клиентов — как у «Блокировать»
    panel_apply({"rules": [(["ru"], "direct")], "default": "block"}, {}, dns_to="10.8.1.1")

    def asked():
        time.sleep(0.3)
        out = []
        for f in files:
            try:
                with open(f) as h:
                    out.append(int(h.read() or 0))
            except (OSError, ValueError):
                out.append(-1)
        return out

    def run(st, e, names, silent77=False, warm=(), wait=0.0):
        """→ (путь по умолчанию, кто ответил, запросов к серверам, секунд на names). warm — имена до names, wait — пауза
        после них (часть 2д: проверка молчащего сервера)."""
        default, routes = e.dns_routes(st)
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.8.1.1", "port": port, "clients": "10.8.1.0/24",
                       "upstreams": list(st["settings"]["client_dns"]), "encrypt": "plain", "default": default,
                       "routes": routes, "upstream_port": up_port}, f)
        if silent77:                                        # 77.88.8.8 «в интернете» не отвечает (за выходом — да)
            nft("inet", f"table inet p2c {{\n chain i {{\n  type filter hook input priority 0;\n"
                        f"  ip daddr 77.88.8.8 udp dport {up_port} drop\n }}\n}}\n")
        p = subprocess.Popen(["nsenter", "--net=/var/run/netns/amz", "--", sys.executable, "-I", proxy_py, conf],
                             stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                if sh("amz", sys.executable, "-c", f"import socket; socket.create_connection(('10.8.1.1', {port}), 0.3)"
                      ).returncode == 0:
                    break
                time.sleep(0.1)
            if warm:
                sh("amz", sys.executable, "-c", DNS_WHO, str(port), ",".join(warm), json.dumps(who), timeout=120)
                time.sleep(wait)
            before = asked()
            t0 = time.monotonic()
            got = json.loads(sh("amz", sys.executable, "-c", DNS_WHO, str(port), ",".join(names), json.dumps(who),
                                timeout=120).stdout)
            took = time.monotonic() - t0
            return default, got, tuple(a - b for a, b in zip(asked(), before)), took
        finally:
            p.terminate()
            p.wait(10)
            if silent77:
                sh("inet", "nft", "delete", "table", "inet", "p2c")

    results = []
    ru_g = [{"lists": ["ru"], "outbound": "direct"}, {"lists": ["g"], "outbound": "up:de"}]
    try:
        # запросов: (8.8.8.8 в интернете, 8.8.8.8 за выходом, 77.88.8.8 в интернете, 77.88.8.8 за выходом)
        cases = (
            ("«Блокировать», правило «Напрямую» для своей страны", state(rules=[{"lists": ["ru"], "outbound": "direct"}],
             servers=("8.8.8.8",)), engine(), "direct", (2, 0, 0, 0), False),
            ("«Блокировать», 8.8.8.8 — правилом через выход", state(rules=[{"lists": ["g"], "outbound": "up:de"}],
             servers=("8.8.8.8",)), engine(), "exit", (0, 2, 0, 0), False),
            ("3.2, 7: «Блокировать», не разрешено ничего — отказ, наружу ничего", state(
             rules=[{"lists": ["g"], "outbound": "block"}], servers=("8.8.8.8", "77.88.8.8")), engine(), "REFUSED", (0, 0, 0, 0), False),
            ("временный блок: выход «По умолчанию» подключается", state(default="up:de", servers=("8.8.8.8",)),
             engine(healthy=(), connecting=("de",)), "REFUSED", (0, 0, 0, 0), False),
            ("временный блок: выход правила к 8.8.8.8 подключается",
             state(rules=[{"lists": ["g"], "outbound": "up:de"}], servers=("8.8.8.8",)),
             engine(healthy=(), connecting=("de",)), "REFUSED", (0, 0, 0, 0), False),
            ("2в: 77.88.8.8 напрямую отвечает — 8.8.8.8 не спрашивается", state(rules=ru_g,
             servers=("77.88.8.8", "8.8.8.8")), engine(), "direct-77", (0, 0, 2, 0), False),
            ("2в: 77.88.8.8 напрямую молчит — 8.8.8.8 своим путём, через выход", state(rules=ru_g,
             servers=("77.88.8.8", "8.8.8.8")), engine(), "exit", (0, 2, 0, 0), True),
            ("2в: 8.8.8.8 первым — через выход, 77.88.8.8 не нужен", state(rules=ru_g,
             servers=("8.8.8.8", "77.88.8.8")), engine(), "exit", (0, 2, 0, 0), False),
            ("2в: 8.8.8.8 — правило «Блокировать»: не спрашивается", state(
             rules=[{"lists": ["g"], "outbound": "block"}, {"lists": ["ru"], "outbound": "direct"}],
             servers=("8.8.8.8", "77.88.8.8")), engine(), "direct-77", (0, 0, 2, 0), False),
            ("2в: 77.88.8.8 молчит, выход к 8.8.8.8 подключается — дальше никого", state(rules=ru_g,
             servers=("77.88.8.8", "8.8.8.8")), engine(healthy=(), connecting=("de",)), "rc2", (0, 0, 0, 0), True),
            ("2в: выход к первому 8.8.8.8 подключается — отказ, 77.88.8.8 не спрашивается", state(rules=ru_g,
             servers=("8.8.8.8", "77.88.8.8")), engine(healthy=(), connecting=("de",)), "REFUSED", (0, 0, 0, 0), False))
        for label, st, e, want, counts, silent in cases:
            default, got, n, _ = run(st, e, ["a65.example", "b65.example"], silent)
            print(f"    {label:60} путь {default} → {got}, запросов: {n}")
            results += [check(f"#65, {label}: {want}", got == [want, want]),
                        check(f"#65, {label}: запросов {counts}", n == counts)]
        # Этап 2.3, часть 2д (вариант В): 77.88.8.8 молчит напрямую — первое имя ждёт его (UDP 2 с), потом проверка его
        # самого (две попытки по 2 с) ставит его последним: следующие имена — сразу 8.8.8.8 через выход, без ожидания
        # (раньше каждое ждало 77.88.8.8 по 2 с)
        default, got, n, took = run(state(rules=ru_g, servers=("77.88.8.8", "8.8.8.8")), engine(),
                                    ["c2e.example", "d2e.example", "e2e.example"], True, warm=["a2e.example"], wait=6.0)
        print(f"    {'2д: 77.88.8.8 молчит — после его проверки':60} → {got} за {took:.2f} с, запросов: {n}")
        results += [check("2д: после проверки молчащего первого — имена сразу через выход", got == ["exit"] * 3),
                     check("2д: без ожидания молчащего (три имени быстрее 2 с, а не по 2 с каждое)", took < 2.0)]
    finally:
        for s in srvs:
            s.kill()
            s.wait()
    return results


def dns_named():
    """#96 (1.27.0): общий сервер DNS записью с именем — «tls://dns.test». Адрес находит панель (Engine.dns_servers), запросы —
    настоящий dnsproxy.py в amz к настоящим DoT-серверам на 8.8.8.8: «в интернете» (inet) и за выходом (up1). «Блокировать» и
    правило с 8.8.8.8 через выход — имена через выход; адреса у имени нет — программа не спрашивает никого (раньше искала бы имя
    у этих же серверов); сертификат не на это имя — отказ; вкладку «Сервер» смотрят — сервер спрашивается сам и только путём
    клиентов (через выход), мимо него — ничего."""
    from unittest import mock
    from app import config, dnsaddr
    from app.engine import dns as edns
    from tests.test_v127_dns import engine, state
    d = tempfile.mkdtemp()
    up_port, port = 5354, 5302
    crt, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=dns.test", "-addext", "subjectAltName=DNS:dns.test", "-keyout", key, "-out", crt],
                   capture_output=True, check=True)
    who = {"203.0.113.1": "direct", "203.0.113.2": "exit"}
    files = [os.path.join(d, ns) for ns in ("inet", "up1")]
    srvs = [subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", DNS_TLS, "8.8.8.8", str(up_port),
                              ip, os.path.join(d, ns), crt, key]) for ns, ip in (("inet", "203.0.113.1"), ("up1", "203.0.113.2"))]
    for _ in range(50):
        if all(os.path.exists(f) for f in files):
            break
        time.sleep(0.1)
    panel_apply({"rules": [(["ru"], "direct")], "default": "block"}, {}, dns_to="10.8.1.1")
    proxy_py = os.path.join(os.path.dirname(__file__), "..", "app", "dnsproxy.py")
    stats, watch = os.path.join(d, "stats.json"), os.path.join(d, "watch")

    def asked():
        time.sleep(0.3)
        out = []
        for f in files:
            with open(f) as h:
                out.append(json.load(h))
        return out

    def run(st, found, names, watched=False):
        """→ (кто ответил, [имён в интернете, за выходом], [контрольных там же], времена ответа)."""
        e = engine()
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(dnsaddr, "lookup", return_value=found), \
                mock.patch.object(edns, "DNS_NAMES", os.path.join(tempfile.mkdtemp(), "n.json")):
            default, routes = e.dns_routes(st)
            ups = e.dns_servers(st)
        conf = os.path.join(d, "dns.json")
        with open(conf, "w") as f:
            json.dump({"listen": "10.8.1.1", "port": port, "clients": "10.8.1.0/24", "upstreams": ups, "encrypt": "plain",
                       "default": default, "routes": routes, "upstream_port": up_port, "ca_file": crt, "stats": stats, "watch": watch}, f)
        if os.path.exists(watch):                   # от прошлого случая: свежий — «вкладку ещё смотрят»
            os.unlink(watch)
        before = asked()
        p = subprocess.Popen(["nsenter", "--net=/var/run/netns/amz", "--", sys.executable, "-I", proxy_py, conf],
                             stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            for _ in range(50):
                if sh("amz", sys.executable, "-c", f"import socket; socket.create_connection(('10.8.1.1', {port}), 0.3)"
                      ).returncode == 0:
                    break
                time.sleep(0.1)
            got = json.loads(sh("amz", sys.executable, "-c", DNS_WHO, str(port), ",".join(names), json.dumps(who),
                                timeout=120).stdout) if names else time.sleep(0 if watched else 4) or []
            times = None
            if watched:
                for _ in range(8):
                    with open(watch, "a"):
                        os.utime(watch)
                    time.sleep(1)
                with open(stats) as f:
                    times = json.load(f).get("times")
            now = asked()
            return got, [b["names"] - a["names"] for a, b in zip(before, now)], [b["checks"] - a["checks"] for a, b in zip(before, now)], times
        finally:
            p.terminate()
            p.wait(10)
    results, one, ip = [], ("tls://dns.test",), {"dns.test": ["8.8.8.8"]}
    block = state(rules=[{"lists": ["g"], "outbound": "up:de"}], servers=one)
    try:
        got, n, _, _ = run(block, ip, ["a96.example", "b96.example"])
        print(f"    #96: «Блокировать», адрес имени — правилом через выход → {got}, имён (интернет, выход): {n}")
        results.append(check("#96: имена — к серверу по имени через выход, мимо — ничего", (got, n) == (["exit", "exit"], [0, 2])))
        got, n, c, _ = run(state("direct", servers=one), {}, ["c96.example"])
        print(f"    #96: адреса у имени нет → {got}, имён: {n}, проверок: {c}")
        results.append(check("#96: имя без адреса — не спрашивается никто", (got, n, c) == (["rc2"], [0, 0], [0, 0])))
        got, n, c, _ = run(state("direct", servers=("tls://other.test",)), {"other.test": ["8.8.8.8"]}, ["d96.example"])
        results.append(check("#96: сертификат не на это имя — отказ, имя не ушло", (got, n) == (["rc2"], [0, 0])))
        got, n, c, times = run(state("up:de", servers=one), ip, [], watched=True)
        print(f"    #96: вкладку смотрят, имён нет → проверок (интернет, выход): {c}, время: {times}")
        results.append(check("#96: время ответа — своим вопросом и только путём клиентов", c[0] == 0 and c[1] >= 2 and
                             bool(times) and times[0][0] == "tls://dns.test" and times[0][2] is not None and not times[0][3]))
        got, n, c, _ = run(state("up:de", servers=one), ip, [])
        results.append(check("#96: вкладку не смотрят — своих вопросов нет", (n, c) == ([0, 0], [0, 0])))
    finally:
        for s in srvs:
            s.kill()
            s.wait()
    return results


def past_the_rules():
    """Я1а.01: из туннеля выхода — только к клиентам. Выходной сервер шлёт пакет чужому адресу: без первой строки c_forward сервер
    отдал бы его в интернет через свою карту."""
    away = "198.51.100.9"
    nft("inet", "table ip past {\n chain c {\n  type filter hook prerouting priority -300; policy accept;\n"
                f"  ip daddr {away} counter\n }}\n}}\n")
    sh("up1", "ip", "route", "add", f"{away}/32", "via", "169.254.200.1", "dev", "u0", "onlink", check=True)

    def came():
        a = seen()
        sh("up1", sys.executable, "-c", f"import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('8.8.8.8',0))\n"
                                        f"for _ in range(3): s.sendto(b'x',('{away}',9))", check=True)
        time.sleep(0.3)
        return seen() - a

    def seen():
        rows = json.loads(sh("inet", "nft", "-j", "list", "table", "ip", "past").stdout)["nftables"]
        return sum(e["counter"]["packets"] for x in rows for e in x.get("rule", {}).get("expr", []) if "counter" in e)
    n = came()
    sh("amz", "nft", "delete", "table", "ip", config.NFT_TABLE, check=True)
    m = came()                                                  # та же дорога без правил панели есть: ноль выше чего-то стоит
    return [check(f"из туннеля выхода в интернет — 0 пакетов (без правил — {m})", n == 0 and m == 3)]


def main():
    if sys.argv[1:] == ["dns"]:                             # только DNS: П31 (до и после: P31_DNSPROXY), #65 и #96
        procs = setup()
        try:
            results = dns_path_check() + dns_block() + dns_named()
        finally:
            for p in procs:
                p.kill()
            for n in NS:
                netns.remove(n)
        print(f"\n{sum(results)}/{len(results)} проверок пройдено")
        sys.exit(0 if all(results) else 1)
    results = panel_dual_stack()
    procs = setup()
    try:
        # таблица учёта стоит с самого начала: все проверки маршрутов ниже идут с ней
        nft("amz", nftgen.acct_ruleset("awg0"))
        g = {"rules": [(["ru"], "direct")], "default": 1}
        panel_apply(g, {})
        results += [expect("глобально: всё через выход, RU напрямую", "foreign", "UP1 from 10.8.1.3"),
                    expect("глобально: всё через выход, RU напрямую", "russian", "DIRECT from 172.20.0.2"),
                    # служебный адрес облака есть «в интернете» (inet), но клиенту закрыт
                    expect("служебный адрес облака 169.254.169.254 закрыт", "metadata", "FAIL")]
        panel_apply({"rules": [], "default": "direct"}, {})
        results += [expect("всё напрямую: служебный адрес облака всё равно закрыт", "metadata", "FAIL"),
                    expect("всё напрямую: служебный адрес Azure 168.63.129.16 закрыт (Л1.07)", "azure", "FAIL"),
                    expect("всё напрямую: остальное открыто", "foreign", "DIRECT")]
        panel_apply(g, {})
        panel_apply(g, {"10.8.1.3": {"rules": [], "default": "direct"}})
        results += [expect("клиент .2 через выход (SNAT в 10.8.1.3)", "foreign", "UP1 from 10.8.1.3"),
                    expect("клиент .3 с тем же адресом — напрямую, без конфликта", "foreign",
                           "DIRECT from 172.20.0.2", src="10.8.1.3")]
        panel_apply(g, {"10.8.1.2": {"rules": [], "default": "direct"}})
        results += [expect("клиенту назначено «напрямую»", "foreign", "DIRECT")]
        before = acct()
        panel_apply(g, {"10.8.1.2": {"rules": [], "default": "block"}})
        results += [expect("клиенту назначено «блокировать»", "foreign", "FAIL")]
        a = acct()
        results += [
            check("учёт: клиент .2 через выход — счётчики в обе стороны",
                  all(a.get(("10.8.1.2", "awgr1"), [0, 0]))),
            check("учёт: клиент .2 напрямую (RU) — счётчики в обе стороны",
                  all(a.get(("10.8.1.2", "eth0"), [0, 0]))),
            check("учёт: клиент .3 напрямую", all(a.get(("10.8.1.3", "eth0"), [0, 0]))),
            check("учёт: заблокированный трафик не считается", a == before),
            check("учёт: таблица пережила 4 пересоздания основной таблицы", a.get(("10.8.1.2", "awgr1"))
                  is not None and a[("10.8.1.2", "awgr1")] >= before[("10.8.1.2", "awgr1")])]
        # учёт по правилам (1.24.0): метки соединений (ct label) в цепочках политик и таблица awgr_racct
        d = config.RULE_DEFAULT_SLOT
        nft("amz", nftgen.racct_ruleset("awg0", [0, d]))
        lg = {**g, "slots": [0], "dslots": []}
        panel_apply(lg, {}, labels=True)
        results += [expect("с метками правил: всё через выход", "foreign", "UP1 from 10.8.1.3"),
                    expect("с метками правил: RU напрямую", "russian", "DIRECT from 172.20.0.2")]
        r = racct()
        results += [check("учёт по правилам: правило RU (номер 0) — в обе стороны", all(r.get(("10.8.1.2", 0), [0, 0]))),
                    check("учёт по правилам: «По умолчанию» — в обе стороны", all(r.get(("10.8.1.2", d), [0, 0])))]
        panel_apply(lg, {}, labels=True)
        nft("amz", nftgen.racct_ruleset("awg0", [0, 1, 2, d]))     # правил стало больше: цепочки — заново
        r2 = racct()
        results += [check("учёт по правилам: счётчики пережили новую основную таблицу и новые строки",
                          r2.get(("10.8.1.2", 0), [0, 0])[1] >= r[("10.8.1.2", 0)][1] > 0)]
        # балансировка в правиле (1.24.0): правило по адресам ведёт в Sticky-выход — соединение держится на выходе
        panel_apply({"rules": [(["ru"], nftgen.Sticky(1))], "default": "direct"}, {}, balance={1})
        results += [expect("балансировка в правиле: RU через выход группы", "russian", "UP1 from 10.8.1.3"),
                    expect("балансировка в правиле: остальное напрямую", "foreign", "DIRECT from 172.20.0.2")]
        # чужая программа на сервере «на хосте» метит пересылаемые пакеты теми же битами, что и номер ограничения
        # скорости правила (Tailscale: 0x40000 — пересылка, 0x80000 — свои соединения): защита панели их не трогает
        panel_apply({"rules": [], "default": "direct"}, {}, labels=True)
        nft("amz", "table ip ts {\n chain f {\n  type filter hook forward priority 10; policy accept;\n"
                   '  iifname "awg0" meta mark set meta mark or 0x40000\n }\n}\n')
        results += [expect("чужая метка 0x40000 (Tailscale) на пересылке — проходит", "foreign", "DIRECT")]
        assert sh("amz", "nft", "delete", "table", "ip", "ts").returncode == 0
        panel_apply({"rules": [], "default": 1}, {})
        results += [expect("без правил: RU тоже через выход", "russian", "UP1")]
        # «DNS на сервере» (П5): любой запрос DNS клиента — к DNS на сервере, и через выход, и напрямую, UDP и TCP
        results += [expect_dns("без DNS на сервере: DNS клиента — как его трафик (через выход)", "udp", "8.8.8.8",
                               "DNS-UP1")]
        for default, how in ((1, "через выход"), ("direct", "напрямую")):
            panel_apply({"rules": [(["ru"], "direct")], "default": default}, {}, dns_to="10.8.1.1")
            for kind in ("udp", "tcp"):
                results += [expect_dns(f"DNS на сервере, {how}: второй DNS 8.8.8.8 отвечает панель ({kind})", kind,
                                       "8.8.8.8", "DNS-PANEL from 10.8.1.2"),
                            expect_dns(f"DNS на сервере, {how}: адрес самого DNS — без перенаправления ({kind})",
                                       kind, "10.8.1.1", "DNS-PANEL from 10.8.1.2")]
            results += [expect_dns(f"DNS на сервере, {how}: частная сеть — тоже панель", "udp", "192.168.77.1",
                                   "DNS-PANEL from 10.8.1.2")]
            # Л2.06: шифрованный DNS телефона (DoT, DoQ) — отказ сразу, тогда Android переходит на обычный DNS (53)
            results += [expect(f"DNS на сервере, {how}: DoT (TCP 853) — отказ", "foreign", "FAIL ConnectionRefused",
                               port=853),
                        expect(f"DNS на сервере, {how}: DoQ (UDP 853) — отказ", "foreign", "FAIL ConnectionRefused",
                               port=853, udp=True),
                        expect(f"DNS на сервере, {how}: HTTPS (443) — как был", "foreign",
                               "UP1" if default == 1 else "DIRECT", port=443)]
        panel_apply({"rules": [(["ru"], "direct")], "default": "direct"}, {})
        results += [expect_dns("DNS на сервере выключен: напрямую, как раньше", "udp", "8.8.8.8",
                               "DNS-INET from 172.20.0.2"),
                    expect("DNS на сервере выключен: TCP 853 — как раньше", "foreign", "DIRECT", port=853),
                    expect("DNS на сервере выключен: UDP 853 — как раньше", "foreign", "DIRECT", port=853, udp=True)]
        panel_apply(g, {})
        results += past_the_rules()
        panel_apply({"rules": [(["ru"], "direct")], "default": "direct"}, {})
        results += web_without_handler()
        results += docker_ports()
        results += dns_path_check()
        results += dns_block()
        results += dns_named()
        # туннель исчез (упал amneziawg-go): маршрут по таблице → unreachable, утечки нет
        panel_apply(g, {})
        with NetNS("amz") as ip:
            ip.link("set", index=ip.link_lookup(ifname="awgr1")[0], state="down")
        results += [expect("туннель упал до реакции панели: не утекает напрямую", "foreign", "FAIL"),
                    expect("туннель упал: RU по-прежнему напрямую", "russian", "DIRECT")]
        # панель заметила и переключила на резерв «напрямую»
        panel_apply({"rules": [(["ru"], "direct")], "default": "direct"}, {}, upstream_alive=False)
        results += [expect("резерв «напрямую» после переключения", "foreign", "DIRECT")]
    finally:
        for p in procs:
            p.kill()
        for n in NS:
            netns.remove(n)
    print(f"\n{sum(results)}/{len(results)} проверок пройдено")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
