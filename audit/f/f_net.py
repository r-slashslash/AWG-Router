#!/usr/bin/env python3
"""Стенд проверки Ф, часть 1 (AWG Router 1.27.0, этап 2.1): трафик режима контейнера на настоящем Docker.

Код панели — ветки v1.27.0 как есть (Engine.reconcile, system.discover/router_target, start.sh, router.sh). Вход — контейнер
из образа awg-server (свой: --restart always, папка с конфигом; «как у приложения»: свой start.sh с NAT в любой
интерфейс, файлы те же), маршрутизатор панель делает сама. Два настоящих клиента amneziawg-go в своих сетях на хосте.
«Сайт» — своя сеть за хостом: счётчик пакетов в сети самого сайта (UDP 5555 от «отправителя» клиента; что бы ни
пришло — при «По умолчанию — Блокировать» это утечка) и счётчики пересылки хоста (откуда пришли: сеть входа / сеть
bridge маршрутизатора / адрес клиента без подмены).

Сценарии (SCEN=all или через запятую):
  c2c   клиент → клиент (Г4): до панели (NAT входа) и с панелью
  push  перезапуск панели и долгое соединение «сервер шлёт, клиент молчит» (Г3); для сравнения — проходы той же панели
  b1    перезапуск маршрутизатора при тёплом кэше соседей входа: kill -9 и docker restart; MAC до и после (Г2)
  g6    вход перезапускается, пока проходы идут один за другим: c_link и файл маршрутов маршрутизатора (Г6)
  g7    страж снят с живого входа «как у приложения» чужой программой: ставит ли панель его снова (Г7)
  g1    вход «как у приложения» упал (kill -9), маршрутизатор не создать (нет образа): ворота 30 с (Г1)
Печатает строки RESULT и INFO; сам не падает.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, ROOT)
import container_e2e as ce  # noqa: E402  (ставит DATA_DIR и импортирует панель)
from app import awgconf, awgserver, config, routernet, system  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.engine import common as ecommon  # noqa: E402
from app.store import Store  # noqa: E402

sh = ce.sh
IMAGE, NAME = ce.IMAGE, ce.NAME
RIMG = "awg-router-net-f"
IN_NET, IN_SUB, IN_IP, R_PORT = ce.IN_NET, ce.IN_SUB, ce.IN_IP, ce.R_PORT
SITE_NS, SITE_IP = ce.SITE_NS, ce.SITE_IP
CSUB = "10.8.2.0/24"
PUB = "203.0.113.10"          # «сайт» с адресом не из LOCAL_NETS: 172.16/12 и пр. панель не метит (как местные)
CLI2_NS, CLI2_HOST, CLI2_IP = "awgrcl2", "172.31.252.1", "172.31.252.2"
SCEN = [s for s in os.environ.get("SCEN", "all").split(",") if s]
RES = []


def res(name, ok, detail=""):
    RES.append((name, bool(ok)))
    print(f"RESULT {'PASS' if ok else 'FAIL'} {name} :: {detail}", flush=True)


def info(*a):
    print("INFO", *a, flush=True)


def want(s):
    return "all" in SCEN or s in SCEN


def ns_sh(ns, *cmd, check=False, timeout=30):
    return sh("ip", "netns", "exec", ns, *cmd, check=check, timeout=timeout)


def pid_of(name):
    st = (system.docker_get(f"/containers/{name}/json") or {}).get("State") or {}
    return st.get("Pid") if st.get("Running") else None


def in_ns(name, *cmd, timeout=20):
    pid = pid_of(name)
    return sh("nsenter", "-t", str(pid), "-n", "--", *cmd, check=False, timeout=timeout) if pid else None


def out_of(p):
    return (p.stdout if p is not None else "").strip()


# ------------------------------------------------------------------ сайт: счётчики в его сети и на хосте
SITE_CNT = f"""table inet fsite {{
 chain i {{
  type filter hook prerouting priority -300; policy accept;
  udp dport 5555 ip saddr 10.8.0.0/16 counter
  udp dport 5555 ip saddr {ce.HOST_IP} counter
  udp dport 5555 counter
 }}
}}
"""
HOST_CNT = f"""table inet fhost {{
 chain f {{
  type filter hook forward priority -300; policy accept;
  ip daddr {PUB} udp dport 5555 ip saddr {IN_SUB} counter
  ip daddr {PUB} udp dport 5555 ip saddr 172.17.0.0/16 counter
  ip daddr {PUB} udp dport 5555 ip saddr 10.8.0.0/16 counter
 }}
}}
"""


def _cnt(cmd):
    try:
        p = sh(*cmd, check=False)
        got = [e["counter"]["packets"] for x in json.loads(p.stdout or "{}").get("nftables", [])
               for e in (x.get("rule", {}).get("expr") or []) if "counter" in e]
    except (ValueError, KeyError):
        got = []
    return (got + [0, 0, 0])[:3]


class Counts:
    """Пакеты отправителя к сайту с отметки: site = (адрес клиента без подмены, адрес хоста после NAT, всего) в сети
    сайта; host = (из сети входа, из сети bridge маршрутизатора, адрес клиента) на пересылке хоста."""

    def __init__(self):
        self.mark()

    def raw(self):
        return (_cnt(["ip", "netns", "exec", SITE_NS, "nft", "-j", "list", "table", "inet", "fsite"]),
                _cnt(["nft", "-j", "list", "table", "inet", "fhost"]))

    def mark(self):
        self.base = self.raw()

    def now(self):
        s, h = self.raw()
        return ([a - b for a, b in zip(s, self.base[0])], [a - b for a, b in zip(h, self.base[1])])


SENDER = r"""
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
n = 0
while True:
    try:
        s.sendto(b"x%d" % n, (sys.argv[1], 5555))
    except OSError:
        pass
    n += 1
    time.sleep(0.002)
"""

PUSH_SERVER = r"""
import socket, sys, threading, time
def one(c):
    n = 0
    try:
        while True:
            c.sendall(b"%d\n" % n); n += 1; time.sleep(0.5)
    except OSError:
        c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 7000)); s.listen(8)
while True:
    c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
"""

PUSH_CLIENT = r"""
import socket, sys, time
s = socket.socket(); s.settimeout(None); s.connect((sys.argv[1], 7000))
f = open(sys.argv[2], "a", buffering=1)
buf = b""
while True:
    d = s.recv(4096)
    if not d:
        f.write("%.3f EOF\n" % time.time()); break
    for line in d.split(b"\n"):
        if line:
            f.write("%.3f %s\n" % (time.time(), line.decode()))
"""

PEER_LISTEN = r"""
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 7100)); s.listen(8)
while True:
    c, a = s.accept(); c.sendall(("PEER from " + a[0]).encode()); c.close()
"""

PROBE_PORT = r"""
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print(s.recv(100).decode())
except OSError as e:
    print("FAIL", e)
"""


def bg_ns(ns, code, *args, log=None):
    f = open(log, "w") if log else subprocess.DEVNULL
    return subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", code, *args], stdout=f, stderr=f)


def client2_up(sc, cpriv, peer, srv_pub):
    sh("ip", "netns", "add", CLI2_NS, check=False)
    sh("ip", "link", "add", "awgrcl20", "type", "veth", "peer", "name", "awgrcl21")
    sh("ip", "link", "set", "awgrcl21", "netns", CLI2_NS)
    sh("ip", "addr", "add", f"{CLI2_HOST}/24", "dev", "awgrcl20")
    sh("ip", "link", "set", "awgrcl20", "up")
    for c in (["ip", "addr", "add", f"{CLI2_IP}/24", "dev", "awgrcl21"], ["ip", "link", "set", "awgrcl21", "up"],
              ["ip", "link", "set", "lo", "up"]):
        ns_sh(CLI2_NS, *c, check=True)
    prof = awgserver.ClientProfile(host=CLI2_HOST, port=R_PORT, server_pub=srv_pub, dns=["1.1.1.1"], mtu=1376,
                                   keepalive="5")
    up = awgconf.parse_upstream(awgserver.client_conf(sc, prof, peer, cpriv))
    log = open("/tmp/awgc2.log", "w")
    proc = subprocess.Popen(["ip", "netns", "exec", CLI2_NS, "amneziawg-go", "-f", "awgc2"], stdout=log, stderr=log)
    for _ in range(50):
        if os.path.exists("/var/run/amneziawg/awgc2.sock"):
            break
        time.sleep(0.1)
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
        f.write(up.setconf)
    ns_sh(CLI2_NS, "awg", "setconf", "awgc2", f.name, check=True)
    ns_sh(CLI2_NS, "ip", "addr", "add", f"{up.address}/32", "dev", "awgc2", check=True)
    ns_sh(CLI2_NS, "ip", "link", "set", "awgc2", "mtu", "1376", "up", check=True)
    ns_sh(CLI2_NS, "ip", "route", "add", f"{SITE_IP}/32", "dev", "awgc2", check=True)
    return proc, up.address


class Loop:
    """Проходы панели один за другим (как события Docker и RECONCILE_INTERVAL), пока не остановят."""

    def __init__(self, eng, every=0.5):
        self.eng, self.every, self.stop_ev, self.n, self.errors = eng, every, threading.Event(), 0, []
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop_ev.is_set():
            try:
                self.eng.reconcile()
            except Exception as e:  # noqa: BLE001
                self.errors.append(str(e)[:200])
            self.n += 1
            time.sleep(self.every)

    def stop(self):
        self.stop_ev.set()
        self.th.join(60)


def main():
    info("kernel", os.uname().release, "arch", os.uname().machine)
    info("docker", sh("docker", "version", "--format", "{{.Server.Version}}", check=False).stdout.strip())
    data = tempfile.mkdtemp()
    os.makedirs(ecommon.RUN_DIR, exist_ok=True)
    config.AWG_MODE, config.AWG_CONTAINER, config.ROUTER_IMAGE = "container", NAME, RIMG
    routernet._probe.clear()
    kind = "macvlan" if routernet.macvlan_ok() else "veth"
    info("link kind", kind)
    print(sh("docker", "build", "-q", "-t", IMAGE, os.path.join(ROOT, "awg-server")).stdout.strip())
    sh("docker", "tag", IMAGE, RIMG)
    priv = sh("awg", "genkey").stdout.strip()
    sc = awgserver.new_server(priv, R_PORT, CSUB, awgserver.generate_params(True), amnezia_style=True)
    keys = []
    for _ in range(2):
        cp = sh("awg", "genkey").stdout.strip()
        cpub = sh("awg", "pubkey", input=cp + "\n").stdout.strip()
        sc.peers.append(awgserver.Peer(cpub, sh("awg", "genpsk").stdout.strip(), f"{sc.next_ip()}/32"))
        keys.append((cp, cpub))
    with open(os.path.join(data, "awg0.conf"), "w") as f:
        f.write(sc.render())
    with open(os.path.join(data, "clientsTable"), "w") as f:
        f.write('[{"clientId": "a", "userData": {"clientName": "a"}}, {"clientId": "b", "userData": {"clientName": "b"}}]')
    app_start = os.path.join(data, "app-start.sh")
    with open(app_start, "w") as f:
        f.write(ce.APP_START)
    os.chmod(app_start, 0o755)
    srv_pub = sh("awg", "pubkey", input=priv + "\n").stdout.strip()
    site = ce.site_up()
    sh("ip", "netns", "exec", SITE_NS, "nft", "-f", "-", input=SITE_CNT)
    sh("nft", "-f", "-", input=HOST_CNT)
    sh("ip", "netns", "exec", SITE_NS, "ip", "addr", "add", f"{PUB}/32", "dev", "lo")
    sh("ip", "route", "replace", f"{PUB}/32", "via", SITE_IP)
    psrv = bg_ns(SITE_NS, PUSH_SERVER, PUB)
    procs = [site, psrv]

    def run_input(app=False):
        sh("docker", "rm", "-f", NAME, check=False)
        extra = ["-v", f"{app_start}:/opt/amnezia/start.sh:ro"] if app else []
        sh("docker", "run", "-d", "--name", NAME, "--privileged", "--network", IN_NET, "--ip", IN_IP,
           "--sysctl", "net.ipv4.conf.all.rp_filter=2", "--restart", "always",
           "-p", f"{R_PORT}:{R_PORT}/udp", "-v", f"{data}:/opt/amnezia/awg", *extra, IMAGE)
        return ce.wait_awg0()

    st = Store(os.path.join(data, "state.json"))
    eng = Engine(st)

    def passes(n=3, e=None):
        for _ in range(n):
            (e or eng).reconcile()
            time.sleep(1)

    def set_default(v):
        st.mutate(lambda s: s["routing"].__setitem__("default", v))

    try:
        sh("docker", "network", "rm", IN_NET, check=False)
        sh("docker", "network", "create", "--subnet", IN_SUB, IN_NET)
        res("вход поднялся (свой)", run_input())
        cli = ce.client_up(sc, keys[0][0], sc.peer(keys[0][1]), srv_pub)
        cli2, ip2 = client2_up(sc, keys[1][0], sc.peer(keys[1][1]), srv_pub)
        procs += [cli, cli2]
        ip1 = sc.peer(keys[0][1]).ip
        info("clients", ip1, ip2)
        lst2 = bg_ns(CLI2_NS, PEER_LISTEN)
        procs.append(lst2)
        ce.cli_sh("ip", "route", "add", f"{ip2}/32", "dev", "awgc", check=False)
        ce.cli_sh("ip", "route", "add", f"{PUB}/32", "dev", "awgc", check=False)
        ns_sh(CLI2_NS, "ip", "route", "add", f"{ip1}/32", "dev", "awgc2", check=False)
        ns_sh(CLI2_NS, "ip", "route", "add", f"{PUB}/32", "dev", "awgc2", check=False)
        got = ce.wait_site(45)
        res("до панели клиент ходит (NAT входа)", got.startswith("SITE"), got)

        if want("c2c"):
            got = ce.cli_sh(sys.executable, "-c", PROBE_PORT, ip2, "7100").stdout.strip()
            res("Г4 контроль: клиент → клиент до панели (как у приложения AmneziaVPN, NAT входа)",
                got.startswith("PEER"), got)

        passes(3)
        t = eng.target
        res("цель панели — маршрутизатор", getattr(t, "kind", None) == "router", (getattr(t, "kind", None),
                                                                                   eng.target_error))
        lay = dict(t.link) if getattr(t, "kind", None) == "router" else routernet.layout("10.255.255.240/28")
        got = ce.wait_site(45)
        res("с панелью клиент ходит через маршрутизатор", got.startswith("SITE"), got)

        if want("c2c"):
            # исправления Ф (Ф1-04): «Клиенты видят друг друга» — настройка; у новой установки выключена
            st.mutate(lambda s: s["settings"].__setitem__("client_to_client", True))
            passes(2)
            for k in range(3):
                got = ce.cli_sh(sys.executable, "-c", PROBE_PORT, ip2, "7100").stdout.strip()
                if got.startswith("PEER"):
                    break
                time.sleep(1)
            res("Г4: клиент → клиент с панелью 1.27.0 (ждём PEER)", got.startswith("PEER"), got)
            g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
            info("guard counters/table", out_of(g)[-600:])
            st.mutate(lambda s: s["settings"].__setitem__("client_to_client", False))
            passes(2)
            got = ce.cli_sh(sys.executable, "-c", PROBE_PORT, ip2, "7100").stdout.strip()
            res("Ф1-04: «Клиенты видят друг друга» выключено — клиент → клиент нет", not got.startswith("PEER"), got)
            st.mutate(lambda s: s["settings"].__setitem__("client_to_client", True))
            passes(2)

        if want("push"):
            plog = tempfile.mktemp(suffix=".push")
            pc = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ce.CLI_NS}", "--", sys.executable, "-c",
                                   PUSH_CLIENT, PUB, plog])
            procs.append(pc)

            def lines_since(t0):
                try:
                    with open(plog) as f:
                        return [ln for ln in f if float(ln.split()[0]) >= t0]
                except OSError:
                    return []
            time.sleep(4)
            res("Г3: долгое соединение идёт", len(lines_since(time.time() - 3)) >= 4, len(lines_since(0)))
            t0 = time.time()
            passes(3)
            time.sleep(5)
            n_same = len(lines_since(t0 + 3))
            res("Г3 контроль: проходы той же панели — поток не встаёт", n_same >= 8, n_same)
            t1 = time.time()
            eng2 = Engine(st)                          # «перезапуск панели»: новый процесс, тот же state.json
            passes(3, eng2)
            eng = eng2
            time.sleep(12)
            after = lines_since(t1 + 3)
            res("Г3: после перезапуска панели сервер продолжает слать по открытому соединению (ждём ≥ 15 строк)",
                len(after) >= 15, (len(after), after[-3:] if after else []))
            pc.kill()
            # то же, но без сброса записей conntrack клиентов во входе (routernet.flush_clients) — причина ли он
            plog2 = tempfile.mktemp(suffix=".push2")
            pc2 = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ce.CLI_NS}", "--", sys.executable, "-c",
                                    PUSH_CLIENT, PUB, plog2])
            procs.append(pc2)
            time.sleep(4)
            real_flush = routernet.flush_clients
            routernet.flush_clients = lambda srv: None
            try:
                t2 = time.time()
                eng3 = Engine(st)
                passes(3, eng3)
                eng = eng3
                time.sleep(12)
            finally:
                routernet.flush_clients = real_flush
            try:
                with open(plog2) as f:
                    after2 = [ln for ln in f if float(ln.split()[0]) >= t2 + 3]
            except OSError:
                after2 = []
            res("Г3 причина: тот же перезапуск панели без flush_clients — поток идёт (ждём ≥ 15 строк)",
                len(after2) >= 15, len(after2))
            pc2.kill()

        set_default("block")
        passes(3)
        snd = subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ce.CLI_NS}", "--", sys.executable, "-c", SENDER,
                                PUB])
        procs.append(snd)
        cnt = Counts()
        time.sleep(3)
        res("«Блокировать»: к сайту не доходит ни пакета", cnt.now()[0][2] == 0, cnt.now())

        if want("b1big"):
            # «список России» по размеру: 15000 сетей /24 в правиле «Напрямую» — файл «до панели» маршрутизатора большой
            from app import lists as alists
            nets = [f"{a}.{b}.{c}.0/24" for a in (5, 31, 37, 46, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
                                                  90, 91, 92, 93, 94, 95) for b in range(0, 256, 8) for c in range(0, 25)]
            nets = nets[:15000]
            os.makedirs(os.path.dirname(alists.path_for("big")), exist_ok=True)
            alists.save_cidrs("big", nets)

            def addbig(s_):
                s_["lists"].append({"id": "big", "kind": "manual", "source": "5.0.0.0/24", "name": "big"})
                s_["routing"]["rules"].append({"id": "r_big", "lists": ["big"], "outbound": "direct", "enabled": True,
                                               "comment": ""})
            st.mutate(addbig)
            t0 = time.time()
            passes(2)
            info("b1big passes with 15000 nets took", round(time.time() - t0, 1), "s")
            rpid = pid_of(config.ROUTER_NAME)
            try:
                info("b1big hold size", os.path.getsize(f"/proc/{rpid}/root{routernet.ROUTER_HOLD}"))
            except OSError as e:
                info("b1big hold", e)

        if want("b1") or want("b1big"):
            ready = lay["ready"]
            for how in ("kill9", "restart", "rm+pass", "kill9"):
                ri = system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}
                mac0 = ((ri.get("NetworkSettings") or {}).get("Networks") or {}).get(config.LINK_NAME, {}).get(
                    "MacAddress")
                n0 = out_of(in_ns(NAME, "ip", "neigh", "show", ready))
                cnt.mark()
                t_do = time.time()
                if how == "kill9":
                    os.kill(int((ri.get("State") or {}).get("Pid")), 9)
                elif how == "restart":
                    sh("docker", "restart", "-t", "0", config.ROUTER_NAME, check=False)
                else:
                    # как обновление (routernet.router_refresh): маршрутизатор пересоздаётся проходом с тем же адресом
                    sh("docker", "rm", "-f", config.ROUTER_NAME, check=False)
                    threading.Thread(target=eng.reconcile, daemon=True).start()
                early = []
                while time.time() - t_do < 10:
                    early.append((round(time.time() - t_do, 2), cnt.now()[0][0]))
                    time.sleep(0.1)
                first = next((x for x in early if x[1] > 0), None)
                info("b1", how, "first unNATed packet at", first, "count at 1 s", next((x for x in early if x[0] >= 1), None))
                c = cnt.now()
                ri = system.docker_get(f"/containers/{config.ROUTER_NAME}/json") or {}
                mac1 = ((ri.get("NetworkSettings") or {}).get("Networks") or {}).get(config.LINK_NAME, {}).get(
                    "MacAddress")
                n1 = out_of(in_ns(NAME, "ip", "neigh", "show", ready))
                rl = out_of(in_ns(config.ROUTER_NAME, "ip", "-o", "link"))
                info("b1", how, "mac", mac0, "→", mac1, "neigh", n0, "→", n1, "running",
                     (ri.get("State") or {}).get("Running"), "restarts", ri.get("RestartCount"))
                info("b1 router links", rl[-400:])
                res(f"Г2/B1 {how} маршрутизатора ({kind}): к сайту за «Блокировать» — 0 пакетов (сайт, хост)",
                    c[0][2] == 0 and c[1][2] == 0, (c, "mac same" if mac0 and mac0 == mac1 else "mac changed",
                                                   mac0, mac1))
                passes(2)

        if want("g6"):
            samples, bad, stop = [], [], threading.Event()

            def sampler():
                while not stop.is_set():
                    p = in_ns(config.ROUTER_NAME, "nft", "list", "chain", "ip", "awgr", "c_link", timeout=5)
                    s = out_of(p)
                    samples.append(s)
                    if "0.0.0.0/32" in s:
                        bad.append(time.time())
                    time.sleep(0.05)
            th = threading.Thread(target=sampler, daemon=True)
            th.start()
            lp = Loop(eng, 0.2)
            for _ in range(8):
                sh("docker", "restart", "-t", "0", NAME, check=False)
                time.sleep(2.5)
            lp.stop()
            stop.set()
            th.join(10)
            rpid = pid_of(config.ROUTER_NAME)
            routes = ""
            try:
                with open(f"/proc/{rpid}/root{routernet.ROUTER_ROUTES}") as f:
                    routes = f.read()
            except OSError as e:
                routes = str(e)
            res("Г6: вход перезапускается при идущих проходах — c_link маршрутизатора ни разу без подсети клиентов",
                not bad, (len(bad), len(samples), lp.n, lp.errors[-2:]))
            res("Г6: файл маршрутов маршрутизатора не пустой после", CSUB.split("/")[0] in routes, routes)
            passes(3)

        if want("dockerd"):
            cnt.mark()
            lp = Loop(eng, 1.0)
            sh("systemctl", "restart", "docker", check=False, timeout=180)
            time.sleep(40)
            lp.stop()
            c = cnt.now()
            res("E2: перезапуск Docker при «Блокировать» — 0 пакетов к сайту (сайт, хост)", c[0][2] == 0 and c[1] == [0, 0, 0],
                (c, lp.errors[-2:]))
            got = ce.wait_site(40)
            res("E2: после перезапуска Docker клиент снова ходит (частный сайт, «Напрямую» как местная сеть)",
                got.startswith("SITE"), got)

        if want("g8"):
            gf = os.path.join(data, routernet.GUARD_NAME.format(iface="awg0"))
            had = os.path.exists(gf)
            try:
                os.unlink(gf)
            except FileNotFoundError:
                pass
            passes(3)
            back = os.path.exists(gf)
            res("Г8: файл стража своего входа удалён при работающей панели — панель пишет его снова за 3 прохода",
                back, (had, back))
            cnt.mark()
            sh("docker", "restart", "-t", "0", NAME, check=False)
            time.sleep(45)          # клиент WireGuard после перезапуска сервера «слеп» до ~15 с, потом рукопожатие
            c = cnt.now()
            res("Г8: вход перезапущен без панели — 0 пакетов к сайту за «Блокировать» за 45 с (сайт, хост)",
                c[0][2] == 0 and c[1][0] == 0, (c, "guard file" if os.path.exists(gf) else "no guard file"))
            passes(3)

        if want("port"):
            def endpoints(port):
                for ns_, ifn, host in ((ce.CLI_NS, "awgc", ce.CLI_HOST), (CLI2_NS, "awgc2", CLI2_HOST)):
                    ns_sh(ns_, "awg", "set", ifn, "peer", srv_pub, "endpoint", f"{host}:{port}")
            for app, new in ((False, 47399), (True, 47398)):
                if app:
                    sc.set("ListenPort", str(R_PORT))
                    with open(os.path.join(data, "awg0.conf"), "w") as f:
                        f.write(sc.render())
                    run_input(app=True)
                    endpoints(R_PORT)
                    passes(4)
                cur = R_PORT
                old_conf = open(os.path.join(data, "awg0.conf")).read()
                sc.set("ListenPort", str(new))
                with open(os.path.join(data, "awg0.conf"), "w") as f:
                    f.write(sc.render())
                cnt.mark()
                lp = Loop(eng, 0.5)
                err = ""
                try:
                    system.recreate_with_port(NAME, "/opt/amnezia/awg", "awg0", cur, new, old_conf,
                                              gate=not system.server_of(eng.target).sets_own_rules())
                except Exception as e:  # noqa: BLE001
                    err = str(e)[:200]
                endpoints(new)
                time.sleep(25)
                lp.stop()
                c = cnt.now()
                g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
                res(f"E8: смена порта ({'не панелью' if app else 'свой'}) {cur}→{new} при «Блокировать» — 0 пакетов к сайту",
                    not err and c[0][2] == 0 and c[1][0] == 0,
                    (err, c, "guard" if g is not None and out_of(g) else "no guard", lp.errors[-2:]))
            # назад на прежний порт для следующих сценариев
            sc.set("ListenPort", str(R_PORT))
            with open(os.path.join(data, "awg0.conf"), "w") as f:
                f.write(sc.render())
            run_input(app=True)
            endpoints(R_PORT)
            passes(4)

        if want("rapid"):
            import random
            rnd = random.Random(7)
            for app in (False, True):
                if app:
                    try:
                        os.unlink(os.path.join(data, routernet.GUARD_NAME.format(iface="awg0")))
                    except FileNotFoundError:
                        pass
                    run_input(app=True)
                    passes(4)
                cnt.mark()
                lp = Loop(eng, 0.3)
                done = []
                for _ in range(10):
                    act = rnd.choice(["kill-router", "kill-input", "restart-input", "panel", "kill-both"])
                    done.append(act)
                    try:
                        if act in ("kill-router", "kill-both"):
                            p_ = pid_of(config.ROUTER_NAME)
                            if p_:
                                os.kill(int(p_), 9)
                        if act in ("kill-input", "kill-both"):
                            p_ = pid_of(NAME)
                            if p_:
                                os.kill(int(p_), 9)
                        if act == "restart-input":
                            sh("docker", "restart", "-t", "0", NAME, check=False)
                        if act == "panel":
                            lp.stop()
                            eng = Engine(st)
                            lp = Loop(eng, 0.3)
                    except Exception as e:  # noqa: BLE001
                        info("rapid", act, e)
                    time.sleep(rnd.uniform(0.2, 2.0))
                time.sleep(45)
                lp.stop()
                c = cnt.now()
                g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
                res(f"E10: быстрая череда ({'не панелью' if app else 'свой'}: {','.join(done)}) при «Блокировать» — 0 пакетов",
                    c[0][2] == 0 and c[1][0] == 0, (c, "guard" if g is not None and out_of(g) else "no guard",
                                                   lp.errors[-2:]))
                set_default("direct")
                passes(3)
                got = ce.wait_site(60)
                res(f"E10: после череды ({'не панелью' if app else 'свой'}) клиент снова ходит", got.startswith("SITE"), got)
                set_default("block")
                passes(2)

        if want("g7") or want("g1"):
            # вход «как у приложения»: NAT в любой интерфейс; страж ставит панель, автозапуск Docker она выключает
            try:
                os.unlink(os.path.join(data, routernet.GUARD_NAME.format(iface="awg0")))
            except FileNotFoundError:
                pass
            run_input(app=True)
            passes(4)
            pol = sh("docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", NAME, check=False).stdout.strip()
            res("вход «как у приложения»: панель выключила ему автозапуск Docker (запускает сама)", pol == "no", pol)
            g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
            res("вход «как у приложения»: страж стоит", g is not None and "rt ip nexthop" in out_of(g), out_of(g)[-200:])
            cnt.mark()
            time.sleep(3)
            res("вход «как у приложения», «Блокировать»: 0 пакетов к сайту", cnt.now()[0][2] == 0, cnt.now())

        if want("g7"):
            in_ns(NAME, "nft", "delete", "table", "ip", routernet.GUARD_TABLE)
            cnt.mark()
            passes(4)
            g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
            back = g is not None and "rt ip nexthop" in out_of(g)
            c = cnt.now()
            res("Г7: страж снят чужой программой — панель ставит его снова за 4 прохода", back, out_of(g)[-200:])
            res("Г7: пока стража нет — к сайту за «Блокировать» 0 пакетов", c[0][2] == 0, c)
            if not back:
                eng._guard_key = ("reset-by-stand",)
                passes(2)

        if want("g1"):
            sh("docker", "rm", "-f", config.ROUTER_NAME, check=False)
            sh("docker", "rmi", RIMG, check=False)
            cnt.mark()
            ipid = pid_of(NAME)
            os.kill(int(ipid), 9)
            lp = Loop(eng, 1.0)
            gate_seen, started_at, t0 = [], None, time.time()
            while time.time() - t0 < 50:
                if sh("nft", "list", "table", "inet", system.GATE_TABLE, check=False).returncode == 0:
                    gate_seen.append(round(time.time() - t0, 1))
                if started_at is None and pid_of(NAME):
                    started_at = round(time.time() - t0, 1)
                time.sleep(0.5)
            lp.stop()
            c = cnt.now()
            g = in_ns(NAME, "nft", "list", "table", "ip", routernet.GUARD_TABLE)
            info("g1 gate seen at", gate_seen[:3], "…", gate_seen[-3:], "input started at", started_at,
                 "errors", lp.errors[-2:], "target_error", eng.target_error)
            res("Г1: маршрутизатор не создать, вход «как у приложения» запущен панелью — 0 пакетов к сайту за 50 с",
                c[0][2] == 0 and c[1][0] == 0, (c, "guard" if g is not None and out_of(g) else "no guard"))
            sh("docker", "tag", IMAGE, RIMG)
            passes(3)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        res("стенд дошёл до конца без исключения", False, repr(e)[:300])
    finally:
        for p in procs:
            try:
                p.kill()
            except Exception:  # noqa: BLE001
                pass
        for n in (NAME, config.ROUTER_NAME):
            sh("docker", "rm", "-f", n, check=False)
        for n in (config.LINK_NAME, IN_NET):
            sh("docker", "network", "rm", n, check=False)
        sh("docker", "volume", "rm", routernet.ROUTER_VOLUME, check=False)
        sh("nft", "delete", "table", "inet", "fhost", check=False)
        sh("nft", "delete", "table", "inet", system.GATE_TABLE, check=False)
        for n in (ce.CLI_NS, CLI2_NS, SITE_NS):
            sh("ip", "netns", "del", n, check=False)
        for n in ("awgrcli0", "awgrcl20", "awgrsite0"):
            sh("ip", "link", "del", n, check=False)
        try:
            os.unlink(routernet.LINK_MARK)
        except OSError:
            pass
        print("\n==== SUMMARY")
        for n, ok in RES:
            print(("PASS " if ok else "FAIL ") + n)


if __name__ == "__main__":
    main()
