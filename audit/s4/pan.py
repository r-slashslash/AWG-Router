"""ВРЕМЕННЫЙ стенд этапа 4, часть 2: второй входящий адрес и свои порты на настоящей панели (поставлена установщиком) — всё через её API,
таблицу ставит она. Клиент — за NAT, с 203.0.113.77: сервер ходит к нему своей главной дорогой, а с интерфейса интернета пакет заворачивает к
нему nft (egress) — и адрес ответа, и fib в правилах — как у людей. MODE=container|host.  Итог — строки RESULT."""
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DIR, W, MODE = "/opt/awg-router", "/root/s4", os.environ.get("MODE", "container")
A2, NAT, REV, REVW, DOM, TABLE = "198.51.100.20", "203.0.113.77", 51999, 51998, "vpn.example.com", "awgr_in"
MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n"
odd = []


def sh(*c, check=True, inp=None, timeout=90):
    r = subprocess.run([str(x) for x in c], capture_output=True, text=True, input=inp, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, c))}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r


def nx(ns, *c, **kw):
    return sh("ip", "netns", "exec", ns, *c, **kw)


def res(got, want, name, detail=""):
    good = got == want
    if want is not None and not good:
        odd.append(name)
    print(f"RESULT {'note' if want is None else 'AS-EXPECTED' if good else 'UNEXPECTED'} [{MODE}] {name} | {got}" + (f" | {detail}" if detail else ""), flush=True)


def env(k):
    for ln in open(f"{DIR}/.env"):
        if ln.startswith(k + "="):
            return ln.rstrip("\n").split("=", 1)[1]
    return ""


op = None


def api(m, p, body=None, tries=6):
    global op
    base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/"

    def go(m, p, body):
        r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"}, data=json.dumps(body).encode() if body is not None else None)
        with op.open(r, timeout=180) as f:
            return json.loads(f.read() or b"{}")
    for _ in range(tries):
        try:
            if op is None:
                op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
                go("POST", "login", {"password": env("PANEL_PASSWORD")})
            return go(m, p, body)
        except urllib.error.HTTPError as e:
            text = e.read()[:300].decode("utf-8", "replace")
            if e.code != 401:
                raise RuntimeError(f"{m} {p}: {e.code} {text}") from None
            op = None
        except (OSError, ValueError):
            op = None
            time.sleep(2)
    raise RuntimeError(f"{m} {p}: no answer")


def q(k):
    return urllib.parse.quote(k, safe="")


MAIN = json.loads(sh("ip", "-j", "-4", "route", "get", "1.1.1.1").stdout)[0]["prefsrc"]
WAN = json.loads(sh("ip", "-j", "-4", "route", "get", "1.1.1.1").stdout)[0]["dev"]


def mask(x):
    return str(x).replace(MAIN, "<main>")


def net():
    os.makedirs(W, exist_ok=True)
    os.chmod(W, 0o700)
    for a, b in (("awg", "awg"), ("amneziawg-go", "awg-go")):
        sh("docker", "cp", f"awg-router:/usr/bin/{a}", f"{W}/{b}")
        os.chmod(f"{W}/{b}", 0o755)
    sh("ip", "netns", "add", "nat")
    sh("ip", "link", "add", "wcli", "type", "veth", "peer", "name", "wout", "netns", "nat")
    sh("ip", "addr", "add", "203.0.113.1/32", "dev", "wcli")
    sh("ip", "link", "set", "wcli", "up")
    sh("ip", "addr", "add", A2 + "/32", "dev", WAN)       # своя: у адреса без интернета панель свою снимает и пробует снова
    gw = json.loads(sh("ip", "-j", "-4", "route", "show", "default").stdout)[0]["gateway"]
    sh("ping", "-c1", "-W1", gw, check=False)
    mac = re.search(r"lladdr (\S+)", sh("ip", "neigh", "show", gw, "dev", WAN).stdout).group(1)
    sh("tc", "qdisc", "add", "dev", "wcli", "clsact")
    sh("tc", "filter", "add", "dev", "wcli", "ingress", "protocol", "ip", "u32", "match", "ip", "src", NAT + "/32", "action", "mirred", "ingress", "redirect", "dev", WAN)
    sh("nft", "-f", "-", inp=f'table netdev st {{\n chain e {{\n  type filter hook egress device "{WAN}" priority 0; policy accept;\n  ip daddr {NAT} fwd to "wcli"\n }}\n}}\n')
    nx("nat", "ip", "link", "set", "wout", "address", mac)          # завёрнутый кадр — шлюзу машины: здесь его примут
    nx("nat", "ip", "addr", "add", NAT + "/32", "dev", "wout")
    for x in ("lo", "wout"):
        nx("nat", "ip", "link", "set", x, "up")
    nx("nat", "ip", "route", "add", "203.0.113.1", "dev", "wout")
    nx("nat", "ip", "route", "add", "default", "via", "203.0.113.1", "dev", "wout", "src", NAT)
    nx("nat", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    nx("nat", "nft", "-f", "-", inp='table ip nat {\n chain p {\n  type nat hook postrouting priority 100;\n  oifname "wout" masquerade\n }\n}\n')
    sh("sysctl", "-qw", "net.ipv4.conf.wcli.rp_filter=0")
    sh("nft", "-f", "-", inp="table inet cnt {\n counter main {\n }\n counter second {\n }\n chain o {\n  type filter hook postrouting priority 300;\n"
       f"  ip daddr {NAT} ip saddr {MAIN} meta l4proto udp counter name \"main\"\n  ip daddr {NAT} ip saddr {A2} meta l4proto udp counter name \"second\"\n }}\n}}\n")


def cnt():
    return {k: int(re.search(r"packets (\d+)", sh("nft", "list", "counter", "inet", "cnt", k).stdout).group(1)) for k in ("main", "second")}


class Cli:
    n = 0

    def __init__(self, conf, addr=None, port=None, listen=None):
        """Клиент за NAT с конфигом, который выдала панель; addr и port — позвонить не туда, куда в нём написано."""
        Cli.n += 1
        self.ns, self.dev, k = f"c{Cli.n}", f"cw{Cli.n}", Cli.n
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", f"v{k}", "type", "veth", "peer", "name", f"n{k}", "netns", "nat")
        sh("ip", "link", "set", f"v{k}", "netns", self.ns)
        nx(self.ns, "ip", "link", "set", f"v{k}", "name", "eth0")
        nx("nat", "ip", "addr", "add", f"10.250.{k}.1/24", "dev", f"n{k}")
        nx("nat", "ip", "link", "set", f"n{k}", "up")
        nx(self.ns, "ip", "addr", "add", f"10.250.{k}.2/24", "dev", "eth0")
        for x in ("lo", "eth0"):
            nx(self.ns, "ip", "link", "set", x, "up")
        nx(self.ns, "ip", "route", "add", "default", "via", f"10.250.{k}.1")
        self.go = subprocess.Popen(["ip", "netns", "exec", self.ns, f"{W}/awg-go", "-f", self.dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if os.path.exists(f"/var/run/amneziawg/{self.dev}.sock"):
                break
            time.sleep(0.05)
        ip = re.search(r"^Address *= *([^,\s/]+)", conf, re.M).group(1)
        ep = re.search(r"^Endpoint *= *(\S+):(\d+)", conf, re.M).groups()
        self.ep = (addr or ep[0], int(port or ep[1]))
        text = re.sub(r"^(DNS|Address|MTU|Table|PersistentKeepalive|AllowedIPs|Endpoint) *=.*\n?", "", conf, flags=re.M).rstrip() + \
            f"\nAllowedIPs = 0.0.0.0/0\nEndpoint = {self.ep[0]}:{self.ep[1]}\nPersistentKeepalive = 5\n"
        self.path = f"{W}/{self.dev}.conf"
        with open(os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
        nx(self.ns, f"{W}/awg", "setconf", self.dev, self.path)
        nx(self.ns, "ip", "addr", "add", ip + "/32", "dev", self.dev)
        nx(self.ns, "ip", "link", "set", self.dev, "mtu", "1380", "up")
        nx(self.ns, "ip", "route", "add", "1.1.1.1/32", "dev", self.dev)

    def hs(self):
        o = nx(self.ns, f"{W}/awg", "show", self.dev, "latest-handshakes", check=False).stdout.split()
        return int(o[1]) if len(o) > 1 else 0

    def up(self, secs=25, since=None):
        since = since if since is not None else 1
        end = time.time() + secs
        while time.time() < end:
            if self.hs() >= since:
                return True
            time.sleep(0.5)
        return False

    def web(self):
        """Трафик идёт: TCP к 1.1.1.1:443 через туннель."""
        for _ in range(4):
            if nx(self.ns, "timeout", "5", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/443", check=False).returncode == 0:
                return True
            time.sleep(1)
        return False

    def down(self):
        self.go.kill()
        self.go.wait()
        sh("ip", "netns", "del", self.ns, check=False)


def ask(name, conf, want, addr=None, port=None, traffic=True):
    c0 = cnt()
    c = Cli(conf, addr, port)
    got = c.up()
    web = c.web() if got and traffic else None
    c1 = cnt()
    res(got, want, name, f"traffic={web} answers from main={c1['main'] - c0['main']} second={c1['second'] - c0['second']}")
    if got and traffic and not web:
        odd.append(name + ": no traffic")
    c.down()
    return got


def ip_of(name):
    i = json.loads(sh("docker", "inspect", name).stdout)[0]
    nets = i["NetworkSettings"]["Networks"]
    pid = i["State"]["Pid"]
    gw = json.loads(sh("nsenter", "-t", pid, "-n", "ip", "-j", "-4", "route", "show", "default").stdout or "[]")
    gw = gw[0].get("gateway") if gw else None
    return next((n["IPAddress"] for n in nets.values() if n.get("Gateway") and n["Gateway"] == gw), None), {k: v["IPAddress"] for k, v in nets.items()}


def table():
    return sh("nft", "list", "table", "inet", TABLE, check=False).stdout


def entries():
    return set(re.findall(r'comment "(\S+ \S+ \d+ \d+ \S+)"', table()))


def own(ports, clients, relay=(), wait=True):
    """Свои порты — через API, как из окна адреса: ports {адрес: {протокол: порт}}; clients {адрес: [ключи]}."""
    hosts = list(dict.fromkeys([*ports, *relay]))
    S = api("GET", "server")
    if [S["extra_hosts"], S["wg"]["extra_hosts"]] != [hosts, hosts]:
        api("PUT", "server", {"extra_hosts": hosts, "wg": {"extra_hosts": hosts}, "confirm": True})
        time.sleep(1)
    for h in hosts:
        api("PUT", "addr-in", {"host": h, "main": False, "clients": clients.get(h, []), "ports": ports.get(h) or {}, "relay": h in relay})
    want = {(p, h, str(n)) for h, x in ports.items() if h not in relay for p, n in x.items()}
    end = time.time() + 40
    while wait and time.time() < end:
        got = {(e.split()[0], e.split()[1], e.split()[2]) for e in entries() if e.split()[0] in ("awg", "wg")}
        if {(p, n) for p, _, n in got} == {(p, n) for p, _, n in want}:
            return round(time.time() - end + 40, 1)
        time.sleep(0.3)
    return None


def main():
    print(sh("docker", "version", "--format", "docker {{.Server.Version}}").stdout.strip(), os.uname().release, "ufw:",
          sh("sh", "-c", "ufw status | head -1", check=False).stdout.strip(), "| firewall:", sh("sh", "-c", "docker info -f '{{json .FirewallBackend}}' 2>/dev/null", check=False).stdout.strip())
    net()
    r = api("POST", "users", {"name": "Ivan", "devices": [{"name": "Phone", "proto": "awg"}, {"name": "Router", "proto": "wg"}], "turn_on": ["awg", "wg"]})
    ka, kw = [x["public_key"] for x in r["devices"]]
    for _ in range(40):
        s = api("GET", "state")
        if s["servers"].get("awg") == "on" and s["servers"].get("wg") == "on":
            break
        time.sleep(1)
    S = api("GET", "server")
    ports = {"awg": S["port"], "wg": S["wg"]["port"]}
    time.sleep(5)
    print("servers", s["servers"], "engines:", mask(json.dumps({k: S.get(k) for k in ("engine",)}))[:200], flush=True)
    api("PUT", "server", {"client_host": MAIN, "extra_hosts": [A2], "wg": {"client_host": MAIN, "extra_hosts": [A2]}, "confirm": True})
    api("PUT", "addr-in", {"host": A2, "main": False, "clients": [ka, kw]})
    a = api("GET", f"users/{q(ka)}/config")["conf"]
    w = api("GET", f"users/{q(kw)}/config")["conf"]
    res(all(f"Endpoint = {A2}:" in x for x in (a, w)), True, "the panel gave both devices the second address")

    conf = lambda k: api("GET", f"users/{q(k)}/config")["conf"]  # noqa: E731
    ends = lambda k: re.search(r"^Endpoint *= *(\S+)", conf(k), re.M).group(1)  # noqa: E731

    # 1. второй адрес, порт сервера (на хосте с amneziawg-go до этапа 4 не подключался)
    for _ in range(30):
        if A2 in sh("ip", "-4", "-o", "addr", "show", "dev", WAN).stdout:
            break
        time.sleep(1)
    time.sleep(12)
    print("the table:", mask(table()), flush=True)
    ask("AmneziaWG, main address (control)", a, True, MAIN)
    ask("AmneziaWG, second address", a, True)
    ask("WireGuard, second address", w, True)

    # 2. клиент уже стучится на порт, которого ещё нет; порт вписывают в панели
    c = Cli(a, A2, 443)
    early = c.up(6)
    P = {A2: {"awg": 443, "wg": 8443}, MAIN: {"awg": 4443, "wg": 4444}, DOM: {"awg": 2443, "wg": 2444}}
    who = {A2: [ka, kw]}
    took = own(P, who)
    res([early, c.up(20)], [False, True], "a client that knocked before the port was set gets in", f"the table came in {took} s")
    c.down()
    print("the table:", mask(table()), flush=True)
    res([ends(ka), ends(kw)], [f"{A2}:443", f"{A2}:8443"], "the panel's configs have the own ports")

    # 3. все: оба протокола, оба адреса, домен
    ask("AmneziaWG, second address, own port (the panel's config as it is)", conf(ka), True)
    ask("WireGuard, second address, own port (the panel's config as it is)", conf(kw), True)
    ask("AmneziaWG, second address, the server's port still works", a, True)
    ask("AmneziaWG, main address, own port", a, True, MAIN, 4443)
    ask("WireGuard, main address, own port", w, True, MAIN, 4444)
    ask("AmneziaWG, a domain, called at the second address", a, True, A2, 2443)
    ask("WireGuard, a domain, called at the main address", w, True, MAIN, 2444)
    st = api("GET", "state")["hosts"]
    res({h: {k: v for k, v in x.items() if k == "err"} for h, x in st["ports"].items()}, {h: {} for h in P}, "the panel sees no error", mask(json.dumps(st))[:600])

    # свой порт 53 рядом с «DNS на сервере»
    api("PUT", "server", {"client_dns": ["1.1.1.1"], "panel_dns": True, "confirm": True})
    time.sleep(12)
    own({**P, A2: {"awg": 53, "wg": 8443}, MAIN: {"awg": 4443, "wg": 53}} if False else {**P, A2: {"awg": 53, "wg": 8443}}, who)
    for name, key, addr, port in (("AmneziaWG, second address", ka, A2, 53), ("WireGuard, second address", kw, A2, 8443)):
        cf = conf(key)
        dns = re.search(r"^DNS *= *([0-9.]+)", cf, re.M).group(1)
        c = Cli(cf, addr, port)
        ok = c.up()
        nx(c.ns, "ip", "route", "add", dns + "/32", "dev", c.dev, check=False)
        code = ("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4);"
                f"s.sendto(bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001'),('{dns}',53));print(s.recv(512)[7])")
        n = [nx(c.ns, sys.executable, "-c", code, check=False).stdout.strip() for _ in range(3)]
        res(ok and any(x not in ("", "0") for x in n), True, f"{name}, own port {port} with DNS on the server", f"connected={ok}, answers to a name: {n}")
        c.down()
    own(P, who)

    # 4. перезапуски: сервер кнопкой панели, Docker, сама панель; выключатель
    c = Cli(conf(ka))
    c.up()
    api("POST", "server/restart", {}) if MODE == "container" else sh("systemctl", "restart", "awg-quick@awg0", timeout=90)
    time.sleep(8)
    ask("after the server restarted: own port", conf(ka), True)
    c.down()
    if MODE == "container":
        was = {n: ip_of(n)[0] for n in ("amnezia-awg2", "awg-router-wg")}
        sh("systemctl", "restart", "docker", timeout=200)
        for _ in range(60):
            time.sleep(2)
            if sh("sh", "-c", "docker ps --format '{{.Names}} {{.Status}}' | grep -c ' Up'", check=False).stdout.strip() in ("4", "5", "6"):
                break
        time.sleep(25)
        now = {n: ip_of(n)[0] for n in was}
        dest = {e.split()[0]: e.split()[4] for e in entries() if e.split()[0] in ("awg", "wg")}
        res(dest, {"awg": now["amnezia-awg2"], "wg": now["awg-router-wg"]}, "after dockerd restarted the table leads to the inputs' addresses of now", f"before {was}, now {now}")
        ask("after dockerd restarted: own port", conf(ka), True)
        ask("after dockerd restarted: WireGuard's own port", conf(kw), True)
    before = table()
    sh("docker", "stop", "-t", "10", "awg-router", timeout=90)
    res(table() == before, True, "the panel is stopped: the table stays")
    ask("the panel is stopped: own port", a, True, A2, 443)
    sh("docker", "start", "awg-router", timeout=90)
    time.sleep(25)
    ask("the panel is back: own port", conf(ka), True)
    c = Cli(conf(ka))
    c.up()
    api("PUT", "server", {"awg_on": False, "confirm": True})
    time.sleep(14)
    left = {e.split()[0] for e in entries()} & {"awg", "go"}
    res([left, c.web()], [set(), False], "AmneziaWG is switched off: its own ports are gone, an open flow doesn't go on")
    ask("AmneziaWG is off: WireGuard's own port", conf(kw), True)
    api("PUT", "server", {"awg_on": True, "confirm": True})
    time.sleep(20)
    res(c.up(30, int(time.time()) - 25) and c.web(), True, "AmneziaWG is on again: its own port")
    c.down()

    # 5. обратные выходы: сервер звонит на второй адрес
    for kind, port, m in (("AmneziaWG", REV, MASK), ("WireGuard", REVW, "")):
        k = {}
        for x in "ab":
            k[x] = sh(f"{W}/awg", "genkey").stdout.strip()
            k[x + "p"] = sh(f"{W}/awg", "pubkey", inp=k[x] + "\n").stdout.strip()
        cf = (f"[Interface]\nPrivateKey = {k['a']}\nAddress = 10.96.{port % 100}.2/32\nListenPort = {port}\n{m}\n[Peer]\nPublicKey = {k['bp']}\nAllowedIPs = 0.0.0.0/0\n")
        uid = api("POST", "upstreams", {"name": f"rev {kind}", "config": cf, "fallback": "block", "call": A2})["id"]
        time.sleep(8)
        b = (f"[Interface]\nPrivateKey = {k['b']}\nAddress = 10.96.{port % 100}.1/32\n{m}\n[Peer]\nPublicKey = {k['ap']}\nEndpoint = {A2}:{port}\nAllowedIPs = 0.0.0.0/0\n")
        ask(f"a reverse exit of {kind}, its server calls the second address", b, True, traffic=False)
        ask(f"a reverse exit of {kind}, the main address (control)", b, True, MAIN, port, traffic=False)
        c = Cli(b)
        c.up()
        time.sleep(3)
        z = c.hs()
        look = lambda w: print("RESULT LOOK", kind, w, "| remembered:", sh("docker", "exec", "awg-router", "cat", "/data/rexit-seen.json", check=False).stdout.strip(),
                               "| the tunnel's peer:", sh("sh", "-c", "for x in awg wg; do docker exec awg-router sh -c \"nsenter -t $(docker inspect -f '{{.State.Pid}}' awg-router-net) -n $x show all endpoints\"; done 2>/dev/null | cut -f1,3 | grep awgr", check=False).stdout.split(), flush=True)
        look("before the restart")
        sh("docker", "restart", "-t", "10", "awg-router", timeout=90)
        sh("conntrack", "-F", check=False)
        t0 = time.time()
        res(c.up(60, z + 1), True, f"a reverse exit of {kind}: the panel restarted, no records — it knocks from the address its server calls", f"in {time.time() - t0:.0f} s")
        look("after")
        if c.hs() < z + 1:
            print("RESULT LOOK", kind, "waits on:", c.up(200, z + 1), f"in {time.time() - t0:.0f} s", flush=True)
        c.down()
        try:
            api("PUT", "addr-in", {"host": A2, "main": False, "clients": [ka, kw], "ports": {"awg": port, "wg": 8443}, "relay": False})
            res("saved", "refused", "an own port can't be a reverse exit's port")
        except RuntimeError as e:
            res("srv.port_busy" in str(e), True, "an own port can't be a reverse exit's port", str(e)[:200])
        print("exit", uid, flush=True)
    # 6. адрес пересыльщика (другой сервер, отвечает): без галочки — на сервер не ставится, с галочкой — только в конфигах
    c = Cli(a, MAIN)
    ok = c.up() and c.web()
    bad, seen, n, t0 = 0, False, 0, time.time()
    api("PUT", "server", {"extra_hosts": [*P, NAT], "wg": {"extra_hosts": [*P]}, "confirm": True})
    while time.time() - t0 < 50:
        n += 1
        bad += nx(c.ns, "timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/443", check=False).returncode != 0
        seen = seen or NAT in sh("ip", "-4", "-o", "addr", "show", "dev", WAN).stdout
        time.sleep(0.5)
    st = [x for x in api("GET", "state").get("addrs", {}).get("in") or [] if x["ip"] == NAT]
    res([ok, seen, bad, (st[0].get("error") or {}).get("$t") if st else None], [True, False, 0, "addr.taken"], "a forwarder's address without the tick: never put on this server, nobody is cut off", f"{n} connections")
    api("PUT", "addr-in", {"host": NAT, "main": False, "clients": [ka], "ports": {"awg": 5000}, "relay": True})
    time.sleep(12)
    st = api("GET", "state")
    res([ends(ka), [x for x in st["addrs"]["in"] if x["ip"] == NAT], [e for e in entries() if NAT in e]], [f"{NAT}:5000", [], []], "forwarding: only in the configs")
    c.down()
    print("engines of the exits:", sh("sh", "-c", "pgrep -af amneziawg-go | sed 's/.*amneziawg-go/amneziawg-go/' | sort | uniq -c", check=False).stdout, flush=True)


try:
    main()
except Exception as e:  # noqa: BLE001
    odd.append("broke")
    print("RESULT UNEXPECTED broke |", mask(f"{type(e).__name__}: {e}")[:600], flush=True)
    for c in ("awg-router",):
        print(mask(sh("docker", "logs", "--tail", "30", c, check=False).stderr)[-3000:])
print("SUMMARY", MODE, "all as expected" if not odd else "UNEXPECTED: " + "; ".join(odd))
sys.exit(bool(odd))
