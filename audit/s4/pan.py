"""ВРЕМЕННЫЙ стенд этапа 4, часть 1: второй входящий адрес и свой порт на настоящей панели (поставлена установщиком). Root, машина GitHub.
Клиент — за NAT, приходит с 203.0.113.77 по отдельной паре veth; ответы ему ядро шлёт с главного адреса машины (route … src), как ответы в
интернет. Сначала — нынешний код (беда), потом таблица inrules.py руками. MODE=container|host.  Итог — строки RESULT."""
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inrules  # noqa: E402

DIR, W, MODE = "/opt/awg-router", "/root/s4", os.environ.get("MODE", "container")
A2, NAT, REV, REVW = "198.51.100.20", "203.0.113.77", 51999, 51998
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
    sh("ip", "addr", "add", A2 + "/32", "dev", WAN)
    sh("ip", "netns", "add", "nat")
    sh("ip", "link", "add", "wcli", "type", "veth", "peer", "name", "wout", "netns", "nat")
    sh("ip", "addr", "add", "203.0.113.1/32", "dev", "wcli")
    sh("ip", "link", "set", "wcli", "up")
    sh("ip", "route", "add", NAT + "/32", "dev", "wcli", "src", MAIN)          # как в интернет: отвечает главным адресом
    nx("nat", "ip", "addr", "add", NAT + "/32", "dev", "wout")
    for x in ("lo", "wout"):
        nx("nat", "ip", "link", "set", x, "up")
    nx("nat", "ip", "route", "add", "203.0.113.1", "dev", "wout")
    nx("nat", "ip", "route", "add", "default", "via", "203.0.113.1", "dev", "wout", "src", NAT)
    nx("nat", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    nx("nat", "nft", "-f", "-", inp='table ip nat {\n chain p {\n  type nat hook postrouting priority 100;\n  oifname "wout" masquerade\n }\n}\n')
    sh("sysctl", "-qw", "net.ipv4.conf.wcli.rp_filter=0")
    sh("nft", "-f", "-", inp="table inet cnt {\n counter main {\n }\n counter second {\n }\n chain o {\n  type filter hook postrouting priority 300;\n"
       f"  oifname \"wcli\" ip saddr {MAIN} meta l4proto udp counter name \"main\"\n  oifname \"wcli\" ip saddr {A2} meta l4proto udp counter name \"second\"\n }}\n}}\n")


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


def servers(ports):
    if MODE == "host":
        return {"awg": {"port": ports["awg"], "go": True}, "wg": {"port": ports["wg"], "go": False}}
    return {"awg": {"port": ports["awg"], "ip": ip_of("amnezia-awg2")[0]}, "wg": {"port": ports["wg"], "ip": ip_of("awg-router-wg")[0]}}


def put(ports, own, exits=()):
    text = inrules.table(own, servers(ports), "wcli", MAIN, exits)
    sh("nft", "-f", "-", inp=text)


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
    api("PUT", "server", {"extra_hosts": [A2], "wg": {"extra_hosts": [A2]}, "confirm": True})
    api("PUT", "addr-in", {"host": A2, "clients": [ka, kw]})
    a = api("GET", f"users/{q(ka)}/config")["conf"]
    w = api("GET", f"users/{q(kw)}/config")["conf"]
    res(all(f"Endpoint = {A2}:" in x for x in (a, w)), True, "the panel gave both devices the second address")

    # 1. нынешний код
    ask("today: AmneziaWG, main address (control)", a, True, MAIN)
    ask("today: AmneziaWG, second address", a, MODE != "host")
    ask("today: WireGuard, second address", w, True)
    time.sleep(3)
    st = [x for x in api("GET", "state").get("addrs", {}).get("in") or [] if x["ip"] == A2]
    print("the panel about the address:", mask(json.dumps(st, ensure_ascii=False))[:300], flush=True)

    # 2. клиент уже стучится, правило приходит потом
    c = Cli(a, A2, 443)
    c.up(8)
    own = [(A2, 443, "awg"), (A2, 8443, "wg"), (MAIN, 4443, "awg"), (MAIN, 4444, "wg"), ("*", 2443, "awg"), ("*", 2444, "wg")]
    put(ports, own)
    late = c.up(45)
    n = sh("sh", "-c", f"conntrack -D -p udp --orig-dst {A2} --orig-port-dst 443 2>/dev/null | wc -l", check=False).stdout.strip()
    res(late or c.up(30), True, "a client that knocked before the rule came", f"45 s with the rule: {late}, records deleted: {n}")
    c.down()

    # 3. свои порты, оба протокола, оба адреса; «любой адрес» — домен
    ask("table: AmneziaWG, second address, the server's port", a, True)
    ask("table: WireGuard, second address, the server's port", w, True)
    ask("table: AmneziaWG, second address, own port 443", a, True, A2, 443)
    ask("table: WireGuard, second address, own port 8443", w, True, A2, 8443)
    ask("table: AmneziaWG, main address, own port 4443", a, True, MAIN, 4443)
    ask("table: WireGuard, main address, own port 4444", w, True, MAIN, 4444)
    ask("table: AmneziaWG, a domain (any address), called at the second", a, True, A2, 2443)
    ask("table: WireGuard, a domain (any address), called at the main", w, True, MAIN, 2444)
    print("the table:\n" + mask(sh("nft", "list", "table", "inet", inrules.TABLE).stdout), flush=True)

    # свой порт 53 (открыт там, где закрыто всё) рядом с «DNS на сервере»: имена через туннель разбираются
    api("PUT", "server", {"client_dns": ["1.1.1.1"], "panel_dns": True, "confirm": True})
    time.sleep(12)
    put(ports, [*own, (A2, 53, "awg"), (MAIN, 53, "wg")])
    for name, key, addr in (("AmneziaWG, second address", ka, A2), ("WireGuard, main address", kw, MAIN)):
        conf = api("GET", f"users/{q(key)}/config")["conf"]
        dns = re.search(r"^DNS *= *([0-9.]+)", conf, re.M).group(1)
        c = Cli(conf, addr, 53)
        ok = c.up()
        nx(c.ns, "ip", "route", "add", dns + "/32", "dev", c.dev, check=False)
        code = ("import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(4);"
                f"s.sendto(bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001'),('{dns}',53));print(s.recv(512)[7])")
        n = [nx(c.ns, sys.executable, "-c", code, check=False).stdout.strip() for _ in range(3)]
        res(ok and any(x not in ("", "0") for x in n), True, f"table: {name}, own port 53 with DNS on the server", f"connected={ok}, answers to a name: {n}")
        c.down()
    put(ports, own)

    # 4. проход панели таблицу не трогает; перезапуск входов и Docker — куда ведёт правило
    time.sleep(12)
    res(sh("nft", "list", "table", "inet", inrules.TABLE, check=False).returncode == 0, True, "the panel's passes leave the table alone")
    if MODE == "container":
        was = {n: ip_of(n) for n in ("amnezia-awg2", "awg-router-wg")}
        sh("docker", "restart", "-t", "3", "amnezia-awg2")
        time.sleep(15)
        now1 = {n: ip_of(n) for n in was}
        sh("systemctl", "restart", "docker", timeout=200)
        for _ in range(60):
            time.sleep(2)
            if sh("sh", "-c", "docker ps --format '{{.Names}} {{.Status}}' | grep -c ' Up'", check=False).stdout.strip() in ("4", "5", "6"):
                break
        time.sleep(20)
        now2 = {n: ip_of(n) for n in was}
        print("input addresses: before", was, "after its restart", now1, "after dockerd restart", now2, flush=True)
        res(now2 == was, None, "the inputs keep their addresses after dockerd restarts")
        res(sh("nft", "list", "table", "inet", inrules.TABLE, check=False).returncode == 0, True, "the table outlives a restart of dockerd")
        put(ports, own)
        ask("after dockerd restarted and the table made anew: own port 443", a, True, A2, 443)
        ask("after dockerd restarted: WireGuard's own port 8443", w, True, A2, 8443)
    else:
        sh("systemctl", "restart", "awg-quick@awg0", timeout=90)
        time.sleep(5)
        ask("after the server restarted: own port 443", a, True, A2, 443)

    # 5. обратные выходы: сокет на хосте в обоих режимах
    sh("nft", "delete", "table", "inet", inrules.TABLE)
    for kind, port, m, want in (("AmneziaWG", REV, MASK, False), ("WireGuard", REVW, "", True)):
        k = {}
        for x in "ab":
            k[x] = sh(f"{W}/awg", "genkey").stdout.strip()
            k[x + "p"] = sh(f"{W}/awg", "pubkey", inp=k[x] + "\n").stdout.strip()
        conf = (f"[Interface]\nPrivateKey = {k['a']}\nAddress = 10.96.{port % 100}.2/32\nListenPort = {port}\n{m}\n[Peer]\nPublicKey = {k['bp']}\nAllowedIPs = 0.0.0.0/0\n")
        api("POST", "upstreams", {"name": f"rev {kind}", "config": conf, "fallback": "block"})
        time.sleep(8)
        b = (f"[Interface]\nPrivateKey = {k['b']}\nAddress = 10.96.{port % 100}.1/32\n{m}\n[Peer]\nPublicKey = {k['ap']}\nEndpoint = {A2}:{port}\nAllowedIPs = 0.0.0.0/0\n")
        ask(f"today: a reverse exit of {kind}, its server calls the second address", b, want, traffic=False)
        ask(f"today: a reverse exit of {kind}, the main address (control)", b, True, MAIN, port, traffic=False)
        put(ports, own, (REV,))
        ask(f"table: a reverse exit of {kind}, its server calls the second address", b, True, traffic=False)
        sh("nft", "delete", "table", "inet", inrules.TABLE)
    # 6. адрес пересыльщика (другой сервер) в списке — сегодня панель ставит его на интерфейс: пакеты от него ядро бросает
    c = Cli(a, MAIN)
    ok = c.up() and c.web()
    bad, seen, t0 = 0, "", time.time()
    api("PUT", "server", {"extra_hosts": [A2, NAT], "confirm": True})
    n = 0
    while time.time() - t0 < 75:
        n += 1
        bad += nx(c.ns, "timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/1.1.1.1/443", check=False).returncode != 0
        if NAT in sh("ip", "-4", "-o", "addr", "show", "dev", WAN).stdout and not seen:
            seen = f"on {WAN} after {time.time() - t0:.0f} s"
        time.sleep(0.5)
    st = [x for x in api("GET", "state").get("addrs", {}).get("in") or [] if x["ip"] == NAT]
    res(bool(seen), None, "today: a forwarder's address in the list", f"worked before={ok}; the panel put it {seen or 'nowhere'}; {bad} of {n} connections of a client coming from it failed in 75 s; {mask(json.dumps(st))[:200]}")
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
