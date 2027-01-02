"""ВРЕМЕННЫЙ стенд этапа 3.2, часть 3г: клиенты из нескольких устройств на настоящей панели (поставленной установщиком). Root, одноразовая
машина или тестовый VPS. Мимо выхода — ни пакета: сайты и сервер DNS пишут, с какого адреса кто пришёл (site.py), устройства ходят без
остановки (cli.py).  python3 dv.py <сценарий>[,<сценарий>…]   MODE=container|host  FROM_URL=<архив 1.26.0>  TO_URL=<архив ветки>  SMALL=1
Строки итога — «RESULT <PASS|FAIL|note> …»."""
import bisect
import collections
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import signal
import types
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = "/opt/awg-router"
W = os.environ.get("DV_DIR", "/root/dv")
MODE = os.environ.get("MODE", "container")
SMALL = os.environ.get("SMALL") == "1"
LABEL = os.environ.get("LABEL", MODE)
SITE, RNAME, RIP, DNS = "198.51.100.80", "198.51.100.81", "198.51.100.82", "198.51.100.53"
NAMES = {"198.51.100.1": "D", "198.51.101.11": "E1", "198.51.101.12": "E2", "198.51.101.13": "SX", "198.51.101.2": "SX"}
fails = []


def say(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def res(good, what, detail=""):
    if not good:
        fails.append(what)
    print(f"RESULT {'PASS' if good else 'FAIL'} [{LABEL}] {what}" + (f" — {detail}" if detail != "" else ""), flush=True)
    return good


def note(what):
    print(f"RESULT note [{LABEL}] {what}", flush=True)


def sh(*cmd, check=True, timeout=60, **kw):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r


def no_sock(dev=r"d[wx]\d+"):
    """Сокеты amneziawg-go прошлого прогона (убит силой): «готов» раньше времени."""
    d = "/var/run/amneziawg"
    for f in os.listdir(d) if os.path.isdir(d) else ():
        if re.fullmatch(dev + r"\.sock", f):
            os.unlink(f"{d}/{f}")


def nx(ns, *cmd, **kw):
    return sh("ip", "netns", "exec", ns, *cmd, **kw)


# ---------------------------------------------------------------- панель
def env(k):
    for line in open(f"{DIR}/.env"):
        if line.startswith(k + "="):
            return line.rstrip("\n").split("=", 1)[1]
    return ""


class Api:
    def __init__(self):
        self.op = None

    def _login(self):
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), urllib.request.ProxyHandler({}))
        self._go("POST", "login", {"password": env("PANEL_PASSWORD")})

    def _go(self, m, p, body, timeout=180):
        base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/"
        r = urllib.request.Request(base + p, method=m, headers={"Content-Type": "application/json"},
                                   data=json.dumps(body).encode() if body is not None else None)
        with self.op.open(r, timeout=timeout) as f:
            return json.loads(f.read() or b"{}")

    def __call__(self, m, p, body=None, tries=1, quiet=False):
        for i in range(tries):
            try:
                if self.op is None:
                    self._login()
                return self._go(m, p, body)
            except urllib.error.HTTPError as e:
                text = e.read()[:400].decode("utf-8", "replace")
                e.close()
                if e.code == 401:
                    self.op = None
                    if i + 1 < tries:
                        continue
                if quiet:
                    return None
                raise RuntimeError(f"{m} {p}: {e.code} {text}") from None
            except (OSError, ValueError) as e:
                self.op = None
                if i + 1 == tries:
                    if quiet:
                        return None
                    raise RuntimeError(f"{m} {p}: {e}") from None
                time.sleep(1)
        raise RuntimeError(f"{m} {p}: no answer")


api = Api()


def q(k):
    return urllib.parse.quote(k, safe="")


def state():
    return api("GET", "state", tries=20)


def disk():
    try:
        return json.load(open(f"{DIR}/data/state.json"))
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------- что пришло к сайтам
class Seen:
    """Журнал site.py: [(время, устройство, вид, откуда)]."""

    def __init__(self, path):
        self.path, self.pos, self.ev, self.ts, self.rest = path, 0, [], [], ""
        self.lock = threading.Lock()

    def pull(self):
        with self.lock:
            with open(self.path, encoding="ascii", errors="replace") as f:
                f.seek(self.pos)
                text = self.rest + f.read()
                self.pos = f.tell()
            lines = text.split("\n")
            self.rest = lines.pop()
            for x in lines:
                p = x.split(" ", 3)
                if len(p) < 4:
                    continue
                t, kind, src, tag = float(p[0]), p[1], "D" if p[2].startswith("10.") else NAMES.get(p[2], p[2]), p[3]
                if kind == "D":
                    m = re.match(r"n\d+-([a-z0-9]+)\.q\.t\.test", tag)
                    if m:
                        self.ev.append((t, m.group(1), "d", src))
                        self.ts.append(max(t, self.ts[-1] if self.ts else 0))
                elif tag.count("|") == 2:
                    dev, k, _ = tag.split("|")
                    self.ev.append((t, dev, k, src))
                    self.ts.append(max(t, self.ts[-1] if self.ts else 0))
            return self.ev

    def of(self, devs, t0, t1=None, kinds=None):
        ev = self.pull()
        i = bisect.bisect_left(self.ts, t0)
        j = len(ev) if t1 is None else min(len(ev), bisect.bisect_left(self.ts, t1 + 2))
        return [e for e in ev[i:j] if e[0] >= t0 and (t1 is None or e[0] < t1) and e[1] in devs and (kinds is None or e[2] in kinds)]


seen: Seen


def tally(evs):
    c = collections.Counter((e[1], e[2], e[3]) for e in evs)
    return " ".join(f"{d}/{k}→{s}×{n}" for (d, k, s), n in sorted(c.items()))


# ---------------------------------------------------------------- устройства
class Dev:
    N = 10

    def __init__(self, tag, proto, fast=False):
        Dev.N += 1
        self.tag, self.proto, self.n, self.fast = tag, proto, Dev.N, fast
        self.ns, self.dev = f"dc{self.n}", f"dw{self.n}"
        self.key, self.go, self.cli, self.pub, self.kicker, self.stopk = "", None, None, "", None, threading.Event()
        self.host = f"10.251.{self.n}.1"
        sh("ip", "netns", "add", self.ns)
        sh("ip", "link", "add", f"dch{self.n}", "type", "veth", "peer", "name", "eth0", "netns", self.ns)
        sh("ip", "addr", "add", f"{self.host}/24", "dev", f"dch{self.n}")
        sh("ip", "link", "set", f"dch{self.n}", "up")
        accept(f"dch{self.n}")
        for c in (["addr", "add", f"10.251.{self.n}.2/24", "dev", "eth0"], ["link", "set", "eth0", "up"], ["link", "set", "lo", "up"]):
            nx(self.ns, "ip", *c)
        if proto != "socks":
            self.link()

    def link(self):
        """Туннель без пира: сайты и DNS — только в него."""
        log = open(f"{W}/{self.tag}.go.log", "w")
        kern = os.environ.get("CLI_KERNEL") == "1"
        if kern:
            nx(self.ns, "ip", "link", "add", self.dev, "type", "amneziawg")
        else:
            no_sock(self.dev)
            self.go = subprocess.Popen(["ip", "netns", "exec", self.ns, f"{W}/awg-go", "-f", self.dev], stdout=log, stderr=log)
            for _ in range(100):
                if os.path.exists(f"/var/run/amneziawg/{self.dev}.sock"):
                    break
                time.sleep(0.05)
        nx(self.ns, "ip", "link", "set", self.dev, "mtu", "1380", "up")
        self.routes()

    def routes(self):
        for r in ("198.51.100.0/24", "10.0.0.0/9", "10.128.0.0/9"):
            nx(self.ns, "ip", "route", "replace", r, "dev", self.dev)

    def configure(self, conf):
        """Конфиг, который выдала панель."""
        self.conf = conf
        ip = re.search(r"^Address *= *([^,\s]+)", conf, re.M).group(1)
        port = re.search(r"^Endpoint *= *.*:(\d+)", conf, re.M).group(1)
        self.pub = re.search(r"^PublicKey *= *(\S+)", conf, re.M).group(1)
        text = re.sub(r"^(DNS|Address|MTU|Table|PersistentKeepalive|AllowedIPs|Endpoint) *=.*\n?", "", conf, flags=re.M).rstrip() + \
            f"\nAllowedIPs = 0.0.0.0/0\nEndpoint = {self.host}:{port}\nPersistentKeepalive = 5\n"
        self.path = f"{W}/{self.tag}.conf"
        with open(os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
        nx(self.ns, "ip", "addr", "flush", "dev", self.dev, "scope", "global")
        nx(self.ns, "ip", "addr", "add", ip.split("/")[0] + "/32", "dev", self.dev)
        self.routes()                           # ушёл последний адрес интерфейса — ядро убрало и его маршруты
        nx(self.ns, f"{W}/awg", "setconf", self.dev, self.path)

    def kick(self, on=True):
        """Приложение, которое не ждёт: сеанс молчит — новое рукопожатие сразу, а не через 5–15 с."""
        self.stopk.set()
        if self.kicker:
            self.kicker.join()
            self.kicker = None
        if not on:
            return
        self.stopk = threading.Event()
        stop = self.stopk

        def run():
            last, at = -1, time.time()
            while not stop.wait(0.15 if self.fast else 0.7):
                rx = self.rx()
                if rx != last:
                    last, at = rx, time.time()
                elif time.time() - at > (0.6 if self.fast else 2):
                    nx(self.ns, f"{W}/awg", "setconf", self.dev, self.path, check=False)
                    last, at = -1, time.time()
        self.kicker = threading.Thread(target=run, daemon=True)
        self.kicker.start()

    def rx(self):
        out = nx(self.ns, f"{W}/awg", "show", self.dev, "transfer", check=False).stdout.split()
        return int(out[1]) if len(out) > 2 else 0

    def hs(self):
        out = nx(self.ns, f"{W}/awg", "show", self.dev, "latest-handshakes", check=False).stdout.split()
        return int(out[1]) if len(out) > 1 else 0

    def run(self, *rest):
        self.log = f"{W}/{self.tag}.log"
        self.cli = subprocess.Popen(["ip", "netns", "exec", self.ns, sys.executable, "-I", f"{HERE}/cli.py", self.log,
                                     "socks" if self.proto == "socks" else "vpn", self.tag, SITE, RIP, RNAME, *rest, *([f"fast={4 if SMALL else 1}"] if self.fast else [])])

    def start(self, key=None):
        """Подключить устройство с конфигом, который выдала панель, и ходить."""
        self.key = key or self.key
        c = api("GET", f"users/{q(self.key)}/config", tries=5)
        if self.proto == "socks":
            self.run(f"{self.host}:{c['port']}", c["login"], c["password"])
        else:
            self.configure(c["conf"])
            self.run(dns_of(c["conf"]))
        return self

    def halt(self):
        self.kick(False)
        if self.cli:
            self.cli.kill()
            self.cli.wait()
            self.cli = None

    def down(self):
        self.halt()
        if self.go:
            self.go.kill()
            self.go.wait()
        sh("ip", "netns", "del", self.ns, check=False)
        sh("ip", "link", "del", f"dch{self.n}", check=False)
        accept(f"dch{self.n}", on=False)


def dns_of(conf):
    return re.search(r"^DNS *= *([^,\s]+)", conf, re.M).group(1)


def accept(dev, on=True):
    for c in ("DOCKER-USER", "FORWARD"):
        for d in ("-i", "-o"):
            sh("iptables", "-w", "-I" if on else "-D", c, d, dev, "-j", "ACCEPT", check=False)


# ---------------------------------------------------------------- стенд
procs = []


def spawn(ns, *cmd, log="/dev/null"):
    f = open(log, "a")
    p = subprocess.Popen(["ip", "netns", "exec", ns, *map(str, cmd)], stdout=f, stderr=f)
    procs.append(p)
    return p


def lay_net():
    global seen
    os.makedirs(W, exist_ok=True)
    os.chmod(W, 0o700)
    cpanel_bins()
    for ns, h, host, addrs in (("ds", "dsh", "198.51.100.1", [SITE, RNAME, RIP, DNS]),
                               ("de", "deh", "198.51.101.1", ["198.51.101.2", "198.51.101.11", "198.51.101.12", "198.51.101.13"])):
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", h, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{host}/24", "dev", h)
        sh("ip", "link", "set", h, "up")
        accept(h)
        nx(ns, "ip", "link", "set", "lo", "up")
        for a in addrs:
            nx(ns, "ip", "addr", "add", f"{a}/24", "dev", "eth0")
        nx(ns, "ip", "link", "set", "eth0", "up")
        nx(ns, "ip", "route", "add", "default", "via", host)
    log = f"{W}/site.log"
    open(log, "w").close()
    spawn("ds", sys.executable, "-I", f"{HERE}/site.py", log, SITE, RIP, RNAME, DNS, log=f"{W}/site.err")
    seen = Seen(log)
    nx("de", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    nx("de", "ip", "addr", "add", "1.1.1.1/32", "dev", "lo")
    spawn("de", sys.executable, "-I", f"{HERE}/../../tests/e2e_servers.py", "http", "chk", "1.1.1.1")


def cpanel_bins():
    for a, b in (("awg", "awg"), ("amneziawg-go", "awg-go")):
        if not os.path.exists(f"{W}/{b}"):
            sh("docker", "cp", f"awg-router:/usr/bin/{a}", f"{W}/{b}")
            os.chmod(f"{W}/{b}", 0o755)


MASK = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n"


class Exit:
    """Выходной сервер в «de»: выпускает своим адресом."""

    def __init__(self, n, masked):
        self.n, self.masked, self.dev, self.port, self.src = n, masked, f"dx{n}", 51820 + n, f"198.51.101.1{n}"
        k = {}
        for w in ("s", "c"):
            k[w] = sh(f"{W}/awg", "genkey").stdout.strip()
            k[w + "p"] = sh(f"{W}/awg", "pubkey", input=k[w] + "\n").stdout.strip()
        self.k = k
        no_sock(self.dev)
        p = subprocess.Popen(["ip", "netns", "exec", "de", f"{W}/awg-go", "-f", self.dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(p)
        for _ in range(100):
            if os.path.exists(f"/var/run/amneziawg/{self.dev}.sock"):
                break
            time.sleep(0.05)
        with tempfile.NamedTemporaryFile("w", dir=W, delete=False) as f:
            f.write(f"[Interface]\nPrivateKey = {k['s']}\nListenPort = {self.port}\n{MASK if masked else ''}\n[Peer]\nPublicKey = {k['cp']}\n"
                    f"AllowedIPs = 10.97.{n}.2/32\n")
        nx("de", f"{W}/awg", "setconf", self.dev, f.name)
        os.unlink(f.name)
        nx("de", "ip", "addr", "add", f"10.97.{n}.1/24", "dev", self.dev)
        nx("de", "ip", "link", "set", self.dev, "up")
        nx("de", "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"10.97.{n}.0/24", "-o", "eth0", "-j", "SNAT", "--to-source", self.src)
        self.uid = ""

    def conf(self):
        return (f"[Interface]\nPrivateKey = {self.k['c']}\nAddress = 10.97.{self.n}.2/32\n{MASK if self.masked else ''}\n[Peer]\nPublicKey = {self.k['sp']}\n"
                f"AllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.101.2:{self.port}\nPersistentKeepalive = 5\n")

    def add(self, fallback):
        self.uid = api("POST", "upstreams", {"name": f"dv-e{self.n}", "config": self.conf(), "fallback": fallback})["id"]
        return self

    def link(self, up):
        nx("de", "ip", "link", "set", self.dev, "up" if up else "down")


def mask(x):
    """Адреса — прочь: журналы GitHub видны всем, а адрес тестового VPS (и IPv6) — секрет."""
    x = re.sub(r"(?i)(?<![\w:])(?=[0-9a-f:]*[0-9a-f][0-9a-f:]*)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:/\d+)?(?![\w:])",
               lambda m: m[0] if re.fullmatch(r"\d\d:\d\d:\d\d", m[0]) else "<ip6>", x)
    return re.sub(r"(\d{1,3}\.){3}\d{1,3}", "<ip>", x)


def kernel_log():
    try:
        ev = state()["events"][:14]
    except Exception as e:  # noqa: BLE001
        ev = [str(e)]
    print("  --- events\n  " + "\n  ".join(mask(json.dumps(x, ensure_ascii=False))[:260] for x in ev), flush=True)
    r = sh("docker", "logs", "--since", "3m", "-t", "awg-router", check=False)
    out = [x for x in (r.stdout + r.stderr).split("\n") if x and not re.search(r'"(GET|POST|PUT|DELETE) |configured logging driver', x)]
    print("  --- panel log\n  " + "\n  ".join(mask(x)[11:230] for x in out[-40:]), flush=True)
    print("  --- exits\n  " + "\n  ".join(HEALTH[-25:]), flush=True)


HEALTH = []


def watch_exits():
    """Что панель думает о выходах, раз в 3 с: выход «лёг» — его резерв «Напрямую» выбран человеком, это не утечка, но почему он лёг?"""
    a, was, busy = Api(), None, 0.0

    def cpu():
        f = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
        return sum(f), f[3] + f[4]
    c0 = cpu()

    def run():
        nonlocal was, busy, c0
        while True:
            time.sleep(3)
            s = a("GET", "state", quiet=True)
            c1 = cpu()
            busy, c0 = 100 - 100 * (c1[1] - c0[1]) / max(1, c1[0] - c0[0]), c1
            if not s:
                continue
            now = {u["name"]: ((u.get("health") or {}).get("state"), round((u.get("health") or {}).get("handshake_age") or -1)) for u in s["upstreams"]}
            HEALTH.append(f"{time.strftime('%H:%M:%S')} cpu {busy:.0f}% {now}")
            st = {k: v[0] for k, v in now.items()}
            if was is not None and st != was:
                print(f"  exits: {HEALTH[-1]}", flush=True)
            was = st
    threading.Thread(target=run, daemon=True).start()


# ---------------------------------------------------------------- проверки
ALL = {"vpn": set("untldrh"), "socks": set("utldh")}


def kinds(d):
    return ALL["socks" if d.proto == "socks" else "vpn"]


def want_of(d, k, w):
    """w — {вид: {откуда можно}}; «*» — остальные виды."""
    return w.get(k, w["*"])


def settle(devs, w, secs=60, back=2.5):
    """Все виды у всех устройств в последние back с приходят только оттуда, откуда должны (или не приходят вовсе)."""
    end, t0 = time.time() + secs, time.time()
    while time.time() < end:
        time.sleep(0.4)
        now = time.time()
        if now - t0 < back:
            continue
        evs = seen.of({d.tag for d in devs}, now - back)
        got = collections.defaultdict(set)
        for _, dv, k, s in evs:
            got[dv, k].add(s)
        if all((got[d.tag, k] <= want_of(d, k, w)) and bool(got[d.tag, k]) == bool(want_of(d, k, w)) for d in devs for k in kinds(d)):
            return round(now - back - t0, 1)
    return None


def bad(devs, w, t0, t1=None):
    ok = {d.tag: d for d in devs}
    return [e for e in seen.of(set(ok), t0, t1) if e[3] not in want_of(ok[e[1]], e[2], w)]


def plus(a, b):
    ks = set(a) | set(b)
    return {k: a.get(k, a["*"]) | b.get(k, b["*"]) for k in ks | {"*"}}


def W_(*src, **over):
    return {"*": set(src), **{k: set(v) for k, v in over.items()}}


NONE = W_()                 # «Блокировать» без разрешающих правил: ни сайтов, ни имён (владелец 2026-12-24, часть 7)
OFF = W_()                  # отключён, выходов нет: ни сайтов, ни имён


def change(what, devs, act, before, after, secs=60, hold=4):
    """Действие: пока оно идёт — прежняя дорога или новая, потом — только новая; ни пакета другой."""
    t0 = time.time()
    got = act()
    took = round(time.time() - t0, 1)
    ok = settle(devs, after, secs)
    t1 = time.time() - 2.5
    time.sleep(hold)
    time.sleep(0.3)
    v1, v2 = bad(devs, plus(before, after), t0, t1), bad(devs, after, t1)
    n = len(seen.of({d.tag for d in devs}, t0))
    good = ok is not None and not v1 and not v2
    res(good, what, f"answer {took}s, settled {ok}s, {n} arrivals, past {len(v1) + len(v2)}"
        + (f": {tally(v1 + v2)[:400]}" if v1 or v2 else "") + ("" if ok is not None else f"; last 3 s: {tally(seen.of({d.tag for d in devs}, time.time() - 3))[:600]}"))
    if not good:
        for e in (v1 + v2)[:6]:
            print(f"    +{e[0] - t0:.3f}s {e[1]} {e[2]} from {e[3]}")
        kernel_log()
    return got


def quiet(what, devs, allowed, t0, detail=""):
    v = bad(devs, allowed, t0)
    n = len(seen.of({d.tag for d in devs}, t0))
    if not res(not v, what, f"{n} arrivals, past {len(v)}" + (f": {tally(v)[:400]}" if v else "") + (f"; {detail}" if detail else "")):
        for e in v[:8]:
            print(f"    +{e[0] - t0:.3f}s {e[1]} {e[2]} from {e[3]}")
        kernel_log()


# ---------------------------------------------------------------- состав
class T:                        # всё, что создал setup
    pass


def new_client(name, protos, policy=None, **kw):
    r = api("POST", "users", {"name": name, "devices": [{"name": n, "proto": p} for n, p in protos], **kw})
    if policy:
        api("PUT", f"clients/{q(r['client'])}", policy)
    return r["client"], [x["public_key"] for x in r["devices"]]


def wait_on(*want, secs=90):
    """Порты включённых серверов слушают."""
    for _ in range(int(secs / 2)):
        s = api("GET", "server", tries=5, quiet=True) or {}
        p = [s.get("port"), (s.get("wg") or {}).get("port"), (s.get("socks") or {}).get("port")]
        got = sh("ss", "-Hltnu").stdout
        if all(x and re.search(rf"[:.]{x}\s", got) for x in p):
            return p
        time.sleep(2)
    quiet = [x for x in p if not (x and re.search(rf"[:.]{x}\s", got))]
    for x in quiet:             # чей порт и что о нём знает Docker
        print("   | silent port", x, "|", mask(" ; ".join(ln for ln in sh("sh", "-c", "iptables-save; nft list ruleset 2>/dev/null").stdout.splitlines() if re.search(rf"\b{x}\b", ln))[:1500]))
    for c in ("amnezia-awg2", "awg-router-wg"):
        i = sh("docker", "inspect", "-f", "{{.State.Status}} {{.State.StartedAt}} conf {{json .HostConfig.PortBindings}} now {{json .NetworkSettings.Ports}}", c, check=False).stdout
        print("   |", c, mask(i.strip()))
    print("   |", mask(sh("sh", "-c", "docker version -f '{{.Server.Version}}'; cat /etc/docker/daemon.json 2>/dev/null; pgrep -a docker-proxy; ss -Hltnup | grep -i docker", check=False).stdout))
    raise RuntimeError(f"the servers do not listen: {quiet} of {p}")


def setup():
    lay_net()
    T.e1, T.e2 = Exit(1, False).add("direct"), Exit(2, True).add("block")
    api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True})
    api("PUT", "routing", {"default": "direct", "rules": []})
    T.lip = api("POST", "lists", {"kind": "manual", "source": RIP, "name": "dv-ip"})["id"]
    T.ldom = api("POST", "lists", {"kind": "domains", "source": "rule.t.test", "name": "dv-dom"})["id"]
    up1, up2 = f"up:{T.e1.uid}", f"up:{T.e2.uid}"
    T.up1, T.up2 = up1, up2
    T.rules = [{"lists": [T.lip], "outbound": up2, "enabled": True}, {"lists": [T.ldom], "outbound": up2, "enabled": True}]
    for _ in range(60):
        hs = [u.get("health") or {} for u in state()["upstreams"]]
        if hs and all(h.get("healthy") for h in hs):
            break
        time.sleep(1)
    res(all(h.get("healthy") for h in hs), "both exits are up", [h.get("state") for h in hs])
    watch_exits()
    T.devs = {}

    def dev(tag, proto, key):
        T.devs[tag] = Dev(tag, proto).start(key)
        return T.devs[tag]
    # Иван: телефон, роутер, браузер — свой выход E1 (его собственный резерв — «Напрямую»: «выход не готов» сразу видно)
    # часть 4: выключенные протоколы (после чистой установки — все, после обновления — SOCKS5) включает первый клиент, одним запросом
    off = [p for p in ("awg", "wg", "socks") if p not in state()["protos_on"]]
    t0 = time.time()
    T.ivan, k = new_client("Ivan", [("Phone", "awg"), ("Router", "wg"), ("Browser", "socks")], {"outbound": up1}, turn_on=off)
    s = state()
    res(s["protos_on"] == ["awg", "wg", "socks"] and all(s["servers"][p] == "on" for p in s["protos_on"]),
        "the first client with «Turn … on» — the servers run and he is there", f"was off {off}, answer {round(time.time() - t0, 1)}s, {s['servers']}")
    say("ports", wait_on())
    T.iv = [dev(t, p, x) for t, p, x in zip(("ivphone", "ivrouter", "ivbrowser"), ("awg", "wg", "socks"), k, strict=True)]
    T.boris, k = new_client("Boris", [("Phone", "awg"), ("Router", "wg")], {"outbound": "block"})
    T.bo = [dev(t, p, x) for t, p, x in zip(("bophone", "borouter"), ("awg", "wg"), k, strict=True)]
    T.ve, T.gl = [], []
    if not SMALL:
        T.vera, k = new_client("Vera", [("Phone", "awg"), ("Router", "wg")], {"balance": [T.e1.uid, T.e2.uid], "balance_fb": "block"})
        T.ve = [dev(t, p, x) for t, p, x in zip(("vephone", "verouter"), ("awg", "wg"), k, strict=True)]
        T.gleb, k = new_client("Gleb", [("Phone", "awg"), ("Router", "wg"), ("Browser", "socks")], {"outbound": up1, "rules_mode": "custom", "rules": T.rules})
        T.gl = [dev(t, p, x) for t, p, x in zip(("glphone", "glrouter", "glbrowser"), ("awg", "wg", "socks"), k, strict=True)]
    r = api("POST", "users", {"name": "Petya"})
    T.pe = [dev("petya", "awg", r["public_key"])]


E1, E2, D = W_("E1"), W_("E2"), W_("D")
GL = W_("E1", r=["E2"], h=["E2"])          # свои правила: сайт по адресу и по имени — E2, остальное — E1


def basic():
    ok = settle(T.pe, D, 60)
    res(ok is not None, "the control client goes Direct (a leak would be seen)", f"{ok}s")
    t0 = time.time()
    for what, devs, w in (("own exit: phone (AmneziaWG), router (WireGuard) and browser (SOCKS5), sites, names and calls — the client's exit", T.iv, E1),
                          ("Block: neither device gets anywhere, names neither", T.bo, NONE),
                          ("own rules: a site by address and one by name go by the client's rule from every device, the rest by its exit", T.gl, GL)):
        if not devs:
            continue
        ok = settle(devs, w, 60)
        t = time.time() - 2.5
        time.sleep(5)
        v = bad(devs, w, t)
        res(ok is not None and not v, what, f"settled {ok}s; {tally(seen.of({d.tag for d in devs}, t))[:700]}" if devs is not T.bo or v or ok is None else f"handshakes {[bool(d.hs()) for d in devs]}")
    if T.ve:
        ok = settle(T.ve, W_("E1", "E2"), 60)
        time.sleep(4)
        srcs = {e[3] for e in seen.of({d.tag for d in T.ve}, time.time() - 4)}
        res(ok is not None and len(srcs) == 1, "own balancing: both devices — through one and the same exit", f"{ok}s {srcs}")
    v = bad(T.bo, NONE, t0) + bad(T.iv, E1, t0)
    res(not v, "all that time: Block — nothing; own exit — nothing but it", tally(v)[:300])
    st = state()
    note(f"groups: {[(g['name'], len(g['devices'])) for g in st['groups'].values()]}, rows {len(st['clients'])}")


def paths():
    cl = f"clients/{q(T.ivan)}"
    change("the client's exit E1 → E2: all devices move together", T.iv, lambda: api("PUT", cl, {"outbound": T.up2}), E1, E2)
    change("E2 → Block: nothing from any device", T.iv, lambda: api("PUT", cl, {"outbound": "block"}), E2, NONE)
    change("Block → E1", T.iv, lambda: api("PUT", cl, {"outbound": T.up1}), NONE, E1)
    change("own rules set: a site by address and by name — E2", T.iv, lambda: api("PUT", cl, {"outbound": T.up1, "rules_mode": "custom", "rules": T.rules}), E1, GL)
    change("own rules taken off", T.iv, lambda: api("PUT", cl, {"outbound": T.up1}), GL, E1)
    change("own balancing set (one exit in it)", T.iv, lambda: api("PUT", cl, {"balance": [T.e1.uid], "balance_fb": "block"}), E1, E1)
    change("back to the plain exit", T.iv, lambda: api("PUT", cl, {"outbound": T.up1}), E1, E1)


def fast_new(what, who, allowed, n, protos=("awg", "wg", "socks"), cid=None):
    """Новое устройство: ходит раньше, чем панель ответила, — с мига, когда есть ключ. n раз каждый протокол."""
    for p in protos:
        first, lost, viol, up, gone, latency = [], 0, [], 0, [], []
        for i in range(n):
            tag = f"x{p}{who}{i}{int(time.time()) % 100000}"
            d = Dev(tag, p, fast=True)
            cred = {"login": f"dv{tag}"[:32], "password": "dv-pass-0123456789"} if p == "socks" else {}
            port = T.ports[2]
            if p == "socks":
                d.run(f"{d.host}:{port}", cred["login"], cred["password"])
            else:
                d.run(T.dns[p])
            time.sleep(0.6)
            was, t0, box = set(disk().get("keys") or {}), time.time(), {}
            th = threading.Thread(target=lambda b=box, c=cred, p=p, i=i: b.update(api("POST", f"devices/{q(cid)}", {"name": f"New{i}", "proto": p, **c}), at=time.time()))
            th.start()
            if p != "socks":
                key = None
                while key is None and time.time() < t0 + 90:
                    key = next(iter(set(disk().get("keys") or {}) - was), None)
                    time.sleep(0.002)
                conf = None
                while conf is None and time.time() < t0 + 90:
                    conf = (apx("GET", f"users/{q(key)}/config", quiet=True) or {}).get("conf")
                d.configure(conf)
                d.kick()
            th.join()
            latency.append(round(box["at"] - t0, 2))
            time.sleep(3 if allowed is not NONE else 4)
            evs = seen.of({tag}, 0)
            if evs:
                first.append(round(evs[0][0] - box["at"], 2))
            elif allowed is not NONE:
                lost += 1
            up += bool(p == "socks" or d.hs())
            viol += bad([d], allowed, 0)
            d.kick(False)
            api("DELETE", f"users/{q(box['public_key'])}")
            t2 = time.time() + 0.5
            time.sleep(1.5)
            late = seen.of({tag}, t2)
            gone += late
            d.down()
        res(not viol and not lost and not gone and up == n, f"{what}, {p}: {n} new devices going from the first moment",
            f"past {len(viol)}{': ' + tally(viol)[:300] if viol else ''}; answer {min(latency)}–{max(latency)}s"
            + (f", first packet {min(first)}…{max(first)}s from the answer" if first else ", connected " + str(up)) + (f"; no packet {lost}" if lost else "")
            + (f"; after deletion {tally(gone)[:200]}" if gone else ""))
        if viol or lost:
            print("   when: " + ", ".join(f"{time.strftime('%H:%M:%S', time.localtime(e[0]))} {e[1]}/{e[2]}" for e in viol[:3] + viol[-2:]))
            kernel_log()


apx = Api()


def prep_new():
    T.ports = wait_on()
    T.dns = {d.proto: dns_of(d.conf) for d in T.iv if d.proto != "socks"}


def newdev():
    prep_new()
    n = int(os.environ.get("N", "8"))
    fast_new("own exit", "i", E1, n, cid=T.ivan)
    fast_new("Block", "b", NONE, n, cid=T.boris)
    if not SMALL:
        fast_new("own rules", "g", GL, n, cid=T.gleb)
        fast_new("own balancing", "v", W_("E1", "E2"), n, cid=T.vera)
    t0 = time.time() - 5
    quiet("the devices of the exit's client meanwhile", T.iv, E1, t0)
    quiet("the devices of the blocked client meanwhile", T.bo, NONE, t0)


# ---------------------------------------------------------------- часть 4: выключенный протокол и клиент
def setp(p, on):
    return api("PUT", "server", {"awg_on": on} if p == "awg" else {p: {"on": on}})


def born(p, who, cid, turn):
    """Устройство клиента cid, которое стучится раньше ответа панели. turn — "with": «Включить …» в самом запросе; "after" — без неё, а сервер
    включают, когда устройство уже стучится с выданным конфигом. → (устройство, ключ, с какого времени включали, сколько отвечала панель)."""
    tag = f"t{p}{who}{int(time.time() * 10) % 10000000}"
    d = Dev(tag, p, fast=True)
    cred = {"login": f"dv{tag}"[:32], "password": "dv-pass-0123456789"} if p == "socks" else {}
    if p == "socks":
        d.run(f"{d.host}:{T.ports[2]}", cred["login"], cred["password"])
    else:
        d.run(T.dns[p])
    was, t0, box = set(disk().get("keys") or {}), time.time(), {}
    body = {"name": tag, "proto": p, **cred, **({"turn_on": [p]} if turn == "with" else {})}

    def ask():
        try:
            box.update(api("POST", f"devices/{q(cid)}", body), at=time.time())
        except Exception as e:  # noqa: BLE001
            box.update(error=str(e), at=time.time())
    th = threading.Thread(target=ask)
    th.start()
    if p != "socks":
        key = None
        while key is None and time.time() < t0 + 90 and "error" not in box:
            key = next(iter(set(disk().get("keys") or {}) - was), None)
            time.sleep(0.002)
        conf = None
        while key and conf is None and time.time() < t0 + 90:
            conf = (apx("GET", f"users/{q(key)}/config", quiet=True) or {}).get("conf")
        if conf:
            d.configure(conf)
            d.kick()
    th.join()
    if "error" in box:
        d.down()
        raise RuntimeError(box["error"])
    if turn == "after":
        time.sleep(1.5)
        t0 = time.time()
        setp(p, True)
    return d, box["public_key"], t0, round(box["at"] - t0, 1) if turn == "with" else round(time.time() - t0, 1)


def allowed_of(d):
    return E1 if d in T.iv else NONE if d in T.bo else W_("E1", "E2") if d in T.ve else GL if d in T.gl else D


def turnon():
    """Клиент — выключенному протоколу: ни его, ни прежних устройств (они стучатся всё это время) — ни пакета мимо с мига включения."""
    prep_new()
    n = max(2, int(os.environ.get("N", "8")) // 2)
    every = T.iv + T.bo + T.ve + T.gl + T.pe
    for p in os.environ.get("PROTOS", "wg,socks,awg").split(","):
        for turn in ("with", "after"):
            viol, old, lost, ans, first = [], [], 0, [], []
            for i in range(n):
                setp(p, False)
                time.sleep(2 + i % 2)
                t = time.time()
                rows = [("b", T.boris, NONE), ("i", T.ivan, E1)][::-1 if i % 2 else 1]
                made = []
                for k, (who, cid, want) in enumerate(rows):
                    # включает первый; второе устройство — уже включённому
                    d, key, t0, took = born(p, who, cid, turn if not k else "on")
                    made.append((d, key, want, t0))
                    ans += [took] if not k else []
                end = time.time() + 40
                while time.time() < end and not all(seen.of({d.tag}, 0) for d, _, w, _ in made if w is E1):
                    time.sleep(0.3)
                time.sleep(4)
                for d, _, want, t0 in made:
                    evs = seen.of({d.tag}, 0)
                    viol += bad([d], want, 0)
                    if want is E1:
                        lost += not evs
                        first += [round(evs[0][0] - t0, 1)] if evs else []
                for d in every:
                    old += bad([d], allowed_of(d), t)
                for d, key, _, _ in made:
                    d.kick(False)
                    api("DELETE", f"users/{q(key)}")
                    d.down()
            what = {"with": "the server is switched on together with him", "after": "he is added first, the server is switched on later"}[turn]
            res(not viol and not old and not lost, f"a device added to {p} that is off, {what}: {n} times, own exit and Block",
                f"past: his {len(viol)}{': ' + tally(viol)[:300] if viol else ''}, the others' {len(old)}{': ' + tally(old)[:300] if old else ''}; no connection {lost}; "
                f"answer {min(ans)}–{max(ans)}s; first arrival {min(first, default=None)}…{max(first, default=None)}s from the start of the switch-on")
            if viol or old or lost:
                kernel_log()
        ok = settle([d for d in every if d.proto == p and d in T.iv], E1, 60)
        res(ok is not None, f"{p}: the old device of the exit's client is back by itself", f"{ok}s")


def early():
    """Клиента добавляют, пока сервер поднимается: ждать, а не отказывать технической строкой."""
    prep_new()
    n = max(2, int(os.environ.get("N", "8")) // 2)
    for p in ("wg", "socks", "awg"):
        for how in ("switched on", "restarted") if p == "awg" else ("switched on",):
            took, bad_ = [], []
            for i in range(n):
                if how == "restarted":
                    api("POST", "server/restart")
                else:
                    setp(p, False)
                    time.sleep(1)
                    setp(p, True)
                time.sleep((0, 0.3, 0.8, 1.5)[i % 4])
                t0 = time.time()
                try:
                    r = api("POST", "users", {"name": f"Early{i}", "proto": p})
                    took.append(round(time.time() - t0, 1))
                except RuntimeError as e:
                    bad_.append(str(e)[-200:])
                    continue
                d = Dev(f"e{p}{i}", p)
                wait_on()
                d.start(r["public_key"])
                ok = settle([d], D, 40)
                if ok is None:
                    bad_.append(f"{i}: added, but does not connect: {tally(seen.of({d.tag}, 0))}")
                api("DELETE", f"users/{q(r['public_key'])}")
                d.down()
            res(not bad_, f"a client added to {p} right after it is {how}: {n} times", f"answer {min(took, default=None)}–{max(took, default=None)}s" + (f"; {bad_}" if bad_ else ""))


def panel_log(t0, what):
    """Что говорили панель и служба с мига t0 — для разбора (ключи и адреса — прочь)."""
    out = sh("docker", "logs", "--since", f"{int(time.time() - t0) + 1}s", "awg-router", check=False).stderr
    unit = "awg-quick@awg0" if what == "awg" else "awg-router-wg"
    jr = sh("journalctl", "--no-pager", "-q", "-u", f"{unit}*", "--since", f"@{int(t0)}", check=False).stdout if MODE == "host" else ""
    for ln in out.splitlines()[-60:] + jr.splitlines()[-40:]:
        print("   |", mask(ln)[:300], flush=True)


def busy():
    """Сервер не включился (порт занят другой программой): клиента нет, протокол выключен, причина сказана; порт свободен — то же удаётся."""
    prep_new()
    for i, p in enumerate(("awg", "wg", "socks")):
        setp(p, False)
        time.sleep(3)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if p == "socks" else socket.SOCK_DGRAM)
        if p == "socks":        # UDP с SO_REUSEADDR делит порт с таким же сокетом Docker — это не «занят»
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        for _ in range(20):
            try:
                s.bind(("0.0.0.0", T.ports[i]))
                break
            except OSError:
                time.sleep(0.5)
        if p == "socks":
            s.listen(1)
        t0, said = time.time(), ""
        try:
            r = api("POST", "users", {"name": "Busy", "proto": p, "turn_on": [p]})
        except RuntimeError as e:
            said = str(e)
        took = round(time.time() - t0, 1)
        st = state()
        there = [c["name"] for c in st["clients"] if c["name"] == "Busy"]
        s.close()
        if not said:            # amneziawg-go на занятом порту берёт другой: включился — это его дело, не отказ
            note(f"{p}: it started with its port taken by another program ({took}s, {st['servers']})")
            panel_log(t0, p)
            api("DELETE", f"users/{q(r['public_key'])}")
            continue
        res(not there and p not in st["protos_on"] and '"field": "turn_on"' in said.replace('"field":"turn_on"', '"field": "turn_on"'),
            f"{p} did not start (its port is taken): no client, the protocol is off again, the reason is said", f"{took}s; {mask(said)[-230:]}; on {st['protos_on']}")
        panel_log(t0, p)
        time.sleep(1)
        t0 = time.time()
        try:
            r = api("POST", "users", {"name": "Busy", "proto": p, "turn_on": [p]})
            res(True, f"{p}: the port is free — the same request works", f"{round(time.time() - t0, 1)}s")
            quiet = not re.search(r"[:.]%d\s" % T.ports[i], sh("ss", "-Hltnu").stdout)
            res(not quiet, f"{p}: and its port listens on the server")
            api("DELETE", f"users/{q(r['public_key'])}")
        except RuntimeError as e:
            res(False, f"{p}: the port is free — the same request works", mask(str(e))[-300:])
            panel_log(t0, p)
            setp(p, True)
    wait_on()
    ok = settle(T.iv, E1, 90)
    res(ok is not None, "after that the exit's client works from every device", f"{ok}s")


def proto():
    """Смена протокола устройства: новый ключ — с первого мига по правилам клиента, прежний не работает."""
    prep_new()
    n = int(os.environ.get("N", "8"))
    for who, cid, allowed in (("i", T.ivan, E1), ("b", T.boris, NONE)):
        ring = ["awg", "wg", "socks"]
        got = api("POST", f"devices/{q(cid)}", {"name": "Tablet", "proto": "awg"})
        cur = Dev(f"p{who}0", "awg", fast=True)
        cur.start(got["public_key"])
        time.sleep(4)
        viol, old_after, dead, took, silent = [], [], 0, [], []
        for i in range(1, n + 1):
            p = ring[i % 3]
            nxt = Dev(f"p{who}{i}", p, fast=True)
            if p != "socks":
                nxt.run(T.dns[p])
                time.sleep(0.6)
            was, t0, box = set(disk().get("keys") or {}), time.time(), {}
            th = threading.Thread(target=lambda b=box, k=cur.key, p=p: b.update(apx("PUT", f"device-proto/{q(k)}", {"proto": p}), at=time.time()))
            th.start()
            if p != "socks":
                key, conf = None, None
                while key is None and time.time() < t0 + 90:
                    key = next(iter(set(disk().get("keys") or {}) - was), None)
                    time.sleep(0.002)
                while conf is None and time.time() < t0 + 90:
                    conf = (api("GET", f"users/{q(key)}/config", quiet=True) or {}).get("conf")
                nxt.configure(conf)
                nxt.kick()
            th.join()
            took.append(round(box["at"] - t0, 2))
            if p == "socks":
                nxt.start(box["public_key"])
            nxt.key = box["public_key"]
            t1 = time.time() + 0.5
            if cur.proto != "socks":
                cur.kick()                  # прежнее приложение упорно стучится
            time.sleep(12 if SMALL else 5)
            viol += bad([nxt], allowed, 0) + bad([cur], allowed, 0)
            old_after += seen.of({cur.tag}, t1)
            if allowed is not NONE and not seen.of({nxt.tag}, t1):
                silent.append(f"{cur.proto}→{p}")
            hs = cur.hs() if cur.proto != "socks" else 0
            dead += hs <= t1
            cur.down()
            nxt.kick(False)
            cur = nxt
        api("DELETE", f"users/{q(cur.key)}")
        cur.down()
        res(not viol and not old_after and not silent and dead == n, f"device-proto ×{n} ({'own exit' if who == 'i' else 'Block'}): the new key by the client's rules from the first moment, the old one dead",
            f"past {len(viol)}{': ' + tally(viol)[:300] if viol else ''}; the old key after the answer {len(old_after)} {tally(old_after)[:200]}; silent {silent}; answer {min(took)}–{max(took)}s")


def moves():
    """«Из клиентов», «Отделить», отключить и включить, срок и лимит."""
    prep_new()
    n = int(os.environ.get("N", "8"))
    # клиент «Напрямую» становится устройством Ивана (E1), отделяется, удаляется
    for p in ("awg", "wg"):
        k = api("POST", "users", {"name": f"Guest-{p}", "proto": p})["public_key"]
        g = Dev(f"guest{p}", p).start(k)
        res(settle([g], D, 40) is not None, f"a guest ({p}) goes Direct before it becomes a device")
        change(f"«From clients» ({p}): a client that went Direct goes by Ivan's exit with everything open closed", [g],
               lambda k=k: api("POST", f"devices/{q(T.ivan)}", {"from": k}), D, E1)
        change(f"«Detach» ({p}): its own client with a copy of the exit — past it nothing", [g], lambda k=k: api("POST", f"devices-detach/{q(k)}"), E1, E1)
        change(f"«From clients» ({p}) to a blocked client", [g], lambda k=k: api("POST", f"devices/{q(T.boris)}", {"from": k}), E1, NONE)
        change(f"«Detach» ({p}) from a blocked client — still nothing", [g], lambda k=k: api("POST", f"devices-detach/{q(k)}"), NONE, NONE)
        api("DELETE", f"users/{q(k)}")
        g.down()
    change("one device off", T.iv[:1], lambda: api("PUT", f"users/{q(T.iv[0].key)}", {"enabled": False}), E1, OFF)
    change("«Disconnect the client»", T.iv, lambda: api("PUT", f"users/{q(T.ivan)}", {"enabled": False}), E1, OFF)
    for d in T.iv[1:2]:
        d.kick()
    change("«Connect the client»: those off one by one stay off", T.iv[1:], lambda: api("PUT", f"users/{q(T.ivan)}", {"enabled": True}), OFF, E1)
    quiet("the phone switched off by itself stayed off", T.iv[:1], OFF, time.time() - 5)
    T.iv[0].kick()
    change("the phone on again", T.iv[:1], lambda: api("PUT", f"users/{q(T.iv[0].key)}", {"enabled": True}), OFF, E1)
    for d in T.iv[:2]:
        d.kick(False)
    # включить и отключить много раз: ни пакета мимо в первый миг
    for who, cid, allowed in (("i", T.ivan, E1), ("b", T.boris, NONE)):
        for p in ("awg", "wg"):
            x = Dev(f"sw{p}{who}", p, fast=True)
            k = api("POST", f"devices/{q(cid)}", {"name": f"Sw{p}", "proto": p})["public_key"]
            x.start(k).kick()
            time.sleep(2)
            t0, after = time.time(), []
            for _ in range(n):
                api("PUT", f"users/{q(k)}", {"enabled": False})
                t = time.time() + (2.5 if SMALL else 0.7)
                time.sleep(4 if SMALL else 2)
                after += seen.of({x.tag}, t, time.time())
                api("PUT", f"users/{q(k)}", {"enabled": True})
                time.sleep(2)
            time.sleep(2)
            v = bad([x], allowed, t0)
            on = [e for e in seen.of({x.tag}, time.time() - 2) if e[2] != "d"]
            res(not v and not after and bool(on) == (allowed is E1), f"off and on ×{n} ({p}, {'own exit' if who == 'i' else 'Block'})", f"past {len(v)} {tally(v)[:200]}; while off {len(after)}")
            api("DELETE", f"users/{q(k)}")
            x.down()


def pull(ns, secs, out, warm=3, addr=None, cred=None):
    code = ("import socket,sys,time;sys.argv=sys.argv\n"
            f"ns={{}};src=open({HERE + '/cli.py'!r}).read()\n"
            "i=src.index('def hello');j=src.index('def socks(');exec('import socket,struct\\n'+src[i:j],ns)\n"
            f"a={addr!r};c={cred!r}\n"
            f"s=ns['hello'](a,c[0],c[1],1,{SITE!r},80)[0] if a else socket.create_connection(({SITE!r},80),5)\n"
            "s.settimeout(5);s.sendall(b'GET /down HTTP/1.1\\r\\nHost: x.test\\r\\n\\r\\n');t0=time.time();n=0;m=None\n"
            f"while time.time()<t0+{secs}:\n"
            "    try: d=len(s.recv(262144))\n"
            "    except OSError: d=0\n"
            f"    if time.time()>t0+{warm}:\n"
            "        if m is None: m=time.time()\n"
            "        n+=d\n"
            "print(round(n*8/1e6/max(0.1,time.time()-(m or t0)),2))\n")
    out[ns] = float(nx(ns, sys.executable, "-I", "-c", code, check=False, timeout=secs + 30).stdout.strip() or -1)


def speed():
    """Предел скорости — один на все устройства клиента."""
    who = T.iv
    c = api("GET", f"users/{q(who[2].key)}/config")
    arg = {who[2].ns: {"addr": f"{who[2].host}:{c['port']}", "cred": (c["login"], c["password"])}}
    for d in who:
        d.halt()
    for lim in (20, 4):
        api("PUT", f"limits/{q(T.ivan)}", {"rate_down": lim, "rate_up": lim})
        time.sleep(3)
        for ds in (who[:1], who[1:2], who[:2], who):
            out = {}
            th = [threading.Thread(target=pull, args=(d.ns, 14, out), kwargs=arg.get(d.ns, {})) for d in ds]
            [x.start() for x in th]
            [x.join() for x in th]
            total = sum(out.values())
            lo = 0.6 if len(ds) > 1 or lim < 10 else 0.7
            res(lo * lim <= total <= 1.15 * lim and all(v > 0.12 * lim / len(ds) for v in out.values()), f"speed limit {lim} Mbit/s, {'+'.join(d.proto for d in ds)}: together not above it",
                f"{round(total, 2)} = {[out[d.ns] for d in ds]}")
    api("PUT", f"limits/{q(T.ivan)}", {"rate_down": "", "rate_up": ""})
    for d in who:
        d.start()
    settle(who, E1, 60)


def quota():
    """Лимит трафика клиента: кончился — встали все устройства; подняли — все вернулись, мимо — ничего."""
    who = T.iv
    tr = state()["groups"][T.ivan]["traffic"]
    used = tr["month_rx"] + tr["month_tx"]
    note(f"used by the client so far: {round(used / 1e6, 1)} MB")
    api("PUT", f"limits/{q(T.ivan)}", {"quota_gb": round((used + 30e6) / 2 ** 30, 4)})
    out = {}
    ths = [threading.Thread(target=pull, args=(d.ns, 8, out)) for d in who[:2]]
    change("the limit of the client is used up by two devices together: all three stop", who, lambda: [x.start() for x in ths], E1, OFF, secs=90)
    g = state()["groups"][T.ivan]
    res(not g["enabled"], "the client is off as a whole", g)
    for d in who[:2]:
        d.kick()
    change("the limit raised: all three are back", who, lambda: api("PUT", f"limits/{q(T.ivan)}", {"quota_gb": 50}), OFF, E1, secs=90)
    for d in who[:2]:
        d.kick(False)


def restarts():
    """Перезапуски: панель, маршрутизатор, входы, Docker — ни одного пакета мимо."""
    devs = T.iv + T.bo + T.gl
    if MODE == "container":
        acts = [("the panel restarted", ["docker", "restart", "awg-router"]), ("the panel killed for 10 s", None),
                ("the AmneziaWG container restarted", ["docker", "restart", "amnezia-awg2"]), ("the WireGuard input restarted", ["docker", "restart", "awg-router-wg"]),
                ("the router restarted", ["docker", "restart", "awg-router-net"]), ("Docker restarted", ["systemctl", "restart", "docker"])]
    else:
        acts = [("the panel restarted", ["docker", "restart", "awg-router"]), ("the panel killed for 10 s", None),
                ("the AmneziaWG service restarted", ["systemctl", "restart", "awg-quick@awg0"]), ("the WireGuard service restarted", ["systemctl", "restart", "awg-router-wg"]),
                ("Docker restarted", ["systemctl", "restart", "docker"])]
    for what, cmd in acts:
        t0 = time.time()
        for d in devs:
            if d.proto != "socks":
                d.kick()
        if cmd:
            sh(*cmd, timeout=180)
        else:
            sh("docker", "kill", "awg-router")
            time.sleep(10)
            sh("docker", "start", "awg-router")
        for x in ("DOCKER-USER",):          # Docker завёл цепочку заново — строки стенда
            if cmd and cmd[0] == "systemctl" and "docker" in cmd and sh("iptables", "-w", "-S", x, check=False).stdout.count("dch") == 0:
                for d in (*T.devs.values(),):
                    accept(f"dch{d.n}")
                accept("dsh"), accept("deh")
        ok = settle(T.iv, E1, 150)
        time.sleep(6)
        v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, GL, t0) if T.gl else [])
        n = len(seen.of({d.tag for d in devs}, t0))
        if not res(ok is not None and not v, f"{what}: nothing past", f"back in {ok}s; {n} arrivals, past {len(v)} {tally(v)[:300]}"):
            for e in v[:8]:
                print(f"    +{e[0] - t0:.3f}s {e[1]} {e[2]} from {e[3]}")
            kernel_log()
        for d in devs:
            if d.proto != "socks":
                d.kick(False)


def nopanel():
    """Часть 7: панели нет, «Вернуть всё напрямую» — трафик напрямую, а имён нет ни у кого (раньше — первому серверу DNS, обычным DNS): панель
    остановлена; серверы перезапущены без неё; панель вернулась. Вид d — запрос имени у сервера DNS (h стенд открывает по адресу, с именем в Host: он не о DNS)."""
    devs = T.iv + T.bo + T.gl + T.pe
    vpn = [d for d in devs if d.proto != "socks"]
    api("PUT", "settings", {"on_stop": "restore"})
    time.sleep(2)
    for d in vpn:
        d.kick()
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    t1 = time.time() + 3
    time.sleep(25)
    names = lambda t: [e for e in seen.of({d.tag for d in devs}, t) if e[2] == "d"]
    n = len(seen.of({d.tag for d in vpn}, t1))
    res(n > 0 and not names(t1), "the panel stopped with «Send everything direct»: traffic goes, names go nowhere", f"{n} arrivals, names {len(names(t1))} {tally(names(t1))[:300]}")
    if MODE == "host":
        sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
        sh("systemctl", "start", "awg-quick@awg0", "awg-router-wg", timeout=120)
    else:
        for c in ("awg-router-net", "amnezia-awg2", "awg-router-wg"):
            sh("docker", "restart", "-t", "3", c, timeout=60)
    t2 = time.time()
    time.sleep(25)
    n = len(seen.of({d.tag for d in vpn}, t2))
    res(not names(t2), "the servers restarted without the panel: names go nowhere", f"{n} arrivals, names {len(names(t2))} {tally(names(t2))[:300]}")
    sh("docker", "start", "awg-router")
    ok = settle(T.iv, E1, 150)
    ok2 = settle(T.pe, D, 60)
    res(ok is not None and ok2 is not None, "the panel is back: names and sites by the rules again", f"{ok}s, {ok2}s")
    api("PUT", "settings", {"on_stop": "keep"})
    for d in vpn:
        d.kick(False)


def cold():
    """Как после перезагрузки сервера: панели нет, правил панели нет, серверы запускаются сами — с файлом «до панели». Потом панель."""
    devs = T.iv + T.bo + T.gl
    for d in devs:
        if d.proto != "socks":
            d.kick()
    t0 = time.time()
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    if MODE == "host":
        sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
        for x in ("ip awgr", "ip6 awgr6", "inet awgr_out"):
            sh("nft", "delete", "table", *x.split(), check=False)
        sh("systemctl", "start", "awg-quick@awg0", "awg-router-wg", timeout=120)
        note(f"the table the servers put themselves: {sh('nft', 'list', 'chain', 'ip', 'awgr', 'c_prerouting', check=False).stdout.count('awgr-hold-rules')}")
    else:
        for c in ("awg-router-net", "amnezia-awg2", "awg-router-wg"):
            sh("docker", "restart", "-t", "3", c, timeout=60)
    t1 = time.time()
    time.sleep(15)
    hs = [d.hs() > t1 - 1 for d in devs if d.proto != "socks"]
    v = bad(T.iv, W_(), t1) + bad(T.bo, W_(), t1) + bad(T.gl, W_(), t1)
    res(not v, "the servers run without the panel and its rules: a client with an exit of its own or Block gets nowhere from any device",
        f"handshakes {sum(hs)} of {len(hs)}; past {len(v)} {tally(v)[:300]}")
    sh("docker", "start", "awg-router")
    ok = settle(T.iv, E1, 150)
    time.sleep(5)
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, GL, t0) if T.gl else [])
    res(ok is not None and not v, "then the panel starts: every device by its client's rules, nothing past all that time", f"back in {ok}s, past {len(v)} {tally(v)[:300]}")
    for d in devs:
        if d.proto != "socks":
            d.kick(False)


def falls():
    """Своя балансировка: выход упал — оба устройства вместе на другом; лежат оба — «Блокировать»."""
    if not T.ve:
        return
    now = {e[3] for e in seen.of({d.tag for d in T.ve}, time.time() - 4)}
    if len(now) != 1:
        return res(False, "own balancing: one exit before the fall", now)
    a, b = (T.e1, T.e2) if now == {"E1"} else (T.e2, T.e1)
    A, B = W_(f"E{a.n}"), W_(f"E{b.n}")
    change(f"own balancing: {'E1' if a.n == 1 else 'E2'} down — both devices together on the other", T.ve, lambda: a.link(False), A, B, secs=300)
    change("own balancing: both down — nothing, not Direct (the exit's own fallback is Direct)", T.ve, lambda: b.link(False), B, OFF, secs=300, hold=20)
    a.link(True)
    b.link(True)
    ok = settle(T.ve, W_("E1", "E2"), 120)
    time.sleep(5)
    srcs = {e[3] for e in seen.of({d.tag for d in T.ve}, time.time() - 4)}
    res(ok is not None and len(srcs) == 1, "own balancing: back — one exit for both", f"{ok}s {srcs}")
    settle(T.iv, E1, 60)


# ---------------------------------------------------------------- один предел и окно в тесноте на 1 ГБ (Э1.03, Э1.06 — этап 3.2, часть 1)
PAGE = r"""
import selectors, socket, struct, sys, time
ip, n, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
t = time.time(); sel = selectors.DefaultSelector(); left = {}
for i in range(n):
    s = socket.socket(); s.setblocking(False)
    try: s.connect((ip, 5006))
    except BlockingIOError: pass
    sel.register(s, 2); left[s] = size
while left:
    for k, ev in sel.select(20) or sys.exit("stuck"):
        s = k.fileobj
        if ev & 2: s.send(struct.pack("<Q", size)); sel.modify(s, 1); continue
        d = s.recv(262144); left[s] -= len(d)
        if not d or left[s] <= 0: sel.unregister(s); s.close(); del left[s]
print("%.2f" % (time.time() - t))
"""


def sox():
    """Прокси SOCKS5 и сайт на C (audit/s32f/nt) — выход SX; дорога до прокси — 40 мс туда-обратно."""
    if getattr(T, "sx", ""):
        return
    shutil.copy(f"{HERE}/nt", f"{W}/nt")
    os.chmod(f"{W}/nt", 0o755)
    spawn("ds", f"{W}/nt", "sink")
    spawn("de", f"{W}/nt", "proxy", "198.51.101.13", "1080", "dvuser", "dvpass")
    time.sleep(1)
    T.sx = api("POST", "upstreams", {"name": "dv-sox", "config": "socks5://dvuser:dvpass@198.51.101.13:1080", "fallback": "block"})["id"]
    sh("modprobe", "sch_netem", check=False)
    for c in ("tc qdisc replace dev deh root netem delay 20ms limit 100000", "ip netns exec de tc qdisc replace dev eth0 root netem delay 20ms limit 100000"):
        sh(*c.split())
    for _ in range(60):
        if next((u.get("health") or {}).get("healthy") for u in state()["upstreams"] if u["id"] == T.sx):
            return
        time.sleep(1)
    raise RuntimeError("the SOCKS5 exit is not up")


def nt(ns, *a, secs=60):
    try:
        return json.loads(nx(ns, f"{W}/nt", *a, check=False, timeout=secs).stdout.strip().split("\n")[-1] or "{}")
    except ValueError:
        return {}


def thin():
    """Э1.06: страница из 30 соединений и в ту же секунду долгая загрузка — не застревает ли она на 3–13 Мбит/с."""
    sox()
    d = T.iv[0]
    for x in T.iv:
        x.halt()
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.sx}"})
    for _ in range(40):
        if nt(d.ns, "down", SITE, "1", "2", "1").get("mbps", 0) > 1:
            break
        time.sleep(1)
    d.kick()
    got = []
    for _ in range(int(os.environ.get("THIN", "24"))):
        box = {}
        th = threading.Thread(target=lambda b=box: b.update(nt(d.ns, "down", SITE, "1", "9", "5")))
        th.start()
        pg = nx(d.ns, sys.executable, "-I", "-c", PAGE, SITE, "30", "100000", check=False).stdout.strip()
        th.join()
        got.append((box.get("mbps", -1), pg))
        if box.get("mbps", 0) < 20:
            print(f"   {len(got)}: {box} page {pg!r} {sh('cat', '/proc/net/sockstat').stdout.split('TCP:')[1].split(chr(10))[0]}")
        time.sleep(0.7)
    d.kick(False)
    v = sorted(g[0] for g in got)
    slow = [x for x in v if x < v[-1] / 4]
    res(not slow, "Э1.06: a page of 30 connections and a download at the same moment through a SOCKS5 exit: none stays slow",
        f"{len(v)} times, Mbit/s after 5 s: {' '.join(f'{x:.0f}' if x >= 20 else f'{x:.1f}' for x in v)}; the page, s: {sorted(g[1] for g in got)[len(got) // 2]}; "
        f"free memory {sh('free', '-m').stdout.split()[12]} MB")
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
    for x in T.iv:
        x.start()
    settle(T.iv, E1, 60)


def share():
    """Э1.03: общий предел скорости правила с балансировкой между выходом SOCKS5 и WireGuard — ровно."""
    sox()
    lim = 20
    lid = api("POST", "lists", {"kind": "manual", "source": RIP, "name": "dv-share"})["id"]
    for x in T.iv + T.bo:
        x.halt()
    ds = []
    for i in range(4):
        k = api("POST", "users", {"name": f"Load{i}"})["public_key"]
        d = Dev(f"load{i}", "awg")
        d.key = k
        d.configure(api("GET", f"users/{q(k)}/config")["conf"])
        ds.append(d)
    api("PUT", "routing", {"default": "direct", "rules": [{"lists": [lid], "enabled": True, "outbound": f"up:{T.sx}", "balance": [T.sx, T.e1.uid], "balance_fb": "block",
                                                         "rate_down": lim}]})
    time.sleep(12)
    ps = [subprocess.Popen(["ip", "netns", "exec", d.ns, f"{W}/nt", "down", RIP, "2", "34", "4"], stdout=subprocess.PIPE, text=True) for d in ds]
    rx = lambda: [int(nx(d.ns, "cat", f"/sys/class/net/{d.dev}/statistics/rx_bytes").stdout) for d in ds]  # noqa: E731
    time.sleep(6)
    rows, was, t = [], rx(), time.time()
    for _ in range(24):
        time.sleep(1)
        now, t1 = rx(), time.time()
        rows.append([round((b - a) * 8 / 1e6 / (t1 - t), 2) for a, b in zip(was, now, strict=True)])
        was, t = now, t1
    [p.wait() for p in ps]
    r = next(iter(state()["rule_balance"].values()), {})
    sums = sorted(round(sum(x), 1) for x in rows)
    mean = sum(sums) / len(sums)
    res(0.85 * lim <= mean <= 1.12 * lim and sums[-2] <= 1.25 * lim and len(r) == 2, f"Э1.03: a rule's limit of {lim} Mbit/s over a SOCKS5 and a WireGuard exit together",
        f"mean {mean:.1f}, seconds {sums[0]}…{sums[-1]}; clients on exits {sorted(r.values())}; by client {[round(sum(c) / len(rows), 1) for c in zip(*rows, strict=True)]}")
    print("   per second:", " ".join(str(round(sum(x), 1)) for x in rows))
    api("PUT", "routing", {"default": "direct", "rules": []})
    for d in ds:
        api("DELETE", f"users/{q(d.key)}")
        d.down()
    for x in T.iv + T.bo:
        x.start()
    settle(T.iv, E1, 60)


def shape(st):
    """Что в панели о клиентах из устройств — сравнить до и после."""
    names = {c["public_key"]: c["name"] for c in st["clients"]}
    lim = {c["public_key"]: c["limits"] for c in st["clients"]}
    pol = {c["public_key"]: c["policy"] for c in st["clients"]}
    return {g["name"]: {"devices": sorted((names.get(k), k) for k in g["devices"]), "on": g["enabled"], "limits": (lim.get(g["devices"][0]) or {}).get("quota"),
                        "policy": {k: v for k, v in pol[g["devices"][0]].items() if k != "note"}} for g in st["groups"].values()}


def backup():
    """Копия: клиента удалили — восстановили; и поверх работающего."""
    api("PUT", f"limits/{q(T.ivan)}", {"quota_gb": 40})
    time.sleep(1)
    was = shape(state())
    b = api("GET", "backup")
    json.dump(b, open(f"{W}/copy-127.json", "w"))
    full = {"backup": b, "server": True, "server_wg": True, "server_socks": True}
    for d in T.iv[:2] + T.bo:
        d.kick()
    change("the copy restored over a working panel: the client's devices stay on its exit", T.iv, lambda: api("POST", "restore", full), E1, E1, secs=120)
    res(shape(state()) == was, "after the restore: devices, rules, limit — the same")
    change("the client deleted: none of the devices", T.iv, lambda: api("DELETE", f"users/{q(T.ivan)}"), E1, OFF)
    t0 = time.time()
    change("restored from the copy: all devices back on its exit, nothing past from the first moment", T.iv, lambda: api("POST", "restore", full), OFF, E1, secs=120)
    quiet("the blocked client's devices meanwhile", T.bo, NONE, t0)
    res(shape(state()) == was, "after the second restore: the same", "" if shape(state()) == was else shape(state()))
    for d in T.iv[:2] + T.bo:
        d.kick(False)


def update(url, log):
    r = subprocess.run(["awg-router", "update"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=1500, env={**os.environ, "AWGR_SRC_URL": url})
    open(f"{W}/{log}.log", "w").write(r.stdout + r.stderr)
    if r.returncode:
        print("\n".join((r.stdout + r.stderr).split("\n")[-25:]))
    return r.returncode


def back():
    """Откат на 1.26.0 и снова вперёд: устройства ходят всё это время."""
    api("PUT", f"limits/{q(T.ivan)}", {"quota_gb": 40})
    time.sleep(2)
    was = shape(state())
    devs = T.iv + T.bo + T.gl
    for d in devs:
        if d.proto != "socks":
            d.kick()
    t0 = time.time()
    rc = update(os.environ["FROM_URL"], "back")
    st = state()
    res(rc == 0 and st["version"]["current"] == "1.26.0", "the rollback to 1.26.0", (rc, st["version"]["current"]))
    fake = [T.iv[0]]
    ok = settle(fake, E1, 120)
    rows = {c["public_key"]: c for c in st["clients"]}
    ph = rows.get(T.iv[0].key) or {}
    res(ok is not None, "1.26.0: the phone goes by the client's exit", f"{ok}s")
    res((ph.get("limits") or {}).get("quota") == 40 * 2 ** 30 and ph["policy"]["outbound"] == T.up1 and ph["enabled"], "1.26.0: the phone has the client's exit and the whole limit",
        ((ph.get("limits") or {}), ph.get("policy"), ph.get("name")))
    bo = rows.get(T.bo[0].key) or {}
    res((bo.get("policy") or {}).get("outbound") == "block", "1.26.0: the blocked client's phone is blocked", bo.get("policy"))
    if T.gl:
        gp = (rows.get(T.gl[0].key) or {}).get("policy") or {}
        res(gp.get("rules_mode") == "custom" and len(gp.get("rules") or []) == 2, "1.26.0: own rules are there", gp)
    json.dump(api("GET", "backup"), open(f"{W}/copy-126.json", "w"))
    time.sleep(5)
    rc = update(os.environ["TO_URL"], "forward")
    st = state()
    res(rc == 0 and st["version"]["current"] != "1.26.0", "forward again", (rc, st["version"]["current"]))
    wait_on()
    for _ in range(30):
        if shape(state()) == was:
            break
        time.sleep(2)
    now = shape(state())
    res(now == was, "the clients of several devices are back whole: devices, exit, rules, limit", "" if now == was else f"{now} != {was}"[:900])
    ok = settle(T.iv, E1, 180)
    res(ok is not None, "all three devices on the client's exit again", f"{ok}s" if ok is not None else tally(seen.of({d.tag for d in T.iv}, time.time() - 3)))
    if T.gl:
        t1 = time.time()
        if not res(settle(T.gl, GL, 60) is not None, "own rules act from all three again"):
            note(f"at 60 s: {views(T.gl, time.time() - 6)}; names {[(u['name'], (u.get('health') or {}).get('state')) for u in state()['upstreams']]}; servers {state()['servers']}; log {[e for e in state().get('events', [])][:12]}"[:3500])
            note(f"after {settle(T.gl, GL, 180)}s more; since the start {time.time() - t1:.0f}s: {views(T.gl, time.time() - 6)}")
            kernel_log()
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, plus(GL, W_("E1")), t0) if T.gl else [])
    n = len(seen.of({d.tag for d in devs}, t0))
    if not res(not v, "the whole way back and forth: nothing past", f"{n} arrivals in {round(time.time() - t0)}s, past {len(v)} {tally(v)[:400]}"):
        for e in v[:12]:
            print(f"    +{e[0] - t0:.3f}s {e[1]} {e[2]} from {e[3]}")
        kernel_log()
    for d in devs:
        if d.proto != "socks":
            d.kick(False)


def fresh():
    """Переезд: панель убрана целиком, поставлена заново, копия восстановлена; устройства стучатся всё это время."""
    devs = T.iv + T.bo + T.gl
    for d in devs:
        if d.proto != "socks":
            d.kick()
    b = json.load(open(f"{W}/copy-127.json"))
    t0 = time.time()
    r = subprocess.run(["bash", f"{HERE}/st.sh", "reinst"], capture_output=True, text=True, timeout=1500)
    print("\n".join(x for x in (r.stdout + r.stderr).split("\n") if "rc=" in x or "still here" in x))     # не всё: там пароль панели
    api.op = None
    if os.environ.get("CLI_KERNEL") == "1":         # «убрать всё» унесло модуль ядра, а с ним и туннели устройств: на amneziawg-go
        os.environ["CLI_KERNEL"] = "0"
        for d in devs + T.pe:
            if d.proto != "socks" and nx(d.ns, "ip", "link", "show", d.dev, check=False).returncode:
                d.halt()
                d.link()
                d.configure(d.conf)
                d.run(dns_of(d.conf))
                if d is not T.pe[0]:
                    d.kick()
    for _ in range(60):
        s = api("GET", "state", quiet=True) or {}
        if (s.get("target") or {}).get("exists"):
            break
        time.sleep(2)
    res(r.returncode == 0 and bool(s), "everything removed, a new install", r.returncode)
    time.sleep(3)
    t1 = time.time()
    got = api("POST", "restore", {"backup": b, "server": True, "server_wg": True, "server_socks": True})
    note(f"restore on the new install: {str(got)[:300]}")
    wait_on()
    ok = settle(T.iv, E1, 150)
    res(ok is not None, "moved to a new install: all the client's devices on its exit with their old configs", f"{ok}s after {round(time.time() - t1)}s")
    ok = settle(T.bo, NONE, 60)
    res(ok is not None and all(d.hs() > t1 for d in T.bo), "…the blocked client's devices are connected and get nowhere",
        f"{ok}s {[d.hs() > t1 for d in T.bo]} {tally(seen.of({d.tag for d in T.bo}, time.time() - 3))[:200]}")
    if T.gl:
        res(settle(T.gl, GL, 60) is not None, "…own rules act")
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, plus(GL, E1), t0) if T.gl else [])
    if not res(not v, "the whole move: nothing past", f"{len(seen.of({d.tag for d in devs}, t0))} arrivals, past {len(v)} {tally(v)[:400]}"):
        for e in v[:12]:
            print(f"    restore {e[0] - t1:+.3f}s {e[1]} {e[2]} from {e[3]}")
        kernel_log()
    for d in devs:
        if d.proto != "socks":
            d.kick(False)


def old26():
    """Было ли это в 1.26.0: телефон удалён, копия его вернула — куда он ходит до правил с его адресом."""
    for d in (T.iv[0], T.bo[0]):
        d.kick()
    rc = update(os.environ["FROM_URL"], "old26")
    res(rc == 0 and settle(T.iv[:1], E1, 120) is not None, "1.26.0, the phone on its exit", rc)
    b = api("GET", "backup")
    for i in range(3):
        for d in (T.iv[0], T.bo[0]):
            api("DELETE", f"users/{q(d.key)}")
        time.sleep(4)
        t0 = time.time()
        api("POST", "restore", {"backup": b, "server": True})
        settle(T.iv[:1], E1, 60)
        v = bad(T.iv[:1], E1, t0) + bad(T.bo[:1], NONE, t0)
        note(f"1.26.0, restore {i + 1}: past {len(v)} {tally(v)[:300]}" + (f" from +{v[0][0] - t0:.2f}s to +{max(e[0] for e in v) - t0:.2f}s" if v else ""))


def cross():
    """Копия 1.27.0 — в 1.26.0, потом вперёд; копия 1.26.0 — в 1.27.0. Последним: номера клиентов при этом теряются."""
    devs = T.iv[:2] + T.bo + T.gl[:2]
    for d in devs:
        d.kick()
    t0 = time.time()
    rc = update(os.environ["FROM_URL"], "cross-back")
    res(rc == 0 and settle(T.iv[:1], E1, 120) is not None, "1.26.0 again, the phone on its exit", rc)
    r = api("POST", "restore", {"backup": json.load(open(f"{W}/copy-127.json")), "server": True}, quiet=True)
    res(bool(r) and settle(T.iv[:1], E1, 90) is not None, "1.26.0 restores the copy of 1.27.0, the phone is on its exit", str(r)[:200])
    time.sleep(5)
    rc = update(os.environ["TO_URL"], "cross-forward")
    api("PUT", "server", {"wg": {"on": True}, "socks": {"on": True}, "confirm": True})
    wait_on()
    ok = settle(T.iv[:2], E1, 90)
    st = state()
    rows = {c["public_key"]: c for c in st["clients"]}
    note(f"after the copy of 1.27.0 in 1.26.0 and forward: groups {[(g['name'], len(g['devices'])) for g in (st.get('groups') or {}).values()]}; "
         + "; ".join(f"{d.tag}: {(rows.get(d.key) or {}).get('name')} {((rows.get(d.key) or {}).get('policy') or {}).get('outbound')}" for d in T.iv + T.bo + T.gl))
    res(ok is not None, "the phone and the router on the client's exit", f"{ok}s {tally(seen.of({d.tag for d in T.iv[:2]}, time.time() - 3))[:300]}")
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0) + (bad(T.gl, plus(GL, E1), t0) if T.gl else [])
    if not res(not v, "all that way nothing past", f"past {len(v)} {tally(v)[:400]}"):
        for e in v[:12]:
            print(f"    +{e[0] - t0:.3f}s {e[1]} {e[2]} from {e[3]}")
    t0 = time.time()
    r = api("POST", "restore", {"backup": json.load(open(f"{W}/copy-126.json")), "server": True}, quiet=True)
    res(bool(r) and settle(T.iv[:1], E1, 90) is not None, "a copy made in 1.26.0 restores, the phone is on its exit", str(r)[:200])
    v = bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
    res(not v, "meanwhile nothing past", tally(v)[:300])
    for d in devs:
        d.kick(False)


def clean():
    for d in list(getattr(T, "devs", {}).values()):
        try:
            d.down()
        except Exception as e:  # noqa: BLE001
            print("down:", e)
    for p in procs:
        p.kill()
    for x in (f"{W}/awg-go", f"{W}/nt", "s32f/cli.py", "s32f/site.py", "e2e_servers.py http chk"):
        sh("pkill", "-f", x, check=False)
    for n in sh("ip", "netns", "list").stdout.split("\n"):
        if re.match(r"(ds|de|dc\d+)\b", n):
            sh("ip", "netns", "del", n.split()[0], check=False)
    no_sock()
    if getattr(T, "sx", ""):
        time.sleep(3)
        sh("rmmod", "sch_netem", check=False)
    for x in ("dsh", "deh"):
        sh("ip", "link", "del", x, check=False)
        accept(x, on=False)
    for c in ("DOCKER-USER", "FORWARD"):
        for r in sh("iptables", "-w", "-S", c, check=False).stdout.split("\n"):
            if re.search(r"-[io] (dch\d+|dsh|deh) ", r + " "):
                sh("iptables", "-w", *r.replace("-A ", "-D ", 1).split(), check=False)


def main():
    todo = sys.argv[1].split(",")
    if todo == ["clean"]:
        clean()
        shutil.rmtree(W, ignore_errors=True)
        return 0
    try:
        setup126() if os.environ.get("OLD") == "1" else setup()
        for x in todo:
            say("=====", x)
            t = time.time()
            try:
                globals()[x]()
            except Exception as e:  # noqa: BLE001
                for d in T.iv + T.bo + T.gl:            # сценарий остановил их и упал
                    if d.cli is None:
                        d.start()
                import traceback
                traceback.print_exc()
                res(False, f"{x}: {type(e).__name__}", str(e)[:400])
                kernel_log()
            say(f"===== {x} took {round(time.time() - t)}s")
            try:
                err = state()["engine"]["last_error"]
                if err:
                    note(f"after {x} the panel reports: {err}")
            except Exception as e:  # noqa: BLE001
                note(f"state: {e}")
    finally:
        clean()
    print(f"\n{'SOME FAIL: ' + '; '.join(fails) if fails else 'ALL PASS'}", flush=True)
    return 1 if fails else 0


exec(compile(open(f"{HERE}/yu.py", encoding="utf-8").read(), "yu.py", "exec"))      # сценарии проверки Ю
exec(compile(open(f"{HERE}/ya.py", encoding="utf-8").read(), "ya.py", "exec"))      # сценарии проверки Я, часть 1а
exec(compile(open(f"{HERE}/yb.py", encoding="utf-8").read(), "yb.py", "exec"))      # часть 1б
exec(compile(open(f"{HERE}/yc.py", encoding="utf-8").read(), "yc.py", "exec"))      # часть 2а
exec(compile(open(f"{HERE}/yd.py", encoding="utf-8").read(), "yd.py", "exec"))      # часть 2б
exec(compile(open(f"{HERE}/ye.py", encoding="utf-8").read(), "ye.py", "exec"))      # часть 4а
exec(compile(open(f"{HERE}/yf.py", encoding="utf-8").read(), "yf.py", "exec"))      # часть 4б
exec(compile(open(f"{HERE}/yv.py", encoding="utf-8").read(), "yv.py", "exec"))      # исправления Я, чат 1в
exec(compile(open(f"{HERE}/yg.py", encoding="utf-8").read(), "yg.py", "exec"))      # исправления Я, чат 1г
exec(compile(open(f"{HERE}/yp.py", encoding="utf-8").read(), "yp.py", "exec"))      # часть 6а
exec(compile(open(f"{HERE}/yn.py", encoding="utf-8").read(), "yn.py", "exec"))      # исправления Я, чат 3а
exec(compile(open(f"{HERE}/yh.py", encoding="utf-8").read(), "yh.py", "exec"))      # часть 6б
exec(compile(open(f"{HERE}/yr.py", encoding="utf-8").read(), "yr.py", "exec"))      # исправления Я, чат 3б
exec(compile(open(f"{HERE}/yw.py", encoding="utf-8").read(), "yw.py", "exec"))      # исправления Я, чат 3в
exec(compile(open(f"{HERE}/yx.py", encoding="utf-8").read(), "yx.py", "exec"))      # исправления Я, чат 3г
exec(compile(open(f"{HERE}/yt.py", encoding="utf-8").read(), "yt.py", "exec"))      # исправления Я, чат 4а
exec(compile(open(f"{HERE}/yk.py", encoding="utf-8").read(), "yk.py", "exec"))      # исправления Я, чат 4б
exec(compile(open(f"{HERE}/yl.py", encoding="utf-8").read(), "yl.py", "exec"))      # исправления Я, чат 4в
exec(compile(open(f"{HERE}/ym.py", encoding="utf-8").read(), "ym.py", "exec"))      # исправления Я, чат 4г

if __name__ == "__main__":
    sys.exit(main())
