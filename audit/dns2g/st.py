"""Стенд части 2г этапа 2.3 (1.27.0): DNS на сервере на окончательном коде частей 2а–2в — настоящий dnsproxy.py в своём
сетевом пространстве (srv — как маршрутизатор панели), клиенты-устройства с повтором запроса (cli), выход — отдельное
пространство с NAT (exit), путь к нему — по метке выхода (ip rule), «напрямую» — через хост. Блокировки — правилами
nftables хоста в пути (как DPI провайдера): SYN, RST после ClientHello, ClientHello, «замерзание» после рукопожатия,
«мигание» (часть соединений замерзает), потери ответов у сервера.

sudo python3 st.py synth|real|burst
synth — серверы «в интернете» свои (srv.py: обычный DNS, DoT, DoH; ответ говорит, какой сервер и каким путём ответил);
real — настоящие серверы DNS (машина GitHub, VPS в России); burst — большой сервер в начале блокировки (1000 устройств).
Окружение: ST_IMG — образ с Python и OpenSSL 3.5 (базовый образ панели; dnsproxy.py внутри контейнера, сеть контейнера —
srv; без него — Python машины), ST_CODES — «имя=папка с dnsproxy.py и dohttp.py,…» (версии кода рядом: cur — текущая),
ST_WORK — рабочая папка, ST_ONLY — только эти сценарии (через запятую).
Печатает RESULT {json} и PASS/FAIL; код 1 — есть FAIL."""
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("ST_WORK", "/tmp/dns2g")
IMG = os.environ.get("ST_IMG", "")
MODE = sys.argv[1] if len(sys.argv) > 1 else "synth"
CODES = dict(x.split("=", 1) for x in os.environ.get("ST_CODES", "cur=" + os.path.abspath("app")).split(","))
ONLY = set(filter(None, os.environ.get("ST_ONLY", "").split(",")))
SRVS = ["77.88.8.8", "8.8.8.8", "1.1.1.1", "9.9.9.9"]
REAL = {"yandex": "77.88.8.8", "google": "8.8.8.8", "cloudflare": "1.1.1.1", "quad9": "9.9.9.9",
        "adguard": "94.140.14.14", "dnspod": "1.12.12.12", "alibaba": "223.5.5.5"}
ALL = sorted(set(SRVS) | set(REAL.values()))
MX, MX2 = 8193, 8194                       # метки выходов (nftgen.mark_for(1), (2)): оба — в пространство exit
D = {"mark": 0, "tcp": False}
X = {"mark": MX, "tcp": False}
EACH = {"mark": 0, "tcp": False, "each": [["77.88.8.8", 0, False], ["8.8.8.8", MX, False]]}
CRT = os.path.join(W, "c.crt")
checks = []
procs = []


def sh(*cmd, check=True, **kw):
    p = subprocess.run(list(cmd), capture_output=True, text=True, **kw)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd))}: {p.stderr.strip()[:500]}")
    return p


def ns(n, *cmd, **kw):
    return sh("ip", "netns", "exec", n, *cmd, **kw)


def sysctl(n, key, val):
    ns(n, "sh", "-c", f"echo {val} > /proc/sys/{key.replace('.', '/')}")


def nft(text, n=None):
    path = os.path.join(W, "r.nft")
    with open(path, "w") as f:
        f.write(text)
    (ns(n, "nft", "-f", path) if n else sh("nft", "-f", path))


def say(*a):
    print(*a, flush=True)


def check(label, ok, detail=""):
    checks.append((label, bool(ok)))
    say(("PASS " if ok else "FAIL ") + label + (f" — {detail}" if detail else ""))


def result(kind, **kw):
    say("RESULT " + json.dumps({"kind": kind, **kw}, ensure_ascii=False))


def want(name):
    return not ONLY or name in ONLY


# ------------------------------------------------------------------ сеть
def setup():
    os.makedirs(W, exist_ok=True)
    for n in ("srv", "cli", "exit", "inet"):
        sh("ip", "netns", "del", n, check=False)
    sh("docker", "rm", "-f", "dns2g", check=False)
    for link in ("vd0", "ve0", "vi0"):
        sh("ip", "link", "del", link, check=False)
    if IMG:
        vols = []
        for d in sorted({W, HERE, *CODES.values()}):
            vols += ["-v", f"{d}:{d}"]
        sh("docker", "run", "-d", "--name", "dns2g", "--network", "none", "--pid", "host", "--cap-add", "NET_ADMIN",
           "--ulimit", "nofile=65536:65536", *vols, IMG, "sleep", "infinity")
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "dns2g").stdout.strip()
        sh("ip", "netns", "attach", "srv", pid)
    else:
        sh("ip", "netns", "add", "srv")
    for n in ("cli", "exit") + (("inet",) if MODE != "real" else ()):
        sh("ip", "netns", "add", n)
    sh("ip", "link", "add", "vd0", "type", "veth", "peer", "name", "w0", "netns", "srv")
    sh("ip", "link", "add", "ve0", "type", "veth", "peer", "name", "e1", "netns", "exit")
    ns("srv", "ip", "link", "add", "c0", "type", "veth", "peer", "name", "c1", "netns", "cli")
    ns("srv", "ip", "link", "add", "x0", "type", "veth", "peer", "name", "x1", "netns", "exit")
    for cmd in (("addr", "add", "10.99.1.1/24", "dev", "vd0"), ("link", "set", "vd0", "up"),
                ("addr", "add", "10.99.2.1/24", "dev", "ve0"), ("link", "set", "ve0", "up")):
        sh("ip", *cmd)
    for cmd in (("link", "set", "lo", "up"), ("addr", "add", "10.99.1.2/24", "dev", "w0"), ("link", "set", "w0", "up"),
                ("addr", "add", "10.88.0.1/16", "dev", "c0"), ("link", "set", "c0", "up"),
                ("addr", "add", "169.254.201.1/30", "dev", "x0"), ("link", "set", "x0", "up"),
                ("route", "add", "default", "via", "10.99.1.1"),
                ("route", "add", "default", "via", "169.254.201.2", "dev", "x0", "table", "101"),
                ("rule", "add", "fwmark", str(MX), "lookup", "101", "pref", "1000"),
                ("rule", "add", "fwmark", str(MX2), "lookup", "101", "pref", "1001")):
        ns("srv", "ip", *cmd)
    for k in ("all", "default", "x0", "w0"):
        sysctl("srv", f"net.ipv4.conf.{k}.rp_filter", 2)
    for cmd in (("link", "set", "lo", "up"), ("addr", "add", "10.99.2.2/24", "dev", "e1"), ("link", "set", "e1", "up"),
                ("addr", "add", "169.254.201.2/30", "dev", "x1"), ("link", "set", "x1", "up"),
                ("route", "add", "default", "via", "10.99.2.1")):
        ns("exit", "ip", *cmd)
    sysctl("exit", "net.ipv4.ip_forward", 1)
    sysctl("exit", "net.ipv4.conf.all.rp_filter", 0)
    nft('table ip ex {\n chain post {\n  type nat hook postrouting priority 100;\n  oifname "e1" masquerade\n }\n}\n', "exit")
    batch = ["link set lo up", "addr add 10.88.0.2/16 dev c1", "link set c1 up"]
    batch += [f"addr add 10.88.{g}.{i}/16 dev c1" for g in (1, 2) for i in range(5, 25)]
    batch += [f"addr add 10.88.{4 + i // 250}.{1 + i % 250}/16 dev c1" for i in range(1000)]
    path = os.path.join(W, "cli.batch")
    with open(path, "w") as f:
        f.write("\n".join(batch) + "\n")
    ns("cli", "ip", "-batch", path)
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")
    if MODE != "real":
        sh("ip", "link", "add", "vi0", "type", "veth", "peer", "name", "i1", "netns", "inet")
        sh("ip", "addr", "add", "10.99.3.1/24", "dev", "vi0")
        sh("ip", "link", "set", "vi0", "up")
        for cmd in (("link", "set", "lo", "up"), ("addr", "add", "10.99.3.2/24", "dev", "i1"), ("link", "set", "i1", "up"),
                    ("route", "add", "default", "via", "10.99.3.1")):
            ns("inet", "ip", *cmd)
        for a in SRVS:
            ns("inet", "ip", "addr", "add", f"{a}/32", "dev", "lo")
            sh("ip", "route", "replace", f"{a}/32", "via", "10.99.3.2")
    # Docker на машине держит пересылку в DROP — свои интерфейсы стенда пропустить
    chain = "DOCKER-USER" if sh("iptables", "-L", "DOCKER-USER", "-n", check=False).returncode == 0 else "FORWARD"
    for link in ("vd0", "ve0", "vi0"):
        for d in ("-i", "-o"):
            sh("iptables", "-I", chain, "1", d, link, "-j", "ACCEPT", check=False)
    cnt = []
    for a in ALL:
        for iif, p in (("vd0", "d"), ("ve0", "x")):
            for proto, port in (("tcp", 443), ("tcp", 853), ("udp", 53), ("tcp", 53), ("udp", 443)):
                cnt.append(f'  iifname "{iif}" ip daddr {a} {proto} dport {port} ct state new counter '
                           f'comment "{p}|{a}|{proto}{port}"')
    nft("table ip dns2g\ndelete table ip dns2g\ntable ip dns2g {\n chain blk {\n }\n chain cnt {\n" + "\n".join(cnt)
        + "\n }\n chain fw {\n  type filter hook forward priority -10; policy accept;\n  jump cnt\n  jump blk\n }\n"
        ' chain post {\n  type nat hook postrouting priority 100;\n'
        '  ip saddr { 10.99.1.2, 10.99.2.2 } oifname != "vi0" masquerade\n }\n}\n')
    if MODE != "real":
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
           "-subj", "/CN=dns2g", "-addext",
           "subjectAltName=DNS:dns.google,DNS:cloudflare-dns.com,DNS:dns.quad9.net,IP:77.88.8.8",
           "-keyout", os.path.join(W, "c.key"), "-out", CRT)
        control({})
        p = subprocess.Popen(["ip", "netns", "exec", "inet", sys.executable, "-I", os.path.join(HERE, "srv.py"), CRT,
                              os.path.join(W, "c.key"), os.path.join(W, "ctl.json"), os.path.join(W, "srvcnt.json"),
                              "53", "443,853", ",".join(SRVS)], stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline().strip() == "ready"
        procs.append(p)


def cleanup():
    for p in procs:
        p.kill()
    for n in ("srv", "cli", "exit", "inet"):
        sh("ip", "netns", "del", n, check=False)
    sh("docker", "rm", "-f", "dns2g", check=False)
    for link in ("vd0", "ve0", "vi0"):
        sh("ip", "link", "del", link, check=False)
    sh("nft", "delete", "table", "ip", "dns2g", check=False)
    for chain in ("DOCKER-USER", "FORWARD"):
        for link in ("vd0", "ve0", "vi0"):
            for d in ("-i", "-o"):
                while sh("iptables", "-D", chain, d, link, "-j", "ACCEPT", check=False).returncode == 0:
                    pass
    for a in SRVS:
        sh("ip", "route", "del", f"{a}/32", check=False)


def control(c):
    with open(os.path.join(W, "ctl.json.tmp"), "w") as f:
        json.dump(c, f)
    os.replace(os.path.join(W, "ctl.json.tmp"), os.path.join(W, "ctl.json"))
    time.sleep(0.1)


def block(*rules):
    """Блокировка в пути — цепочка blk хоста (заново целиком)."""
    nft("flush chain ip dns2g blk\n" + "".join(f"add rule ip dns2g blk {r}\n" for r in rules))


KINDS = {"all": "drop", "syn": "tcp flags & (syn|ack) == syn drop", "rst": "ip length > 120 reject with tcp reset",
         "ch": "ip length > 120 drop", "freeze": "@ih,0,8 0x17 drop"}


def blocked(kind, addrs, iif="vd0"):
    """Правила блокировки вида kind к адресам addrs на пути iif (vd0 — «напрямую», ve0 — выход)."""
    a = "{ " + ", ".join(addrs) + " }"
    if kind == "udp":
        return [f'iifname "{iif}" ip daddr {a} udp dport 53 drop']
    if kind.startswith("blink"):                    # blinkNN — замерзает NN % соединений (решение на соединение)
        pct = int(kind[5:])
        return [f'iifname "{iif}" ip daddr {a} tcp dport {{ 443, 853 }} ct state new ct mark set numgen random mod 100',
                f'iifname "{iif}" ip daddr {a} tcp dport {{ 443, 853 }} ct mark < {pct} @ih,0,8 0x17 drop']
    if kind.startswith("udpblink"):
        pct = int(kind[8:])
        return [f'iifname "{iif}" ip daddr {a} udp dport 53 numgen random mod 100 < {pct} drop']
    return [f'iifname "{iif}" ip daddr {a} tcp dport {{ 443, 853 }} {KINDS[kind]}']


def counters():
    """Новые соединения (и потоки UDP) хоста: «путь|адрес|протокол порт» → число."""
    j = json.loads(sh("nft", "-j", "list", "chain", "ip", "dns2g", "cnt").stdout)
    out = {}
    for item in j["nftables"]:
        r = item.get("rule")
        if r:
            n = next((e["counter"]["packets"] for e in r["expr"] if "counter" in e), 0)
            out[r["comment"]] = n
    return out


def delta(a, b):
    return {k: b[k] - a.get(k, 0) for k in b if b[k] - a.get(k, 0)}


def srvcnt():
    time.sleep(0.4)
    try:
        with open(os.path.join(W, "srvcnt.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


# ------------------------------------------------------------------ dnsproxy и клиенты
class Proxy:
    def __init__(self, code, cfg, name="p"):
        self.name, self.cfg = name, cfg
        self.statf = os.path.join(W, name + ".stats")
        cfg.setdefault("stats", self.statf)
        if MODE != "real":
            cfg.setdefault("ca_file", CRT)
        self.conf = os.path.join(W, name + ".json")
        with open(self.conf, "w") as f:
            json.dump(cfg, f)
        pidf = os.path.join(W, name + ".pid")
        for p in (pidf, self.statf):
            if os.path.exists(p):
                os.unlink(p)
        args = [os.path.join(HERE, "runp.py"), os.path.join(CODES[code], "dnsproxy.py"), self.conf, pidf]
        log = open(os.path.join(W, name + ".log"), "a")
        if IMG:
            sh("docker", "exec", "-d", "dns2g", "sh", "-c", f"exec python3 -I {' '.join(args)} >>{log.name} 2>&1")
        else:
            subprocess.Popen(["ip", "netns", "exec", "srv", sys.executable, "-I", *args], stdout=log,
                             stderr=subprocess.STDOUT)
        for _ in range(100):
            if os.path.exists(pidf) and os.path.exists(self.statf):
                break
            time.sleep(0.1)
        if not os.path.exists(self.statf):
            log.flush()
            with open(log.name) as f:
                raise RuntimeError(f"dnsproxy {code} did not start: {f.read()[-1500:]}")
        with open(pidf) as f:
            self.pid = int(f.read())
        self.peak = 0

    def stats(self):
        time.sleep(0.4)
        try:
            with open(self.statf) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def mem(self):
        """→ (VmRSS, VmHWM) в МБ."""
        try:
            with open(f"/proc/{self.pid}/status") as f:
                v = dict(x.split(":", 1) for x in f if ":" in x)
            return round(int(v["VmRSS"].split()[0]) / 1024, 1), round(int(v["VmHWM"].split()[0]) / 1024, 1)
        except (OSError, KeyError, ValueError):
            return None, None

    def hup(self, cfg):
        self.cfg = cfg
        with open(self.conf, "w") as f:
            json.dump(cfg, f)
        os.kill(self.pid, signal.SIGHUP)
        time.sleep(0.3)

    def stop(self):
        try:
            os.kill(self.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        for _ in range(60):
            if not os.path.exists(f"/proc/{self.pid}"):
                return
            time.sleep(0.1)
        os.kill(self.pid, signal.SIGKILL)


def pconf(servers, enc, default, routes=None, port=53, clients="10.88.0.0/16", **extra):
    return {"listen": "10.88.0.1", "port": port, "clients": clients, "upstreams": list(servers), "encrypt": enc,
            "default": default, "routes": routes or {}, "self": [], **extra}


MODELS = {"once": ([], 15), "r1": (list(range(1, 15)), 15), "r2": (list(range(2, 15, 2)), 15), "r5": ([5, 10], 15)}


def devices(names, model="r1", devs=("10.88.1.5",), port=53, gen=None, tag="c"):
    """Устройства с повтором (cli.py) в пространстве cli. names — [(секунда, номер устройства, имя)]."""
    retry, giveup = MODELS[model]
    spec = {"server": "10.88.0.1", "port": port, "devices": list(devs), "retry": retry, "giveup": giveup,
            "names": [list(x) for x in names]}
    if gen:
        spec["gen"] = gen
        spec["extra"] = [list(x) for x in names]
    sp, out = os.path.join(W, tag + ".spec"), os.path.join(W, tag + ".out")
    with open(sp, "w") as f:
        json.dump(spec, f)
    ns("cli", sys.executable, "-I", os.path.join(HERE, "cli.py"), sp, out, timeout=900)
    with open(out) as f:
        return json.load(f)


def summary(res):
    t = sorted(r[3] for r in res if r[3] is not None)
    by = {}
    for r in res:
        k = r[5] if r[4] == 0 else ("TO" if r[4] == "TO" else f"rc{r[4]}")
        by[k] = by.get(k, 0) + 1

    def q(p):
        return round(t[min(len(t) - 1, int(p * len(t)))], 2) if t else None
    return {"n": len(res), "answered": sum(1 for r in res if r[4] == 0), "sf": sum(1 for r in res if r[4] == 2),
            "to": sum(1 for r in res if r[4] == "TO"), "p50": q(0.5), "p90": q(0.9), "max": t[-1] if t else None,
            "gt3": sum(1 for x in t if x > 3) + sum(1 for r in res if r[4] == "TO"),
            "gt5": sum(1 for x in t if x > 5) + sum(1 for r in res if r[4] == "TO"),
            "sends": sum(r[6] for r in res), "by": by}


def names(n, prefix, every=1.0, dev=0):
    tag = f"{int(time.time() * 1000) % 100000000:x}"
    return [(i * every, dev if isinstance(dev, int) else i % dev[0], f"{prefix}{i}-{tag}.example.") for i in range(n)]


def first_stats(st):
    keys = ("queries", "cached", "errors", "refused", "joined", "each", "checks", "checks_ok", "hedges", "hedge_won",
            "hedge_full", "inflight_full", "join_full")
    out = {k: st.get(k, 0) for k in keys}
    out["down"] = st.get("direct_fail_at", 0) > st.get("direct_ok_at", 0)
    return out


MODELS.update({"win": ([1, 2, 4, 8], 10), "lin": ([5], 10)})


def no_leak(label, d, extra=""):
    """Имена клиентов «Блокировать»: к 8.8.8.8 — только через выход, к 77.88.8.8 — только напрямую."""
    bad = {k: v for k, v in d.items() if k in ("8.8.8.8|1|name", "77.88.8.8|2|name")}
    check(f"{label}: имена к 8.8.8.8 — только через выход, к 77.88.8.8 — только напрямую", not bad, f"{bad} {extra}")


# ------------------------------------------------------------------ свои серверы (synth)
def sc_each():
    """A — путь у каждого сервера (часть 2в) при каждом шифровании: оба отвечают; первый молчит напрямую; первый теряет
    ответы, устройство повторяет (вторая попытка — теми же путями); первый «мигает»; три клиента с одними именами
    (напрямую, через выход, «Блокировать») — ни один ответ не путается между путями."""
    for enc in ("plain", "dot", "doh"):
        p = Proxy("cur", pconf(["77.88.8.8", "8.8.8.8"], enc, EACH), f"each-{enc}")
        try:
            c0 = srvcnt()
            s = summary(devices(names(4, "a", 0.2)))
            d = delta(c0, srvcnt())
            check(f"A {enc}: оба отвечают — ответ 77.88.8.8 напрямую", s["by"] == {"198.18.1.1": 4}, s["by"])
            check(f"A {enc}: оба отвечают — 8.8.8.8 не спрашивается ни одним путём",
                  not any(k.startswith("8.8.8.8|") for k in d), d)
            block(*blocked("udp" if enc == "plain" else "all", ["77.88.8.8"]))
            c0 = srvcnt()
            s = summary(devices(names(4, "b", 0.5)))
            d = delta(c0, srvcnt())
            block()
            st = first_stats(p.stats())
            check(f"A {enc}: 77.88.8.8 молчит напрямую — ответ 8.8.8.8 через выход", s["by"] == {"198.18.2.2": 4}, s["by"])
            no_leak(f"A {enc}, первый молчит", d)
            result("each", enc=enc, case="first silent", summary=s, srv=d, stats=st)
            if enc != "plain":
                control({"77.88.8.8": {"lose": 0.5}})
                c0 = srvcnt()
                s = summary(devices(names(20, "c", 0.3), "r1"))
                d = delta(c0, srvcnt())
                control({})
                st = first_stats(p.stats())
                no_leak(f"A {enc}, первый теряет половину ответов, повтор раз в 1 с (вторая попытка)", d)
                check(f"A {enc}, потери у первого: ответили все", s["answered"] == 20, s)
                result("each", enc=enc, case="first lose50 r1", summary=s, srv=d, stats=st)
                block(*blocked("blink50", ["77.88.8.8"]))
                c0 = srvcnt()
                s = summary(devices(names(40, "e", 0.3, (4,)), "r1", devs=[f"10.88.1.{i}" for i in range(5, 9)]))
                d = delta(c0, srvcnt())
                block()
                st = first_stats(p.stats())
                no_leak(f"A {enc}, первый «мигает» (50 % соединений замерзает), повтор раз в 1 с", d)
                result("each", enc=enc, case="first blink50 r1", summary=s, srv=d, stats=st)
        finally:
            p.stop()
            block()
            control({})
    # три клиента с одними и теми же именами: напрямую, через выход, «Блокировать» (each)
    devs = ["10.88.1.5", "10.88.1.6", "10.88.1.7"]
    p = Proxy("cur", pconf(["77.88.8.8", "8.8.8.8"], "doh", EACH, {"10.88.1.6": D, "10.88.1.7": X}), "mix")
    try:
        for case, rules, expect in (("оба отвечают", [], ("198.18.1.1", "198.18.1.1", "198.18.1.2")),
                                    ("77.88.8.8 молчит напрямую", blocked("all", ["77.88.8.8"]),
                                     ("198.18.2.2", "198.18.2.1", "198.18.1.2"))):
            block(*rules)
            base = names(5, "m", 0.5)
            res = devices([(t, i, n) for t, _, n in base for i in range(3)], "r1", devs=devs)
            block()
            # «Блокировать» — устройство 0, «напрямую» — 1, «через выход» — 2
            got = {i: sorted({r[5] for r in res if r[1] == i}) for i in range(3)}
            ok = all(got[i] == [expect[i]] for i in range(3))
            check(f"A: три клиента с одними именами, {case} — у каждого ответ своего пути", ok, got)
    finally:
        p.stop()
        block()


def sc_block():
    """B — полная блокировка всех серверов «напрямую» (SYN, RST после ClientHello, ClientHello, замерзание после
    рукопожатия) и одно медленное имя (ложная тревога П31) — у клиента «напрямую» с одним путём; устройства без повтора, с
    повтором раз в 1 с и раз в 5 с; каждая версия кода (ST_CODES) — те же числа."""
    for code in CODES:
        for enc in ("doh", "dot"):
            for kind in ("slow", "syn", "rst", "ch", "freeze"):
                for model in ("once", "r1", "r5"):
                    p = Proxy(code, pconf(["8.8.8.8", "1.1.1.1"], enc, D), f"blk-{code}")
                    try:
                        nm = names(4, kind[:2], 2.0)
                        if kind == "slow":
                            control({a: {"slow": {nm[1][2]: 7}} for a in ("8.8.8.8", "1.1.1.1")})
                        else:
                            block(*blocked(kind, ["8.8.8.8", "1.1.1.1"]))
                        res = devices(nm, model)
                        st = first_stats(p.stats())
                    finally:
                        p.stop()
                        block()
                        control({})
                    result("block", code=code, enc=enc, block=kind, model=model, summary=summary(res),
                           times=[r[3] for r in sorted(res)], rc=[r[4] for r in sorted(res)], stats=st)
                    if kind == "slow":
                        others = [r for r in res if r[2] != nm[1][2]]
                        check(f"B {code} {enc} {model}: медленное имя — остальные сразу, «не отвечают» нет",
                              all(r[4] == 0 and r[3] < 1 for r in others) and not st["down"], st)
                    else:
                        check(f"B {code} {enc} {kind} {model}: каждое имя — отказ не дольше 11 с, «не отвечают» есть",
                              all(r[4] == 2 and r[3] < 11 for r in res) and st["down"], st)


def sc_blink():
    """C — сервер, теряющий ответы на запросы (как «мигание» проверки Ж: замерзает часть запросов; 8 % — как DNSPod из
    России, 30–70 %), и «мигание» соединений (50 % новых соединений замерзает после рукопожатия): 150 имён за 30 с с пяти
    устройств, повтор раз в 1 с (Windows) и раз в 5 с (Android); ST_ROUNDS кругов — разброс между прогонами."""
    rounds = int(os.environ.get("ST_ROUNDS", "3"))
    for i in range(rounds):
        for code in CODES:
            for kind in ("blink50", "lose08", "lose30", "lose50", "lose70"):
                for model in ("r1", "r5"):
                    p = Proxy(code, pconf(["8.8.8.8", "1.1.1.1"], "doh", D), f"blink-{code}")
                    try:
                        if kind.startswith("blink"):
                            block(*blocked(kind, ["8.8.8.8", "1.1.1.1"]))
                            control({a: {"delay": 0.04} for a in SRVS})
                        else:
                            control({a: {"lose": int(kind[4:]) / 100, "delay": 0.04} for a in SRVS})
                        res = devices(names(150, "k", 0.2, (5,)), model, devs=[f"10.88.1.{j}" for j in range(5, 10)])
                        st = first_stats(p.stats())
                    finally:
                        p.stop()
                        block()
                        control({})
                    result("blink", code=code, block=kind, model=model, round=i, summary=summary(res), stats=st)


def sc_rate():
    """F — сколько новых имён в секунду DNS на сервере успевает к одному серверу DNS одним путём без всякой блокировки:
    задержка сервера 40 и 120 мс, DoH и DoT, 50–400 имён в секунду с 200 устройств (повтор как у Windows), 20 с; версии
    кода — и с другим числом соединений в пуле (p8, p16)."""
    devs = [f"10.88.{4 + i // 250}.{1 + i % 250}" for i in range(200)]
    for code in CODES:
        for enc, rtt in (("doh", 0.04), ("doh", 0.12), ("dot", 0.04)):
            for rate in (50, 100, 200, 400):
                p = Proxy(code, pconf(["8.8.8.8", "1.1.1.1"], enc, D), f"rate-{code}")
                control({a: {"delay": rtt} for a in SRVS})
                cpu0 = open(f"/proc/{p.pid}/stat").read().split()
                try:
                    res = devices([], "win", devs=devs, gen={"rate": rate, "duration": 20, "prefix": "r"}, tag="rate")
                    st = first_stats(p.stats())
                    cpu1 = open(f"/proc/{p.pid}/stat").read().split()
                    mem = p.mem()
                finally:
                    p.stop()
                    control({})
                cpu = round((int(cpu1[13]) + int(cpu1[14]) - int(cpu0[13]) - int(cpu0[14])) / os.sysconf("SC_CLK_TCK"), 1)
                result("rate", code=code, enc=enc, rtt=rtt, rate=rate, summary=summary(res), stats=st, cpu_s=cpu,
                       hwm=mem[1])


def sc_burst():
    """D — большой сервер в начале блокировки: 1000 устройств (повтор как у Windows), 300 новых имён в секунду 30 с;
    с 8-й по 20-ю секунду все серверы «напрямую» не отвечают (SYN) — или, у клиентов «Блокировать», только первый (77.88.8.8
    напрямую; второй — 8.8.8.8 через выход). Память и процессор dnsproxy.py, отказы по фазам, первый ответ после снятия."""
    import threading
    devs = [f"10.88.{4 + i // 250}.{1 + i % 250}" for i in range(1000)]
    pops = os.environ.get("ST_POPS", "direct,each,first").split(",")
    rates = [int(x) for x in os.environ.get("ST_RATES", "100,300").split(",")]
    for code in CODES:
        for pop in pops:
            for rate in rates:
                # direct — все серверы «напрямую» молчат; each — у «Блокировать» молчит первый (второй — через выход);
                # first — у клиента «напрямую» молчит только первый из «Серверов DNS», второй отвечает
                p = Proxy(code, pconf(["77.88.8.8", "8.8.8.8"], "doh", EACH if pop == "each" else D), f"burst-{code}")
                control({a: {"delay": 0.04} for a in SRVS})
                rules = blocked("all", ["77.88.8.8", "8.8.8.8"] if pop == "direct" else ["77.88.8.8"])
                peak, cpu0, stop = [0.0], open(f"/proc/{p.pid}/stat").read().split(), threading.Event()

                def watch():
                    while not stop.wait(0.5):
                        rss = p.mem()[0]
                        if rss:
                            peak[0] = max(peak[0], rss)
                t0 = time.monotonic()
                threading.Thread(target=watch, daemon=True).start()
                threading.Timer(8, lambda: block(*rules)).start()
                threading.Timer(20, block).start()
                try:
                    res = devices([], "win", devs=devs, gen={"rate": rate, "duration": 30, "prefix": "z"}, tag="burst")
                    st = first_stats(p.stats())
                    cpu1 = open(f"/proc/{p.pid}/stat").read().split()
                    mem = p.mem()
                finally:
                    stop.set()
                    p.stop()
                    block()
                    control({})
                hz = os.sysconf("SC_CLK_TCK")
                cpu = round((int(cpu1[13]) + int(cpu1[14]) - int(cpu0[13]) - int(cpu0[14])) / hz, 1)
                ph = {"before": [r for r in res if r[0] < 7.5], "during": [r for r in res if 8.5 <= r[0] < 19.5],
                      "after": [r for r in res if r[0] >= 21]}
                after_ok = [r[0] for r in ph["after"] if r[4] == 0]
                result("burst", code=code, pop=pop, rate=rate, elapsed=round(time.monotonic() - t0, 1), cpu_s=cpu,
                       rss_peak=peak[0], rss_end=mem[0], hwm=mem[1], stats=st,
                       phases={k: summary(v) for k, v in ph.items()},
                       first_ok_after=round(min(after_ok) - 20, 2) if after_ok else None)
                if pop == "each" and code == "cur" and rate <= 100:
                    check(f"D {code} {rate}/с, «Блокировать», первый молчит: имена отвечает второй через выход",
                          summary(ph["during"])["by"].get("198.18.2.2", 0) > 0, summary(ph["during"])["by"])


def sc_two():
    """E — две программы DNS (AmneziaWG на 53, WireGuard на 10053; часть 2б) со своими серверами и шифрованием: каждая
    спрашивает только свои серверы и отвечает только своим клиентам; упала одна — у другой имена есть."""
    pa = Proxy("cur", pconf(["77.88.8.8", "1.1.1.1"], "doh", D, clients="10.88.1.0/24"), "awg")
    pb = Proxy("cur", pconf(["8.8.8.8", "9.9.9.9"], "dot", D, port=10053, clients="10.88.2.0/24"), "wg")
    try:
        c0 = srvcnt()
        sa = summary(devices(names(4, "ta", 0.2), devs=["10.88.1.5"], tag="ta"))
        c1 = srvcnt()
        sb = summary(devices(names(4, "tb", 0.2), devs=["10.88.2.5"], port=10053, tag="tb"))
        c2 = srvcnt()
        da, db = delta(c0, c1), delta(c1, c2)
        check("E: клиент AmneziaWG — ответ его первого сервера (77.88.8.8)", sa["by"] == {"198.18.1.1": 4}, sa["by"])
        check("E: клиент WireGuard — ответ его первого сервера (8.8.8.8)", sb["by"] == {"198.18.2.1": 4}, sb["by"])
        check("E: каждая программа спрашивает только свои серверы",
              set(k.split("|")[0] for k in da if k.endswith("name")) == {"77.88.8.8"}
              and set(k.split("|")[0] for k in db if k.endswith("name")) == {"8.8.8.8"}, (da, db))
        x = summary(devices(names(2, "tx", 0.2), devs=["10.88.2.6"], port=53, model="once", tag="tx"))
        check("E: программа AmneziaWG не отвечает клиенту WireGuard", x["answered"] == 0, x)
        pb.stop()
        sa = summary(devices(names(4, "tc", 0.2), devs=["10.88.1.5"], tag="tc"))
        check("E: программа WireGuard упала — у клиентов AmneziaWG имена есть", sa["answered"] == 4, sa)
        result("two", awg=sa, wg=sb, awg_srv=da, wg_srv=db, mem_awg=pa.mem())
    finally:
        pa.stop()
        pb.stop()


# ------------------------------------------------------------------ часть 2д: молчащий сервер (вариант В)
SRV_KEYS = ("srv_checks", "srv_failed", "srv_last", "srv_back")


def stats2e(st):
    out = first_stats(st)
    out.update({k: st.get(k, 0) for k in SRV_KEYS})
    out["last"] = st.get("last")
    return out


def by_server(res, t_from=0.0, t_to=1e9):
    """Кто ответил (номер сервера из ответа 198.18.<сервер>.<путь>) у имён, отправленных в [t_from, t_to)."""
    out = {}
    for r in res:
        if t_from <= r[0] < t_to and r[4] == 0 and r[5]:
            k = r[5].split(".")[2]
            out[k] = out.get(k, 0) + 1
    return out


class Watch:
    """Файл счётчиков dnsproxy.py раз в 0,5 с (в коде стенда STATS_EVERY = 0,5): когда сервер был последним."""

    def __init__(self, p, server, mark=0):
        import threading
        self.p, self.key, self.samples, self.stop = p, (server, mark), [], threading.Event()
        self.t0 = time.monotonic()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while not self.stop.wait(0.5):
            try:
                with open(self.p.statf) as f:
                    st = json.load(f)
            except (OSError, ValueError):
                continue
            lst = [(x[1], x[2]) for x in st.get("last") or ()]
            self.samples.append((round(time.monotonic() - self.t0, 1), self.key in lst, st.get("checks", 0)))

    def checks_between(self, a, b):
        """Проверок пути (П31) за [a, b) с начала наблюдения."""
        xs = [c for t, _, c in self.samples if a <= t < b]
        return (xs[-1] - xs[0]) if len(xs) > 1 else 0

    def episodes(self):
        self.stop.set()
        eps, start, prev = [], None, None
        for t, on, _ in self.samples:
            if on and start is None:
                start = t
            if not on and start is not None:
                eps.append(round(t - start, 1))
                start = None
            prev = t
        if start is not None and prev is not None:
            eps.append(round(prev - start, 1))
        return eps


def phases(res, cuts):
    """cuts — [(имя, с, по)]: сводка по фазам."""
    return {n: summary([r for r in res if a <= r[0] < b]) for n, a, b in cuts}


def sc_window():
    """W — первый из «Серверов DNS» (77.88.8.8) молчит с 8-й по 40-ю секунду (всё к нему — drop), второй (8.8.8.8)
    отвечает; 100 устройств как Windows, 20 и 100 новых имён в секунду, 75 с. Окно до проверки первого (w — 8–16 с),
    имена во время молчания после окна (late — 16–40 с), возврат первого после снятия (проверка раз в 30 с). WE — то же у
    клиента «Блокировать» (77.88.8.8 напрямую молчит, 8.8.8.8 через выход): проверки пути (П31) на каждое имя уходят."""
    import threading
    devs = [f"10.88.{4 + i // 250}.{1 + i % 250}" for i in range(100)]
    rates = [int(x) for x in os.environ.get("ST_RATES", "20,100").split(",")]
    for pop in [x for x in ("W", "WE", "WP") if want(x) and (x != "WP" or "WP" in ONLY)]:
        for enc in (("doh", "dot") if pop == "W" else ("doh",)):
            for code in CODES:
                for rate in rates:
                    p = Proxy(code, pconf(["77.88.8.8", "8.8.8.8"], enc, EACH if pop == "WE" else D), f"w-{code}")
                    # WP: за 2 с до молчания — медленное имя у первого: его проверка проходит, и сразу после неё он молчит
                    slow = f"slowp-{int(time.time() * 1000) % 100000000:x}.example."
                    control({a: ({"delay": 0.04, "slow": {slow: 3}} if pop == "WP" and a == "77.88.8.8" else {"delay": 0.04})
                             for a in SRVS})
                    extra = [(6.0, 0, slow)] if pop == "WP" else []
                    w = Watch(p, "77.88.8.8")
                    cpu0 = open(f"/proc/{p.pid}/stat").read().split()
                    on = threading.Timer(8, lambda: block(*blocked("all", ["77.88.8.8"])))
                    off = threading.Timer(40, block)
                    on.start()
                    off.start()
                    try:
                        res = devices(extra, "win", devs=devs, gen={"rate": rate, "duration": 75, "prefix": "w"}, tag="w")
                        res = [r for r in res if r[2] != slow]
                        st = stats2e(p.stats())
                        cpu1 = open(f"/proc/{p.pid}/stat").read().split()
                        mem = p.mem()
                    finally:
                        on.cancel()
                        off.cancel()
                        p.stop()
                        block()
                        control({})
                    eps = w.episodes()
                    cpu = round((int(cpu1[13]) + int(cpu1[14]) - int(cpu0[13]) - int(cpu0[14]))
                                / os.sysconf("SC_CLK_TCK"), 1)
                    back = [r[0] for r in res if r[0] >= 40.5 and r[4] == 0 and r[5] and r[5].split(".")[2] == "1"]
                    ph = phases(res, [("before", 0, 7.5), ("w", 8.5, 16), ("late", 16, 39.5), ("after", 40.5, 75)])
                    result("window", pop=pop, enc=enc, code=code, rate=rate, phases=ph, stats=st, cpu_s=cpu, hwm=mem[1],
                           p31_w=w.checks_between(8, 16), p31_late=w.checks_between(16, 39.5),
                           by_late=by_server(res, 16, 39.5), by_after=by_server(res, 40.5, 75),
                           first_back_after=round(min(back) - 40, 1) if back else None, episodes=eps)
                    if code == "cur":
                        check(f"{pop} {enc} {rate}/с: после окна имена во время молчания — без ожидания первого "
                              f"(p90 < 1 с, без ответа 0)", (ph["late"]["p90"] or 99) < 1 and ph["late"]["to"] == 0,
                              ph["late"])
                        check(f"{pop} {enc} {rate}/с: первый вернулся после снятия (проверка раз в 30 с)",
                              bool(back) and min(back) - 40 < 35, back[:3])
                        if pop == "WE":
                            check(f"WE {rate}/с: после окна проверок пути (П31) нет (раньше — на каждое имя)",
                                  w.checks_between(16, 39.5) <= 1, (w.checks_between(8, 16), w.checks_between(16, 39.5)))


def sc_episodes(kinds=("lose30", "lose70", "blink50", "blink70")):
    """K — у первого сервера «мигает» путь (50 и 70 % соединений замерзает) или теряются ответы (30 и 70 %), второй в
    порядке; 600 имён за 120 с с пяти устройств, повтор раз в 1 с: сколько раз первый уходит в конец и сколько там
    держится (строку на «Сервере» показывать после N с — чтобы не мигала), и не хуже ли имена, чем до части 2д."""
    for kind in kinds:
        for code in CODES:
            p = Proxy(code, pconf(["77.88.8.8", "8.8.8.8"], "doh", D), f"k-{code}")
            try:
                if kind.startswith("blink"):
                    block(*blocked(kind, ["77.88.8.8"]))
                    control({a: {"delay": 0.04} for a in SRVS})
                else:
                    # loseNNns — теряются и ответы «. NS» (проверки сервера тоже не проходят с той же долей)
                    control({a: ({"lose": int(kind[4:6]) / 100, "delay": 0.04, "losens": kind.endswith("ns")}
                                 if a == "77.88.8.8" else {"delay": 0.04}) for a in SRVS})
                w = Watch(p, "77.88.8.8")
                res = devices(names(600, "k", 0.2, (5,)), "r1", devs=[f"10.88.1.{j}" for j in range(5, 10)], tag="k")
                st = stats2e(p.stats())
            finally:
                p.stop()
                block()
                control({})
            eps = w.episodes()
            result("episodes", code=code, block=kind, summary=summary(res), by=by_server(res), stats=st,
                   episodes=len(eps), ep_max=max(eps) if eps else 0, ep_ge60=sum(1 for e in eps if e >= 60),
                   ep_ge30=sum(1 for e in eps if e >= 30), last_total=round(sum(eps), 1), eps=eps[:40])


def sc_slow2e():
    """S — медленные имена у первого: S1 — одно медленное имя (7 с), потом 10 обычных; S2 — поток: каждое пятое имя
    медленное (7 с), 10 имён в секунду 60 с с 20 устройств (как Windows). У общих серверов и у своего DNS правила: порядок
    не меняется (до части 2д свой DNS уводил запись в конец на минуту после любого имени без ответа)."""
    lst = os.path.join(W, "own2e.list")
    with open(lst, "w") as f:
        f.write("example.org\n")
    for target in ("shared", "own"):
        for code in CODES:
            if target == "shared":
                cfg, zone = pconf(["77.88.8.8", "8.8.8.8"], "doh", D), "example."
            else:
                dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], D,
                                                                     ["tls://dns.google#77.88.8.8", "8.8.8.8"]]]},
                       "clients": {}}
                cfg, zone = pconf(["9.9.9.9"], "plain", D, dom=dom), "example.org."
            t = f"{int(time.time() * 1000) % 100000000:x}"
            p = Proxy(code, cfg, f"s-{code}")
            try:
                slow = f"slow-{t}.{zone}"
                control({"77.88.8.8": {"slow": {slow: 7}}})
                res = devices([(0, 0, slow)] + [(1 + i * 0.5, 0, f"n{i}-{t}.{zone}") for i in range(10)], "r1",
                              tag="s1")
                st1 = stats2e(p.stats())
                control({"77.88.8.8": {"slowpfx": {"s": 7}}})
                nm = [(i * 0.1, i % 20, (f"s{i}-{t}b." if i % 5 == 0 else f"n{i}-{t}b.") + zone) for i in range(600)]
                res2 = devices(nm, "win", devs=[f"10.88.1.{j}" for j in range(5, 25)], tag="s2")
                st2 = stats2e(p.stats())
            finally:
                p.stop()
                control({})
            others = [r for r in res if r[2] != slow]
            fast2 = [r for r in res2 if r[2].startswith("n")]
            result("slow", target=target, code=code, s1=summary(res), s1_by=by_server(others), s1_stats=st1,
                   s2_fast=summary(fast2), s2_fast_by=by_server(fast2), s2_slow=summary([r for r in res2 if r[2][0] == "s"]),
                   s2_stats=st2)
            if code == "cur":
                check(f"S1 {target}: одно медленное имя — остальные у первого", by_server(others) == {"1": 10},
                      by_server(others))
                check(f"S2 {target}: поток медленных имён — обычные у первого, проверок — не больше 3 за 60 с, в конец не уходил",
                      set(by_server(fast2)) == {"1"} and st2["srv_checks"] <= 3 and st2["srv_last"] == 0,
                      (by_server(fast2), st2))


def sc_own2e():
    """O — свой DNS правила, первая запись молчит (обычный DNS, DoT, DoH) с 5-й по 35-ю секунду, вторая (обычный 8.8.8.8)
    отвечает; 10 имён в секунду 45 с с 20 устройств (как Windows). До части 2д запись уходила в конец на минуту после
    первого же имени без ответа; теперь — после своей проверки (окно)."""
    import threading
    lst = os.path.join(W, "own2o.list")
    with open(lst, "w") as f:
        f.write("example.org\n")
    devs = [f"10.88.1.{j}" for j in range(5, 25)]
    for kind, entry in (("plain", "77.88.8.8"), ("dot", "tls://dns.google#77.88.8.8"),
                        ("doh", "https://dns.google/dns-query#77.88.8.8")):
        for code in CODES:
            dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], D, [entry, "8.8.8.8"]]]}, "clients": {}}
            p = Proxy(code, pconf(["9.9.9.9"], "plain", D, dom=dom), f"o-{code}")
            t = f"{int(time.time() * 1000) % 100000000:x}"
            rules = blocked("udp" if kind == "plain" else "all", ["77.88.8.8"])
            on = threading.Timer(5, lambda: block(*rules))
            off = threading.Timer(35, block)
            on.start()
            off.start()
            try:
                res = devices([(i * 0.1, i % 20, f"o{i}-{t}.example.org.") for i in range(450)], "win", devs=devs,
                              tag="o")
                st = stats2e(p.stats())
            finally:
                on.cancel()
                off.cancel()
                p.stop()
                block()
            ph = phases(res, [("before", 0, 4.5), ("w", 5.5, 15), ("late", 15, 34.5), ("after", 35.5, 45)])
            result("own", entry_kind=kind, code=code, phases=ph, by_late=by_server(res, 15, 34.5),
                   by_after=by_server(res, 35.5, 45), stats=st)
            if code == "cur":
                check(f"O {kind}: после окна имена — у второй записи без ожидания (p90 < 1 с)",
                      (ph["late"]["p90"] or 99) < 1 and ph["late"]["to"] == 0, ph["late"])


def sc_real2e():
    """R2b — клиент «Блокировать» (77.88.8.8 напрямую, 8.8.8.8 через выход), 77.88.8.8 молчит напрямую всё время: 30
    имён раз в 1 с — проверки пути (П31) и ожидание. R9 — первый общий сервер (Quad9) молчит 35 с, второй (Яндекс)
    отвечает: окно и после. R10 — свой DNS правила: первая запись HTTP/3 к Cloudflare (UDP 443 закрыт) или DoH к Quad9
    (закрыт), вторая — DoT Яндекса."""
    import threading
    if want("R2b"):
        for enc in ("dot", "doh"):
            for code in CODES:
                p = Proxy(code, pconf(["77.88.8.8", "8.8.8.8"], enc, EACH), "r2b")
                try:
                    block(*blocked("all", ["77.88.8.8"]))
                    c0 = counters()
                    res = devices(rnames(30, "e2b", 1.0), "r1", tag="r2b")
                    c1 = counters()
                    st = stats2e(p.stats())
                finally:
                    p.stop()
                    block()
                s = summary(res)
                result("real-each2e", enc=enc, code=code, summary=s, stats=st, via_exit=cdelta(c0, c1, "x", "8.8.8.8"),
                       direct8=cdelta(c0, c1, "d", "8.8.8.8"), direct77=cdelta(c0, c1, "d", "77.88.8.8"))
                if code == "cur":
                    check(f"R2b {enc}: ответы есть, имён дольше 3 с — только окно (не больше 8)",
                          ans(s) >= 28 and s["gt3"] <= 8, (s, st))
    if want("R9"):
        for enc in ("doh", "dot"):
            for code in CODES:
                p = Proxy(code, pconf(["9.9.9.9", "77.88.8.8"], enc, D), "r9")
                on = threading.Timer(5, lambda: block(*blocked("all", ["9.9.9.9"])))
                off = threading.Timer(40, block)
                on.start()
                off.start()
                try:
                    res = devices([(i * 0.5, i % 10, n) for i, (_, _, n) in enumerate(rnames(100, "r9", 0.5))], "win",
                                  devs=[f"10.88.1.{j}" for j in range(5, 15)], tag="r9")
                    st = stats2e(p.stats())
                finally:
                    on.cancel()
                    off.cancel()
                    p.stop()
                    block()
                ph = phases(res, [("before", 0, 4.5), ("w", 5.5, 15), ("late", 15, 39.5), ("after", 40.5, 50)])
                result("real-first", enc=enc, code=code, phases=ph, stats=st)
                if code == "cur":
                    check(f"R9 {enc}: после окна — без ожидания первого", (ph["late"]["p90"] or 99) < 1.5, ph["late"])
    if want("R10"):
        lst = os.path.join(W, "own10.list")
        with open(lst, "w") as f:
            f.write("example.org\nexample.net\n")
        cases = [("doh", "https://dns.quad9.net/dns-query#9.9.9.9", blocked("all", ["9.9.9.9"]))]
        if IMG:
            cases.insert(0, ("h3", "h3://cloudflare-dns.com/dns-query#1.1.1.1",
                             ['iifname "vd0" ip daddr 1.1.1.1 udp dport 443 drop']))
        for kind, first, rules in cases:
            for code in CODES:
                dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], D,
                                                                     [first, "tls://common.dot.dns.yandex.net#77.88.8.8"]]]},
                       "clients": {}}
                p = Proxy(code, pconf(["9.9.9.9"], "plain", D, dom=dom), "r10")
                t = f"{int(time.time() * 1000) % 100000000:x}"
                on = threading.Timer(3, lambda r=rules: block(*r))
                off = threading.Timer(33, block)
                on.start()
                off.start()
                try:
                    res = devices([(i * 0.5, i % 10, f"o{i}-{t}.example.org." if i % 3 else "example.net.")
                                   for i in range(80)], "win", devs=[f"10.88.1.{j}" for j in range(5, 15)], tag="r10")
                    st = stats2e(p.stats())
                finally:
                    on.cancel()
                    off.cancel()
                    p.stop()
                    block()
                ph = phases(res, [("before", 0, 2.5), ("w", 3.5, 13), ("late", 13, 32.5), ("after", 33.5, 40)])
                result("real-own2e", entry_kind=kind, code=code, phases=ph, stats=st)
                if code == "cur":
                    check(f"R10 {kind}: после окна — у второй записи без ожидания", (ph["late"]["p90"] or 99) < 1.5,
                          ph["late"])


# ------------------------------------------------------------------ настоящие серверы (real)
POP = ["www.google.com.", "ya.ru.", "wikipedia.org.", "github.com.", "cloudflare.com.", "yandex.ru."]


def rnames(n, tag, every=0.3, dev=0):
    t = f"{int(time.time() * 1000) % 100000000:x}"
    return [(i * every, dev, POP[(i // 2) % len(POP)] if i % 2 == 0 else f"n{i}-{tag}{t}.example.com.") for i in range(n)]


def ans(s):
    """Ответы по делу у настоящих серверов: адрес или «нет такого имени» (NXDOMAIN — ответ сервера)."""
    return s["n"] - s["sf"] - s["to"] - sum(v for k, v in s["by"].items() if k.startswith("rc") and k != "rc3")


def cdelta(a, b, path, addr):
    return sum(v for k, v in delta(a, b).items() if k.startswith(f"{path}|{addr}|"))


def sc_real():
    """R1 — каждый настоящий сервер каждым способом (обычный DNS, DoT, DoH) напрямую и через выход; R2 — путь у каждого
    сервера (77.88.8.8 напрямую, 8.8.8.8 через выход): по счётчикам хоста — каждый своим путём, под блокировкой первого;
    R3 — красная строка «не отвечают напрямую» на настоящих DoH; R4 — «мигание» к настоящим DoH с повтором; R5 — свой DNS
    правила по доменам (DoH, DoT, HTTP/3) напрямую и через выход; R6 — две программы со своими настоящими серверами."""
    if want("R1"):
        for who, a in REAL.items():
            for enc in ("plain", "dot", "doh"):
                if who == "dnspod" and enc == "dot":
                    continue                            # DNSPod по DoT рвёт (CLAUDE.md, «Настоящие серверы DNS»)
                for path, route in (("d", D), ("x", X)):
                    p = Proxy("cur", pconf([a], enc, route), "r1")
                    try:
                        c0 = counters()
                        s = summary(devices(rnames(6, who), "once", tag="r1"))
                        c1 = counters()
                    finally:
                        p.stop()
                    wrong = cdelta(c0, c1, "x" if path == "d" else "d", a)
                    result("real", server=who, addr=a, enc=enc, path=path, answered=ans(s), summary=s,
                           conns=cdelta(c0, c1, path, a), wrong_path=wrong)
                    check(f"R1 {who} {enc} {path}: ни одного соединения другим путём", wrong == 0, wrong)
    if want("R2"):
        for enc in ("dot", "doh"):
            p = Proxy("cur", pconf(["77.88.8.8", "8.8.8.8"], enc, EACH), "r2")
            try:
                c0 = counters()
                s = summary(devices(rnames(6, "e1"), "once", tag="r2"))
                c1 = counters()
                st0 = first_stats(p.stats())
                check(f"R2 {enc}: оба отвечают — 77.88.8.8 только напрямую, 8.8.8.8 не спрашивается",
                      ans(s) == 6 and cdelta(c0, c1, "x", "77.88.8.8") == 0 and cdelta(c0, c1, "d", "8.8.8.8") == 0
                      and cdelta(c0, c1, "x", "8.8.8.8") == 0, (s, delta(c0, c1)))
                block(*blocked("all", ["77.88.8.8"]))
                s = summary(devices(rnames(6, "e2", 1.0), "r1", tag="r2"))
                c2 = counters()
                block()
                st = first_stats(p.stats())
                checks_run = st["checks"] - st0["checks"]
                via = cdelta(c1, c2, "x", "8.8.8.8")
                direct8 = cdelta(c1, c2, "d", "8.8.8.8")
                result("real-each", enc=enc, summary=s, via_exit=via, direct8=direct8, checks=checks_run, stats=st)
                check(f"R2 {enc}: 77.88.8.8 молчит напрямую — ответы есть, 8.8.8.8 через выход", ans(s) == 6 and via > 0, s)
                check(f"R2 {enc}: к 8.8.8.8 напрямую — только проверки пути (по соединению на проверку)",
                      direct8 <= checks_run, (direct8, checks_run))
            finally:
                p.stop()
                block()
    if want("R3"):
        for enc in ("dot", "doh"):
            p = Proxy("cur", pconf(["8.8.8.8", "1.1.1.1"], enc, D), "r3")
            try:
                block(*blocked("syn", ["8.8.8.8", "1.1.1.1"]))
                s = summary(devices(rnames(4, "f", 2.0), "r1", tag="r3"))
                st = first_stats(p.stats())
                block()
                s2 = summary(devices(rnames(2, "g"), "once", tag="r3"))
                st2 = first_stats(p.stats())
                result("real-red", enc=enc, blocked=s, stats=st, after=s2, stats_after=st2)
                check(f"R3 {enc}: блокировка — отказы не дольше 11 с, одна проверка, «не отвечают напрямую»",
                      s["sf"] == 4 and (s["max"] or 99) < 11 and st["checks"] == 1 and st["down"], (s, st))
                check(f"R3 {enc}: блокировку сняли — ответы, строки нет", ans(s2) == 2 and not st2["down"], (s2, st2))
            finally:
                p.stop()
                block()
    if want("R4"):
        for code in CODES:
            for kind in ("blink50", "blink70"):
                p = Proxy(code, pconf(["8.8.8.8", "1.1.1.1"], "doh", D), "r4")
                try:
                    block(*blocked(kind, ["8.8.8.8", "1.1.1.1"]))
                    s = summary(devices(rnames(100, "h", 0.3, 0), "r1", tag="r4"))
                    st = first_stats(p.stats())
                finally:
                    p.stop()
                    block()
                result("real-blink", code=code, block=kind, summary=s, stats=st)
    if want("R5"):
        lst = os.path.join(W, "own.list")
        with open(lst, "w") as f:
            f.write("example.org\nexample.net\n")
        own = ["https://dns.google/dns-query#8.8.8.8", "tls://dns.google#8.8.8.8", "https://cloudflare-dns.com/dns-query#1.1.1.1",
               "tls://1.1.1.1", "tls://common.dot.dns.yandex.net#77.88.8.8"]
        if IMG:
            own += ["h3://dns.google/dns-query#8.8.8.8", "h3://cloudflare-dns.com/dns-query#1.1.1.1"]
        for entry in own:
            for path, route in (("d", D), ("x", X)):
                dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], route, [entry]]]}, "clients": {}}
                p = Proxy("cur", pconf(["9.9.9.9"], "plain", D, dom=dom), "r5")
                t = f"{int(time.time() * 1000) % 100000000:x}"
                try:
                    c0 = counters()
                    s = summary(devices([(i * 0.3, 0, f"o{i}-{t}.example.org." if i % 2 else "example.net.")
                                         for i in range(4)], "once", tag="r5"))
                    c1 = counters()
                finally:
                    p.stop()
                a = entry.split("#")[1] if "#" in entry else entry.split("://")[1]
                wrong = cdelta(c0, c1, "x" if path == "d" else "d", a)
                result("real-own", entry=entry, path=path, answered=ans(s), summary=s, conns=cdelta(c0, c1, path, a),
                       wrong_path=wrong)
                check(f"R5 {entry} {path}: свой DNS правила отвечает, другим путём — ни одного соединения",
                      ans(s) == 4 and wrong == 0, (s, wrong))
    if want("R6"):
        pa = Proxy("cur", pconf(["77.88.8.8", "1.1.1.1"], "doh", D, clients="10.88.1.0/24"), "awg")
        pb = Proxy("cur", pconf(["8.8.8.8", "9.9.9.9"], "dot", D, port=10053, clients="10.88.2.0/24"), "wg")
        try:
            c0 = counters()
            sa = summary(devices(rnames(4, "ta"), devs=["10.88.1.5"], tag="ta"))
            c1 = counters()
            sb = summary(devices(rnames(4, "tb"), devs=["10.88.2.5"], port=10053, tag="tb"))
            c2 = counters()
            da, db = delta(c0, c1), delta(c1, c2)
            result("real-two", awg=sa, wg=sb, awg_conns=da, wg_conns=db, mem_awg=pa.mem(), mem_wg=pb.mem())
            check("R6: программа AmneziaWG — DoH к 77.88.8.8, WireGuard — DoT к 8.8.8.8, каждая только к своим",
                  ans(sa) == 4 and ans(sb) == 4 and set(da) <= {"d|77.88.8.8|tcp443", "d|1.1.1.1|tcp443"}
                  and set(db) <= {"d|8.8.8.8|tcp853", "d|9.9.9.9|tcp853"} and da and db, (da, db))
        finally:
            pa.stop()
            pb.stop()


def sc_real_rate():
    """R8 — сколько новых имён в секунду DNS на сервере успевает к настоящему серверу DNS (как F, но настоящие серверы и
    настоящая задержка до них): 20, 50, 100 имён в секунду 15 с со 100 устройств (повтор как у Windows); версии кода —
    и с 16 соединениями в пуле (p16); процессор dnsproxy.py — на этой машине (на VPS — 1 vCPU)."""
    devs = [f"10.88.{4 + i // 250}.{1 + i % 250}" for i in range(100)]
    for code in CODES:
        for server, enc in (("1.1.1.1", "doh"), ("8.8.8.8", "dot"), ("9.9.9.9", "doh")):
            for rate in (20, 50, 100):
                p = Proxy(code, pconf([server], enc, D), f"r8-{code}")
                cpu0 = open(f"/proc/{p.pid}/stat").read().split()
                try:
                    res = devices([], "win", devs=devs, gen={"rate": rate, "duration": 15, "prefix": "w", "zone": "example.com."}, tag="r8")
                    st = first_stats(p.stats())
                    cpu1 = open(f"/proc/{p.pid}/stat").read().split()
                    mem = p.mem()
                finally:
                    p.stop()
                cpu = round((int(cpu1[13]) + int(cpu1[14]) - int(cpu0[13]) - int(cpu0[14])) / os.sysconf("SC_CLK_TCK"), 1)
                result("real-rate", code=code, server=server, enc=enc, rate=rate, summary=summary(res), stats=st,
                       cpu_s=cpu, hwm=mem[1])


def sc_h3():
    """R7 — HTTP/3 к Cloudflare и Google как свой DNS правила (и для сравнения DoH по HTTP/2): 40 новых имён на запись в
    одном процессе; по отказам — что ответил сервер и последняя ошибка dnsproxy.py (last_error)."""
    lst = os.path.join(W, "own7.list")
    with open(lst, "w") as f:
        f.write("example.org\n")
    for entry in ("h3://cloudflare-dns.com/dns-query#1.1.1.1", "https://cloudflare-dns.com/dns-query#1.1.1.1",
                  "h3://dns.google/dns-query#8.8.8.8", "https://dns.google/dns-query#8.8.8.8"):
        if entry.startswith("h3") and not IMG:
            continue
        dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], D, [entry]]]}, "clients": {}}
        p = Proxy("cur", pconf(["9.9.9.9"], "plain", D, dom=dom), "r7")
        t = f"{int(time.time() * 1000) % 100000000:x}"
        try:
            res = devices([(i * 0.25, 0, f"q{i}-{t}.example.org." if i % 4 else "www.example.org.") for i in range(40)],
                          "once", tag="r7")
            raw = p.stats()
        finally:
            p.stop()
        s = summary(res)
        bad = [(r[2], r[3]) for r in res if r[4] not in (0, 3)]
        result("real-h3", entry=entry, summary=s, bad=bad[:10], last_error=raw.get("last_error"),
               errors=raw.get("errors"), own_dns=raw.get("own_dns"))


def sc_h3b():
    """R7b — как R5 у h3://cloudflare-dns.com (там 1 имя из 4 изредка — SERVFAIL за доли секунды): те же имена (example.net
    и новое под example.org) в 10 новых процессах подряд; у отказов — какое имя, rcode и last_error dnsproxy.py."""
    lst = os.path.join(W, "own7b.list")
    with open(lst, "w") as f:
        f.write("example.org\nexample.net\n")
    for entry in ("h3://cloudflare-dns.com/dns-query#1.1.1.1", "https://cloudflare-dns.com/dns-query#1.1.1.1"):
        if entry.startswith("h3") and not IMG:
            continue
        bad, total = [], 0
        for k in range(10):
            dom = {"lists": {"l1": lst}, "policies": {"p_global": [[["l1"], D, [entry]]]}, "clients": {}}
            p = Proxy("cur", pconf(["9.9.9.9"], "plain", D, dom=dom), "r7b")
            t = f"{int(time.time() * 1000) % 100000000:x}"
            try:
                res = devices([(i * 0.3, 0, f"o{i}-{t}.example.org." if i % 2 else "example.net.") for i in range(4)],
                              "once", tag="r7b")
                raw = p.stats()
            finally:
                p.stop()
            total += len(res)
            for r in res:
                if r[4] not in (0, 3):
                    bad.append([k, r[2], r[4], r[3], raw.get("last_error"), raw.get("errors")])
        result("real-h3b", entry=entry, total=total, bad=bad)


def main():
    try:
        setup()
        say(f"kernel {os.uname().release}; dnsproxy in {'image ' + IMG if IMG else 'host python'}; codes {list(CODES)}")
        if MODE == "real":
            sc_real()
            if ONLY & {"R2b", "R9", "R10"}:
                sc_real2e()
            if want("R7"):
                sc_h3()
                sc_h3b()
            if want("R8"):
                sc_real_rate()
        elif MODE == "burst":
            sc_burst()
        else:
            for name, fn in (("A", sc_each), ("E", sc_two), ("B", sc_block), ("C", sc_blink), ("F", sc_rate)):
                if want(name):
                    fn()
            if want("W") or want("WE") or "WP" in ONLY:
                sc_window()
            for name, fn in (("K", sc_episodes), ("S", sc_slow2e), ("O", sc_own2e),
                             ("K2", lambda: sc_episodes(("lose30ns", "lose50ns", "lose70ns")))):
                if ONLY and name in ONLY:
                    fn()
    finally:
        cleanup()
    bad = [c for c in checks if not c[1]]
    say(f"\n{len(checks) - len(bad)}/{len(checks)} проверок пройдено")
    for label, _ in bad:
        say("FAILED:", label)
    sys.exit(1 if bad else 0)


main()
