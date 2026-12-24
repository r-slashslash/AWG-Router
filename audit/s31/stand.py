"""ВРЕМЕННЫЙ стенд этапа 3.1, часть 1: свой выход SOCKS5 (own.py) против hev-socks5-tunnel.

  s31c клиент ──(wg0 — WireGuard ядра, или veth)── s31r «маршрутизатор»: выход ──(r1)── s31p прокси ──(p1)── s31s «сайт» 198.51.100.0/24

Метка клиента → правила выхода N (метка 0x8001 → ip rule → таблица 1001): у hev — default dev awgr1, у своего — local default dev lo
и tproxy. Итог — строки «RESULT {json}». Группы — GROUPS (через запятую), программы — PROGS.
"""
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = os.environ.get("CODE", os.path.join(HERE, "..", ".."))
os.environ["CODE"] = CODE                       # для newrun.py
sys.path.insert(0, CODE)
from app import shaping, socks, socksinput  # noqa: E402

W = os.environ.get("WORK", "/tmp/s31")
NT, HEV = os.environ.get("NT", W + "/nt"), os.environ.get("HEV", "hev-socks5-tunnel")
LINK = os.environ.get("LINK", "veth")
PIN = os.environ.get("PIN", "")                 # «1 vCPU»: всё на одном ядре
PY = os.environ.get("OWNPY", sys.executable).split()
TAG = os.environ.get("TAG", "")
NS = ("s31c", "s31r", "s31p", "s31s")
SITE, PRX = "198.51.100.7", "10.31.2.2"
USER, PW = "alice", "s3cret-pw"
MARK, TABLE = 0x8001, 1001
NOTC = os.environ.get("NOTC") == "1"
PBOTTLE = float(os.environ.get("PBOTTLE", "0"))    # канал сервера к прокси, Мбит/с (только WIRE)
BOTTLE = float(os.environ.get("BOTTLE", "0"))      # узкое место у клиента, Мбит/с (только WIRE)


def run(*c, ns=None, check=True, **kw):
    if ns:
        c = ("ip", "netns", "exec", ns) + c
    p = subprocess.run(c, capture_output=True, text=True, **kw)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(c)}: {p.stderr.strip()[-400:]}")
    return p


def bg(ns, *c, log="x", **kw):
    pre = ["taskset", "-c", PIN] if PIN else []
    return subprocess.Popen(["ip", "netns", "exec", ns, *pre, *c], stdout=kw.pop("stdout", subprocess.DEVNULL),
                            stderr=open(f"{W}/{log}.log", "a"), **kw)


def result(**kw):
    print("RESULT " + json.dumps({"tag": TAG, **kw}, ensure_ascii=False), flush=True)


WIRE = os.environ.get("WIRE")                   # песочница: tc netem нет — дороги ведёт wire.c
WIRES = {}


def veth(a, na, b, nb, pa, pb):
    if WIRE and a in ("c0", "r1"):
        p = subprocess.Popen([WIRE, na, a, pa, nb, b, pb, "1500", "0", "0", "0", "4096"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        p.stdout.readline()
        WIRES[a] = p
        return
    run("ip", "-n", na, "link", "add", a, "type", "veth", "peer", "name", b, "netns", nb)
    for n, d, ad in ((na, a, pa), (nb, b, pb)):
        run("ip", "-n", n, "addr", "add", ad, "dev", d)
        run("ip", "-n", n, "link", "set", d, "up")


def setup():
    for n in NS:
        run("ip", "netns", "del", n, check=False)
    for n in NS:
        run("ip", "netns", "add", n)
        run("ip", "-n", n, "link", "set", "lo", "up")
        for k, v in (("net.ipv4.conf.all.rp_filter", 0), ("net.ipv4.conf.default.rp_filter", 0), ("net.ipv4.ip_forward", 1),
                     ("net.ipv4.ip_local_port_range", "2000 64000"), ("net.ipv4.tcp_max_syn_backlog", 8192), ("net.core.somaxconn", 8192),
                     ("net.ipv4.tcp_tw_reuse", 1)):
            try:
                run("sh", "-c", f"echo {v} > /proc/sys/{k.replace('.', '/')}", ns=n)
            except RuntimeError:
                pass
    if os.environ.get("SMALLBUF"):       # память TCP — одна на машину: отрезки самого стенда держать малыми (у людей их на сервере нет)
        for n, mb in (("s31c", 2), ("s31p", 1), ("s31s", 1)) if os.environ["SMALLBUF"] == "1" else (("s31c", 1), ("s31p", 0.25), ("s31s", 0.25)) if os.environ["SMALLBUF"] == "2" else (("s31c", 0.5), ("s31p", 0.0625), ("s31s", 0.0625)):
            for k, d in (("rmem", 131072), ("wmem", 16384)):
                run("sh", "-c", f"echo '4096 {min(d, int(mb * 2**19))} {int(mb * 2**20)}' > /proc/sys/net/ipv4/tcp_{k}", ns=n)
    veth("c0", "s31c", "r0", "s31r", "10.31.1.2/24", "10.31.1.1/24")
    veth("r1", "s31r", "p0", "s31p", "10.31.2.1/24", f"{PRX}/24")
    veth("p1", "s31p", "s0", "s31s", "10.31.3.1/24", "10.31.3.2/24")
    for n, d in (("s31r", "r1"), ("s31p", "p0"), ("s31p", "p1"), ("s31s", "s0")):     # как у сетевой карты: GRO и для приёма
        run("ethtool", "-K", d, "gro", "on", ns=n, check=False) if not NOTC else None
    run("ip", "-n", "s31s", "route", "add", "local", "198.51.100.0/24", "dev", "lo")
    run("ip", "-n", "s31s", "route", "add", "default", "via", "10.31.3.1")
    run("ip", "-n", "s31p", "route", "add", "198.51.100.0/24", "via", "10.31.3.2")
    run("ip", "-n", "s31p", "route", "add", "default", "via", "10.31.2.1")
    run("ip", "-n", "s31r", "route", "add", "198.51.100.0/24", "via", PRX)              # «напрямую» — тем же путём, без прокси
    dev = "r0"
    if LINK == "wg":
        dev = "wg0"
        ka, kb = (run("wg", "genkey").stdout.strip() for _ in "ab")
        pa, pb = (run("wg", "pubkey", input=k).stdout.strip() for k in (ka, kb))
        for n, key, peer, ip, port, end in (("s31c", ka, pb, "10.8.1.2/24", 5181, "10.31.1.1:5182"), ("s31r", kb, pa, "10.8.1.1/24", 5182, "10.31.1.2:5181")):
            run("ip", "-n", n, "link", "add", "wg0", "type", "wireguard")
            with open(f"{W}/{n}.key", "w") as f:
                f.write(key)
            run("wg", "set", "wg0", "private-key", f"{W}/{n}.key", "listen-port", str(port), "peer", peer, "allowed-ips", "0.0.0.0/0", "endpoint", end, ns=n)
            run("ip", "-n", n, "addr", "add", ip, "dev", "wg0")
            run("ip", "-n", n, "link", "set", "wg0", "up", "mtu", "1420")
        run("ip", "-n", "s31c", "route", "add", "198.51.100.0/24", "dev", "wg0")
    else:
        run("ip", "-n", "s31c", "route", "add", "198.51.100.0/24", "via", "10.31.1.1")
    # у людей src_valid_mark = 1 (ставит панель и Docker-контейнеры): обратная проверка адреса клиента идёт с меткой выхода и
    # приходила бы в «local default» — пакет отбрасывался бы как чужой (так черновик не работал на VPS вовсе). К клиентам — main
    run("sh", "-c", f"echo {os.environ.get('SVM', '1')} > /proc/sys/net/ipv4/conf/all/src_valid_mark", ns="s31r")
    run("sh", "-c", f"echo {os.environ.get('RPF', '2')} > /proc/sys/net/ipv4/conf/all/rp_filter", ns="s31r")
    if os.environ.get("NOTO") != "1":
        for net in ("10.8.1.0/24", "10.31.1.0/24"):
            run("ip", "-n", "s31r", "rule", "add", "to", net, "table", "main", "priority", "90")
    run("ip", "-n", "s31r", "rule", "add", "fwmark", hex(MARK), "table", str(TABLE), "priority", "100")
    return dev


def nft(text):
    with open(f"{W}/r.nft", "w") as f:
        f.write(text)
    run("nft", "-f", f"{W}/r.nft", ns="s31r")


def rules(dev, own, police=None):
    """Правила «маршрутизатора»: всё клиента — выход 1. own — tproxy; police — предел скорости ядром: (байт/с от клиента, к клиенту)."""
    t = "table inet t31\ndelete table inet t31\ntable inet t31 {\n chain c_pre {\n  type filter hook prerouting priority mangle + 10;\n"
    if own is None:
        return nft(t + " }\n}\n")
    if own:
        t += "  iifname \"lo\" meta mark 0x8001 meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:10501 accept\n"
    t += f"  iifname != \"{dev}\" return\n  meta mark set 0x8001\n"
    if own:
        # tproxy без сокета (программы нет) правило не завершает: дальше — отказ сразу, а не молчание до срока; ICMP — тоже
        t += "  meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:10501 accept\n"
        t += "  meta l4proto tcp reject with tcp reset\n  counter reject with icmpx type admin-prohibited\n"
    t += " }\n"
    if police and any(police):
        up, down = police
        t += " chain c_inp {\n  type filter hook input priority filter;\n"
        if up:
            t += f"  iifname \"{dev}\" limit rate over {int(up)} bytes/second drop\n"
        if down:
            t += f"  iifname \"r1\" ip saddr {PRX} limit rate over {int(down)} bytes/second drop\n"
        t += " }\n"
    nft(t + f" chain c_fwd {{\n  type filter hook forward priority filter;\n  iifname \"{dev}\" meta mark 0x8001 oifname != \"awgr1\" counter reject\n }}\n}}\n")


def netem(c=0.0, p=0.0, loss=0.0, dirs="both"):
    """Дорога туда и обратно, мс: c — клиент ↔ сервер, p — сервер ↔ прокси; loss — потери в процентах на дороге клиента."""
    if WIRE:
        for d, ms, up, dn in (("c0", c, loss if dirs in ("both", "up") else 0, loss if dirs in ("both", "down") else 0), ("r1", p, 0, 0)):
            WIRES[d].stdin.write(f"{ms / 2} {up} {dn} {BOTTLE if d == 'c0' else PBOTTLE} {4096 if d == 'c0' else 8192}\n".encode())
            WIRES[d].stdin.flush()
        time.sleep(0.1)
        return
    if NOTC:
        return
    for n, d, ms, ls in (("s31c", "c0", c, loss if dirs in ("both", "up") else 0), ("s31r", "r0", c, loss if dirs in ("both", "down") else 0), ("s31r", "r1", p, 0), ("s31p", "p0", p, 0)):
        run("tc", "qdisc", "del", "dev", d, "root", ns=n, check=False)
        if ms or ls:
            run("tc", "qdisc", "add", "dev", d, "root", "netem", "limit", "100000", *(["delay", f"{ms / 2}ms"] if ms else []), *(["loss", f"{ls}%"] if ls else []), ns=n)


def cap_hev(up=0, down=0):
    """Предел выхода hev — как у панели: очередь tc на TUN выхода."""
    run("tc", "qdisc", "del", "dev", "awgr1", "root", ns="s31r", check=False)
    run("tc", "qdisc", "del", "dev", "awgr1", "ingress", ns="s31r", check=False)
    run("ip", "-n", "s31r", "link", "del", "awgq1", check=False)
    cmds = shaping.cap_tree("awgr1", up) if up else []
    if down:
        run("ip", "-n", "s31r", "link", "add", "awgq1", "type", "ifb")
        run("ip", "-n", "s31r", "link", "set", "awgq1", "up")
        cmds += shaping.cap_tree("awgq1", down) + shaping.redirect("awgr1", "awgq1")
    if cmds:
        with open(f"{W}/cap", "w") as f:
            f.write("\n".join(cmds) + "\n")
        run("tc", "-batch", f"{W}/cap", ns="s31r")


class Prog:
    """Программа выхода: hev | own (fair) | own-bucket | own-warm | own-nogso | direct (без выхода — для сравнения)."""
    def __init__(self, name, dev, auth=True, cap=(0, 0)):
        self.name, self.dev, self.p, self.cap = name, dev, None, cap
        self.px = bg("s31p", NT, "proxy", PRX, "1080", *([USER, PW] if auth else []), log="proxy")
        time.sleep(0.3)
        run("ip", "-n", "s31r", "route", "del", "default", "table", str(TABLE), check=False)
        run("ip", "-n", "s31r", "route", "del", "local", "default", "dev", "lo", "table", str(TABLE), check=False)
        if name == "direct":
            rules(dev, None)
            return
        if name.startswith("sni"):       # посредник правил по доменам, «Напрямую»: sni — как у людей, sni-free — без потолка, sni-old — 1.26.0
            code = os.path.join(HERE, "..", "..", *(["old126"] if name == "sni-old" else []))
            os.environ["HELLO"] = "GET / HTTP/1.1\r\nHost: video.example\r\n\r\n"
            with open(f"{W}/names", "w") as f:
                f.write("video.example\n")
            with open(f"{W}/sni.json", "w") as f:
                json.dump({"listen": "0.0.0.0", "port": 10080, "clients": "0.0.0.0/0", "lists": {"yt": f"{W}/names"}, "stats": f"{W}/sni.stats", "tcp_mem": [int(os.environ.get("TCPMEM", "9825"))] * 3, "sox": {"path": "", "exits": []},
                           "policies": {"p_global": {"mark": 0, "acct": {"default": "direct"}, "rules": [{"lists": ["yt"], "to": {"mark": 0, "acct": "direct"}}]}}}, f)
            rules(dev, None)
            nft(f'table ip snr\ndelete table ip snr\ntable ip snr {{\n chain p {{\n  type nat hook prerouting priority dstnat;\n  iifname "{dev}" tcp dport 5002 redirect to :10080\n }}\n}}\n')
            self.p = bg("s31r", *PY, "-c", f"import sys; sys.path.insert(0, {os.path.abspath(code)!r}); sys.argv = ['sni', '{W}/sni.json']; from app import sniproxy; sys.path.insert(0, {HERE!r}); import parts; sniproxy.main()", log="sni", env={**os.environ, "DATA_DIR": W})
            time.sleep(1.5)
            return
        if name.startswith("hev"):
            cfg = f"{W}/hev.yml"
            with open(cfg, "w") as f:
                f.write(socks.hev_config("awgr1", 1, PRX, {"port": 1080, **({"user": USER, "password": PW} if auth else {})}) + ("  tcp-buffer-size: 262144\n" if name == "hev-big" else ""))
            self.p = bg("s31r", HEV, cfg, log="hev")
            for _ in range(100):
                if run("ip", "-n", "s31r", "link", "show", "awgr1", check=False).returncode == 0 if not NOTC else os.path.exists("/x"):
                    break
                time.sleep(0.05)
                if NOTC and _ > 10:
                    break
            run("sh", "-c", "echo 2 > /proc/sys/net/ipv4/conf/awgr1/rp_filter", ns="s31r", check=False)
            run("ip", "-n", "s31r", "route", "add", "default", "dev", "awgr1", "table", str(TABLE))
            rules(dev, False)
            if any(cap):
                cap_hev(*cap)
            return
        run("ip", "-n", "s31r", "route", "add", "local", "default", "dev", "lo", "src", "10.31.2.1", "table", str(TABLE))
        police = name == "own-police"
        conf = {"exits": [{"port": 10501, "host": PRX, "pport": 1080, "user": USER if auth else "", "password": PW if auth else "",
                           "rates": [0, 0] if police else [c * 125000 for c in cap], "limiter": "bucket" if name == "own-bucket" else "fair"}],
                "warm": 8 if name == "own-warm" else 0, "udp": {"own-u1": 1, "own-u3": 3}.get(name, 0), "uthread": int(name == "own-u2"), "pipe": {"own-pipe": 1, "own-early": 2}.get(name, 0), "cc": "bbr" if name == "own-bbr" else "", "lowat": 262144 if name == "own-mem" else 131072 if name == "own-lowat" else 0, "rcvbuf": 1 << 20 if name == "own-mem" else 0, "gso": name != "own-nogso", "fast": name != "own-slow",
                **({"with_sni": os.path.join(HERE, "..", "..")} if name == "own-sni" else {})}
        if name.startswith("new"):
            up, down = (c * 125000 for c in cap)
            conf = {"version": 1, "beat": f"{W}/beat", "cc": "" if "nobbr" in name else "bbr", "tcp_mem": [int(x) for x in os.environ.get("TCPMEM", "0").split(",")],
                    "exits": {"e1": {"ip": PRX, "port": 1080, "user": USER if auth else "", "password": PW if auth else "", "burst": "step" not in name, "up": up, "down": down}},
                    "listen": [{"port": 10501, "exit": "e1"}]}
        with open(f"{W}/own.json", "w") as f:
            json.dump(conf, f)
        self.ctl = f"{W}/new.sock" if name.startswith("new") else None
        if self.ctl:
            self.p = bg("s31r", *PY, os.path.join(HERE, "newrun.py"), "--conf", f"{W}/own.json", "--ctl", self.ctl, log="new",
                        env={**os.environ, "NEWOPT": os.environ.get("NEWOPT", "") + (",alone" if "alone" in name else ""), "PROGNAME": name})
        else:
            self.p = bg("s31r", *PY, os.path.join(HERE, "own.py"), f"{W}/own.json", log="own")
        rules(dev, True, [c * 125000 for c in cap] if police else None)
        for _ in range(100):
            if any(f":{10501:04X} " in ln for ln in run("cat", "/proc/net/tcp", ns="s31r").stdout.splitlines()):
                break
            time.sleep(0.05)
        time.sleep(0.5 if name == "own-warm" else 0.1)

    def stats(self):
        if not getattr(self, "ctl", None):
            return {}
        return socksinput.control(self.ctl, {"op": "stats"})

    def pid(self):
        return self.p.pid if self.p else None

    def mem(self):
        if not self.p:
            return {}
        out = {}
        try:
            with open(f"/proc/{self.pid()}/smaps_rollup") as f:
                for ln in f:
                    if ln.startswith(("Rss", "Pss:", "Private_Dirty")):
                        out[ln.split(":")[0].lower()] = int(ln.split()[1])
        except OSError:
            pass
        return out

    def cpu(self):
        if not self.p:
            return 0.0
        with open(f"/proc/{self.pid()}/stat") as f:
            v = f.read().rsplit(")", 1)[1].split()
        return (int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK")

    def stop(self):
        for p in (self.p, self.px):
            if p:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        time.sleep(0.2)


def busy():
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:9]]
    return (sum(v) - v[3] - v[4]) / os.sysconf("SC_CLK_TCK")


def cli(*a, timeout=60):
    pre = ["taskset", "-c", PIN] if PIN else []
    try:
        p = run(*pre, NT, *[str(x) for x in a], ns="s31c", check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        return {"error": (p.stderr or "no output")[-200:]}


def start_cli(*a):
    return bg("s31c", NT, *[str(x) for x in a], log="cli", stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True)


def meas(pr, scn, *a, **extra):
    b, c, t = busy(), pr.cpu(), time.monotonic()
    r = cli(*a)
    dt = time.monotonic() - t
    r.update(cpu_all=round(100 * (busy() - b) / dt, 1), cpu_prog=round(100 * (pr.cpu() - c) / dt, 1))
    result(prog=pr.name, scn=scn, **extra, **r)
    return r


# ------------------------------------------------------------------ группы
def g_fn(dev, progs):
    """Работает ли: TCP, UDP, веер, трафик самого сервера с меткой, мимо выхода — ничего (и когда программы нет)."""
    for n in progs:
        pr = Prog(n, dev)
        meas(pr, "ttfb1", "ttfb", SITE, 1, 10)
        meas(pr, "udp", "udp", SITE, 4, 400, 200, 2)
        meas(pr, "udpfan", "udpfan", SITE, 500, 2)
        code = ("import socket,time\nout=[]\nfor typ,port in ((1,5005),(2,5004)):\n s=socket.socket(2,typ); s.setsockopt(1,36,0x8001); s.settimeout(3)\n"
                f" try:\n  s.connect(('{SITE}',port)); typ==2 and s.send(b'x'*20); out.append((len(s.recv(200)),s.getsockname()[0]))\n except OSError as e: out.append(repr(e))\nprint(out)")
        result(prog=n, scn="icmp", got=run("ping", "-c", "2", "-W", "1", SITE, ns="s31c", check=False).stdout.strip().replace("\n", " | ")[-160:] if not NOTC else "-")
        result(prog=n, scn="own traffic", got=run(sys.executable, "-c", code, ns="s31r", check=False).stdout.strip())
        if pr.p:
            run("nft", "reset", "counters", ns="s31r", check=False)
            before = run("cat", "/proc/net/dev", ns="s31s").stdout
            pr.p.kill()
            pr.p.wait()
            t = cli("ttfb", SITE, 5, 3, timeout=60)
            u = cli("udp", SITE, 2, 100, 100, 2)
            after = run("cat", "/proc/net/dev", ns="s31s").stdout
            rx = [int(x.split("s0:")[1].split()[1]) for x in (before, after)]
            result(prog=n, scn="program killed", tcp=t, udp=u, packets_to_site=rx[1] - rx[0])
        pr.stop()


def g_speed(dev, progs):
    for road in [tuple(float(y) for y in x.split("/")) for x in os.environ.get("SROADS", "1/1,40/20").split(",")]:
        for n in progs:
            pr = Prog(n, dev)
            netem(*road)
            for scn, a in (("down1", ("down", SITE, 1, 6, 4)), ("up1", ("up", SITE, 1, 6, 4)), ("down8", ("down", SITE, 8, 6, 4)), ("up8", ("up", SITE, 8, 6, 4))):
                meas(pr, scn, *a, road=road)
            netem()
            pr.stop()


def g_rate(dev, progs):
    """Процессор всей машины при ровной скорости: разница между программами — цена выхода."""
    netem(40, 20)
    for n in progs:
        pr = Prog(n, dev)
        for mb in (50, 200):
            for d in ("down", "up"):
                meas(pr, f"rate {d} {mb}", "rate", d, SITE, mb, 8)
        pr.stop()
    netem()


CAPS = [float(x) for x in os.environ.get("CAPS", "5,20,100").split(",")]
ROADS = [tuple(float(y) for y in x.split("/")) for x in os.environ.get("ROADS", "40/20,40/1,120/20").split(",")]


def g_cap(dev, progs):
    """Под пределом скорости: сколько из предела, как делят соединения и какова задержка у соседа, пока один и восемь качают."""
    for road in ROADS:
        for mb in CAPS:
            for n in progs:
                if n == "direct":
                    continue
                pr = Prog(n, dev, cap=(mb, mb))
                netem(*road)
                for d in ("down", "up"):
                    for k in (1, 8):
                        pg = start_cli("ping", SITE, 13, 50)
                        r = cli(d, SITE, k, 10, 3)
                        try:
                            png = json.loads(pg.communicate(timeout=30)[0])
                        except (ValueError, subprocess.TimeoutExpired):
                            pg.kill()
                            png = {}
                        result(prog=n, scn=f"cap {d}{k}", cap=mb, road=road, **r, ping=png)
                netem()
                pr.stop()


def g_loss(dev, progs):
    """Потери на дороге клиента (мобильная связь)."""
    for loss, n in [(x, n) for rep in range(int(os.environ.get("REP", "2"))) for x in [float(v) for v in os.environ.get("LOSS", "0,0.1,0.5,1,2,4").split(",")] for n in (progs if rep else progs[::-1])]:
        if True:
            pr = Prog(n, dev)
            for d in ("down", "up"):
                netem(40, 20, loss, d)
                meas(pr, f"loss {d}", d, SITE, 1, 15, 3, loss=loss)
            netem()
            pr.stop()


def g_udp(dev, progs):
    netem(40, 20)
    for n in progs:
        pr = Prog(n, dev)
        for scn, a in (("udp call 100x60", ("udp", SITE, 1, 100, 160, 6)), ("udp 2000 pps 1200", ("udp", SITE, 1, 2000, 1200, 6)), ("udp 5000 pps 1200 x10", ("udp", SITE, 10, 5000, 1200, 6)),
                       ("udp 200 flows 2000", ("udp", SITE, 200, 2000, 200, 6)), ("udp new flows 200", ("udpnew", SITE, 200, 6)), ("udp fan 1000", ("udpfan", SITE, 1000, 6))):
            meas(pr, scn, *a)
        netem(1, 1)
        for sz in (200, 1200):
            for k in (1, 8):
                meas(pr, f"udp max x{k} {sz}", "udp", SITE, k, 0, sz, 6)
        netem(40, 20)
        result(prog=n, scn="mem after udp", **pr.mem())
        pr.stop()
    netem()


def g_conns(dev, progs):
    for n in progs:
        pr = Prog(n, dev)
        if n == "direct":
            pr.stop()
            continue
        result(prog=n, scn="mem idle", **pr.mem())
        netem(40, 20)
        for k in (200, 1000, 3000):
            h = start_cli("hold", SITE, k)
            r = json.loads(h.stdout.readline() or "{}")
            time.sleep(1)
            c = pr.cpu()
            t = cli("ttfb", SITE, 1, 10)
            time.sleep(2)
            m = pr.mem()
            h.stdin.close()
            a = h.stdout.read()
            h.wait()
            result(prog=n, scn=f"hold {k}", **r, ttfb=t.get("p50"), cpu_s=round(pr.cpu() - c, 2), end=a.strip(), **m)
        netem(1, 1)
        for k in (1, 32):
            meas(pr, f"cps x{k}", "cps", SITE, k, 6)
        result(prog=n, scn="mem after", **pr.mem())
        netem()
        pr.stop()


def g_first(dev, progs):
    """Первый байт: одно соединение и десять разом; логин и без; дорога прокси 20, 60, 150."""
    for auth in (True, False):
        for p in (20, 60, 150):
            for n in progs:
                pr = Prog(n, dev, auth=auth)
                netem(40, p)
                for k in (1, 10):
                    r = cli("ttfb", SITE, k, 20, "q")
                    result(prog=n, scn=f"first x{k}", auth=auth, proxy_ms=p, **r)
                netem()
                pr.stop()


def g_ratex(dev, progs):
    """Процессор всей машины при равной скорости двадцатью соединениями (у hev одно соединение столько не даёт)."""
    netem(15, 5)
    for rep in range(2):
        for n in progs if rep else progs[::-1]:
            pr = Prog(n, dev)
            for mb in (50, 200, 500):
                for d in ("down", "up"):
                    meas(pr, f"ratex {d} {mb}", "ratem", d, SITE, 20, mb, 8)
            pr.stop()
    netem()


def g_call(dev, progs):
    """Звонок (UDP, 100 пакетов в секунду по 160 байт) под пределом выхода, пока рядом качают."""
    for mb in (5, 20):
        for n in progs:
            pr = Prog(n, dev, cap=(mb, mb))
            netem(40, 20)
            for d in ("down", "up"):
                for k in (1, 8):
                    b = start_cli(d, SITE, k, 12, 1)
                    time.sleep(3)
                    r = cli("udp", SITE, 1, 100, 160, 8)
                    g = json.loads(b.communicate(timeout=30)[0] or "{}")
                    result(prog=n, scn=f"call {d}{k}", cap=mb, bulk=g.get("mbps"), **r)
            netem()
            pr.stop()


def g_diag(dev, progs):
    """Почему восемь загрузок через прокси на VPS медленнее одной: память TCP и её счётчики."""
    def cnt():
        out = {}
        for n in NS:
            t = run("cat", "/proc/net/netstat", "/proc/net/snmp", ns=n).stdout.splitlines()
            for h, v in zip(t[::2], t[1::2]):
                for k, x in zip(h.split()[1:], v.split()[1:]):
                    if any(w in k for w in ("Prune", "Collaps", "Pressure", "Drop", "RetransSegs", "ZeroWindow", "OfoPruned", "TCPTimeouts", "AbortOnMemory")):
                        out[f"{n[-1]}.{k}"] = int(x)
        return out
    print("tcp_mem", open("/proc/sys/net/ipv4/tcp_mem").read().split(), "rmem", open("/proc/sys/net/ipv4/tcp_rmem").read().split(), "wmem", open("/proc/sys/net/ipv4/tcp_wmem").read().split(), flush=True)
    netem(40, 20)
    for n in progs:
        pr = Prog(n, dev)
        for k in (1, 2, 4, 8):
            b = cnt()
            h = start_cli("down", SITE, k, 8, 4)
            mem = []
            for _ in range(5):
                time.sleep(2)
                mem.append(next(x for x in open("/proc/net/sockstat") if x.startswith("TCP:")).split()[-1])
                mem[-1] += "/" + "/".join(next(x for x in run("cat", "/proc/net/sockstat", ns=q).stdout.splitlines() if x.startswith("TCP:")).split()[2] for q in NS[1:2])
            ss = {}
            for q in NS:
                for ln in run("ss", "-tmn", ns=q, check=False).stdout.split("ESTAB")[1:]:
                    m = ln.split("skmem:(", 1)
                    if len(m) == 2:
                        f = {x.rstrip("0123456789"): int("".join(c for c in x if c.isdigit()) or 0) for x in m[1].split(")")[0].split(",")}
                        ss.setdefault(q[-1], []).append((f.get("r", 0) // 1024, f.get("w", 0) // 1024 if "w" in f else f.get("t", 0) // 1024))
            r = json.loads(h.communicate(timeout=30)[0] or "{}")
            a2 = cnt()
            result(prog=n, scn=f"diag down{k}", mbps=r.get("mbps"), tcp_pages=mem, kb={q: (sum(x[0] for x in v), sum(x[1] for x in v), len(v)) for q, v in ss.items()},
                   counters={c: a2[c] - b.get(c, 0) for c in a2 if a2[c] - b.get(c, 0)})
        pr.stop()
    netem()


def tcpext(ns, *want):
    ls = run("cat", "/proc/net/netstat", ns=ns).stdout.splitlines()
    d = dict(zip(ls[0].split()[1:], map(int, ls[1].split()[1:])))
    return {k: d.get(k, 0) for k in want}


CNT = ("PruneCalled", "RcvPruned", "TCPRcvQDrop", "TCPRcvCollapsed", "TCPOFODrop", "TCPMemoryPressures", "TCPZeroWindowDrop", "TCPBacklogDrop")


def g_mem(dev, progs):
    """Потолок памяти (tcpmem.py): сколько держат соединения программы и какой ценой скорости. new-free — потолка нет."""
    for road in ROADS:
        for k in [int(x) for x in os.environ.get("MEMK", "1,8,32").split(",")]:
            for d in os.environ.get("MEMD", "down").split(","):
                for n in progs:
                    if "free" in n:
                        os.environ["TCPMEM"] = "100000000"
                    else:
                        os.environ["TCPMEM"] = os.environ.get("LOWMEM", "9825")
                    pr = Prog(n, dev)
                    netem(*road)
                    c0 = tcpext("s31r", *CNT)
                    h = start_cli(d, SITE, k, 8, 3)
                    mem, glob, tight = [], [], 0
                    for _ in range(38):
                        time.sleep(0.2)
                        st = pr.stats()
                        mem.append(st.get("mem", 0) / 2**20)
                        tight = max(tight, st.get("tight", 0))
                        glob.append(int(next(x for x in open("/proc/net/sockstat") if x.startswith("TCP:")).split()[-1]) / 256)
                    c = pr.cpu()
                    r = json.loads(h.communicate(timeout=40)[0] or "{}")
                    late = sorted(mem[14:])
                    result(prog=n, scn=f"mem {d}{k}", road=road, bottle=BOTTLE, mbps=r.get("mbps"), lo=r.get("lo"), hi=r.get("hi"), err=r.get("err"), mem_p50=round(late[len(late) // 2], 1),
                           mem_max=round(max(mem), 1), peak=round(st.get("mem_peak", 0) / 2**20, 1), all_max=round(max(glob), 1), tight=tight, cpu_s=round(c, 2),
                           cnt={x: v - c0[x] for x, v in tcpext("s31r", *CNT).items() if v - c0[x]})
                    pr.stop()
        netem()


STUCK = r"""
import selectors,socket,sys,time
n=int(sys.argv[2]); how=sys.argv[3]; cs=[]; buf=32768 if how=="paused" else 2048
for i in range(n):
    s=socket.socket(); s.setsockopt(1,8,buf); s.bind(("",20000+i)); s.setblocking(False)
    try: s.connect((sys.argv[1],5002))
    except BlockingIOError: pass
    cs.append(s)
    if how=="gradual": time.sleep(0.1)
import os
if os.environ.get("HELLO"):
    time.sleep(0.5)
    for s in cs: s.send(os.environ["HELLO"].encode())
if how=="paused":        # как видео на паузе: скачали по 2 МБ и перестали читать
    sel=selectors.DefaultSelector(); got={}; end=time.time()+40
    for s in cs: sel.register(s,1); got[s]=0
    while got and time.time()<end:
        for k,_ in sel.select(1):
            try: d=len(k.fileobj.recv(65536))
            except BlockingIOError: continue
            got[k.fileobj]+=d
            if not d or got[k.fileobj]>2_000_000: sel.unregister(k.fileobj); del got[k.fileobj]
    print("left",len(got),file=sys.stderr)
print("open",flush=True); sys.stdin.readline()
"""


CROWD = int(os.environ.get("CROWD", "300"))


def g_slow(dev, progs):
    """Толпа, которая не читает (стоит) или пропала (телефон ушёл из сети), и рядом четыре обычные загрузки."""
    low = os.environ.get("LOWMEM", "9825")
    for how in os.environ.get("CROWDHOW", "no crowd,stuck,vanished").split(","):
        for n in progs:
            os.environ["TCPMEM"] = "100000000" if "free" in n else low
            pr = Prog(n, dev)
            netem(40, 20)
            c0, h = tcpext("s31r", *CNT), None
            if how != "no crowd":
                h = bg("s31c", sys.executable, "-c", STUCK, SITE.rsplit(".", 1)[0] + (".78" if how == "paused" else ".77"), str(CROWD), how, log="stuck", stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                h.stdout.readline()
                time.sleep(1.5 if how == "vanished" else 6)
                ours0 = pr.stats().get("mem", 0) / 2**20
                if how == "vanished":
                    run("nft", "-f", "-", ns="s31c", input="table ip gone {\n chain o {\n  type filter hook output priority 0;\n  tcp sport 20000-20999 drop\n }\n chain i {\n  type filter hook input priority 0;\n  tcp dport 20000-20999 drop\n }\n}\n")
                    time.sleep(5)
            ours0 = ours0 if h else 0
            before = int(next(x for x in open("/proc/net/sockstat") if x.startswith("TCP:")).split()[-1]) / 256
            d = start_cli("down", SITE, 4, 8, 3)
            mem, glob = [], []
            for _ in range(38):
                time.sleep(0.2)
                st = pr.stats()
                mem.append(st.get("mem", 0) / 2**20)
                glob.append(int(next(x for x in open("/proc/net/sockstat") if x.startswith("TCP:")).split()[-1]) / 256)
            r = json.loads(d.communicate(timeout=40)[0] or "{}")
            result(prog=n, scn=f"slow {how}", mbps=r.get("mbps"), lo=r.get("lo"), hi=r.get("hi"), err=r.get("err"), crowd_mb=round(before, 1), crowd_ours=round(ours0, 1), ours_max=round(max(mem), 1), ours_last=round(mem[-1], 1), low_mb=round(st.get('mem_low', 0) / 2**20, 1), all_max=round(max(glob), 1), crowd=CROWD if h else 0,
                   tcp=(st.get("exits") or {}).get("e1", {}).get("tcp"), cpu_s=round(pr.cpu(), 2), cnt={x: v - c0[x] for x, v in tcpext("s31r", *CNT).items() if v - c0[x]})
            if h:
                h.kill()
                h.wait()
            run("nft", "delete", "table", "ip", "gone", ns="s31c", check=False)
            pr.stop()
            netem()


def g_move(dev, progs):
    """Живой поток UDP и соединение TCP, а правила сменились: куда идут пакеты без cut (DEVELOPMENT.md, «Own SOCKS5 exits»)."""
    code = ("import socket,sys,time\nu=socket.socket(2,2); u.settimeout(1); c=socket.socket(); c.settimeout(1)\n"
            f"c.connect(('{SITE}',5003)); n=0\ndef ask():\n global n; n+=1; out=[]\n for f in (lambda: (u.sendto(b'%d'%n,('{SITE}',5004)), u.recv(99)), lambda: (c.send(b'%d'%n), c.recv(99))):\n"
            "  try: f(); out.append('answered')\n  except OSError as e: out.append(type(e).__name__)\n return out\n"
            "for _ in range(30): r=ask()\nprint('live',r,flush=True)\nfor ln in sys.stdin:\n for _ in range(3): r=ask()\n print(ln.strip(),r,flush=True)\n")
    pr = Prog("new", dev)
    p = bg("s31c", sys.executable, "-c", code, log="move", stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    out = [p.stdout.readline().strip()]
    head = "table inet t31\ndelete table inet t31\ntable inet t31 {\n"
    for name, text in (("no rules at all (Direct)", " chain a {\n }\n"), ("drop in forward", ' chain f {\n  type filter hook forward priority filter;\n  iifname "r0" drop\n }\n'),
                       ("drop in prerouting", ' chain p {\n  type filter hook prerouting priority mangle + 10;\n  iifname "r0" drop\n }\n')):
        nft(head + text + "}\n")
        a = pr.stats()["exits"]["e1"]
        p.stdin.write(name + "\n")
        p.stdin.flush()
        out.append(p.stdout.readline().strip() + f" · through the proxy {pr.stats()['exits']['e1']['up'] - a['up']} B")
    for x in out:
        result(scn="move", got=x)
    p.kill()
    pr.stop()


G = {"slow": g_slow, "move": g_move, "mem": g_mem, "diag": g_diag, "ratex": g_ratex, "call": g_call, "fn": g_fn, "speed": g_speed, "rate": g_rate, "cap": g_cap, "loss": g_loss, "udp": g_udp, "conns": g_conns, "first": g_first}


def main():
    os.makedirs(W, exist_ok=True)
    dev = setup()
    sink = bg("s31s", NT, "sink", log="sink")
    time.sleep(0.5)
    progs = os.environ.get("PROGS", "hev,own").split(",")
    try:
        for g in os.environ.get("GROUPS31", "fn").split(","):
            t = time.monotonic()
            G[g](dev, progs)
            print(f"group {g}: {time.monotonic() - t:.0f} s", flush=True)
    finally:
        sink.kill()
        for p in WIRES.values():
            p.kill()
        for n in NS:
            run("ip", "netns", "del", n, check=False)


if __name__ == "__main__":
    main()
