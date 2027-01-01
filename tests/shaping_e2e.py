"""Сквозная проверка ограничения скорости и балансировки в сетевых пространствах (нужен root, nft, tc,
pyroute2, модули ядра ifb, sch_htb, act_mirred, cls_u32, cls_matchall).

   cli ──(awg0)── amz ──(eth0)── inet        «напрямую»        → DIRECT
                   ├──(awgr1)── up1          выход 1            → UP1
                   └──(awgr2)── up2          выход 2            → UP2

Очереди tc ставит тот же код, что в панели (Engine._sync_shaping, цель — пространство amz), правила
nftables — nftgen.generate. Туннели заменены veth: для очередей и маршрутов разницы нет.

По протоколам (1.27.0, этап 2.3, часть 3; Р4, С12): у клиента и адреса подсети второго протокола (10.8.2.0/24 — как у
WireGuard) на том же awg0; цель «как маршрутизатор» (RouterLike: протокол — подсеть) получает одно дерево с веткой на
протокол — общий лимит одного протокола клиентов другого не держит.
Скорость меряется настоящей передачей TCP: загрузка — у клиента, отдача — на сервере.
Запуск: sudo PYTHONPATH=<pyroute2>:. python3 tests/shaping_e2e.py
"""
import os
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

from pyroute2 import IPRoute, NetNS, netns

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import config, nftgen, shaping  # noqa: E402
from app import engine as eng_mod  # noqa: E402
from app.engine.split import SplitMixin  # noqa: E402

NS = ["cli", "amz", "inet", "up1", "up2"]
TARGET = "8.8.8.8"
SNAT = {1: "10.9.1.2", 2: "10.9.2.2"}
SERVER = r"""
import socket, sys, threading, time
name = sys.argv[1]
def serve(port, fn):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(16)
    while True:
        c, a = s.accept(); threading.Thread(target=fn, args=(c, a), daemon=True).start()
def hello(c, a):
    c.sendall((name + " from " + a[0]).encode()); c.close()
def stream(c, a):                       # имя, затем данные, пока клиент не закроет
    try:
        c.sendall((name + "\n").encode()); buf = b"x" * 65536
        while True: c.sendall(buf)
    except OSError: pass
def sink(c, a):                         # принимает до конца, отвечает «байт секунд»
    n, t0 = 0, None
    while True:
        d = c.recv(262144)
        if not d: break
        if t0 is None: t0 = time.monotonic()
        n += len(d)
    c.sendall(f"{n} {time.monotonic() - (t0 or time.monotonic()):.3f}".encode()); c.close()
for port, fn in ((5001, stream), (5002, sink)):
    threading.Thread(target=serve, args=(port, fn), daemon=True).start()
serve(80, hello)
"""
DOWN = r"""
import socket, sys, time
src = sys.argv[3] if len(sys.argv) > 3 else None
s = socket.create_connection((sys.argv[1], 5001), timeout=5, source_address=(src, 0) if src else None)
f = s.makefile("rb"); name = f.readline().decode().strip()
t_end = time.monotonic() + 0.7                       # разгон
while time.monotonic() < t_end: f.read1(262144)
n, t0 = 0, time.monotonic()
while time.monotonic() - t0 < float(sys.argv[2]): n += len(f.read1(262144))
print(name, round(n * 8 / (time.monotonic() - t0) / 1e6, 2))
"""
UPLOAD = r"""
import socket, sys, time
src = sys.argv[3] if len(sys.argv) > 3 else None
s = socket.create_connection((sys.argv[1], 5002), timeout=5, source_address=(src, 0) if src else None)
buf = b"y" * 65536; t0 = time.monotonic()
while time.monotonic() - t0 < float(sys.argv[2]): s.sendall(buf)
s.shutdown(socket.SHUT_WR); n, dt = s.recv(100).decode().split()
print(round(int(n) * 8 / float(dt) / 1e6, 2))
"""
HELLO = r"""
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect((sys.argv[1], 80)); print(s.recv(100).decode())
except OSError as e: print("FAIL", e)
"""


def sh(ns, *cmd, **kw):
    return subprocess.run(["nsenter", f"--net=/var/run/netns/{ns}", "--", *cmd],
                          capture_output=True, text=True, **kw)


def sysctl(ns, key, val):
    sh(ns, "sh", "-c", f"echo {val} > /proc/sys/{key.replace('.', '/')}")


def nft(ns, text):
    with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
        f.write(text)
    p = sh(ns, "nft", "-f", f.name)
    assert p.returncode == 0, p.stderr


def setup():
    for n in NS:
        if n in netns.listnetns():
            netns.remove(n)
        netns.create(n)
    pairs = (("c0", "awg0"), ("eth0", "i0"), ("awgr1", "u1"), ("awgr2", "u2"))
    moves = {"c0": "cli", "awg0": "amz", "eth0": "amz", "i0": "inet", "awgr1": "amz", "u1": "up1",
             "awgr2": "amz", "u2": "up2"}
    with IPRoute() as ip:
        for a, b in pairs:
            ip.link("add", ifname="t_" + a, kind="veth", peer="t_" + b)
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
    with NetNS("cli") as ip:
        ip.addr("add", index=ip.link_lookup(ifname="c0")[0], address="10.8.1.3", prefixlen=24)
        for a in ("10.8.2.2", "10.8.2.9"):             # второй протокол (подсеть WireGuard): клиент и адрес без класса
            ip.addr("add", index=ip.link_lookup(ifname="c0")[0], address=a, prefixlen=24)
    conf("amz", [("awg0", "10.8.1.1", 24), ("eth0", "172.20.0.2", 24), ("awgr1", "169.254.200.1", 32),
                 ("awgr2", "169.254.200.2", 32)], [dict(dst="0.0.0.0/0", gateway="172.20.0.1")])
    with NetNS("amz") as ip:
        ip.addr("add", index=ip.link_lookup(ifname="awg0")[0], address="10.8.2.1", prefixlen=24)
    conf("inet", [("i0", "172.20.0.1", 24)])
    for n in (1, 2):
        conf(f"up{n}", [(f"u{n}", None, 0)])
    for ns in ("inet", "up1", "up2"):
        with NetNS(ns) as ip:
            ip.addr("add", index=ip.link_lookup(ifname="lo")[0], address=TARGET, prefixlen=32)
    for n in (1, 2):
        with NetNS(f"up{n}") as ip:
            u = ip.link_lookup(ifname=f"u{n}")[0]
            ip.route("add", dst=SNAT[n] + "/32", oif=u)
            ip.route("add", dst=f"169.254.200.{n}/32", oif=u)   # см. netns_e2e.py: ARP у veth
            with NetNS("amz") as ip2:
                mac = ip2.get_links(ip2.link_lookup(ifname=f"awgr{n}")[0])[0].get_attr("IFLA_ADDRESS")
            ip.neigh("add", dst=SNAT[n], lladdr=mac, ifindex=u, state=0x80)
    sysctl("amz", "net.ipv4.ip_forward", 1)
    for k in ("all", "default", "awgr1", "awgr2", "eth0", "awg0"):
        sysctl("amz", f"net.ipv4.conf.{k}.rp_filter", 2)
    nft("amz", "table ip amnezia {\n chain c_post {\n  type nat hook postrouting priority 100;\n"
               "  oifname \"eth0\" ip saddr 10.8.0.0/16 masquerade\n }\n}\n")
    with NetNS("amz") as ip:
        for n in (1, 2):
            table = config.TABLE_BASE + n
            ip.rule("add", fwmark=nftgen.mark_for(n), table=table, priority=config.RULE_PRIO_BASE + n)
            ip.route("replace", dst="0.0.0.0/0", type="unreachable", table=table, priority=4096)
            ip.route("replace", dst="0.0.0.0/0", oif=ip.link_lookup(ifname=f"awgr{n}")[0], table=table)
    procs = [subprocess.Popen(["nsenter", f"--net=/var/run/netns/{ns}", "--", sys.executable, "-c", SERVER, name])
             for ns, name in (("inet", "DIRECT"), ("up1", "UP1"), ("up2", "UP2"))]
    time.sleep(0.7)
    return procs


UPS = [{"num": n, "snat": SNAT[n], "mtu": 1420} for n in (1, 2)]


def rules(global_policy, clients=None, balance=frozenset()):
    nft("amz", nftgen.generate("awg0", {}, UPS, global_policy, clients or {}, None, set(balance)))


def rule_limit(limits, lim=0):
    """1.24.0: правило по адресу TARGET «напрямую» с номером ограничения lim (None — без него) и ограничения limits
    {j: (к клиентам, от клиентов) Мбит/с} — набор с метками соединений, как у панели при учёте по правилам."""
    pol = {"rules": [(["t"], "direct")], "default": "direct", "slots": [0], "dslots": [],
           "lims": [lim], "dlims": []}
    bps = {j: (int(d * 125_000), int(u * 125_000)) for j, (d, u) in limits.items()}
    nft("amz", nftgen.generate("awg0", {"t": [TARGET + "/32"]}, UPS, pol, {}, None, set(), labels=True, limits=bps))


def cpu_busy():
    """Время процессора в ядре (system + irq + softirq), в тиках: пересылка пакетов и nftables идут здесь."""
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    return v[2] + v[5] + v[6]


def cost(secs=3.0):
    """Нагрузка пересылки: тиков ядра на гигабайт при загрузке на полной скорости (лучшая из двух попыток)."""
    best = None
    for _ in range(2):
        t0 = cpu_busy()
        _, mbit = down(secs=secs)
        gb = mbit * (secs + 0.7) / 8 / 1000        # с разгоном: тики считаются и за него
        ticks = (cpu_busy() - t0) / gb if gb else float("inf")
        best = ticks if best is None else min(best, ticks)
    return best, mbit


class Target:
    """Цель панели — пространство amz."""
    key, iface = "netns-amz", "awg0"

    def ns(self, cmd, **kw):
        return sh("amz", *cmd, timeout=kw.get("timeout", 30))


class RouterLike(Target):
    """Как связь маршрутизатора (режим контейнера): клиенты обоих протоколов приходят на один интерфейс, протокол — подсеть
    (system.client_groups: AmneziaWG — подсеть его конфига, WireGuard — wg_net). fail — подсеть AmneziaWG не читается
    (вход перезапускается под проходом)."""
    kind = "router"

    def __init__(self, wg_net="10.8.2.0/24", fail=False):
        self.wg_net, self.fail = wg_net, fail

    def client_net(self):
        if self.fail:
            raise OSError("input restarting")
        return "10.8.1.0/24"


def engine():
    """Engine только с тем, что нужно _sync_shaping (без контейнера и state.json)."""
    os.makedirs(eng_mod.common.RUN_DIR, exist_ok=True)

    class E(SplitMixin):
        _sync_shaping = eng_mod.Engine._sync_shaping
        _shape_failed = eng_mod.Engine._shape_failed
        _tc_batch = eng_mod.Engine._tc_batch
        _ifb_source = eng_mod.Engine._ifb_source
        _clear_shaping = eng_mod.Engine._clear_shaping
        _links = eng_mod.Engine._links
        shaping_plan, behind_rows, led = eng_mod.Engine.shaping_plan, eng_mod.Engine.behind_rows, eng_mod.Engine.led
    e = E()
    e.rt = {f"u{n}": SimpleNamespace(num=n, iface=f"awgr{n}", target_key=Target.key) for n in (1, 2)}
    e.clients = [{"ip": "10.8.1.2", "public_key": "A"}, {"ip": "10.8.1.3", "public_key": "B"},
                 {"ip": "10.8.2.2", "public_key": "C", "proto": "wg"}]
    e.events = []
    e.event = lambda lvl, m: e.events.append(str(m))
    e.shape_state, e._shape, e._shape_key, e._shape_retry = None, {}, None, 0.0
    return e


def state(total=None, limits=None, exits=None, wg=None):
    s = {"settings": {"shaping": total} if total else {}, "limits": limits or {},
         "upstreams": [{"id": f"u{n}", "num": n, **((exits or {}).get(n) or {})} for n in (1, 2)]}
    if wg:
        s["settings"]["wg"] = {"shaping": wg}          # общий лимит второго протокола — settings.wg (protos)
    return s


def shape(e, st, t=None):
    config.DRY_RUN = False
    e._sync_shaping(t or Target(), st)
    assert not (e.shape_state or {}).get("error"), e.shape_state
    return e.shape_state


def down(src=None, secs=3.0):
    """Скорость загрузки клиента (Мбит/с) и через кого шла."""
    out = sh("cli", sys.executable, "-c", DOWN, TARGET, str(secs), *([src] if src else []), timeout=30).stdout.split()
    return (out[0], float(out[1])) if len(out) == 2 else ("FAIL", 0.0)


def upload(secs=3.0, src=None):
    out = sh("cli", sys.executable, "-c", UPLOAD, TARGET, str(secs), *([src] if src else []), timeout=30).stdout.split()
    return float(out[0]) if out else 0.0


def hello(src="10.8.1.2"):
    code = HELLO.replace("s.connect(", f"s.bind(({src!r}, 0)); s.connect(")
    return sh("cli", sys.executable, "-c", code, TARGET, timeout=10).stdout.strip()


def near(label, got, want, lo=0.6, hi=1.15):
    ok = lo * want <= got <= hi * want
    print(f"{'OK ' if ok else 'BAD'} {label:62} {got:7.2f} Мбит/с (ожидалось ≈ {want})")
    return ok


def check(label, ok, detail=""):
    print(f"{'OK ' if ok else 'BAD'} {label:62} {detail}")
    return ok


def both(a, b, secs=4.0):
    """Два клиента качают одновременно: {источник: Мбит/с}."""
    res = {}
    th = [threading.Thread(target=lambda s=s: res.__setitem__(s, down(s, secs)[1])) for s in (a, b)]
    [t.start() for t in th]
    [t.join() for t in th]
    return res


def protocols(e):
    """1.27.0, этап 2.3, часть 3: связь маршрутизатора — ветка на протокол (по подсети), настоящий tc."""
    out = []
    r = RouterLike()
    shape(e, state(total={"down": 20}), r)
    out.append(near("протоколы: общий лимит AmneziaWG 20 — его клиент", down("10.8.1.2")[1], 20))
    sp = down("10.8.2.2")[1]
    out.append(check("протоколы: клиент WireGuard общим лимитом AmneziaWG не ограничен (до части 3 — 20)", sp > 100,
                     f"{sp} Мбит/с"))
    shape(e, state(total={"down": 20}, wg={"down": 8}), r)
    res = both("10.8.1.2", "10.8.2.2")
    out.append(near("протоколы: одновременно — клиент AmneziaWG в своей ветке 20", res.get("10.8.1.2", 0), 20, 0.6, 1.2))
    out.append(near("протоколы: одновременно — клиент WireGuard в своей ветке 8", res.get("10.8.2.2", 0), 8, 0.6, 1.2))
    out.append(near("протоколы: адрес подсети WireGuard без своего класса (10.8.2.9) — в ветке WireGuard",
                    down("10.8.2.9")[1], 8))
    shape(e, state(wg={"down": 8}, limits={"C": {"rate_down": 3}}), r)
    out.append(near("протоколы: личный лимит клиента WireGuard 3 внутри его общего 8", down("10.8.2.2")[1], 3))
    sp = down("10.8.1.2")[1]
    out.append(check("протоколы: у AmneziaWG ничего — его клиент не ограничен", sp > 100, f"{sp} Мбит/с"))
    shape(e, state(wg={"up": 6}), r)
    out.append(near("протоколы: отдача WireGuard 6 (ifb на входе связи, ветка по подсети)", upload(src="10.8.2.2"), 6))
    sp = upload(src="10.8.1.2")
    out.append(check("протоколы: отдача клиента AmneziaWG не ограничена", sp > 18, f"{sp} Мбит/с"))
    # подсеть AmneziaWG не прочиталась (вход перезапускается под проходом) — «не знаю»: очереди как стояли
    shape(e, state(total={"down": 20}, wg={"down": 8}), r)
    config.DRY_RUN = False
    e._sync_shaping(RouterLike(fail=True), state())
    out.append(near("протоколы: подсеть не прочиталась — очереди как стояли (WireGuard 8)", down("10.8.2.2")[1], 8))
    # WireGuard выключен (подсети нет в правилах): ветки нет
    shape(e, state(total={"down": 20}, wg={"down": 8}), RouterLike(wg_net=None))
    sp = down("10.8.2.2")[1]
    out.append(check("протоколы: WireGuard выключен — его ветки нет", sp > 100, f"{sp} Мбит/с"))
    out.append(near("протоколы: …AmneziaWG по-прежнему 20", down("10.8.1.2")[1], 20))
    # нагрузка на 1 vCPU у людей: ветки с лимитом выше скорости линии против «без очередей»
    shape(e, state(), r)
    base, b_sp = cost()
    shape(e, state(total={"down": 50_000, "up": 50_000}, wg={"down": 50_000, "up": 50_000},
                   limits={"A": {"rate_down": 50_000}}), r)
    under, u_sp = cost()
    print(f"    нагрузка, тиков ядра на ГБ: без очередей {base:.1f} ({b_sp} Мбит/с), ветки протоколов {under:.1f} ({u_sp})")
    out.append(check("протоколы: нагрузка с ветками — не больше полутора раз", under <= base * 1.5 + 2,
                     f"{under:.1f} против {base:.1f}"))
    shape(e, state(), r)
    q = sh("amz", "tc", "qdisc", "show").stdout
    links = sh("amz", "ip", "-o", "link", "show").stdout
    out.append(check("протоколы: выключено — наших очередей и ifb не осталось",
                     f"htb {shaping.HANDLE}:" not in q and "awgq" not in links))
    return out


def devices(e):
    """Клиент из нескольких устройств (#88; этап 3.2, часть 3б): предел скорости один — на одном протоколе одной очередью, на разных —
    разделом раз в секунду (engine/split.py); доли — настоящим tc class change, счёт — настоящим netlink."""
    out, r = [], RouterLike()
    hold = subprocess.Popen(["nsenter", "--net=/var/run/netns/amz", "--", "sleep", "600"])
    r.pid = hold.pid
    ivan = lambda *ks, **L: {**state(limits={"c_ivan": L}), "devices": {k: {"of": "c_ivan"} for k in ks}}  # noqa: E731
    stop = threading.Event()

    def watch():
        while not stop.wait(1):
            e._split_tick(r)

    def pair(fn, a, b, secs):
        res = {}
        th = [threading.Thread(target=lambda s=s: res.__setitem__(s, fn(s, secs))) for s in (a, b)]
        [t.start() for t in th]
        [t.join() for t in th]
        return res
    get, put = lambda s, secs: down(s, secs)[1], lambda s, secs: upload(secs, src=s)
    try:
        shape(e, ivan("A", "B", rate_down=12), r)
        out.append(near("устройства на одном протоколе, предел 12: качает одно", down("10.8.1.2")[1], 12))
        res = pair(get, "10.8.1.2", "10.8.1.3", 4.0)
        out.append(near(f"…качают оба ({res}) — вместе", sum(res.values()), 12, 0.7, 1.15))
        shape(e, ivan("A", "C", rate_down=20, rate_up=10), r)
        threading.Thread(target=watch, daemon=True).start()
        sp = down("10.8.1.2", 6.0)[1]
        out.append(near("устройства на разных протоколах, предел 20: качает одно — ему почти всё", sp, 20, 0.8))
        res = pair(get, "10.8.1.2", "10.8.2.2", 8.0)
        out.append(near(f"…качают оба ({res}) — вместе", sum(res.values()), 20, 0.8, 1.12))
        out.append(check("…и ни одно не осталось без своей доли", min(res.values()) >= 20 * 0.3, str(res)))
        sp = down("10.8.2.2", 6.0)[1]
        out.append(near("…одно стихло — другому снова почти всё", sp, 20, 0.75))
        res = pair(put, "10.8.1.2", "10.8.2.2", 8.0)
        out.append(near(f"…отдают оба, предел 10 ({res}) — вместе", sum(res.values()), 10, 0.8, 1.15))
        # общий лимит второго протокола меньше лимита клиента: остальное — первому, а не в запас
        s = ivan("A", "C", rate_down=20)
        s["settings"]["wg"] = {"shaping": {"down": 5}}
        shape(e, s, r)
        time.sleep(1)
        res = pair(get, "10.8.1.2", "10.8.2.2", 8.0)
        out.append(near(f"…второй протокол не даёт больше 5 ({res}) — вместе", sum(res.values()), 20, 0.75, 1.12))
        # проход посреди загрузки: деревья те же — доли на месте
        with_pass = []
        th = threading.Thread(target=lambda: with_pass.append(pair(get, "10.8.1.2", "10.8.2.2", 8.0)))
        shape(e, ivan("A", "C", rate_down=20), r)
        th.start()
        for _ in range(4):
            time.sleep(1.7)
            shape(e, ivan("A", "C", rate_down=20), r)
        th.join()
        out.append(near(f"…и проходы панели посреди загрузки ({with_pass[0]}) — вместе", sum(with_pass[0].values()), 20, 0.75, 1.12))
        t0 = time.perf_counter()
        for _ in range(100):
            e._split_reader(r).stat("awg0", shaping.CLASS + shaping.CLIENT_MINOR)
        print(f"    один взгляд на очередь — {(time.perf_counter() - t0) * 1e4:.0f} мкс")
        out.append(check("счётчик очереди читается", e._split_reader(r).stat("awg0", shaping.CLASS + shaping.CLIENT_MINOR) is not None))
        shape(e, ivan("A", "C"), r)
        q = sh("amz", "tc", "qdisc", "show").stdout
        out.append(check("предел сняли — очередей нет", f"htb {shaping.HANDLE}:" not in q and not e._splits and not e._split_now))
        out.append(check("ошибок очередей не было", not e.events, str(e.events)))
    finally:
        stop.set()
        hold.kill()
    return out


class NoIfb(Target):
    """Ядро, в котором модуля ifb больше нет."""

    def ns(self, cmd, **kw):
        if cmd[:3] == ["ip", "link", "add"]:
            return subprocess.CompletedProcess(cmd, 2, "", "Error: Unknown device type.")
        return super().ns(cmd, **kw)


def lost_ifb(e):
    """Я6б.15: чужая программа убрала устройство очереди (`rmmod ifb`, `ip link del`). Правило на входе помнит прежнее устройство, и ядро
    выбрасывает всё, что шлют клиенты; проход ставит заново и его, а не только устройство. Устройства больше не сделать — без предела,
    но с интернетом."""
    st, out = state(limits={"A": {"rate_up": 8}}), []
    sh("amz", "ip", "link", "del", "awgq0")
    got = hello()
    out.append(check("awgq0 убрали: клиенты без интернета (так и ломалось)", got.startswith("FAIL"), got))
    shape(e, st)
    got = hello()
    out.append(check("…проход: интернет вернулся", got.startswith("DIRECT"), got))
    out.append(near("…и предел отдачи 8 Мбит/с", upload(), 8))
    sh("amz", "ip", "link", "del", "awgq0")
    e._sync_shaping(NoIfb(), st)
    got = hello()
    out.append(check("устройство не сделать: интернет есть, причина названа",
                     got.startswith("DIRECT") and getattr((e.shape_state or {}).get("error"), "key", "") == "sh.no_ifb", f"{got} {e.shape_state}"))
    e._shape_retry = 0.0
    shape(e, st)
    out.append(near("…модуль вернулся: предел отдачи 8 Мбит/с", upload(), 8))
    keys = [x.split()[0] for x in e.events]
    out.append(check("…в журнале — одна ошибка и «снова работает»", keys == ["ev.shaping_failed", "ev.shaping_ok"], str(e.events)))
    e.events.clear()                                    # дальше ошибок очередей быть не должно
    return out


def main():
    procs = setup()
    results = []
    e = engine()
    try:
        rules({"rules": [], "default": "direct"})
        name, free = down()
        results.append(check("без ограничений: загрузка напрямую", name == "DIRECT" and free > 100, f"{free} Мбит/с"))

        shape(e, state(total={"down": 20}))
        results.append(near("общий лимит 20 Мбит/с: загрузка одного клиента", down()[1], 20))

        # двое качают одновременно — делят поровну
        res = {}
        th = [threading.Thread(target=lambda s=s: res.__setitem__(s, down(s, 4.0)[1])) for s in ("10.8.1.2", "10.8.1.3")]
        [t.start() for t in th]
        [t.join() for t in th]
        results.append(near("общий лимит: клиент .2 при двух качающих", res.get("10.8.1.2", 0), 10, 0.55, 1.3))
        results.append(near("общий лимит: клиент .3 при двух качающих", res.get("10.8.1.3", 0), 10, 0.55, 1.3))

        shape(e, state(total={"down": 20}, limits={"A": {"rate_down": 5}}))
        results.append(near("личный лимит 5 Мбит/с внутри общего", down("10.8.1.2")[1], 5))
        results.append(near("сосед без личного лимита — общий", down("10.8.1.3")[1], 20))

        shape(e, state(limits={"A": {"rate_up": 8}}))
        results.append(near("отдача клиента 8 Мбит/с (ifb на входе awg0)", upload(), 8))
        results.append(check("загрузка без ограничения после смены настроек", down()[1] > 100))
        results += lost_ifb(e)

        rules({"rules": [], "default": 1})
        shape(e, state(exits={1: {"rate_down": 15, "rate_up": 6}}))
        name, sp = down()
        results.append(check("через выход 1", name == "UP1", name))
        results.append(near("выход 1: загрузка 15 Мбит/с (ifb на входе awgr1)", sp, 15))
        results.append(near("выход 1: отдача 6 Мбит/с", upload(), 6))

        shape(e, state())
        q = sh("amz", "tc", "qdisc", "show").stdout
        links = sh("amz", "ip", "-o", "link", "show").stdout
        results.append(check("выключено: наших очередей и ifb не осталось",
                             f"htb {shaping.HANDLE}:" not in q and "awgq" not in links))
        results.append(check("выключено: скорость снова полная", down()[1] > 100))

        results += protocols(e)
        results += devices(e)

        # 1.24.0: ограничение скорости правила — общий «limit» nftables, отброс там, куда пакеты приходят
        rule_limit({0: (12, 5)})
        name, sp = down()
        results.append(check("правило с ограничением: путь прежний (напрямую)", name == "DIRECT", name))
        results.append(near("ограничение правила: загрузка 12 Мбит/с", sp, 12, 0.55, 1.2))
        # отдача меряется с первого байта: запас «limit» (секунда на этой скорости) проходит сразу — замер длиннее
        results.append(near("ограничение правила: отдача 5 Мбит/с", upload(6.0), 5, 0.55, 1.25))
        rule_limit({0: (12, 0)}, lim=None)
        results.append(check("ограничение у другого правила: эта загрузка без ограничения", down()[1] > 100))
        # замер нагрузки (на 1 vCPU у пользователей это важно): тики ядра на ГБ на полной скорости — без ограничений,
        # с ограничением другого правила (пакет проверяет одна строка) и под ограничением выше скорости линии
        rule_limit({}, lim=None)
        base, b_sp = cost()
        rule_limit({0: (12, 0)}, lim=None)
        other, o_sp = cost()
        rule_limit({0: (50_000, 50_000)})
        under, u_sp = cost()
        print(f"    нагрузка, тиков ядра на ГБ: без ограничений {base:.1f} ({b_sp} Мбит/с), "
              f"ограничение у другого правила {other:.1f} ({o_sp}), под ограничением {under:.1f} ({u_sp})")
        results.append(check("нагрузка под ограничением правила — не больше полутора раз", under <= base * 1.5 + 2,
                             f"{under:.1f} против {base:.1f}"))
        results.append(check("нагрузка с ограничением другого правила — не больше полутора раз", other <= base * 1.5 + 2,
                             f"{other:.1f} против {base:.1f}"))
        rules({"rules": [], "default": "direct"})

        # балансировка: открытое соединение остаётся на прежнем выходе, новые — на новом
        S = nftgen.Sticky
        rules({"rules": [], "default": "direct"}, {"10.8.1.2": {"rules": [], "default": S(1)}}, {1, 2})
        s = subprocess.Popen(["nsenter", "--net=/var/run/netns/cli", "--", sys.executable, "-c",
                              "import socket,sys,time\ns=socket.socket(); s.bind(('10.8.1.2',0))\n"
                              f"s.connect(({TARGET!r},5001)); f=s.makefile('rb'); print(f.readline().decode().strip(), flush=True)\n"
                              "for line in sys.stdin:\n"
                              "    n=0; t=time.monotonic()\n"
                              "    s.settimeout(3)\n"
                              "    try:\n"
                              "        while time.monotonic()-t<1: n+=len(f.read1(65536))\n"
                              "    except OSError: pass\n"
                              "    print(n, flush=True)\n"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        first = s.stdout.readline().strip()
        results.append(check("балансировка: соединение открыто через выход 1", first == "UP1", first))
        rules({"rules": [], "default": "direct"}, {"10.8.1.2": {"rules": [], "default": S(2)}}, {1, 2})
        results.append(check("клиент перенесён на выход 2: новое соединение — через UP2",
                             hello().startswith("UP2"), hello()))
        s.stdin.write("go\n")
        s.stdin.flush()
        got = int((s.stdout.readline() or "0").strip() or 0)
        results.append(check("старое соединение не порвалось — данные идут", got > 1_000_000, f"{got} байт за 1 с"))
        s.kill()
        # обычный выход (не Sticky) при той же смене переносит и открытые соединения — так было до 1.19
        rules({"rules": [], "default": "direct"}, {"10.8.1.2": {"rules": [], "default": 1}})
        results.append(check("без балансировки: выход 1", hello().startswith("UP1")))
    finally:
        for p in procs:
            p.kill()
        for n in NS:
            netns.remove(n)
    print(f"\n{sum(results)}/{len(results)} проверок пройдено")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
