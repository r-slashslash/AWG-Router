# ВРЕМЕННЫЙ стенд проверки Я, часть 4б: выходы SOCKS5 на настоящей панели. Подключается в конце dv.py (exec). Удалить с веткой.
import atexit
SX = W_("SX")
PXF = f"{W}/px.json"
P = types.SimpleNamespace(proc=None, a="", b="")
PX = "socks5://dvu:dvp@198.51.101.13:1081"


def pctl(**c):
    with open(PXF + "~", "w") as f:
        json.dump(c, f)
    os.replace(PXF + "~", PXF)


def pstart():
    P.proc = spawn("de", sys.executable, "-I", f"{HERE}/px.py", "198.51.101.13", "1081", "dvu", "dvp", PXF, "198.51.101.13", log=f"{W}/px.err")
    own_cgroup(P.proc)
    time.sleep(0.7)


CG = "/sys/fs/cgroup/ya4b"


def own_cgroup(p):
    """Потоки прокси стенда — не в счёт предела задач службы раннера (на 1 ГБ — около 1100): иначе раннер сам не может запустить поток."""
    if os.path.exists("/sys/fs/cgroup/cgroup.procs"):
        if not os.path.isdir(CG):
            os.mkdir(CG)
            atexit.register(lambda: (p_kill(), time.sleep(1), os.path.isdir(CG) and os.rmdir(CG)))
        with open(CG + "/cgroup.procs", "w") as f:
            f.write(str(p.pid))


def p_kill():
    if P.proc:
        P.proc.kill()
        P.proc.wait()


def pstop():
    P.proc.kill()
    P.proc.wait()


def pn():
    try:
        return json.load(open(PXF + ".n"))
    except (OSError, ValueError):
        return {}


def pset(both=True):
    """Прокси с причудами и два выхода на него: P.a — резерв «Напрямую» (Иван: три устройства), P.b — резерв «Блокировать» (Борис)."""
    if P.a:
        return
    pctl()
    pstart()
    P.a = api("POST", "upstreams", {"name": "px-a", "config": PX, "fallback": "direct"})["id"]
    P.b = api("POST", "upstreams", {"name": "px-b", "config": PX, "fallback": "block"})["id"]
    t = ewait(P.a, True, 60), ewait(P.b, True, 60)
    change("the clients go to a SOCKS5 exit", T.iv + T.bo, lambda: (eout(T.ivan, P.a), eout(T.boris, P.b)), plus(E1, NONE), SX, secs=60)
    note(f"both SOCKS5 exits work in {t}s after they were added; udp {eudp(P.a)}")


def eudp(uid):
    return next((u.get("health") or {}).get("udp") for u in state()["upstreams"] if u["id"] == uid)


def esay(uid):
    """Что говорит карточка: (состояние, работает, ошибка)."""
    s = euh(uid)
    return s[0], s[1], s[3]


def soxstat(ask='{"op": "stats"}'):
    code = f"import json,sys;sys.path.insert(0,'/opt/awg-router');from app import socksinput;print(json.dumps(socksinput.control(sys.argv[1],{ask},timeout=5)))"
    for d in ("/run/awgr", "/data/run", "/tmp/awgr"):
        r = sh("docker", "exec", "awg-router", "python3", "-c", code, f"{d}/socksout.sock", check=False)
        if r.returncode == 0:
            return json.loads(r.stdout)
    return {"err": (r.stderr or "")[-150:]}


def soxpid():
    return [int(x) for x in sh("pgrep", "-f", "python3 .*socksout.py --conf", check=False).stdout.split() if "nsenter" not in open(f"/proc/{x}/cmdline").read().split("\0")[0]]


def rss(pid):
    with contextlib.suppress(OSError, StopIteration):
        return next(int(z.split()[1]) for z in open(f"/proc/{pid}/smaps_rollup") if z.startswith("Pss:")) // 1024
    return -1


# ---------------------------------------------------------------- сбои программы, маршрутизатора, панели (Ф4.6 вид 3)
def pfall():
    pset()
    mw = {}
    threading.Thread(target=memwatch, args=(mw,), daemon=True).start()
    try:
        pfall_()
    finally:
        mw["on"] = False
        note(f"available memory at least {mw.get('min')} MB, load at most {mw.get('load')}")


def pfall_():
    ds = T.iv + T.bo

    def one(what, act, secs=45, calm=60):
        t0 = time.time()
        act()
        time.sleep(secs)
        ok = settle(ds, SX, calm)
        v = bad(ds, SX, t0)
        res(not v and ok is not None, f"{what}: nobody past", f"settled {ok}, holes {ehole(ds, t0)}, {span(v)}, events {evc(t0)}")
    one("the program of the exits killed", lambda: [os.kill(p, signal.SIGKILL) for p in soxpid()], 15)
    one("killed three times, 4 s apart", lambda: [([os.kill(p, signal.SIGKILL) for p in soxpid()], time.sleep(4)) for _ in range(3)], 35)
    one("the program frozen for good", lambda: [os.kill(p, signal.SIGSTOP) for p in soxpid()], 45)
    if MODE != "host":
        one("the router restarted twice, 45 s apart", lambda: (sh("docker", "restart", "awg-router-net", timeout=120), time.sleep(45), sh("docker", "restart", "awg-router-net", timeout=120)), 40)
    one("the panel restarted", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120), 40)
    one("the panel killed", lambda: (sh("docker", "kill", "awg-router"), sh("docker", "start", "awg-router")), 40)

    def flap():
        for i in range(12):
            eout(T.ivan, P.b if i % 2 else P.a)
            time.sleep(0.6)
    one("the client moved between two SOCKS5 exits twelve times", flap, 10)
    t0 = time.time()
    for i in range(6):
        eout(T.ivan, T.e1.uid if i % 2 else P.a)
        time.sleep(3)
    eout(T.ivan, P.a)
    ok = settle(ds, SX, 40)
    v = bad(T.iv, plus(SX, E1), t0)
    res(not v and ok is not None, "between a SOCKS5 and a WireGuard exit six times: only by one of them", f"{ok}, {span(v)}")


def prouter():
    """Маршрутизатор перезапущен 14 раз: сколько без связи клиенты выхода SOCKS5 (Иван, Борис) и выхода WireGuard (Глеб)."""
    pset()
    rows = []
    for i in range(14):
        t0 = time.time()
        sh("docker", "restart", *(["-t", "0"] if i % 2 else []), "awg-router-net", timeout=120)
        time.sleep(22 if i % 3 else 9)
        settle(T.iv + T.bo, SX, 40)
        h = ehole(T.iv + T.bo, t0)
        g = ehole(T.gl, t0, src="E1") if T.gl else {}
        lg = sh("docker", "logs", "--since", f"{int(time.time() - t0) + 1}s", "awg-router", check=False)
        bad_ = [mask(z)[11:190] for z in (lg.stdout + lg.stderr).split("\n") if "SOCKS5 exits" in z or "not started" in z]
        rows.append((max(h.values()), max(g.values()) if g else None))
        note(f"router restart {i + 1}: without the site at most — SOCKS5 exit {rows[-1][0]}s, WireGuard exit {rows[-1][1]}s; log {bad_[:3]}; past {len(bad(T.bo, SX, t0))}")
    res(max(r[0] for r in rows) <= max((r[1] or 0) for r in rows) + 4, "after a restart of the router a SOCKS5 exit comes back as fast as a WireGuard one", rows)
    print("  --- socksout.log\n" + mask(sh("docker", "exec", "awg-router", "sh", "-c", "tail -n 30 $(find /data /var/log /run -name socksout.log 2>/dev/null | head -1)", check=False).stdout)[-2500:])


# ---------------------------------------------------------------- живость (Ф4.4)
def memwatch(box):
    """Самое малое доступной памяти и самая большая нагрузка, пока box["on"]."""
    while box.get("on", True):
        m = {x.split(":")[0]: int(x.split()[1]) // 1024 for x in open("/proc/meminfo").read().split("\n") if x.startswith("MemAvail")}
        box["min"] = min(box.get("min", 1 << 30), m["MemAvailable"])
        box["load"] = max(box.get("load", 0), os.getloadavg()[0])
        time.sleep(1)


def plife():
    pset()
    mw = {}
    threading.Thread(target=memwatch, args=(mw,), daemon=True).start()
    try:
        plife_()
    finally:
        mw["on"] = False
        note(f"available memory at least {mw.get('min')} MB, load at most {mw.get('load')}")


def plife_():
    iv = T.iv
    w, t0 = Watch(P.a, P.b), time.time()
    pstop()
    ok = settle(iv, D, 150)
    r = eroads(iv, t0)
    pstart()
    t1 = time.time()
    back = settle(iv + T.bo, SX, 120)
    note(f"the proxy is dead: on the fallback in {ok}s, roads {r}; alive again: clients on it in {back}s ({round(time.time() - t1)}); states {w.end()}; events {evc(t0)}")
    v = bad(T.bo, SX, t0)
    res(ok is not None and back is not None and not v, "a proxy dies and comes back; Block stays Block", f"{ok} / {back}, {span(v)}")
    # прокси принял соединение и молчит
    w, t0 = Watch(P.a), time.time()
    pctl(dead=True)
    pstop()
    pstart()
    ok = settle(iv, D, 200)
    pctl()
    pstop()
    pstart()
    back = settle(iv, SX, 120)
    note(f"the proxy takes connections and says nothing: on the fallback in {ok}s, back in {back}s; states {w.end()}; events {evc(t0)}")


def pclosed():
    """За прокси закрыт 1.1.1.1, всё остальное (и 8.8.8.8) работает: отказ, «открыто» и тишина, молчание (Г1); закрыты оба (Г2)."""
    pset()
    nx("de", "ip", "addr", "add", "8.8.8.8/32", "dev", "lo", check=False)
    spawn("de", sys.executable, "-I", f"{HERE}/../../tests/e2e_servers.py", "http", "chk", "8.8.8.8")
    time.sleep(1)
    for how in ("refuse", "open", "drop"):
        w, t0 = Watch(P.a), time.time()
        pctl(**{how: ["1.1.1.1"]})
        time.sleep(150)
        st, v = esay(P.a), bad(T.iv, SX, t0)
        got = api("POST", "probe", {"outbound": f"up:{P.a}"}, quiet=True) or {}
        note(f"1.1.1.1 behind the proxy — {how}, 8.8.8.8 and the sites answer: the card {st}, «Check» ok={got.get('ok')} {got.get('err') or ''}; states {w.end()}; roads {eroads(T.iv, t0)}; events {evc(t0)}")
        res(st[1] and not v, f"1.1.1.1 behind the proxy: {how} — the exit that works stays", f"{st}, {span(v)}")
        pctl()
        settle(T.iv + T.bo, SX, 60)
    w, t0 = Watch(P.a), time.time()
    pctl(refuse=["1.1.1.1", "8.8.8.8"])
    time.sleep(110)
    note(f"both addresses of the check refused, the sites answer: the card {esay(P.a)}; roads {eroads(T.iv, t0)}; states {w.end()}")
    pctl()
    settle(T.iv + T.bo, SX, 60)


# ---------------------------------------------------------------- большие пакеты к сети за роутером (Г7, зацепки 1а и 1б)
LANGET = r"""
import socket, sys, time
s = socket.socket(); s.settimeout(8); s.connect((sys.argv[1], 80)); t = time.time(); n = 0
s.sendall(("GET /down HTTP/1.1\r\nHost: %s\r\n\r\n" % sys.argv[2]).encode())
try:
    while n < 6000000 and time.time() - t < 8: n += len(s.recv(262144)) or 10**9
except OSError as e: pass
print(n, round(time.time() - t, 2), s.getsockopt(6, 2))
"""


def lanfor(d):
    """Компьютер за роутером d (сегменты 1460, как у обычной сети), роутер их не уменьшает."""
    lan = f"lan{d.n}"
    sh("ip", "netns", "add", lan)
    sh("ip", "link", "add", "lanr", "netns", d.ns, "type", "veth", "peer", "name", "eth0", "netns", lan)
    for c in (["ip", "addr", "add", "192.168.77.1/24", "dev", "lanr"], ["ip", "link", "set", "lanr", "up"], ["sysctl", "-qw", "net.ipv4.ip_forward=1"],
              ["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", d.dev, "-j", "MASQUERADE"]):
        nx(d.ns, *c)
    for c in (["ip", "addr", "add", "192.168.77.2/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"], ["ip", "route", "add", "default", "via", "192.168.77.1"]):
        nx(lan, *c)
    return lan


def mtus():
    for c in ("awg-router-wg", "awg-router-socks", "amnezia-awg2", "awg-router-net"):
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", c, check=False).stdout.strip()
        if pid.isdigit() and pid != "0":
            out = sh("nsenter", "-t", pid, "-n", "ip", "link", check=False).stdout
            note(f"{c}: " + " ".join(f"{x}={y}" for x, y in re.findall(r"\d+: (\S+): .*? mtu (\d+)", out)))
    note("host: " + " ".join(f"{x}={y}" for x, y in re.findall(r"\d+: (\S+): .*? mtu (\d+)", sh("ip", "link").stdout) if x.startswith(("aw", "eth", "docker"))))


def pmtu():
    if not getattr(T, "old", False):
        pset()
    for d in T.iv[:2]:
        lan = lanfor(d)
        get = lambda lan=lan: nx(lan, sys.executable, "-I", "-c", LANGET, SITE, "x.test", check=False).stdout.split()  # noqa: E731
        try:
            for title, out in (("SOCKS5", f"up:{P.a}"), ("WireGuard", f"up:{T.e1.uid}"), ("direct", "direct"), ("SOCKS5 again", f"up:{P.a}")):
                api("PUT", f"clients/{q(T.ivan)}", {"outbound": out})
                time.sleep(8)
                cap = subprocess.Popen(["timeout", "40", "tcpdump", "-lnni", "any", "icmp and icmp[0]=3 and icmp[1]=4"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                time.sleep(1)
                a = get()
                nx(d.ns, "iptables", "-t", "mangle", "-A", "FORWARD", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu")
                b = get()
                nx(d.ns, "iptables", "-t", "mangle", "-F", "FORWARD")
                cap.terminate()
                ic = collections.Counter(" ".join(x.split()[1:3]) for x in cap.communicate()[0].split("\n") if len(x.split()) > 3)
                c = nx(d.ns, sys.executable, "-I", "-c", LANGET, SITE, "x.test", check=False).stdout.split()
                res(bool(a) and int(a[0]) > 3000000, f"{d.proto}: a computer behind a router (segments of 1460): a download through {title}",
                    f"[bytes, s, segment] {a}; the router lowers the segments {b}; the router itself {c}; «too big» on the host {dict(ic)}")
        finally:
            sh("ip", "netns", "del", lan, check=False)
            nx(d.ns, "iptables", "-t", "nat", "-F", "POSTROUTING", check=False)
    mtus()
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{P.a}"})
    if not getattr(T, "old", False):
        settle(T.iv, SX, 40)


def setup126():
    """1.26.0: один клиент AmneziaWG, выход WireGuard-подобный (AmneziaWG без маскировки) и прокси."""
    T.old, T.devs, T.bo, T.ve, T.gl, T.pe = True, {}, [], [], [], []
    lay_net()
    T.e1 = Exit(1, False).add("direct")
    pctl()
    pstart()
    P.a = api("POST", "upstreams", {"name": "px-a", "config": PX, "fallback": "block"})["id"]
    T.ivan = api("POST", "users", {"name": "Ivan"})["public_key"]
    time.sleep(3)
    T.devs["ivphone"] = d = Dev("ivphone", "awg")
    d.key = T.ivan
    d.configure(api("GET", f"users/{q(T.ivan)}/config")["conf"])
    T.iv = [d]
    note(f"1.26.0: the exits work in {ewait(T.e1.uid)}s and {ewait(P.a)}s")


# ---------------------------------------------------------------- круг: прокси выхода — свой же вход SOCKS5 (Г8)
def ploop():
    pset()
    c = api("GET", f"users/{q(T.iv[2].key)}/config", tries=5)
    x = api("POST", "upstreams", {"name": "px-loop", "config": f"socks5://{c['login']}:{c['password']}@198.51.101.1:{c['port']}", "fallback": "block"}, quiet=True)
    if not x:
        return res(True, "an exit whose proxy is our own SOCKS5 server is refused", "")
    x = x["id"]
    time.sleep(25)
    note(f"an exit through our own SOCKS5 server, its user goes elsewhere: {esay(x)}")
    t0, c0 = time.time(), [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    api("PUT", f"clients/{q(T.iv[2].key)}", {"outbound": f"up:{x}"})
    rows = []
    for _ in range(12):
        time.sleep(5)
        s = soxstat()
        rows.append((round(time.time() - t0), ((s.get("exits") or {}).get(x) or {}).get("tcp"), s.get("refused"), round(os.getloadavg()[0], 1)))
    c1 = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    busy = 100 - 100 * (c1[3] + c1[4] - c0[3] - c0[4]) / max(1, sum(c1) - sum(c0))
    v = bad(T.bo, SX, t0)
    note(f"its user goes through it (a loop): [s, connections, refused, load] {rows}; processor {busy:.0f} %, memory of the program {[rss(p) for p in soxpid()]} MB; the card {esay(x)}; the neighbours' holes {ehole(T.bo, t0)}")
    api("DELETE", f"upstreams/{x}", {"replace": f"up:{P.a}"})
    ok = settle(T.iv + T.bo, SX, 60)
    res(max((r[1] or 0) for r in rows) < 200 and ok is not None, "a loop through our own SOCKS5 server doesn't grow", f"at most {max((r[1] or 0) for r in rows)} connections; after it {ok}s")


# ---------------------------------------------------------------- прокси — на устройстве клиента (Г18)
def pclient():
    pset()
    b = T.bo[1]
    eout(T.boris, T.e1.uid)
    ip = re.search(r"^Address *= *([^/,\s]+)", b.conf, re.M).group(1)
    nx(b.ns, "ip", "route", "replace", "1.1.1.1/32", "dev", b.dev)
    f = f"{W}/px2.json"
    open(f, "w").write("{}")
    p = spawn(b.ns, sys.executable, "-I", f"{HERE}/px.py", ip, "1080", "dvu", "dvp", f, ip)
    time.sleep(1)
    x = api("POST", "upstreams", {"name": "px-dev", "config": f"socks5://dvu:dvp@{ip}:1080", "fallback": "block"})["id"]
    t = ewait(x, True, 45)
    eout(T.ivan, x)
    ok = settle(T.iv, E1, 40)
    note(f"the proxy runs on a client's device: works in {t}s, the card {esay(x)}; another client through it — {ok}s, roads {eroads(T.iv, time.time() - 5)}")
    api("DELETE", f"upstreams/{x}", {"replace": f"up:{P.a}"})
    eout(T.boris, P.b)
    p.kill()
    settle(T.iv + T.bo, SX, 40)


# ---------------------------------------------------------------- свой файрвол nftables с «input drop» (Г6)
def pfw():
    pset()
    ports = [x for x in wait_on() if x]
    eout(T.boris, T.e1.uid)
    settle(T.bo, E1, 40)
    ps = ", ".join(sorted({str(x) for x in ports}, key=int))
    text = "\n".join(["table inet zzfw {", "chain input {", "type filter hook input priority 0; policy drop;", 'iif "lo" accept', "ct state established,related accept", "icmp type echo-request accept",
                      f"tcp dport {{ {', '.join(sorted({'22', env('PANEL_PORT'), *map(str, ports)}, key=int))} }} accept", f"udp dport {{ {ps} }} accept", "ip saddr 172.16.0.0/12 accept", "}", "}", ""])
    sh("nft", "-f", "-", input=text)
    try:
        time.sleep(100)
        t0 = time.time()
        time.sleep(20)
        a, b = eroads(T.iv, t0), eroads(T.bo, t0)
        note(f"the server's own firewall (nft, input drop): the clients through SOCKS5 — {a}, kinds {tally(seen.of({d.tag for d in T.iv}, t0))}; through WireGuard — {b}; the card of the SOCKS5 exit {esay(P.a)}")
        res(bool(a) == bool(b), "the server's own firewall: a SOCKS5 exit works as a WireGuard one does", f"SOCKS5 {a}, WireGuard {b}, the card {esay(P.a)}")
    finally:
        sh("nft", "delete", "table", "inet", "zzfw", check=False)
    eout(T.boris, P.b)
    settle(T.iv + T.bo, SX, 60)


# ---------------------------------------------------------------- пинг (Г15), настоящая «Проверить», UDP прокси
def pping():
    pset()
    d = T.iv[1]
    for title, out in (("SOCKS5", f"up:{P.a}"), ("WireGuard", f"up:{T.e1.uid}"), ("direct", "direct"), ("SOCKS5", f"up:{P.a}")):
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": out})
        time.sleep(6)
        r = nx(d.ns, "ping", "-n", "-c", "4", "-i", "0.3", "-W", "2", SITE, check=False).stdout
        got = " ".join(re.findall(r"(\d+ received|\d+% packet loss)", r))
        note(f"ping through {title}: {got} {'prohibited' if 'rohibited' in r or 'iltered' in r else ''}")
    settle(T.iv, SX, 40)
    for title, c in (("0.0.0.0", {"relay": "0.0.0.0"}), ("its address behind the provider's NAT, 100.64.0.9", {"relay": "100.64.0.9"}), ("its Docker address, 172.17.0.9", {"relay": "172.17.0.9"}),
                     ("127.0.0.1", {"relay": "127.0.0.1"})):
        pctl(**c)
        t0 = time.time()
        for u in (P.a, P.b):                            # новая связка — новый выход: выключить и включить
            api("PUT", f"upstreams/{u}", {"enabled": False})
        time.sleep(3)
        for u in (P.a, P.b):
            api("PUT", f"upstreams/{u}", {"enabled": True})
        time.sleep(30)
        t1 = time.time()
        time.sleep(6)
        u = [e for e in seen.of({x.tag for x in T.bo}, t1) if e[2] in "un"]
        res(bool(u), f"UDP: the proxy names {title} for datagrams", f"{len(u)} arrivals in 6 s, the card says udp={eudp(P.b)}; {round(time.time() - t0)}")
    pctl(udp=False)
    for u in (P.a, P.b):
        api("PUT", f"upstreams/{u}", {"enabled": False})
    time.sleep(3)
    for u in (P.a, P.b):
        api("PUT", f"upstreams/{u}", {"enabled": True})
    time.sleep(35)
    t1, n0 = time.time(), pn()
    time.sleep(20)
    n1 = pn()
    evs = seen.of({x.tag for x in T.iv + T.bo}, t1)
    note(f"a proxy without UDP: the card udp={eudp(P.a)}, arrivals by kind {dict(collections.Counter(e[2] for e in evs))} from {sorted({e[3] for e in evs})}; new connections to the proxy {(n1.get('all', 0) - n0.get('all', 0)) / 20:.1f}/s")
    res(not [e for e in evs if e[3] != "SX"], "a proxy without UDP: nothing past", span([e for e in evs if e[3] != "SX"]))
    pctl()
    settle(T.iv + T.bo, SX, 60)


# ---------------------------------------------------------------- правки выхода и чужой неверный (Г5), медленный логин (Г12), соединения у прокси (Г17)
def pedit():
    pset()
    ds = T.iv + T.bo

    def one(what, act, want=SX, secs=60):
        t0 = time.time()
        act()
        ok = settle(ds, want, secs)
        v = bad(ds, want, t0)
        cuts = {d.tag: sum(1 for x in open(d.log).read().split("\n")[-4000:] if len(x.split(" ")) > 2 and float(x.split(" ")[0]) > t0 and x.split(" ")[1] == "l" and x.split(" ")[2] == "-") for d in ds}
        res(not v and ok is not None, f"edit: {what}", f"settled {ok}s, holes {ehole(ds, t0)}, failures of the long connection {cuts}, {span(v)}, events {evc(t0)}")
    put = lambda **b: api("PUT", f"upstreams/{P.a}", b)  # noqa: E731
    one("the name", lambda: put(name="px-a2"))
    one("the fallback", lambda: put(fallback="block"))
    one("the fallback back", lambda: put(fallback="direct"))
    one("the speed limit", lambda: put(rate_down=50, rate_up=50))
    one("no speed limit", lambda: put(rate_down=None, rate_up=None))
    one("QUIC on", lambda: put(quic=True))
    one("QUIC off", lambda: put(quic=False))
    # медленный логин
    note(f"connections at the proxy for five devices (sites, names, calls): now {pn()}, the program {({k: v for k, v in ((soxstat().get('exits') or {}).get(P.a) or {}).items() if k in ('tcp', 'udp', 'fails', 'error')})}")
    n0, t0 = pn(), time.time()
    time.sleep(15)
    n1 = pn()
    pctl(login_wait=2.5)
    time.sleep(100)
    n2 = pn()
    time.sleep(15)
    n3 = pn()
    note(f"the proxy checks the login for 2.5 s: connections to it {(n1['all'] - n0['all']) / 15:.1f}/s before, {(n3['all'] - n2['all']) / 15:.1f}/s then; the card {esay(P.a)}, burst {((soxstat().get('exits') or {}).get(P.a) or {}).get('burst')}; {span(bad(ds, SX, t0))}")
    pctl()
    time.sleep(5)
    # выход с логином длиннее 255 байт: соседи
    t0 = time.time()
    x = api("POST", "upstreams", {"name": "px-long", "config": "198.51.101.13:1081:user:" + "п" * 130, "fallback": "block"}, quiet=True)
    if not x:
        return res(True, "a password of 130 Russian letters is refused by the window", "")
    x = x["id"]
    time.sleep(25)
    log = [mask(z)[:200] for z in sh("docker", "logs", "--since", "40s", "awg-router", check=False).stderr.split("\n") if "SOCKS5" in z]
    y = api("POST", "upstreams", {"name": "px-new", "config": PX, "fallback": "block"})["id"]
    time.sleep(40)
    note(f"an exit with a password of 130 Russian letters: its card {esay(x)}; a new, right exit after it: {esay(y)}; the old one {esay(P.a)}; log {log[-2:]}")
    res(esay(y)[1], "a new exit works next to one with a long password", f"{esay(y)}")
    t1 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    ok = settle(ds, SX, 100)
    note(f"the panel restarted with that exit: clients of the other SOCKS5 exits back in {ok}s; cards {esay(P.a)}, {esay(P.b)}; roads {eroads(ds, t1)}; events {evc(t1)}")
    res(ok is not None, "one exit with a long password doesn't stop the others", f"{ok}")
    for z in (x, y):
        api("DELETE", f"upstreams/{z}", {"replace": "block"})
    note(f"it is removed: the clients back in {settle(ds, SX, 90)}s")


# ---------------------------------------------------------------- объёмы (вид 5)
HOLDN = r"""
import resource, select, socket, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
n, ss, bad = int(sys.argv[2]), [], 0
for i in range(n):
    s = socket.socket(); s.settimeout(12)
    try: s.connect((sys.argv[1], 80)); s.sendall(b"GET /hold HTTP/1.1\r\nHost: x.test\r\n\r\n"); ss.append(s)
    except OSError: bad += 1
time.sleep(3)
print("opened", len(ss), "refused", bad, flush=True)
time.sleep(float(sys.argv[3]))
"""


def pfull():
    """4096 соединений одного клиента: что видит 4097-е, что — сосед, сколько памяти."""
    pset()
    d = T.iv[0]
    m0, r0 = int(sh("free", "-m").stdout.split()[12]), [rss(p) for p in soxpid()]
    p = subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c", HOLDN, SITE, "4300", "40"], stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline().strip()
    t0 = time.time()
    s = soxstat()
    x = s["exits"][P.a]["tcp"] if "exits" in s else s
    time.sleep(10)
    note(f"4300 connections of one client: the client says «{line}», the program has {x}, refused {s.get('refused')}; its memory {r0} → {[rss(q_) for q_ in soxpid()]} MB, available {m0} → {sh('free', '-m').stdout.split()[12]} MB; "
         f"the same client's new sites {len([e for e in seen.of({d.tag}, t0) if e[2] == 't'])} in 10 s, the neighbour's {len([e for e in seen.of({T.bo[0].tag}, t0) if e[2] == 't'])}; events {evc(t0)}")
    p.wait()
    time.sleep(5)
    settle(T.iv + T.bo, SX, 60)
    s = soxstat()
    note(f"they are closed: the program has {s['exits'][P.a]['tcp'] if 'exits' in s else s}, memory {[rss(q_) for q_ in soxpid()]} MB, descriptors {[len(os.listdir(f'/proc/{q_}/fd')) for q_ in soxpid()]}")


def pmany():
    """50 выходов SOCKS5: проверки разом, память, время до «работает» после перезапуска панели."""
    pset()
    n, ids, t0 = int(os.environ.get("MANY", "50")), [], time.time()
    for i in range(n):
        ids.append(api("POST", "upstreams", {"name": f"p{i}", "config": PX, "fallback": "block"})["id"])
    while time.time() - t0 < 120 and not all((u.get("health") or {}).get("healthy") for u in state()["upstreams"]):
        time.sleep(1)
    note(f"{n} SOCKS5 exits added, all work in {round(time.time() - t0)}s; ports of the program {len(soxstat().get('ports') or [])}, its memory {[rss(p) for p in soxpid()]} MB")

    def look(secs, what):
        lo, hi, peak, cnt, t1 = 10 ** 9, 0, 0, 0, time.time()
        while time.time() - t1 < secs:
            m = {k: int(v.split()[0]) for k, v in (z.split(":", 1) for z in open("/proc/meminfo"))}["MemAvailable"]
            lo, hi = min(lo, m), max(hi, m)
            ps = sh("pgrep", "-f", "socks.main|probe.py", check=False).stdout.split()
            peak, cnt = max(peak, sum(max(0, rss(p)) for p in ps)), max(cnt, len(ps))
            time.sleep(0.1)
        note(f"{what}: checks at once up to {cnt}, their memory {peak} MB, available memory dips by {(hi - lo) // 1024} MB; load {os.getloadavg()[0]:.1f}; holes {ehole(T.bo, t1)}")
    look(130, f"{n} SOCKS5 exits, quiet")
    t2 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    ok = settle(T.iv + T.bo, SX, 150)
    while time.time() - t2 < 200 and not all((u.get("health") or {}).get("healthy") for u in (api("GET", "state", quiet=True, tries=5) or {}).get("upstreams") or [{}]):
        time.sleep(1)
    v = bad(T.iv + T.bo, SX, t2)
    note(f"the panel restarted: the clients back in {ok}s, all exits in {round(time.time() - t2)}s; {span(v)}")
    look(65, "after the restart")
    t3 = time.time()
    pstop()
    time.sleep(100)
    st = collections.Counter(esay(u)[0] for u in ids[:10])
    note(f"the proxy of all of them died: {dict(st)} of the first ten in 100 s, events {evc(t3)}")
    pstart()
    look(40, "all of them down and back")
    for i in ids:
        api("DELETE", f"upstreams/{i}", {})
    settle(T.iv + T.bo, SX, 60)


# ---------------------------------------------------------------- скорость (Ф4.10)
def prate():
    d = T.iv[1]
    ds = T.iv + T.bo + T.ve + T.gl + T.pe
    for y in ds:
        y.halt()
    sox()
    eout(T.ivan, T.sx)
    time.sleep(8)
    for lim in (1, 5, 50):
        api("PUT", f"upstreams/{T.sx}", {"rate_down": lim, "rate_up": lim})
        time.sleep(4)
        a = nt(d.ns, "down", SITE, "4", "14", "4", secs=60).get("mbps", -1)
        b = nt(d.ns, "up", SITE, "4", "14", "4", secs=60).get("mbps", -1)
        one = nt(d.ns, "down", SITE, "1", "14", "4", secs=60).get("mbps", -1)
        res(0.6 * lim <= a <= 1.15 * lim and 0.5 * lim <= b <= 1.2 * lim, f"exit limit {lim} Mbit/s, SOCKS5", f"down {a}, up {b}, one connection down {one}")
    # предел меняют при загрузке; программа перезапущена при загрузке
    box = {}
    th = threading.Thread(target=lambda: box.update(nt(d.ns, "down", SITE, "2", "16", "8", secs=60)))
    th.start()
    time.sleep(3)
    api("PUT", f"upstreams/{T.sx}", {"rate_down": 10, "rate_up": 10})
    th.join()
    res(5 <= box.get("mbps", -1) <= 12, "the limit changed 50 → 10 during a download", box)
    api("PUT", f"upstreams/{T.sx}", {"rate_down": None, "rate_up": None})
    time.sleep(3)
    code = r'''
import socket, sys, time
s = socket.create_connection((sys.argv[1], 80), 5); s.settimeout(10); t = time.time(); s.sendall(b"GET /down HTTP/1.1\r\nHost: x.test\r\n\r\n"); n = 0
while n < 12000000: n += len(s.recv(262144))
print(round(time.time() - t, 3))
'''
    for name, uid in (("SOCKS5", T.sx), ("WireGuard", T.e1.uid)):
        eout(T.ivan, uid)
        time.sleep(8)
        got = []
        for _ in range(int(os.environ.get("SERIES", "180"))):
            p = nx(d.ns, sys.executable, "-I", "-c", code, SITE, check=False, timeout=60)
            got.append(float(p.stdout.strip() or 99))
        s = sorted(got)
        med = s[len(s) // 2]
        note(f"{len(got)} downloads of 12 MB in a row, {name}: median {med}s, worst {s[-3:]}, three times slower than the median: {[(i, g) for i, g in enumerate(got) if g > 3 * med]}")
    # сразу после толпы (32 разом): первая одиночная — DEVELOPMENT.md:1884
    eout(T.ivan, T.sx)
    time.sleep(8)
    rows = []
    for _ in range(10):
        m = nt(d.ns, "down", SITE, "32", "8", "2", secs=60).get("mbps", -1)
        a = [nt(d.ns, "down", SITE, "1", "6", "2", secs=60).get("mbps", -1) for _ in range(2)]
        rows.append((round(m), round(a[0]), round(a[1])))
    note(f"32 downloads, then one, then one more (Mbit/s), ten times: {rows}")
    eout(T.ivan, T.e1.uid)
    for z in ds:
        z.start()
    settle(evpn(T.iv), E1, 60)


def pcrowd():
    """32 загрузки разом, много кругов: бывает ли круг в разы медленнее (c5a7: один из десяти — 37 Мбит/с вместо 1770)."""
    d = T.iv[1]
    ds = T.iv + T.bo + T.ve + T.gl + T.pe
    for y in ds:
        y.halt()
    sox()
    pid = lambda: sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net", check=False).stdout.strip() if MODE != "host" else "1"  # noqa: E731

    def cnt():
        out = {}
        for f in ("snmp", "netstat"):
            ls = open(f"/proc/{pid()}/net/{f}").read().split("\n")
            for a, b in zip(ls[::2], ls[1::2]):
                out.update({k: int(v) for k, v in zip(a.split()[1:], b.split()[1:])})
        return out
    for name, uid in (("SOCKS5", T.sx), ("WireGuard", T.e1.uid)):
        eout(T.ivan, uid)
        time.sleep(8)
        rows = []
        for i in range(int(os.environ.get("ROUNDS", "40"))):
            c0 = cnt()
            m = nt(d.ns, "down", SITE, "32", "8", "2", secs=60)
            c1 = cnt()
            rows.append(m.get("mbps", -1))
            if rows[-1] < sorted(rows)[len(rows) // 2] / 3:
                x = soxstat() if name == "SOCKS5" else {}
                note(f"{name}, round {i + 1}: {m}; what grew: { {k: c1[k] - c0.get(k, 0) for k in c1 if c1[k] - c0.get(k, 0) > 0 and any(z in k for z in ('Prune', 'Drop', 'Pressure', 'Abort', 'Timeout', 'Collapse', 'Retrans', 'Reset', 'Fail', 'Overflow'))} }; program { {k: x.get(k) for k in ('mem', 'mem_peak', 'mem_low', 'tight', 'held', 'pipes', 'accepted', 'refused')} } {((x.get('exits') or {}).get(uid) or {})}")
        s = sorted(rows)
        note(f"32 downloads at once, {len(rows)} rounds, {name}: median {s[len(s) // 2]:.0f}, worst {[round(z) for z in s[:4]]}, by order {[round(z) for z in rows]}")
    eout(T.ivan, T.e1.uid)
    for z in ds:
        z.start()
    settle(evpn(T.iv), E1, 60)


def pmtufix():
    """Проба исправления: во входах — сегменты SYN по наименьшему MTU дороги туда и обратно (одна строка nft)."""
    pset()
    cs = [c for c in ("awg-router-wg", "amnezia-awg2") if sh("docker", "inspect", "-f", "{{.State.Pid}}", c, check=False).stdout.strip().isdigit()]
    for c in cs:
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", c).stdout.strip()
        sh("nsenter", "-t", pid, "-n", "nft", "-f", "-", input="table ip zzmss {\nchain f {\ntype filter hook forward priority -150; policy accept;\ntcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n}\n}\n")
    note(f"the line is in {cs}")
    pmtu()


def pclient126():
    """1.26.0: прокси на устройстве клиента этого же VPN — выходом."""
    k = api("POST", "users", {"name": "Petr"})["public_key"]
    d = Dev("petr", "awg")
    T.devs["petr"] = d
    d.key = k
    d.configure(api("GET", f"users/{q(k)}/config")["conf"])
    api("PUT", f"clients/{q(k)}", {"outbound": f"up:{T.e1.uid}"})
    ip = re.search(r"^Address *= *([^/,\s]+)", d.conf, re.M).group(1)
    nx(d.ns, "ip", "route", "replace", "1.1.1.1/32", "dev", d.dev)
    f = f"{W}/px2.json"
    open(f, "w").write("{}")
    spawn(d.ns, sys.executable, "-I", f"{HERE}/px.py", ip, "1080", "dvu", "dvp", f, ip)
    time.sleep(8)
    x = api("POST", "upstreams", {"name": "px-dev", "config": f"socks5://dvu:dvp@{ip}:1080", "fallback": "block"})["id"]
    t = ewait(x, True, 60)
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{x}"})
    time.sleep(8)
    a = nx(T.iv[0].ns, sys.executable, "-I", "-c", LANGET, SITE, "x.test", check=False).stdout.split()
    note(f"1.26.0, the proxy runs on a client's device: works in {t}s, the card {esay(x)}; another client through it: [bytes, s, segment] {a}")


def pmtu2():
    """Компьютер за роутером: сайт из правила по имени (ведёт посредник) — через туннель и «Напрямую»; тот же сайт без правила."""
    for d in T.iv[:2]:
        lan = lanfor(d)
        try:
            for title, body in (("the rule's site by name, exit AmneziaWG", {"outbound": T.up1, "rules_mode": "custom", "rules": T.rules}),
                                ("the rule's site by name, Direct", {"outbound": T.up1, "rules_mode": "custom", "rules": [{"lists": [T.ldom], "outbound": "direct", "enabled": True}]}),
                                ("no rule, exit WireGuard", {"outbound": T.up1, "rules_mode": "custom", "rules": []})):
                api("PUT", f"clients/{q(T.ivan)}", body)
                time.sleep(9)
                a = nx(lan, sys.executable, "-I", "-c", LANGET, RNAME, "rule.t.test", check=False).stdout.split()
                c = nx(d.ns, sys.executable, "-I", "-c", LANGET, RNAME, "rule.t.test", check=False).stdout.split()
                res(bool(a) and int(a[0]) > 3000000, f"{d.proto}: a computer behind a router: {title}", f"[bytes, s, segment] {a}; the router itself {c}")
        finally:
            sh("ip", "netns", "del", lan, check=False)
            nx(d.ns, "iptables", "-t", "nat", "-F", "POSTROUTING", check=False)
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1, "rules_mode": "global"})


def snap4(where):
    """Окна и скорости соединений данных в трёх сетях: маршрутизатор, прокси (de), сайт (ds). Считается, адресов не печатает."""
    out = {}
    rp = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net", check=False).stdout.strip() if MODE != "host" else "1"
    for name, pre in (("router", ["nsenter", "-t", rp, "-n"]), ("proxy", ["ip", "netns", "exec", "de"]), ("client", ["ip", "netns", "exec", where])):
        t = subprocess.run([*pre, "ss", "-tinmH", "state", "established"], capture_output=True, text=True).stdout.split("\n")
        rows = []
        for a, b in zip(t, t[1:]):
            if not a or a[0] in " \t" or not b[:1] in (" ", "\t"):
                continue
            w = a.split()
            f = dict(re.findall(r"(\w+):([\d.]+)", b))
            m = re.search(r"skmem:\(r(\d+),rb(\d+),t(\d+),tb(\d+)", b)
            rows.append({"to": w[3].rsplit(":", 1)[-1] if len(w) > 3 else "?", "from": w[2].rsplit(":", 1)[-1], "rq": int(w[0]), "sq": int(w[1]), "cwnd": f.get("cwnd"), "rtt": f.get("rtt"), "ato": f.get("ato"), "wnd": f.get("snd_wnd"), "rwnd": f.get("rcv_wnd"),
                         "rss": f.get("rcv_ssthresh"), "rsp": f.get("rcv_space"), "un": f.get("unacked"), "minrtt": f.get("minrtt"), "sent": int(f.get("bytes_acked", 0)), "got": int(f.get("bytes_received", 0)), "m": m.groups() if m else None,
                         "lim": re.findall(r"(\w+_limited:[\w.]+(?:\([\d.]+%\))?)", b), "bbr": (re.findall(r"bbr:\(([^)]*)\)", b) or [""])[0], "rate": (re.findall(r"delivery_rate (\S+)", b) or [""])[0]})
        rows.sort(key=lambda r: -max(r["sent"], r["got"]))
        out[name] = (len(rows), [r for r in rows if max(r["sent"], r["got"]) > 200000][:4])
    return out


def pcrowd2():
    """Медленный круг: что в этот миг с окнами у маршрутизатора, прокси и клиента."""
    import threading
    d = T.iv[1] if len(T.iv) > 1 else T.iv[0]
    ds = [y for y in T.iv + T.bo + T.ve + T.gl + T.pe if y is not d]
    for y in ds:
        y.halt()
    sox()
    note(f"sockets: tcp_mem {open('/proc/sys/net/ipv4/tcp_mem').read().split()} rmem {open('/proc/sys/net/ipv4/tcp_rmem').read().split()} wmem {open('/proc/sys/net/ipv4/tcp_wmem').read().split()} cc in the proxy {nx('de', 'sysctl', '-n', 'net.ipv4.tcp_congestion_control', check=False).stdout.strip()}, kernel {os.uname().release}")
    eout(T.ivan, T.sx)
    time.sleep(8)
    rows, shown, good = [], 0, 0
    for i in range(int(os.environ.get("ROUNDS", "60"))):
        got = {}

        def look():
            for t in (3.5, 6.5):
                time.sleep(3.3)
                try:
                    got[t] = (snap4(d.ns), open("/proc/net/sockstat").read().split("\n")[1])
                except Exception as e:  # noqa: BLE001
                    got[t] = repr(e)[:200]
        th = threading.Thread(target=look)
        th.start()
        m = nt(d.ns, "down", SITE, "32", "8", "2", secs=60)
        th.join()
        rows.append(m.get("mbps", -1))
        slow = len(rows) > 2 and rows[-1] < sorted(rows)[len(rows) // 2] / 3
        if (slow and shown < 5) or (not slow and good < 1 and i > 2):
            shown, good = shown + slow, good + (not slow)
            for t, g in got.items():
                if isinstance(g, str):
                    note(f"{'SLOW' if slow else 'usual'} round {i + 1} {m}: {g}")
                    continue
                note(f"{'SLOW' if slow else 'usual'} round {i + 1} at {t}s {m}; {g[1]}")
                for k, v in g[0].items():
                    for r in v[1][:3]:
                        note(f"   {k} ({v[0]}): {r}")
    s = sorted(rows)
    note(f"32 downloads at once, {len(rows)} rounds, SOCKS5: median {s[len(s) // 2]:.0f}, slower than a third {sum(x < s[len(s) // 2] / 3 for x in s)}, by order {[round(z) for z in rows]}")


def pcrowd3():
    """То же, но прокси стенда не копит гигабайт: его очередь приёма — до 2 МБ (в жизни он на другой машине)."""
    sox()
    note(nx("de", "sysctl", "-w", "net.ipv4.tcp_rmem=4096 131072 2097152", check=False).stdout.strip())
    pcrowd2()


def pcrowd126():
    pcrowd2()


def pmtufix2():
    """Та же проба исправления — для сайтов из правил по имени."""
    for c in ("awg-router-wg", "amnezia-awg2"):
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", c, check=False).stdout.strip()
        if pid.isdigit():
            sh("nsenter", "-t", pid, "-n", "nft", "-f", "-", input="table ip zzmss {\nchain f {\ntype filter hook forward priority -150; policy accept;\ntcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n}\n}\n")
    pmtu2()


def psmall():
    """Прокси, сайт и клиенты стенда стоят на том же сервере: их очереди TCP — небольшие (в жизни они на других машинах)."""
    sox()
    for n in ["ds", "de"] + [d.ns for d in T.iv + T.bo]:
        for k, v in (("rmem", "4096 131072 1048576"), ("wmem", "4096 16384 1048576")):
            nx(n, "sysctl", "-qw", f"net.ipv4.tcp_{k}={v}", check=False)


def pkinds():
    """Где стоит прокси: на этом же сервере (127.0.0.1, внешний адрес сервера, мост Docker), по имени (и имя переехало), по IPv6."""
    pset()
    f = f"{W}/px3.json"
    open(f, "w").write("{}")
    who = T.iv[1]
    ps = []

    def exit_(title, cfg, need, secs=50):
        x = api("POST", "upstreams", {"name": "px-kind", "config": cfg, "fallback": "block"}, quiet=True)
        if not x:
            return res(not need, f"{title}: the exit is refused at once", "")
        x = x["id"]
        t = ewait(x, True, secs)
        eout(T.ivan, x)
        time.sleep(4)
        t0 = time.time()
        time.sleep(6)
        got = {k: sum(1 for e in seen.of({d.tag for d in T.iv}, t0) if e[2] == k) for k in "tuhn"}
        ok = got["t"] > 5 and t is not None
        res(ok == need, f"{title}: {'works' if need else 'does not work, and the card says so'}", f"up in {t}s, the card {esay(x)}, udp {eudp(x)}, arrivals by kind {got}")
        return x

    def drop(x):
        eout(T.ivan, P.a)
        settle(T.iv, SX, 40)
        if x:
            api("DELETE", f"upstreams/{x}", {"replace": f"up:{P.a}"})
    # на этом же сервере
    for title, ip, need in (("a proxy on this server, 127.0.0.1", "127.0.0.1", MODE == "host"), ("a proxy on this server, its own address", "198.51.101.1", True), ("a proxy on this server, the Docker bridge", "172.17.0.1", True)):
        p = subprocess.Popen([sys.executable, "-I", f"{HERE}/px.py", ip, "1083", "dvu", "dvp", f, "0.0.0.0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ps.append(p)
        time.sleep(1)
        sh("iptables", "-w", "-I", "INPUT", "-p", "tcp", "--dport", "1083", "-j", "ACCEPT")
        sh("iptables", "-w", "-I", "INPUT", "-p", "udp", "-d", ip, "-j", "ACCEPT")
        x = exit_(title, f"socks5://dvu:dvp@{ip}:1083", need)
        drop(x)
        p.kill()
        sh("iptables", "-w", "-D", "INPUT", "-p", "tcp", "--dport", "1083", "-j", "ACCEPT")
        sh("iptables", "-w", "-D", "INPUT", "-p", "udp", "-d", ip, "-j", "ACCEPT")
    # по имени; имя переехало на другой адрес
    p1 = spawn("de", sys.executable, "-I", f"{HERE}/px.py", "198.51.101.11", "1084", "dvu", "dvp", f, "198.51.101.11")
    hosts = lambda ip: sh("docker", "exec", "awg-router", "sh", "-c", f"grep -v px.test /etc/hosts > /tmp/h; echo '{ip} px.test' >> /tmp/h; cat /tmp/h > /etc/hosts")  # noqa: E731
    hosts("198.51.101.11")
    time.sleep(1)
    x = exit_("a proxy by name", "socks5://dvu:dvp@px.test:1084", True)
    if x:
        hosts("198.51.101.12")
        p2 = spawn("de", sys.executable, "-I", f"{HERE}/px.py", "198.51.101.12", "1084", "dvu", "dvp", f, "198.51.101.12")
        p1.kill()
        t0 = time.time()
        time.sleep(3)
        got = None
        while time.time() - t0 < 200 and got is None:
            t1 = time.time()
            time.sleep(2)
            if len([e for e in seen.of({who.tag}, t1) if e[2] == "t"]) > 2:
                got = round(time.time() - t0)
        res(got is not None, "the name of the proxy moved to another address, the old one is dead", f"the clients are back in {got}s; the card {esay(x)}")
        drop(x)
        p2.kill()
    p1.kill()
    # IPv6
    sh("ip", "-6", "addr", "add", "fd00:9::1/64", "dev", "deh", "nodad", check=False)
    nx("de", "ip", "-6", "addr", "add", "fd00:9::13/64", "dev", "eth0", "nodad", check=False)
    p6 = spawn("de", sys.executable, "-I", f"{HERE}/px.py", "fd00:9::13", "1085", "dvu", "dvp", f, "198.51.101.13", log=f"{W}/px6.err")
    time.sleep(2)
    x = exit_("a proxy at an IPv6 address", "socks5://dvu:dvp@[fd00:9::13]:1085", MODE == "host")
    drop(x)
    p6.kill()
    note(f"proxy over IPv6 said: {open(f'{W}/px6.err').read()[-300:]}")


def pkill1():
    """Программа выходов проработала полминуты и убита — пять раз: через сколько снова интернет (DEVELOPMENT: 0,6–1,1 с)."""
    pset()
    rows, ds = [], T.iv + T.bo
    for _ in range(5):
        time.sleep(30)
        t0 = time.time()
        for z in soxpid():
            os.kill(z, signal.SIGKILL)
        time.sleep(15)
        settle(ds, SX, 40)
        rows.append((max(ehole(ds, t0).values()), len(bad(ds, SX, t0))))
    res(max(r[0] for r in rows) < 4 and not any(r[1] for r in rows), "the program killed after half a minute of work: [the longest hole, s; past the exit]", rows)

