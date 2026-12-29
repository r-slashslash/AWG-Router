"""ВРЕМЕННЫЙ стенд проверки Я, часть 12 (оптимизация): сколько ест панель и с какой скоростью ходит клиент — 1.26.0 и 1.27.0 одним и тем же прибором.
Root, одноразовая машина GitHub (одно ядро) или тестовый VPS.  OLD=1 — стоит 1.26.0.  MODE=container|host
   python3 m12.py <шаг>[,<шаг>…]     шаги: base0 (до установки), idle, speed, many, polls, lists, edits, low, rows, clean
Строки итога — «RESULT …» (адреса закрыты: mask)."""
import glob
import os
import sys

HERE12 = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, f"{HERE12}/../s32f")
os.environ.setdefault("CLI_KERNEL", "0")
import dv  # noqa: E402
from dv import *  # noqa: E402,F403
from dv import T, api, q, sh, nx, note, res, say, W, SITE, DNS, DIR, MODE, Dev, Exit, spawn, state, mask, env, Api  # noqa: E402

OLD = os.environ.get("OLD") == "1"
S1, S2 = "198.51.100.86", "198.51.100.87"           # сайты nt12: порт 80, имя — в заголовке Host
CG = "/sys/fs/cgroup"
IDLE = int(os.environ.get("IDLE", "120"))
SEC = os.environ.get("SECS", "8")


def rd(p):
    try:
        with open(p) as f:
            return f.read()
    except OSError:
        return ""


def groups():
    """{имя: папка cgroup} — контейнеры, Docker, службы туннелей, всё остальное вычитанием."""
    out = {}
    for ln in sh("docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}", check=False).stdout.split("\n"):
        if " " in ln:
            i, n = ln.split()
            d = next(iter(glob.glob(f"{CG}/**/docker-{i}.scope", recursive=True) or glob.glob(f"{CG}/docker/{i}")), None)
            if d:
                out[n] = d
    for n in ("docker.service", "containerd.service", "awg-quick@awg0.service", "awg-router-wg.service"):
        d = next(iter(glob.glob(f"{CG}/system.slice/**/{n}", recursive=True)), None)
        if d:
            out[n] = d
    return out


def usage(d):
    m = re.search(r"usage_usec (\d+)", rd(d + "/cpu.stat"))
    return int(m[1]) if m else 0


def procs_of():
    """Живые программы панели: [(имя, pid, PSS КБ, мкс процессора со смертью детей)]."""
    out = []
    tick = os.sysconf("SC_CLK_TCK")
    for p in glob.glob("/proc/[0-9]*"):
        a = rd(p + "/cmdline").split("\0")
        t = " ".join(a)
        if "nsenter" in a[0] or "m12.py" in t or "/dv/" in t or "/awgr25/" in t:
            continue
        n = next((x for x in ("app.main", "sniproxy.py", "dnsproxy.py", "socksout.py", "app.socksinput", "app.socksstart", "hev-socks5-tunnel", "amneziawg-go", "dockerd",
                              "containerd-shim", "docker-proxy", "/usr/bin/containerd", "router.sh", "start.sh", "dumb-init", "tail -f") if x in t), None)
        if not n:
            continue
        m = re.search(r"^Pss:\s+(\d+)", rd(p + "/smaps_rollup"), re.M)
        s = rd(p + "/stat").rsplit(")", 1)[-1].split()
        if m and len(s) > 14:
            out.append((n, int(p[6:]), int(m[1]), sum(map(int, s[11:15])) * 1000000 // tick))
    return out


def snap():
    st = rd("/proc/stat")
    cpu = [int(x) for x in st.split("\n")[0].split()[1:9]]
    disk = sum(int(ln.split()[9]) for ln in rd("/proc/diskstats").split("\n") if re.search(r" (sd[a-z]|vd[a-z]|nvme\d+n\d+) ", ln))
    return {"t": time.time(), "busy": sum(cpu) - cpu[3] - cpu[4], "all": sum(cpu), "forks": int(re.search(r"processes (\d+)", st)[1]),
            "ctx": int(re.search(r"ctxt (\d+)", st)[1]), "cg": {n: usage(d) for n, d in groups().items()}, "disk": disk * 512,
            "io": {n: sum(int(x) for x in re.findall(r"wbytes=(\d+)", rd(d + "/io.stat"))) for n, d in groups().items()}}


def mem_now():
    mi = {k: int(v) // 1024 for k, v in re.findall(r"^(\w+):\s+(\d+) kB", rd("/proc/meminfo"), re.M)}
    by = {}
    for n, _, pss, _ in procs_of():
        by[n] = by.get(n, 0) + pss
    cg = {}
    for n, d in groups().items():
        ms = dict(re.findall(r"^(\w+) (\d+)$", rd(d + "/memory.stat"), re.M))
        cg[n] = [round(int(rd(d + "/memory.current") or 0) / 2**20, 1), round(int(ms.get("anon", 0)) / 2**20, 1), round((int(ms.get("kernel", 0)) or int(ms.get("slab", 0))) / 2**20, 1)]
    return mi, {k: round(v / 1024, 1) for k, v in sorted(by.items(), key=lambda x: -x[1])}, cg


def idle(tag, secs=None):
    """Покой: процессор по контейнерам и всего, рождённые процессы, запись на диск, память."""
    secs = secs or IDLE
    time.sleep(12)
    a = snap()
    time.sleep(secs)
    b = snap()
    dt = b["t"] - a["t"]
    cpu = {n: round((b["cg"][n] - a["cg"][n]) / dt / 1e4, 2) for n in b["cg"] if n in a["cg"]}
    mi, pss, cg = mem_now()
    note(f"{tag}: idle {dt:.0f}s: busy {100 * (b['busy'] - a['busy']) / max(1, b['all'] - a['all']):.2f}% of {os.cpu_count()} core(s); % of one core by group {cpu}; "
         f"processes born {60 * (b['forks'] - a['forks']) / dt:.0f} a minute; switches {(b['ctx'] - a['ctx']) / dt:.0f}/s; disk written {(b['disk'] - a['disk']) / dt * 60 / 1024:.0f} KB a minute"
         f" {({n: round((v - a['io'].get(n, 0)) / dt * 60 / 1024) for n, v in b['io'].items() if v - a['io'].get(n, 0) > 0})}")
    note(f"{tag}: memory: used {mi['MemTotal'] - mi['MemAvailable']} of {mi['MemTotal']} MB, available {mi['MemAvailable']}, slab {mi['Slab']}, page tables {mi.get('PageTables')}; PSS, MB {pss} together {round(sum(pss.values()), 1)}; "
         f"containers [all, anon, kernel], MB {cg}")


# ---------------------------------------------------------------- состав
def nt12(ns, *a, host="other.test", secs=60):
    pre = ["env", f"HOSTHDR={host}"] if a[0] in ("down", "ttfb") else []          # остальному имя сайта мешает: оно шлёт запрос вместо отдачи
    try:
        return json.loads(nx(ns, *pre, f"{W}/nt12", *map(str, a), check=False, timeout=secs).stdout.strip().split("\n")[-1] or "{}")
    except (ValueError, subprocess.TimeoutExpired):
        return {}


def lay():
    if getattr(T, "laid", False):
        return
    T.devs, T.iv, T.bo, T.ve, T.gl, T.pe, T.laid = {}, [], [], [], [], [], True
    dv.lay_net()
    shutil.copy(f"{HERE12}/nt12", f"{W}/nt12")
    os.chmod(f"{W}/nt12", 0o755)
    for a in (S1, S2):
        nx("ds", "ip", "addr", "add", f"{a}/24", "dev", "eth0")
    spawn("ds", f"{W}/nt12", "site", S1, S2)
    spawn("ds", f"{W}/nt12", "sink")
    spawn("de", f"{W}/nt12", "proxy", "198.51.101.13", "1080", "dvuser", "dvpass")


def healthy(*uids, secs=90):
    t = time.time()
    while time.time() - t < secs:
        h = {u["id"]: (u.get("health") or {}).get("healthy") for u in state()["upstreams"]}
        if all(h.get(i) for i in uids):
            return round(time.time() - t, 1)
        time.sleep(1)
    return None


def client(tag, proto="awg", **pol):
    body = {"name": tag} if OLD or proto == "awg" else {"name": tag, "proto": proto}
    if not OLD:
        off = [p for p in (proto,) if p not in state()["protos_on"]]
        if off:
            body["turn_on"] = off
    r = api("POST", "users", body)
    if pol:
        api("PUT", f"clients/{q(r['public_key'])}", pol)
    d = Dev(tag, proto)
    d.key = r["public_key"]
    c = api("GET", f"users/{q(d.key)}/config", tries=5)
    if proto == "socks":
        d.sk = (d.host, c["port"], c["login"], c["password"])
    else:
        for _ in range(3):
            d.configure(c["conf"])
            for _ in range(20):
                if nt12(d.ns, "ttfb", S1, 1, 1, "q", secs=10).get("n") or d.hs():
                    return d
                time.sleep(1)
    return d


def full():
    """Три выхода, DNS панели, правило по сайтам."""
    if getattr(T, "full", False):
        return
    lay()
    T.e1, T.e2 = Exit(1, False).add("block"), Exit(2, True).add("block")
    T.sx = api("POST", "upstreams", {"name": "dv-sox", "config": "socks5://dvuser:dvpass@198.51.101.13:1080", "fallback": "block"})["id"]
    api("PUT", "server", {"client_dns": [DNS], "panel_dns": True, "panel_dns_enc": "plain", "confirm": True}, quiet=True)
    T.ldom = api("POST", "lists", {"kind": "domains", "source": "sy.test", "name": "sy"})["id"]
    note(f"the exits work in {healthy(T.e1.uid, T.e2.uid, T.sx)}s; engine {json.dumps(state().get('awg_engine'))[:300]}")
    T.full = True


# ---------------------------------------------------------------- шаги
SLICE = os.environ.get("SLICE") == "1"          # контейнеры и службы туннелей — в одной группе vps.slice: ей можно дать память маленького VPS
VPSL = f"{CG}/vps.slice"


def base0():
    if SLICE:
        p = "/etc/docker/daemon.json"
        cur = json.loads(rd(p) or "{}")
        note(f"docker's settings before: {cur}")
        cur.pop("cgroup-parent", None)
        cur = {**cur, "cgroup-parent": "vps.slice", "exec-opts": ["native.cgroupdriver=systemd"]}
        with open(p, "w") as f:
            json.dump(cur, f)
        for u in ("awg-quick@.service", "awg-router-wg.service"):
            os.makedirs(f"/etc/systemd/system/{u}.d", exist_ok=True)
            with open(f"/etc/systemd/system/{u}.d/12.conf", "w") as f:
                f.write("[Service]\nSlice=vps.slice\n")
        sh("systemctl", "daemon-reload")
        sh("systemctl", "restart", "docker", timeout=120)
    note(f"machine: {os.cpu_count()} core(s), kernel {os.uname().release}, docker {sh('docker', 'version', '-f', '{{.Server.Version}}', check=False).stdout.strip()}, "
         f"cpu {re.search(r'model name.*: (.*)', rd('/proc/cpuinfo'))[1]}")
    idle("nothing installed")


def idle_():
    idle("fresh install, no clients")
    lay()
    T.a = client("m12a")
    note(f"a client connects: {nt12(T.a.ns, 'ttfb', S1, 1, 5, 'q')}")
    idle("one AmneziaWG client")
    full()
    api("PUT", f"clients/{q(T.a.key)}", rule12(T.sx, f"up:{T.e1.uid}"))
    time.sleep(12)
    idle("three exits, DNS, a rule by site")
    if not OLD:
        T.w, T.s = client("m12w", "wg"), client("m12s", "socks")
        idle("and the servers WireGuard and SOCKS5")


ROADS = []


def rule12(uid, default="direct"):
    """Своё правило клиента: сайт sy.test — в выход; список без правил панель удаляет сама — завести снова."""
    if T.ldom not in {x["id"] for x in state()["lists"]}:
        T.ldom = api("POST", "lists", {"kind": "domains", "source": "sy.test", "name": "sy"})["id"]
    return {"outbound": default, "rules_mode": "custom", "rules": [{"lists": [T.ldom], "outbound": f"up:{uid}", "enabled": True}]}


def cpu_of(fn):
    a = snap()
    r = fn()
    b = snap()
    return r, 100 * (b["busy"] - a["busy"]) / max(1, b["all"] - a["all"])


def road(d, name, ip, host, pol, tag):
    api("PUT", f"clients/{q(d.key)}", pol)
    for _ in range(40):
        time.sleep(1)
        if nt12(d.ns, "ttfb", ip, 1, 1, "q", host=host, secs=10).get("n"):
            break
    time.sleep(2)
    row = {}
    for w in ("down",) if "by name" in name else ("down", "up"):
        for n in (1, 8, 32):
            r, c = cpu_of(lambda w=w, n=n: nt12(d.ns, w, ip, n, SEC, 2, host=host))
            row[f"{w}×{n}"] = f"{r.get('mbps', -1):.0f}@{c:.0f}%"
    tt = nt12(d.ns, "ttfb", ip, 1, 15, "q", host=host)
    t = time.time()
    cc, c2 = cpu_of(lambda: nt12(d.ns, "ttfb", ip, 32, 60, "q", host=host))
    note(f"{tag}: {name}: Mbit/s@busy {row}; first byte ms {tt.get('p50')}/{tt.get('p90')}/{tt.get('max')}; 32 connections at once, 60 times: {(cc.get('n') or 0) / max(0.01, time.time() - t):.0f} a second@{c2:.0f}%, first byte ms {cc.get('p50')}/{cc.get('p90')}/{cc.get('max')} bad {cc.get('bad')}")


def plain(d, tag):
    """Звонки и игры: задержка в покое, под загрузкой соседних потоков, поток мелких пакетов."""
    api("PUT", f"clients/{q(d.key)}", {"outbound": "direct"})
    time.sleep(8)
    calm = nt12(d.ns, "ping", S1, 6, 20)
    box = {}
    th = threading.Thread(target=lambda: box.update(nt12(d.ns, "down", S1, 4, 9, 2)))
    th.start()
    time.sleep(2)
    busy = nt12(d.ns, "ping", S1, 5, 20)
    th.join()
    u = nt12(d.ns, "udp", S1, 4, 0, 200, 6)
    un = nt12(d.ns, "udpnew", S1, 2000, 6)
    note(f"{tag}: Direct: ping ms calm {calm.get('p50')}/{calm.get('p95')}/{calm.get('max')}, under a download of {box.get('mbps')} Mbit/s {busy.get('p50')}/{busy.get('p95')}/{busy.get('max')}; "
         f"UDP echo of 200 bytes, a window of 64: {u.get('pps')} a second, loss {u.get('loss')}; each datagram a new flow, 2000/s: {un.get('pps')} back, loss {un.get('loss')}")


def speed():
    full()
    d = getattr(T, "a", None) or client("m12a")
    T.a = d
    up = lambda u: {"outbound": f"up:{u}", "rules_mode": "inherit", "rules": []}  # noqa: E731
    for k in range(int(os.environ.get("ROUNDS", "2"))):
        tag = f"round {k + 1}"
        plain(d, tag)
        road(d, "Direct", S1, "other.test", {"outbound": "direct", "rules_mode": "inherit", "rules": []}, tag)
        road(d, "an exit AmneziaWG", S1, "other.test", up(T.e2.uid), tag)
        road(d, "an exit WireGuard", S1, "other.test", up(T.e1.uid), tag)
        road(d, "an exit SOCKS5", S1, "other.test", up(T.sx), tag)
        rule = rule12(T.e1.uid)
        road(d, "a site of a rule by name, exit WireGuard", S1, "sy.test", rule, tag)
        road(d, "a site not in the rule, Direct", S2, "other.test", rule, tag)
        if not OLD and k == 0:
            w = getattr(T, "w", None) or client("m12w", "wg")
            T.w = w
            plain(w, tag + " WireGuard client")
            road(w, "WireGuard client: Direct", S1, "other.test", {"outbound": "direct", "rules_mode": "inherit", "rules": []}, tag)
            road(w, "WireGuard client: an exit WireGuard", S1, "other.test", up(T.e1.uid), tag)
    note(f"after the speed: {mem_now()[1]}")


def roads():
    """Туннели по кругу, ROUNDS раз: «Напрямую», выход AmneziaWG, выход WireGuard, сайт из правила; мелкие пакеты. 1.27.0 — с разными включёнными серверами
    (после обновления — AmneziaWG и WireGuard; все три; один AmneziaWG; снова как после обновления)."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    up = lambda u: {"outbound": f"up:{u}", "rules_mode": "inherit", "rules": []}  # noqa: E731
    med = lambda v: sorted(v)[len(v) // 2]  # noqa: E731
    few = os.environ.get("FEW") == "1"          # VPS: без толпы загрузок — память стенда и раннера на 961 МБ кончается раньше, чем у людей
    for sets in ([("one server", None, None)] if OLD else [("AWG+WG", True, False), ("AWG+WG+SOCKS", True, True), ("AWG only", False, False), ("AWG+WG again", True, False)][::2 if few else 1]):
        if not OLD:
            if sets[2] and not getattr(T, "s", None):
                T.s = client("m12s", "socks")
            dv.setp("wg", sets[1])
            dv.setp("socks", sets[2])
            time.sleep(15)
        got = collections.defaultdict(list)
        for k in range(int(os.environ.get("ROUNDS", "5"))):
            for name, pol, host in (("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}, "other.test"), ("exit AWG", up(T.e2.uid), "other.test"), ("exit WG", up(T.e1.uid), "other.test"), ("site by name, exit WG", None, "sy.test")):
                api("PUT", f"clients/{q(d.key)}", pol or rule12(T.e1.uid), tries=5)
                for _ in range(40):
                    time.sleep(1)
                    if nt12(d.ns, "ttfb", S1, 1, 1, "q", host=host, secs=10).get("n"):
                        break
                time.sleep(3)
                for w, n in ((("down", 1), ("down", 8), ("down", 32)) if "name" in name else (("down", 1), ("down", 8), ("up", 1), ("up", 8))):
                    if few and n > 1:
                        continue
                    got[f"{name} {w}×{n}"].append(round(nt12(d.ns, w, S1, n, 7, 2, host=host).get("mbps") or 0))
                    time.sleep(1)
                if name == "Direct":
                    got["UDP echo 200 bytes, a second"].append(nt12(d.ns, "udp", S1, 4, 0, 200, 5).get("pps"))
        note(f"roads, {sets[0]}, protos on {state().get('protos_on')}: medians { {k: med(v) for k, v in got.items()} }")
        note(f"roads, {sets[0]}: all {dict(got)}; available {mem_now()[0]['MemAvailable']} MB")


def dips():
    """Замирает ли загрузка: четыре соединения, байты клиента раз в 0,1 с — в покое, при правках чужого клиента, при «Применить заново», с большим списком."""
    import random
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    b = client("m12d", outbound="direct")
    rnd = random.Random(7)
    api("PUT", f"clients/{q(d.key)}", {"outbound": f"up:{T.e1.uid}", "rules_mode": "inherit", "rules": []})
    time.sleep(8)
    for big in (False, True):
        if big:
            nets = set()
            while len(nets) < 50000:
                nets.add(f"{rnd.randrange(11, 172)}.{rnd.randrange(256)}.{rnd.randrange(256)}.0/24")
            r = api("POST", "lists", {"kind": "manual", "source": "\n".join(sorted(nets)), "name": "nbig"})
            api("PUT", "routing", {"default": "direct", "rules": [{"lists": [r["id"]], "outbound": f"up:{T.e2.uid}", "enabled": True}]})
            time.sleep(15)
        for name, act in (("calm", None), ("another client edited every 2 s", lambda k: api("PUT", f"clients/{q(b.key)}", {"outbound": ("direct", "block", f"up:{T.e2.uid}")[k % 3]})),
                          ("rules applied anew every 2 s", lambda k: api("POST", "reapply", {})), ("five tabs open", None)):
            stop, got = threading.Event(), []
            fd = os.open(f"/proc/{sh('sh', '-c', f'ip netns pids {d.ns} | head -1').stdout.strip()}/net/dev", os.O_RDONLY)

            def look(stop=stop, got=got, fd=fd):
                last = None
                while not stop.wait(0.1):
                    m = re.search(rf"{d.dev}:\s*(\d+)", os.pread(fd, 65536, 0).decode())
                    v = int(m[1]) if m else 0
                    if last is not None:
                        got.append((time.time(), v - last))
                    last = v
            tabs = []
            if name == "five tabs open":
                def tab(stop=stop):
                    a, tag = Api(), ""
                    while not stop.wait(3):
                        tag = (a("GET", "state", quiet=True) or {}).get("tag", tag)
                tabs = [threading.Thread(target=tab) for _ in range(5)]
            box = {}
            th = threading.Thread(target=lambda box=box: box.update(nt12(d.ns, "down", S1, 4, 26, 2, secs=60)))
            lk = threading.Thread(target=look)
            th.start()
            lk.start()
            [x.start() for x in tabs]
            time.sleep(4)
            t0 = time.time()
            k = 0
            while time.time() - t0 < 20:
                if act:
                    act(k)
                    k += 1
                time.sleep(2)
            t1 = time.time()
            th.join()
            stop.set()
            lk.join()
            os.close(fd)
            v = [x for t, x in got if t0 <= t <= t1]
            med = sorted(v)[len(v) // 2]
            run = worst = 0
            for x in v:
                run = run + 1 if x < med * 0.2 else 0
                worst = max(worst, run)
            note(f"{'a list of 50 000 networks, ' if big else ''}{name}: {box.get('mbps')} Mbit/s; per 0.1 s: median {med * 80 / 1e6:.0f} Mbit/s, least {min(v) * 80 / 1e6:.0f}; below a fifth {sum(x < med * 0.2 for x in v)} of {len(v)}, the longest stop {worst / 10:.1f}s")
    api("PUT", "routing", {"default": "direct", "rules": []})
    b.down()


def small():
    """Мелкие пакеты и MTU 1280 (телефон), клиент с ограничением скорости — на одном ядре."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    for name, pol in (("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}), ("exit WireGuard", {"outbound": f"up:{T.e1.uid}", "rules_mode": "inherit", "rules": []}), ("exit SOCKS5", {"outbound": f"up:{T.sx}", "rules_mode": "inherit", "rules": []})):
        api("PUT", f"clients/{q(d.key)}", pol)
        time.sleep(8)
        u = [nt12(d.ns, "udp", S1, 8, 0, 100, 6) for _ in range(2)]
        nx(d.ns, "ip", "link", "set", d.dev, "mtu", "1280")
        r = {w: nt12(d.ns, w, S1, 4, SEC, 2).get("mbps") for w in ("down", "up")}
        nx(d.ns, "ip", "link", "set", d.dev, "mtu", "1420")
        note(f"{name}: UDP of 100 bytes there and back {[(x.get('pps'), x.get('loss')) for x in u]}; MTU 1280 at the client, four connections {r}")
    api("PUT", f"clients/{q(d.key)}", {"outbound": "direct", "rules_mode": "inherit", "rules": []})
    lk = d.key
    api("PUT", f"limits/{q(lk)}", {"rate_down": "50", "rate_up": "20"})
    time.sleep(8)
    for n in (1, 8):
        a = snap()
        x, y = nt12(d.ns, "down", S1, n, 10, 2).get("mbps"), nt12(d.ns, "up", S1, n, 10, 2).get("mbps")
        b = snap()
        note(f"a client limited to 50/20 Mbit/s, {n} connections: down {x}, up {y}; busy {100 * (b['busy'] - a['busy']) / max(1, b['all'] - a['all']):.0f}%")
    p = {}
    th = threading.Thread(target=lambda: p.update(nt12(d.ns, "ping", S1, 6, 20)))
    dl = threading.Thread(target=lambda: nt12(d.ns, "down", S1, 8, 9, 2))
    dl.start()
    time.sleep(2)
    th.start()
    th.join()
    dl.join()
    note(f"the limited client's own ping under its download, ms: {p.get('p50')}/{p.get('p95')}/{p.get('max')}")
    api("PUT", f"limits/{q(lk)}", {"rate_down": "", "rate_up": ""}, quiet=True)


KEYS = []


def many():
    """1000 клиентов в файле сервера: покой, проход, правка."""
    full()
    T.a = getattr(T, "a", None) or client("m12a")
    import base64
    n = int(os.environ.get("MANY", "1000"))
    path = dv.cfile("awg") if hasattr(dv, "cfile") else None
    text = rd(path).rstrip("\n")
    T.conf0 = getattr(T, "conf0", None) or text + "\n"
    net = re.search(r"^Address *= *(\d+\.\d+)\.", text, re.M)[1]
    text = re.sub(r"^(Address *= *[\d.]+)/\d+", r"\1/16", text, count=1, flags=re.M)
    KEYS[:] = [base64.b64encode(os.urandom(31) + bytes([4 * 7])).decode() for _ in range(n)]
    text += "".join(f"\n\n[Peer]\nPublicKey = {k}\nPresharedKey = {base64.b64encode(os.urandom(32)).decode()}\nAllowedIPs = {net}.{100 + i // 250}.{1 + i % 250}/32" for i, k in enumerate(KEYS)) + "\n"
    st = os.stat(path)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, st.st_mode & 0o777)
    t0 = time.time()
    dv.bounce("awg")
    for _ in range(120):
        time.sleep(1)
        if len(state()["clients"]) >= n and nt12(T.a.ns, "ttfb", S1, 1, 1, "q", secs=10).get("n"):
            break
    note(f"{n} clients: the server restarted, the old client is back in {time.time() - t0:.0f}s; {len(state()['clients'])} in the list")
    note(f"{n} clients: forced passes, s: {dv.pass_lens(6)}")
    idle(f"{n} clients")


def polls():
    """Открытые вкладки: 1, 5, 20 раз в 5 секунд, с отпечатком, как браузер."""
    base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/state"
    a = Api()
    a("GET", "state")
    ck = next(iter(h.cookiejar for h in a.op.handlers if hasattr(h, "cookiejar")))
    cookie = "; ".join(f"{c.name}={c.value}" for c in ck)
    for tabs in (0, 1, 5, 20):
        stop, got = threading.Event(), []

        def tab(i, stop=stop, got=got):
            tag = ""
            stop.wait(5 * i / max(1, tabs))
            while not stop.is_set():
                t = time.time()
                r = urllib.request.Request(base, headers={"Cookie": cookie, "Accept-Encoding": "gzip", "X-State-Tag": tag, "X-Speeds": "1"})
                try:
                    with urllib.request.urlopen(r, timeout=60) as f:
                        b = f.read()
                    import gzip
                    d = json.loads(gzip.decompress(b) if f.headers.get("Content-Encoding") == "gzip" else b)
                    got.append((time.time() - t, len(b), bool(d.get("same"))))
                    tag = d["tag"]
                except OSError as e:
                    got.append((time.time() - t, 0, str(e)[:40]))
                stop.wait(max(0.0, 5 - (time.time() - t)))
        th = [threading.Thread(target=tab, args=(i,), daemon=True) for i in range(tabs)]
        [x.start() for x in th]
        time.sleep(6)
        s0 = snap()
        n0 = len(got)
        time.sleep(60)
        s1 = snap()
        stop.set()
        [x.join(10) for x in th]
        g = got[n0:]
        ts = sorted(x[0] for x in g)
        note(f"{tabs} open tabs, {len(state()['clients'])} clients: panel {(s1['cg'].get('awg-router', 0) - s0['cg'].get('awg-router', 0)) / (s1['t'] - s0['t']) / 1e4:.1f}% of a core; "
             + (f"answer s {ts[len(ts) // 2]:.2f}, worst {ts[-1]:.2f}; «same» {sum(x[2] is True for x in g)} of {len(g)}; bytes {sorted(x[1] for x in g)[-1]}; errors {[x[2] for x in g if isinstance(x[2], str)][:3]}" if ts else ""))


def lists():
    """Большие списки: Россия и Китай настоящие, потом много своих сетей."""
    import random
    rnd = random.Random(5)
    ids = []
    for cc in ("ru", "cn"):
        r = api("POST", "lists", {"kind": "country", "source": cc}, quiet=True)
        if r:
            ids.append(r["id"])
    for _ in range(60):
        ls = {x["id"]: x.get("count") for x in state()["lists"]}
        if all(ls.get(i) for i in ids):
            break
        time.sleep(2)
    note(f"country lists: { {i: ls.get(i) for i in ids} }")
    for size in [0] + [int(x) for x in os.environ.get("NETS", "50000").split(",") if x]:
        if size:
            nets = set()
            while len(nets) < size:
                nets.add(f"{rnd.randrange(11, 223)}.{rnd.randrange(256)}.{rnd.randrange(256)}.0/24")
            t = time.time()
            r = api("POST", "lists", {"kind": "manual", "source": "\n".join(sorted(nets)), "name": f"n{size}"}, quiet=True)
            if not r:
                note(f"{size} nets: not accepted in one list")
                continue
            ids.append(r["id"])
            note(f"{size} nets saved in {time.time() - t:.1f}s")
        t = time.time()
        api("PUT", "routing", {"default": "direct", "rules": [{"lists": [i], "outbound": f"up:{T.e1.uid}", "enabled": True} for i in ids]})
        time.sleep(3)
        note(f"rules by {len(ids)} lists, {size} own nets: forced passes, s: {dv.pass_lens(4)}; last_error {mask(str(state()['engine']['last_error']))[:200]}; ruleset {state()['engine']['ruleset_size'] // 1024} KB")
        idle(f"rules by {len(ids)} lists, {size} own nets", 60)
    api("PUT", "routing", {"default": "direct", "rules": []})
    for i in ids:
        api("DELETE", f"lists/{i}", quiet=True)


def edits():
    """Правка → действует: выключить, включить, сменить выход — по журналу сайта."""
    d = T.a
    d.run(dv.dns_of(d.conf))
    api("PUT", f"clients/{q(d.key)}", {"outbound": "direct", "rules_mode": "inherit", "rules": []})
    dv.settle([d], dv.D, 60)
    rows = []
    for k in range(4):
        for name, pol, w in (("exit", {"outbound": f"up:{T.e1.uid}"}, dv.E1), ("Direct", {"outbound": "direct"}, dv.D), ("Block", {"outbound": "block"}, dv.NONE), ("Direct again", {"outbound": "direct"}, dv.D)):
            t = time.time()
            api("PUT", f"clients/{q(d.key)}", {**pol, "rules_mode": "inherit", "rules": []})
            a = time.time() - t
            time.sleep(4)
            ev = dv.seen.of({d.tag}, t)
            ok = w["*"]
            last = max([e[0] - t for e in ev if e[3] not in ok], default=0)
            rows.append((name, round(a, 2), round(last, 2)))
    note(f"edits with {len(state()['clients'])} clients [what, answer s, the old way seen until s]: {rows}")
    d.halt()


def rows():
    """Что панель делает за один проход: какие программы запускает (по exec, 60 с)."""
    r = sh("sh", "-c", "command -v bpftrace perf strace", check=False).stdout.split()
    note(f"tools: {r}")
    pid = next((p for n, p, _, _ in procs_of() if n == "app.main"), None)
    if not pid or not shutil.which("strace"):
        return
    p = subprocess.Popen(["strace", "-f", "-qq", "-e", "trace=execve", "-e", "signal=none", "-o", f"{W}/ex.txt", "-p", str(pid)], stderr=subprocess.DEVNULL)
    time.sleep(61)
    p.send_signal(signal.SIGINT)
    p.wait()
    c = collections.Counter()
    for ln in rd(f"{W}/ex.txt").split("\n"):
        m = re.search(r'execve\("[^"]*", \[(.*?)\]', ln)
        if m and " = 0" in ln:
            a = re.findall(r'"([^"]*)"', m[1])
            if a and a[0].endswith("nsenter"):
                a = a[a.index("--") + 1:] if "--" in a else [x for x in a[1:] if not x.startswith("-")]
                a = ["ns:" + (a[0] if a else "?")] + a[1:]
            c[mask(" ".join(a[:5]))[:80]] += 1
    note(f"programs the panel starts in 60 s ({sum(c.values())}): {dict(c.most_common(45))}")


def loss():
    """Дальний клиент: 40 мс туда-обратно, потеря 0 и 1 %."""
    full()
    T.a = getattr(T, "a", None) or client("m12a")
    sh("modprobe", "sch_netem", check=False)
    devs = [("AmneziaWG", T.a)]
    if not OLD:
        T.w = getattr(T, "w", None) or client("m12w", "wg")
        devs.append(("WireGuard", T.w))
    ups = {"Direct": ({"outbound": "direct", "rules_mode": "inherit", "rules": []}, "other.test"), "exit AmneziaWG": ({"outbound": f"up:{T.e2.uid}", "rules_mode": "inherit", "rules": []}, "other.test"),
           "exit WireGuard": ({"outbound": f"up:{T.e1.uid}", "rules_mode": "inherit", "rules": []}, "other.test"), "exit SOCKS5": ({"outbound": f"up:{T.sx}", "rules_mode": "inherit", "rules": []}, "other.test"), "site of a rule": (None, "sy.test")}
    for who, d in devs:
        for name, (pol, host) in ups.items():
            api("PUT", f"clients/{q(d.key)}", pol or rule12(T.e1.uid))
            time.sleep(7)
            out = []
            for pct in (0, 1):
                for c in (["tc", "qdisc", "replace", "dev", f"dch{d.n}", "root", "netem", "delay", "20ms", "loss", f"{pct}%", "limit", "100000"],
                          ["ip", "netns", "exec", d.ns, "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", "20ms", "loss", f"{pct}%", "limit", "100000"]):
                    sh(*c)
                time.sleep(1)
                out.append((f"{pct}%", *[nt12(d.ns, w, S1, n, SEC, 2, host=host).get("mbps") for w, n in (("down", 1), ("down", 8), ("up", 1), ("up", 8))], nt12(d.ns, "ttfb", S1, 1, 15, "q", host=host).get("p50")))
            for c in (["tc", "qdisc", "del", "dev", f"dch{d.n}", "root"], ["ip", "netns", "exec", d.ns, "tc", "qdisc", "del", "dev", "eth0", "root"]):
                sh(*c, check=False)
            note(f"40 ms, {who} client, {name} [loss, down×1, down×8, up×1, up×8 Mbit/s, first byte ms]: {out}")


def crowd():
    """Тридцать клиентов сразу: каждый просит 3 Мбит/с, рядом один звонит."""
    full()
    ds = [client(f"cr{i}") for i in range(int(os.environ.get("CROWD", "30")))]
    for name, pol in (("Direct", {"outbound": "direct"}), ("an exit WireGuard", {"outbound": f"up:{T.e1.uid}"}), ("an exit SOCKS5", {"outbound": f"up:{T.sx}"})):
        for d in ds:
            api("PUT", f"clients/{q(d.key)}", pol)
        time.sleep(8)
        got, box = [], {}
        th = [threading.Thread(target=lambda d=d: got.append(nt12(d.ns, "rate", "down", S1, 3, 20).get("mbps", 0))) for d in ds[1:]]
        s0 = snap()
        [x.start() for x in th]
        time.sleep(4)
        box = nt12(ds[0].ns, "ping", S1, 10, 20)
        [x.join() for x in th]
        s1 = snap()
        g = sorted(got)
        note(f"{len(ds) - 1} clients ask 3 Mbit/s each, {name}: got least {g[0]:.1f}, median {g[len(g) // 2]:.1f}, in all {sum(g):.0f}; a neighbour's ping ms {box.get('p50')}/{box.get('p95')}/{box.get('max')}; busy {100 * (s1['busy'] - s0['busy']) / max(1, s1['all'] - s0['all']):.0f}%")
    note(f"crowd: {mem_now()[1]}")
    for d in ds:
        api("DELETE", f"users/{q(d.key)}", quiet=True)
        d.down()


def slmem():
    """(занято без легко отдаваемого, МБ) группой vps.slice."""
    m = dict(re.findall(r"^(\w+) (\d+)$", rd(VPSL + "/memory.stat"), re.M))
    return (int(m.get("anon", 0)) + int(m.get("kernel", 0)) + int(m.get("shmem", 0)) + int(m.get("sock", 0))) // 2**20


def low():
    """Память кончается (SLICE=1): всем программам панели вместе — столько, сколько занято, и ещё LEFT МБ. Кого убивает ядро, что с клиентами, кто поднялся сам."""
    full()
    T.a = getattr(T, "a", None) or client("m12a")
    b = client("m12b", outbound="block")
    api("PUT", f"clients/{q(T.a.key)}", rule12(T.sx, f"up:{T.e1.uid}"))
    for d in (T.a, b):
        d.run(dv.dns_of(d.conf))
    dv.settle([T.a], dv.E1, 60)
    names = lambda: {(n, p) for n, p, _, _ in procs_of() if n not in ("containerd-shim", "dumb-init", "tail -f", "dockerd", "/usr/bin/containerd", "docker-proxy")}  # noqa: E731
    ins = lambda c: sh("docker", "inspect", "-f", "{{.RestartCount}} {{.State.StartedAt}} {{.State.OOMKilled}}", c, check=False).stdout.strip()  # noqa: E731
    boot0 = {c: ins(c) for c in ("awg-router", "awg-router-net", "amnezia-awg2", "awg-router-wg", "awg-router-socks")}
    note(f"before: the programs hold {slmem()} MB (without file cache); {mem_now()[1]}")
    for left in [int(x) for x in os.environ.get("LEFT", "150,80,40,15").split(",")]:
        for load in (0, 8):
            was, t0, base = names(), time.time(), slmem()
            since = sh("date", "+%s").stdout.strip()
            sh("systemctl", "set-property", "--runtime", "vps.slice", f"MemoryMax={base + left}M", "MemorySwapMax=0")
            got = {}
            if load:
                time.sleep(3)
                got = nt12(T.a.ns, "down", S2, load, 15, 2)
            tops = []
            while time.time() - t0 < 75:
                time.sleep(1)
                tops.append(slmem())
            try:
                ev = [json.dumps(x.get("msg"), ensure_ascii=False)[:120] for x in api("GET", "state", quiet=True).get("events", [])[:6]]
            except Exception as e:  # noqa: BLE001
                ev = [f"the panel does not answer: {str(e)[:80]}"]
            sh("systemctl", "set-property", "--runtime", "vps.slice", "MemoryMax=infinity")
            back = dv.settle([T.a], dv.E1, 120)
            ev2 = dv.seen.of({b.tag}, t0)
            wrong = [e for e in dv.seen.of({T.a.tag}, t0) if e[3] not in ("E1", "SX")]
            kills = [k for k in sh("sh", "-c", f"journalctl -k --since @{since} --no-pager 2>/dev/null | grep -oE 'Killed process [0-9]+ .[^)]*.' | sed 's/[0-9][0-9]*//' | sort | uniq -c | head -12", check=False).stdout.strip().split("\n") if k]
            ar = sorted(e[0] for e in dv.seen.of({T.a.tag}, t0))
            hole = max([y - x for x, y in zip([t0] + ar, ar + [time.time()])], default=0)
            res(not ev2 and not wrong, f"{left} MB more than the programs hold, for 75 s, {'a download by ' + str(load) if load else 'only small requests'}: Block — nothing, the client with an exit — only through it",
                f"held {base}, at most {max(tops)} MB; the download {got.get('mbps')} Mbit/s; killed {kills}; new programs {sorted(n for n, _ in names() - was)}; gone {sorted(n for n, _ in was - names())}; "
                f"the client's longest hole {hole:.0f}s, back {back}s after the memory is free; past {dv.tally(ev2 + wrong)[:200]}; events {mask(str(ev))[:700]}")
            healthy(T.e1.uid, T.e2.uid, T.sx)
            time.sleep(10)
    note(f"restarts [count, started, OOMKilled]: {boot0} -> { {c: ins(c) for c in boot0} }")
    for d in (T.a, b):
        d.halt()
    b.down()


KEEP = """import socket,sys,time
ip,n,host=sys.argv[1],int(sys.argv[2]),sys.argv[3]; s=[]; ok=0
for i in range(n):
    try:
        c=socket.socket(); c.settimeout(10); c.connect((ip,80)); c.sendall(f"GET / HTTP/1.1\\r\\nHost: {host}\\r\\nUser-Agent: k\\r\\n\\r\\n".encode())
        s.append(c)
    except OSError: pass
for c in s:
    try: ok+=bool(c.recv(100))
    except OSError: pass
print(ok,flush=True); time.sleep(100000)"""


def socks_in(pid):
    """(очередь приёма МБ, очередь отправки МБ, соединений) TCP в сети программы pid."""
    o = sh("nsenter", "-t", str(pid), "-n", "ss", "-tnH", "state", "established", check=False).stdout
    r = [ln.split()[:2] for ln in o.split("\n") if ln.strip()]
    return round(sum(int(x[0]) for x in r) / 2**20, 1), round(sum(int(x[1]) for x in r) / 2**20, 1), len(r)


def unread():
    """Начатые и недочитанные загрузки (телефон убрал приложение, видео на паузе) через посредника, выход SOCKS5 и напрямую: память и сосед."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    up = lambda u: {"outbound": f"up:{u}", "rules_mode": "inherit", "rules": []}  # noqa: E731
    for name, pol, host in (("a site of a rule, exit WireGuard", rule12(T.e1.uid), "sy.test"), ("an exit SOCKS5", up(T.sx), "other.test"), ("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}, "other.test")):
        api("PUT", f"clients/{q(d.key)}", pol)
        for _ in range(40):
            time.sleep(1)
            if nt12(d.ns, "ttfb", S1, 1, 1, "q", host=host, secs=10).get("n"):
                break
        time.sleep(2)
        rows, m0 = [], int(re.search(r"MemAvailable:\s+(\d+)", rd("/proc/meminfo"))[1]) // 1024
        for n in (0, *[int(x) for x in os.environ.get("KEEP", "60,300,1500").split(",")]):
            h, ok = None, 0
            if n:
                h = subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-c", KEEP, S1, str(n), host], stdout=subprocess.PIPE, text=True)
                ok = h.stdout.readline().strip()
                time.sleep(12)
            ps = {k: (p, m) for k, p, m, _ in procs_of() if k in ("sniproxy.py", "socksout.py")}
            pid = ps.get("sniproxy.py", ps.get("socksout.py", (1, 0)))[0]
            c0 = snap()
            time.sleep(5)
            c1 = snap()
            q3 = socks_in(pid)
            sm = re.search(r"TCP:.* mem (\d+)", rd("/proc/net/sockstat"))
            r = nt12(d.ns, "down", S1, 1, 8, 2, host=host)
            tt = nt12(d.ns, "ttfb", S1, 1, 10, "q", host=host)
            rows.append({"n": n, "open": ok, "programs MB": {k: round(m / 1024) for k, (_, m) in ps.items()}, "queues in/out MB, conns": q3, "TCP memory of the machine MB": int(sm[1]) * 4 // 1024 if sm else None,
                         "available MB": int(re.search(r"MemAvailable:\s+(\d+)", rd("/proc/meminfo"))[1]) // 1024 - m0, "busy %": round(100 * (c1["busy"] - c0["busy"]) / max(1, c1["all"] - c0["all"]), 1),
                         "neighbour Mbit/s": r.get("mbps"), "first byte ms": tt.get("p50")})
            if h:
                h.kill()
                h.wait()
                time.sleep(6)
        note(f"unread downloads, {name}: {rows}; tcp_mem {rd('/proc/sys/net/ipv4/tcp_mem').split()}")
        time.sleep(5)
        note(f"afterwards, {name}: { {k: round(m / 1024) for k, _, m, _ in procs_of() if k in ('sniproxy.py', 'socksout.py')} }")


def gos():
    """{«чей туннель»: МБ} — программы amneziawg-go: сервера и выходов."""
    out = {}
    for p in glob.glob("/proc/[0-9]*"):
        a = [x for x in rd(p + "/cmdline").split("\0") if x]
        if a and a[0].split("/")[-1] == "amneziawg-go" and "/dv/" not in a[0]:
            m = re.search(r"^VmRSS:\s+(\d+)", rd(p + "/status"), re.M)
            out[a[-1]] = round(int(m[1]) / 1024) if m else 0
    return out


def gomem():
    """Память amneziawg-go: под загрузкой и отдачей клиента и пять минут после."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    roads = [("exit AmneziaWG", {"outbound": f"up:{T.e2.uid}", "rules_mode": "inherit", "rules": []}), ("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []})]
    note(f"amneziawg-go at rest, MB: {gos()}; limit {os.environ.get('GOLIM', 'none')}")
    for name, pol in roads:
        api("PUT", f"clients/{q(d.key)}", pol)
        time.sleep(8)
        for w, n in (("down", 1), ("down", 8), ("down", 32), ("up", 1), ("up", 8), ("up", 32)):
            top, stop = {}, threading.Event()

            def look(top=top, stop=stop):
                while not stop.wait(0.3):
                    for k, v in gos().items():
                        top[k] = max(top.get(k, 0), v)
            th = threading.Thread(target=look)
            th.start()
            r = nt12(d.ns, w, S1, n, 15, 2)
            stop.set()
            th.join()
            note(f"{name}, {w}×{n}: {r.get('mbps')} Mbit/s; amneziawg-go at most, MB {top}; available {mem_now()[0]['MemAvailable']} MB")
        t0, row = time.time(), []
        for s_ in (15, 30, 60, 120, 180, 240, 300):
            time.sleep(max(0, t0 + s_ - time.time()))
            row.append((s_, gos()))
        note(f"{name}: after the load [s, MB]: {row}")


def govar():
    """Варианты сборки amneziawg-go (/tmp/awgv/<имя>): память, скорость и задержка — у сервера и у выхода."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    boxes = ["awg-router"] + ([] if MODE == "host" else ["amnezia-awg2"])
    hostbin = sh("sh", "-c", "systemctl cat awg-quick@awg0 2>/dev/null; ls /usr/local/bin/amneziawg-go /usr/local/lib/awg-router/bin/amneziawg-go /usr/bin/amneziawg-go 2>/dev/null", check=False).stdout.split("\n") if MODE == "host" else []
    hostbin = [x for x in hostbin if x.startswith("/") and x.endswith("amneziawg-go")]
    for v in os.environ.get("VARS", "orig,q128,q64,p4096,orig").split(","):
        for b in boxes:
            sh("docker", "cp", f"/tmp/awgv/{v}", f"{b}:/usr/bin/amneziawg-go")
        for h in hostbin:
            shutil.copy(f"/tmp/awgv/{v}", h + ".new")
            os.chmod(h + ".new", 0o755)
            os.replace(h + ".new", h)
        if MODE == "host":
            sh("systemctl", "restart", "awg-quick@awg0", check=False, timeout=60)
        else:
            sh("docker", "restart", "-t", "2", "amnezia-awg2", check=False, timeout=60)
        sh("docker", "restart", "-t", "9", "awg-router", check=False, timeout=60)
        time.sleep(15)
        up = healthy(T.e1.uid, T.e2.uid, T.sx)
        for _ in range(40):
            if nt12(d.ns, "ttfb", S1, 1, 1, "q", secs=10).get("n"):
                break
            time.sleep(1)
        for name, pol in (("exit AmneziaWG", {"outbound": f"up:{T.e2.uid}", "rules_mode": "inherit", "rules": []}), ("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []})):
            api("PUT", f"clients/{q(d.key)}", pol)
            time.sleep(8)
            row = {}
            for w, n in (("down", 1), ("down", 8), ("down", 32), ("up", 1), ("up", 8)):
                top, stop, box = {}, threading.Event(), {}

                def look(top=top, stop=stop):
                    while not stop.wait(0.3):
                        for k, x in gos().items():
                            top[k] = max(top.get(k, 0), x)
                th = threading.Thread(target=look)
                th.start()
                tp = threading.Thread(target=lambda box=box: (time.sleep(4), box.update(nt12(d.ns, "ping", S1, 6, 50))))
                tp.start()
                r = nt12(d.ns, w, S1, n, 12, 2)
                stop.set()
                th.join()
                tp.join()
                row[f"{w}×{n}"] = f"{r.get('mbps', -1):.0f} Mbit/s, MB {top.get('awg0')}/{top.get('awgr2')}, ping {box.get('p50')}/{box.get('p95')}"
            note(f"variant {v} (exits up in {up}s), {name}: [speed, MB of the server/of the exit, ping ms p50/p95 under it]: {row}")


def put_go(v):
    """Поставить панели и её серверу другую сборку amneziawg-go и перезапустить."""
    for b in ["awg-router"] + ([] if MODE == "host" else ["amnezia-awg2"]):
        sh("docker", "cp", f"/tmp/awgv/{v}", f"{b}:/usr/bin/amneziawg-go")
    for h in ("/usr/local/bin/amneziawg-go", "/usr/local/lib/awg-router/bin/amneziawg-go", "/usr/bin/amneziawg-go"):
        if MODE == "host" and os.path.exists(h):
            shutil.copy(f"/tmp/awgv/{v}", h + ".new")
            os.chmod(h + ".new", 0o755)
            os.replace(h + ".new", h)
    if MODE == "host":
        sh("systemctl", "restart", "awg-quick@awg0", check=False, timeout=60)
    else:
        sh("docker", "restart", "-t", "2", "amnezia-awg2", check=False, timeout=60)
    sh("docker", "restart", "-t", "9", "awg-router", check=False, timeout=60)
    time.sleep(15)


def stand_cpu():
    """Секунды процессора программ самого стенда: устройства, выходные серверы, сайты, приборы (W — их папка)."""
    out, tick = {"tunnels": 0.0, "nt12": 0.0, "rest": 0.0}, os.sysconf("SC_CLK_TCK")
    for p in glob.glob("/proc/[0-9]*"):
        t = rd(p + "/cmdline").replace("\0", " ")
        if f"{W}/" not in t and "m12.py" not in t:
            continue
        x = rd(p + "/stat").rsplit(")", 1)[-1].split()
        if len(x) > 14:
            k = "tunnels" if "awg-go" in t else "nt12" if "nt12" in t else "rest"
            out[k] += sum(map(int, x[11:15])) / tick
    return out


def rates():
    """Ровная скорость через выходы, загрузка и отдача: сколько процессора стоит серверу (всё занятое минус программы самого стенда)."""
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    for name, pol in (("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}), ("exit WireGuard", {"outbound": f"up:{T.e1.uid}", "rules_mode": "inherit", "rules": []}),
                      ("exit AmneziaWG", {"outbound": f"up:{T.e2.uid}", "rules_mode": "inherit", "rules": []}), ("exit SOCKS5", {"outbound": f"up:{T.sx}", "rules_mode": "inherit", "rules": []})):
        api("PUT", f"clients/{q(d.key)}", pol)
        for _ in range(40):
            time.sleep(1)
            if nt12(d.ns, "ttfb", S1, 1, 1, "q", secs=10).get("n"):
                break
        time.sleep(3)
        out = {}
        for w in ("down", "up"):
            for mb in (50, 200):
                a, b0 = snap(), stand_cpu()
                r = nt12(d.ns, "rate", w, S1, mb, 12)
                b, b1 = snap(), stand_cpu()
                dt = b["t"] - a["t"]
                busy, mine = (b["busy"] - a["busy"]) / os.sysconf("SC_CLK_TCK") / dt * 100, {k: round((b1[k] - b0[k]) / dt * 100, 1) for k in b1}
                out[f"{w} {mb}"] = f"got {r.get('mbps')}; busy {busy:.0f}%, of it the stand {mine}; the server {busy - sum(mine.values()):.0f}%"
        note(f"even speed, {name}: {out}")


def drops(d):
    """{где: потеряно пакетов} — интерфейсы туннелей сервера, сокеты UDP, повторы TCP у клиента."""
    out = {}
    pid = next((p for n, p, _, _ in procs_of() if n in ("router.sh",)), 1)
    for ns, pre in (("server", ["nsenter", "-t", str(pid), "-n"]), ("host", []), ("client", ["ip", "netns", "exec", d.ns])):
        for ln in sh(*pre, "sh", "-c", "for i in /sys/class/net/*; do echo ${i##*/} $(cat $i/statistics/rx_dropped $i/statistics/tx_dropped $i/statistics/rx_errors); done; "
                     "awk '/^Udp:/{n++; if(n==2) print \"udp\", $4, $6, $7} ' /proc/net/snmp; awk '/^Tcp:/{n++; if(n==2) print \"tcp\", $13, 0, 0}' /proc/net/snmp", check=False).stdout.split("\n"):
            x = ln.split()
            if len(x) == 4 and (x[0] in ("udp", "tcp", "eth0") or x[0].startswith(("awg", "d"))):
                out[f"{ns}:{x[0]}"] = [int(v) for v in x[1:]]
    return out


def wgup():
    """Отдача одним соединением издалека (40 мс): клиенты AmneziaWG и WireGuard, линия без предела и линия 300 и 100 Мбит/с, как бывает у людей."""
    full()
    T.a = getattr(T, "a", None) or client("m12a")
    T.w = T.a if OLD else getattr(T, "w", None) or client("m12w", "wg")
    sh("modprobe", "sch_netem", check=False)
    for who, d in (("AmneziaWG", T.a), ("WireGuard", T.w))[:1 if OLD else 2]:
        for pn, pol in (("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}), ("exit WireGuard", {"outbound": f"up:{T.e1.uid}", "rules_mode": "inherit", "rules": []}), ("exit SOCKS5", {"outbound": f"up:{T.sx}", "rules_mode": "inherit", "rules": []})):
            if os.environ.get("ONLYP") and os.environ["ONLYP"] not in pn:
                continue
            api("PUT", f"clients/{q(d.key)}", pol)
            time.sleep(8)
            for line in ("", "300mbit", "100mbit"):
                lim = ["rate", line] if line else []
                sh("tc", "qdisc", "replace", "dev", f"dch{d.n}", "root", "netem", "delay", "20ms", "limit", "100000", *lim)
                sh("ip", "netns", "exec", d.ns, "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", "20ms", "limit", "100000", *lim)
                time.sleep(1)
                a = drops(d)
                got = [nt12(d.ns, "up", S1, 1, 12, 2).get("mbps") for _ in range(int(os.environ.get("UPS", "3")))]
                dn = [nt12(d.ns, "down", S1, 1, 12, 2).get("mbps") for _ in range(2)]
                b = drops(d)
                df = {k: [y - x for x, y in zip(a[k], b[k])] for k in b if k in a and a[k] != b[k]}
                note(f"40 ms, {who} client, {pn}, the line {line or 'without a limit'}: one upload Mbit/s {got}, one download {dn}; dropped [rx, tx, errors; tcp — retransmits; udp — no port, rcvbuf, sndbuf] {df}")
            for c in (["tc", "qdisc", "del", "dev", f"dch{d.n}", "root"], ["ip", "netns", "exec", d.ns, "tc", "qdisc", "del", "dev", "eth0", "root"]):
                sh(*c, check=False)


def oomgo():
    """Сервер с 1 ГБ: программе достаётся столько, сколько бывает у людей (FREE МБ), движок amneziawg-go, клиент качает. Доживает ли VPN.
    Устройства и выходные серверы стенда — на сборке q64: их память мала и ни при чём."""
    os.makedirs(W, exist_ok=True)
    shutil.copy("/tmp/awgv/q64", f"{W}/awg-go")
    os.chmod(f"{W}/awg-go", 0o755)
    full()
    d = T.a = getattr(T, "a", None) or client("m12a")
    sh("swapoff", "-a", check=False)
    for v in os.environ.get("VARS", "orig,q128,orig").split(","):
        put_go(v)
        healthy(T.e1.uid, T.e2.uid, T.sx)
        for free in [int(x) for x in os.environ.get("FREE", "450").split(",")]:
            for name, pol in (("Direct", {"outbound": "direct", "rules_mode": "inherit", "rules": []}), ("exit AmneziaWG", {"outbound": f"up:{T.e2.uid}", "rules_mode": "inherit", "rules": []})):
                api("PUT", f"clients/{q(d.key)}", pol, tries=20)
                for _ in range(60):
                    if nt12(d.ns, "ttfb", S1, 1, 1, "q", secs=10).get("n"):
                        break
                    time.sleep(1)
                # вся машина в нехватке теряет связь с GitHub — предел памяти даётся самим контейнерам (службе): убивает то же ядро и того же
                for b in ["awg-router"] + ([] if MODE == "host" else ["amnezia-awg2"]):
                    sh("docker", "update", "--memory", f"{free}m", "--memory-swap", f"{free}m", b, check=False)
                if MODE == "host":
                    sh("systemctl", "set-property", "--runtime", "awg-quick@awg0", f"MemoryMax={free}M", check=False)
                since, was = sh("date", "+%s").stdout.strip(), {k: v2 for k, v2 in gos().items()}
                top, low_, stop = {}, [9 ** 9], threading.Event()

                def look(top=top, low_=low_, stop=stop):
                    while not stop.wait(0.2):
                        for k, x in gos().items():
                            top[k] = max(top.get(k, 0), x)
                        low_[0] = min(low_[0], int(re.search(r"MemAvailable:\s+(\d+)", rd("/proc/meminfo"))[1]) // 1024)
                th = threading.Thread(target=look)
                th.start()
                runs = []
                for n in (1, 8, 32):
                    t = time.time()
                    r = nt12(d.ns, "down", S1, n, 15, 2)
                    up = None
                    while time.time() - t < 120:
                        if nt12(d.ns, "ttfb", S1, 1, 1, "q", secs=6).get("n"):
                            up = round(time.time() - t - 17, 1)
                            break
                    runs.append((f"down×{n}", r.get("mbps"), f"works again after {up}s"))
                stop.set()
                th.join()
                kills = sh("sh", "-c", f"journalctl -k --since @{since} --no-pager 2>/dev/null | grep -oE 'Killed process [0-9]+ .[^)]*.' | sort | uniq -c | head -12", check=False).stdout.strip().split("\n")
                res(not [k for k in kills if k], f"{v}: {free} MB for the server's program, amneziawg-go, a client downloads, {name}: nothing is killed", f"runs {runs}; MB at rest {was}, at most {top}; least available {low_[0]} MB; killed {kills}")
                time.sleep(20)


def golim():
    """Те же замеры с пределом памяти Go (GOLIM) у программ выходов: переменная — через .env панели."""
    lim = os.environ.get("GOLIM", "48MiB")
    os.environ["GOLIM"] = lim
    with open(f"{DIR}/.env", "a") as f:
        f.write(f"GOMEMLIMIT={lim}\n")
    sh("sh", "-c", f"cd {DIR} && docker compose up -d awg-router", timeout=120)
    time.sleep(20)
    note(f"exits again after the restart: {healthy(T.e1.uid, T.e2.uid, T.sx)}s")
    gomem()


def prof():
    """На что уходит процессор панели: выборочный профиль Python 3.15 изнутри её контейнера, 60 с (проходы как есть, раз в 10 с)."""
    pid = next((p for n, p, _, _ in procs_of() if n == "app.main"), None)
    r = sh("docker", "exec", "awg-router", "python3", "-m", "profiling.sampling", "attach", "-a", "-r", "200", "-d", "60", "--pstats", "--sort", "cumtime", "-l", "70", "--no-color", str(pid), check=False, timeout=200)
    if r.returncode:
        r = sh("docker", "exec", "awg-router", "python3", "-m", "profiling.sampling", "attach", "-a", "-d", "60", "--pstats", str(pid), check=False, timeout=200)
    print(f"PROF rc {r.returncode}\n" + "\n".join("PROF " + mask(x)[:190] for x in (r.stdout + r.stderr).split("\n")[:110]), flush=True)


def counts():
    """Сколько раз за проход панель читает конфиг сервера и запускает программы: счётчики, поставленные в код внутри контейнера."""
    code = r"""
import app.awgserver as A, app.system as S, app.engine as E, time, collections, json, traceback, subprocess
C = collections.Counter(); T = collections.Counter(); W = collections.Counter()
_p, _r, _x = A.parse, E.Engine.reconcile, S.run
def parse(*a, **k):
    t = time.thread_time(); r = _p(*a, **k); C["parse"] += 1; T["parse"] += time.thread_time() - t
    f = [x for x in traceback.extract_stack(limit=7)[:-1] if "awgserver" not in x.filename][-3:]; W[" < ".join(f"{x.name}:{x.lineno}" for x in reversed(f))] += 1; return r
def run(*a, **k):
    t = time.time(); r = _x(*a, **k); C["run"] += 1; T["run"] += time.time() - t; return r
def rec(self):
    C.clear(); T.clear(); W.clear(); t, c = time.time(), time.thread_time(); r = _r(self)
    open("/data/pass12.txt", "a").write(json.dumps([round(time.time() - t, 3), round(time.thread_time() - c, 3), dict(C), {k: round(v, 3) for k, v in T.items()}, W.most_common(14)]) + "\n"); return r
import re, threading
D = collections.Counter(); _d = S.docker_api
def dapi(method, path, *a, **k):
    D[method + " " + re.sub(r"[0-9a-f]{12,64}", "<id>", path.split("?")[0])] += 1; return _d(method, path, *a, **k)
def dump():
    while True:
        D.clear(); time.sleep(60); open("/data/dock12.txt", "a").write(json.dumps(D.most_common(20)) + "\n")
S.docker_api = dapi; threading.Thread(target=dump, daemon=True).start()
A.parse = parse; S.run = run; E.Engine.reconcile = rec
"""
    open(f"{W}/cnt.py", "w").write(code)
    sh("docker", "cp", f"{W}/cnt.py", "awg-router:/opt/awg-router/app/_cnt12.py")
    r = sh("docker", "exec", "awg-router", "python3", "-c", "p='/opt/awg-router/app/main.py'; s=open(p).read(); s=s if '_cnt12' in s else s.replace('def run():', 'from . import _cnt12  # noqa\\n\\n\\ndef run():', 1); open(p,'w').write(s); print('_cnt12' in s)", check=False)
    print("CNT", r.stdout, r.stderr[-300:], flush=True)
    sh("rm", "-f", f"{DIR}/data/pass12.txt")
    sh("rm", "-f", f"{DIR}/data/dock12.txt")
    sh("docker", "restart", "awg-router", check=False, timeout=60)
    time.sleep(135)
    dk = [json.loads(x) for x in rd(f"{DIR}/data/dock12.txt").split("\n") if x]
    note(f"questions to Docker in a minute: {sum(n for _, n in dk[-1]) if dk else None} {dk[-1] if dk else None}")
    ls = [json.loads(x) for x in rd(f"{DIR}/data/pass12.txt").split("\n") if x][-4:]
    for x in ls:
        note(f"a pass [s, processor s, calls, seconds]: {x[:4]}")
    if ls:
        note(f"who reads the server's config in the last pass: {ls[-1][4]}")


def wipe():
    """Прибрать за собой в панели (перед обновлением на другой выпуск)."""
    api("PUT", "routing", {"default": "direct", "rules": []})
    if getattr(T, "conf0", None):
        with open(dv.cfile("awg"), "w") as f:
            f.write(T.conf0)
        dv.bounce("awg")
        time.sleep(15)
    s = state()
    for c in s["clients"]:
        api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
    for u in s["upstreams"]:
        api("DELETE", f"upstreams/{u['id']}", {"replace": "direct"}, quiet=True)
    for x in s["lists"]:
        api("DELETE", f"lists/{x['id']}", quiet=True)
    s = state()
    note(f"wiped: clients {len(s['clients'])}, exits {len(s['upstreams'])}, lists {len(s['lists'])}")


def main12():
    try:
        for x in sys.argv[1].split(","):
            say("=====", x)
            t = time.time()
            try:
                {"idle": idle_}.get(x, globals().get(x))()
            except Exception as e:  # noqa: BLE001
                import traceback
                traceback.print_exc()
                res(False, f"{x}: {type(e).__name__}", mask(str(e))[:400])
                try:
                    dv.kernel_log()
                except Exception as e2:  # noqa: BLE001
                    print("log:", e2)
            say(f"===== {x} took {time.time() - t:.0f}s")
            try:
                if x != "base0" and (err := state()["engine"]["last_error"]):
                    note(f"after {x} the panel reports: {mask(str(err))[:300]}")
            except Exception as e:  # noqa: BLE001
                note(f"state: {mask(str(e))[:200]}")
    finally:
        T.devs = {d.tag: d for d in (getattr(T, k, None) for k in ("a", "w", "s")) if d}
        dv.clean()
    return 0


if __name__ == "__main__":
    sys.exit(main12())
