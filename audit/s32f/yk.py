# ВРЕМЕННЫЕ сценарии исправлений Я, чат 4б: выход упал и вернулся (исполняется в dv.py)
def keys(t0, *names):
    """Сказано о выходах с t0: {ключ события: {имя выхода: раз}}; names — только эти выходы."""
    out = {}
    for e in (api("GET", "state", quiet=True, tries=5) or {}).get("events") or []:
        m = e["msg"] if isinstance(e["msg"], dict) else {}
        k, n = m.get("$t") or "", (m.get("p") or {}).get("name")
        if e["t"] >= t0 and k.startswith(("ev.upstream_", "ev.exit_no_call")) and (not names or n in names):
            out.setdefault(k, collections.Counter())[n] += 1
    return {k: dict(v) for k, v in out.items()}


def pspss():
    """Память всех процессов в группе контейнера панели, МБ (PSS), и сколько их."""
    a = n = 0
    for p in sh("docker", "top", "awg-router", "-eo", "pid", check=False).stdout.split()[1:]:
        with contextlib.suppress(OSError, StopIteration):
            a += next(int(z.split()[1]) for z in open(f"/proc/{p}/smaps_rollup") if z.startswith("Pss:"))
            n += 1
    return a // 1024, n


def klook(secs, what, devs=None):
    lo, hi, peak, pn_, cnt, t1 = 10 ** 9, 0, 0, 0, 0, time.time()
    m0 = pspss()
    c0 = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    while time.time() - t1 < secs:
        m = {k: int(v.split()[0]) for k, v in (z.split(":", 1) for z in open("/proc/meminfo"))}["MemAvailable"]
        lo, hi = min(lo, m), max(hi, m)
        cnt = max(cnt, len(sh("pgrep", "-f", "probe.py|socks.main", check=False).stdout.split()))
        a, n = pspss()
        peak, pn_ = max(peak, a), max(pn_, n)
        time.sleep(0.2)
    c1 = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
    idle = (c1[3] + c1[4] - c0[3] - c0[4]) / max(1, sum(c1) - sum(c0))
    note(f"{what}: check programs at once up to {cnt}; the panel with all its programs {m0[0]} MB → at most {peak} MB, processes {m0[1]} → {pn_}; available memory dips by {(hi - lo) // 1024} MB; "
         f"processor busy {round(100 - 100 * idle)} % of {os.cpu_count()}" + (f"; holes {ehole(devs, t1, src='E1')}" if devs else ""))
    return cnt, peak - m0[0]


def kmany():
    """Я4а.04, 05, 10: 50 выходов AmneziaWG — чем и во сколько проверяются, перезапуск панели без ложных «лёг», интернет за всеми пропал и вернулся."""
    iv, n = evpn(T.iv), int(os.environ.get("MANY", "50"))
    x, ids, t0 = Ex(8, peers=n), [], time.time()
    for i, (key, _) in enumerate(x.more):
        ids.append(api("POST", "upstreams", {"name": f"many{i}", "config": x.conf(key, i + 3), "fallback": "block"})["id"])

    def healthy(ids_):
        return [bool((u.get("health") or {}).get("healthy")) for u in (api("GET", "state", quiet=True, tries=5) or {}).get("upstreams") or [] if u["id"] in ids_]

    def till(want, secs, t):
        while time.time() - t < secs:
            h = healthy(ids)
            if len(h) == len(ids) and all(v == want for v in h):
                return round(time.time() - t)
            time.sleep(0.5)
        return None
    note(f"{len(ids)} exits, all work in {till(True, 200, t0)}s")
    cnt, grow = klook(130, f"{len(ids)} exits, quiet", iv)
    res(cnt == 0 and grow < 60, "the exits are checked without programs and almost without memory", f"programs {cnt}, the panel grew by {grow} MB")
    time.sleep(15)
    t0 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    settle(iv, E1, 200)
    a = till(True, 200, t0)
    klook(75, "after a restart of the panel", iv)
    e = keys(t0)
    res(a is not None and not e, "a restart of the panel with everything working: nothing is said about the exits", f"all work in {a}s; said {e}")
    seen_ = json.loads(sh("docker", "exec", "awg-router", "cat", "/data/beyond-seen.json").stdout)
    up_ = json.loads(sh("docker", "exec", "awg-router", "sh", "-c", "cat /data/exits-up.json 2>/dev/null || echo '{}'").stdout)
    res(len(seen_) >= len(ids) + 2 and len(up_) >= len(ids) + 2, "every one of them is remembered in both files", f"beyond-seen {len(seen_)}, exits-up {len(up_)} of {len(ids) + 2}")
    t0 = time.time()
    edrop(True, "INPUT", "-i", "dx8", "-d", "1.1.1.1", "-j", "DROP")
    down = till(False, 330, t0)
    time.sleep(40)
    klook(40, "no internet behind them all", iv)
    edrop(False, "INPUT", "-i", "dx8", "-d", "1.1.1.1", "-j", "DROP")
    t1 = time.time()
    back = till(True, 200, t1)
    res(down is not None and back is not None and back <= 25, "the internet behind all of them is back — so are they, within 25 s", f"noticed in {down}s, back in {back}s; said {evc(t0)}")
    for i in ids:
        api("DELETE", f"upstreams/{i}", {})
    x.gone()


def kback():
    """Я4а.10: сервер выхода отвечает, интернета за ним нет; вернулся — клиенты на выходе сразу. И молчащий сервер."""
    iv = evpn(T.iv)
    rules = [("FORWARD", "-i", "dx1", "-j", "DROP"), ("INPUT", "-i", "dx1", "-d", "1.1.1.1", "-j", "DROP")]
    for i in range(3):
        t0 = time.time()
        for r in rules:
            edrop(True, *r)
        ok = settle(iv, D, 420)
        time.sleep(7 + 11 * i)                  # в разное время относительно проверок
        for r in rules:
            edrop(False, *r)
        t1 = time.time()
        back = settle(iv, E1, 200)
        res(ok is not None and back is not None and back <= 25, f"no internet behind the exit, {i + 1}: clients are back on it within 25 s", f"on the fallback in {ok}s, back in {back}s; said {keys(t0)}")
        time.sleep(70)
        res(settle(iv, E1, 10) is not None and not euh(T.e1.uid)[3], "and it stays so", euh(T.e1.uid))


IPW = """#!/bin/sh
case " $* " in *" link show "*) [ "$(cat /tmp/ipmode 2>/dev/null)" = rc ] && { echo "Cannot open netlink socket: Too many open files" >&2; exit 1; }; [ "$(cat /tmp/ipmode 2>/dev/null)" = empty ] && exit 0;; esac
exec %s "$@"
"""


def klinks():
    """Я4а.07, 08: `ip` отвечает ошибкой — выходы не перезапускаются; туннель выключен руками — поднимается."""
    iv = evpn(T.iv)
    n1, n2 = f"awgr{enum(T.e1.uid)}", f"awgr{enum(T.e2.uid)}"
    idx = lambda: {x["ifname"]: x["ifindex"] for x in json.loads(sh(*ens(), "ip", "-j", "link", "show").stdout) if x["ifname"].startswith("awgr")}  # noqa: E731
    real = sh("docker", "exec", "awg-router", "sh", "-c", "command -v ip").stdout.strip()
    p = subprocess.run(["docker", "exec", "-i", "awg-router", "sh", "-c", f"cp $(readlink -f {real}) /tmp/ip.real && chmod 755 /tmp/ip.real && rm -f {real} && cat >{real} && chmod 755 {real}"], input=IPW % "/tmp/ip.real", text=True, capture_output=True, timeout=30)
    note(f"ip of the panel's container is replaced: rc {p.returncode} {p.stderr[-200:]}")
    for mode in ("rc", "empty"):
        a, t0 = idx(), time.time()
        sh("docker", "exec", "awg-router", "sh", "-c", f"echo {mode} >/tmp/ipmode")
        asked = sh("docker", "exec", "awg-router", "sh", "-c", "ip -j link show; echo rc=$?", check=False).stdout.strip()[-60:]
        time.sleep(45)
        sh("docker", "exec", "awg-router", "sh", "-c", "rm -f /tmp/ipmode")
        time.sleep(15)
        b = idx()
        res(a == b and max(ehole(iv, t0, src="E1").values()) < 3, f"`ip` answers with {mode} for 45 s: no exit is restarted", f"ip says {asked!r}; before {a}, after {b}; holes {ehole(iv, t0, src='E1')}; said {keys(t0)}")
        settle(iv, E1, 60)
    for n, uid, devs, w in ((n1, T.e1.uid, iv, E1), (n2, T.e2.uid, evpn(T.gl), GL)):
        t0 = time.time()
        sh(*ens(), "ip", "link", "set", n, "down")
        ok = settle(devs, w, 200) if devs else ewait(uid, True, 200)
        v = bad(devs, w, t0)
        fl = sh(*ens(), "ip", "-br", "link", "show", n, check=False).stdout.split()[:2]
        res(ok is not None and ok < 40 and not v, f"the tunnel {'WireGuard' if n == n1 else 'AmneziaWG'} turned down by hand is started again", f"{ok}s; {span(v)}; {fl}; said {keys(t0)}")
        time.sleep(15)


def kleft():
    """Я13а.07, Я13а.13 (3): что панель говорит о выходах после своего запуска. События — как их видит человек."""
    iv = evpn(T.iv)
    x, y, z = Ex(8, kern=True), Ex(9, True), Ex(7)
    nx("de", "ip", "link", "del", z.dev, check=False)       # «fresh»: его сервера нет с самого начала
    for e, n in ((x, "left"), (y, "same"), (z, "fresh")):
        e.uid = api("POST", "upstreams", {"name": n, "config": e.conf(), "fallback": "direct"})["id"]
    pctl()
    pstart()
    sx = api("POST", "upstreams", {"name": "leftsox", "config": PX, "fallback": "direct"})["id"]
    note(f"up in {[ewait(u, True, 90) for u in (x.uid, y.uid, sx)]}s; the new one {euh(z.uid)}")
    api("PUT", f"upstreams/{z.uid}", {"enabled": False})
    rv = Ex(6, rev=47831, kern=True)
    rv.uid = api("POST", "upstreams", {"name": "revexit", "config": rv.conf(), "fallback": "block"})["id"]
    ewait(rv.uid, True, 90)
    names = ("left", "same", "fresh", "leftsox", "revexit")
    time.sleep(70)                              # проверка за туннелем прошла
    # 1. всё живо: перезапуск, убийство, перезапуск маршрутизатора — ни слова
    for what, act in (("restarted", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120)),
                      ("killed", lambda: (sh("docker", "kill", "awg-router"), sh("docker", "start", "awg-router"))),
                      *(() if MODE == "host" else (("restarted together with the router", lambda: (sh("docker", "stop", "-t", "15", "awg-router", timeout=90), sh("docker", "restart", "awg-router-net", timeout=90), sh("docker", "start", "awg-router"))),))):
        t0 = time.time()
        act()
        ok = settle(iv, E1, 150)
        time.sleep(75)
        e = keys(t0)
        res(ok is not None and not e, f"the panel {what}, all exits work: nothing is said", f"clients back in {ok}s; said {e}")
    # 2. пока панель стояла, серверы выходов умерли
    sh("docker", "stop", "-t", "15", "awg-router", timeout=90)
    if MODE != "host":
        sh("docker", "restart", "awg-router-net", timeout=90)          # как после перезагрузки: туннелей нет
    else:
        for e in (x, z, rv):
            sh("ip", "link", "del", f"awgr{enum(e.uid)}", check=False)
    for e in (x, rv):
        nx("de", "ip", "link", "del", e.dev, check=False)
    pstop()
    st = disk()                                 # новый выход включили, пока панели не было: он не работал никогда
    u = next(u for u in st["upstreams"] if u["id"] == z.uid)
    u["enabled"] = True
    with open(f"{DIR}/data/state.json", "w") as f:
        json.dump(st, f)
    nx("de", "ip", "link", "del", z.dev, check=False)
    t0 = time.time()
    sh("docker", "start", "awg-router")
    first = {}              # когда сказано
    while time.time() - t0 < 260:
        time.sleep(2)
        for k, v in keys(t0, *names).items():
            for n in v:
                first.setdefault((k, n), round(time.time() - t0))
    e = keys(t0, *names)
    flat = collections.Counter()
    for v in e.values():
        flat.update(v)
    res(flat["left"] == 1 and flat["leftsox"] == 1, "two exits that worked before and didn't come back — said once about each", f"{e}; when {first}")
    res(not flat["fresh"] and not flat["same"], "an exit that has never worked and one that works — not a word", f"{e}")
    res(flat["revexit"] == 1, "a reverse exit whose server doesn't call — once", f"{e}")
    # 3. ещё раз — без повторов
    t0 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    time.sleep(260)
    e = keys(t0, *names)
    res(not e, "the panel restarted again while they are still down: nothing is repeated", f"{e}")
    # 4. вернулись
    t0 = time.time()
    x.born()
    rv.born()
    pstart()
    back = [ewait(u, True, 200) for u in (x.uid, rv.uid, sx)]
    time.sleep(12)
    e = keys(t0, *names)
    res(None not in back and set(e) == {"ev.upstream_ok"} and e["ev.upstream_ok"] == {"left": 1, "leftsox": 1, "revexit": 1}, "they are back — «working again» once about each", f"{back}s; {e}")
    for u in (x.uid, y.uid, z.uid, sx, rv.uid):
        api("DELETE", f"upstreams/{u}", {})
    for e in (x, y, z, rv):
        e.gone()
    pstop()


def kloop():
    """Я11б.15: клиент подключён с адреса сервера выхода — одинаковы ли эти адреса в /api/state (по ним решает страница)."""
    k = [api("POST", "users", {"name": "Circle", "proto": "awg"})["public_key"]]
    conf = api("GET", f"users/{q(k[0])}/config")["conf"]
    port = re.search(r"^Endpoint *= *.*:(\d+)", conf, re.M)[1]
    no_sock("dxc")
    p = subprocess.Popen(["ip", "netns", "exec", "de", f"{W}/awg-go", "-f", "dxc"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    time.sleep(1)
    text = re.sub(r"^(DNS|Address|MTU|Table|PersistentKeepalive|AllowedIPs|Endpoint) *=.*\n?", "", conf, flags=re.M).rstrip() + f"\nAllowedIPs = 10.99.99.0/24\nEndpoint = 198.51.101.1:{port}\nPersistentKeepalive = 5\n"
    path = f"{W}/circle.conf"
    with open(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)
    nx("de", f"{W}/awg", "setconf", "dxc", path)
    nx("de", "ip", "link", "set", "dxc", "up")
    time.sleep(12)
    st = state()
    live = next(x for x in st["clients"] if x["public_key"] == k[0]).get("live") or {}
    ups = {u["name"]: (u.get("health") or {}).get("endpoint") for u in st["upstreams"]}
    h = lambda e: (e or "").rsplit(":", 1)[0]  # noqa: E731
    res(h(live.get("endpoint")) and h(live.get("endpoint")) in {h(v) for v in ups.values()}, "a client on the exit's own server: the page sees one address", f"client {live.get('endpoint')}, exits {ups}")
    nx("de", "ip", "link", "del", "dxc", check=False)
    p.kill()
    api("DELETE", f"users/{q(k[0])}", {})


TRACE = """
import json, os, socket, sys, threading, time
pid, mark, secs = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET)
out, t0 = [], time.time()
def one():
    t = time.time(); s = socket.socket()
    try:
        s.setsockopt(1, 36, mark); s.settimeout(5); s.connect(("1.1.1.1", 443)); r = "connected from " + s.getsockname()[0]
        try:
            s.sendall(bytes.fromhex("16030100050100000100")); r += " " + repr(s.recv(3))
        except OSError as e: r += " then " + repr(e)
    except OSError as e: r = repr(e)
    finally: s.close()
    out.append((t, round(time.time() - t, 3), r))
while time.time() - t0 < secs:
    threading.Thread(target=one, daemon=True).start(); time.sleep(0.04)
time.sleep(5.2)
last = None
for t, d, r in sorted(out):
    k = (r, d > 0.9)
    if k != last: print(json.dumps([t, d, r]), flush=True)
    last = k
"""


def kfirst():
    """Первая проверка за туннелем у нового выхода: когда выход узнан и что в этот миг видит сокет с его меткой."""
    for i in range(6):
        x = Ex(8 - i % 2, masked=bool(i % 2), kern=not i % 2)
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router" if MODE == "host" else "awg-router-net").stdout.strip()
        num = max([u["num"] for u in disk()["upstreams"]] or [0]) + 1
        tr = subprocess.Popen([sys.executable, "-c", TRACE, pid, str(0x20000 + num), "4"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) if i > 1 else None
        time.sleep(0.5)
        t0 = time.time()
        x.add("block")
        seen_at = None
        while time.time() - t0 < 75 and seen_at is None:
            with contextlib.suppress(Exception):
                if x.uid in json.load(open(f"{DIR}/data/beyond-seen.json")):
                    seen_at = round(time.time() - t0, 2)
            time.sleep(0.05)
        rows = [(round(z[0] - t0, 2), z[1], z[2]) for z in (json.loads(ln) for ln in (tr.communicate()[0] if tr else "").split("\n") if ln.startswith("["))]
        res(seen_at is not None and seen_at < 15, f"a new exit, {i + 1}: the first check behind the tunnel", f"num {num} ({enum(x.uid)}), known in {seen_at}s; up {ewait(x.uid, True, 5)}; a socket with its mark: {rows[:12]}")
        api("DELETE", f"upstreams/{x.uid}", {})
        x.gone()
        time.sleep(4)
