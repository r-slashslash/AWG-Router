# ВРЕМЕННЫЕ сценарии исправлений Я, чат 4в: выходы через прокси (исполняется в dv.py)
def lkill():
    for p in soxpid():
        with contextlib.suppress(OSError):
            os.kill(p, signal.SIGKILL)


def lfresh(secs=40):
    """Ждать, пока программа выходов поднимется заново; → сколько ждали."""
    t0, was = time.time(), set(soxpid())
    while time.time() - t0 < secs:
        if set(soxpid()) - was:
            return round(time.time() - t0, 1)
        time.sleep(0.1)
    return None


def lfall():
    """Я4б.05: программа выходов падает и поднимается — мимо ничего; падает без конца — резерв всё-таки."""
    pset()
    ds = T.iv + T.bo

    def one(what, times, before=None):
        if before is None:
            time.sleep(35)
        else:                                   # первое падение — через before с после запуска
            lkill()
            note(f"{what}: started again in {lfresh()}s")
            time.sleep(before)
        t0 = time.time()
        for at in times:
            time.sleep(max(0, t0 + at - time.time()))
            n = len(soxpid())
            lkill()
            note(f"{what}: {at}s, killed {n}")
        time.sleep(40)
        ok = settle(ds, SX, 60)
        v = bad(ds, SX, t0)
        res(not v and ok is not None, f"{what}: nobody past", f"settled {ok}, holes {ehole(ds, t0)}, {span(v)}, events {evc(t0)}")
    one("worked long, killed at 0, 18, 22 and 26 s", (0, 18, 22, 26))
    one("worked for a second, killed at 0, 18, 22 and 26 s", (0, 18, 22, 26), 1)
    one("worked for 3 s, killed at 0, 14, 25 and 39 s", (0, 14, 25, 39), 3)
    one("killed six times, 4 s apart", (0, 4, 8, 12, 16, 20), 1)
    for life in (0.2, 4):
        time.sleep(35)
        t0, stop = time.time(), threading.Event()

        def loop(life=life, stop=stop):
            while not stop.is_set():
                if soxpid():
                    time.sleep(life)
                    lkill()
                time.sleep(0.05)
        th = threading.Thread(target=loop, daemon=True)
        th.start()
        ok = settle(T.iv, D, 130)
        r = eroads(T.iv, t0)
        stop.set()
        th.join()
        back = settle(ds, SX, 90)
        v = bad(T.bo, SX, t0)
        res(ok is not None and back is not None and not v and r.get("D", (0,))[0] > 20, f"falls for ever, {life}s after every start: the fallback in the end, and back; Block stays Block",
            f"on the fallback in {ok}s, roads {r}, back in {back}s, {span(v)}, events {evc(t0)}")


def lrouter():
    """Я4б.06: маршрутизатор перезапущен через 3 с после запуска программы выходов — клиенты выхода SOCKS5 возвращаются, как выхода WireGuard."""
    pset()
    rows = []
    for i in range(4):
        time.sleep(30)
        lkill()
        up = lfresh()
        time.sleep(1 + 2 * i)
        t0 = time.time()
        sh("docker", "restart", "-t", "0", "awg-router-net", timeout=120)
        time.sleep(25)
        ok = settle(T.iv + T.bo, SX, 60)
        rows.append((1 + 2 * i, max(ehole(T.iv + T.bo, t0).values()), max(ehole(T.gl, t0, src="E1").values()) if T.gl else 0, ok))
        note(f"the program was up again in {up}s; {1 + 2 * i}s later the router restarted: [s after the start, the longest hole of SOCKS5, of WireGuard, settled] {rows[-1]}")
    v = bad(T.bo, SX, time.time() - 200)
    res(all(r[3] is not None and r[1] <= r[2] + 5 for r in rows), "the router restarted right after the program: a SOCKS5 exit comes back as fast as a WireGuard one", f"{rows}, {span(v)}")


def lask(uid):
    t0 = time.time()
    r = api("POST", "probe", {"outbound": f"up:{uid}"}, quiet=True) or {}
    return {k: (v.get("$t") if isinstance(v, dict) else bool(v) if k == "ip" else v) for k, v in r.items()}, round(time.time() - t0, 1)


def lcheck():
    """Я4а.15: «Проверить», когда за выходом закрыты 1.1.1.1 и 8.8.8.8, а 77.88.8.8 открыт; когда закрыто всё. Я5.16: то же с адреса сервера."""
    pset()
    u1 = T.e1.uid
    note(f"everything is open: WireGuard {lask(u1)}, SOCKS5 {lask(P.a)}")
    nx("de", "ip", "addr", "add", "77.88.8.8/32", "dev", "lo", check=False)
    spawn("de", sys.executable, "-I", f"{HERE}/../../tests/e2e_servers.py", "http", "chk", "77.88.8.8")
    time.sleep(1)
    for x in ("1.1.1.1", "8.8.8.8"):            # 8.8.8.8 мог поднять прошлый сценарий
        edrop(True, "INPUT", "-i", "dx1", "-d", x, "-j", "DROP")
    try:
        got, s = lask(u1)
        res(got.get("ok") is True and s < 20, "WireGuard, 1.1.1.1 and 8.8.8.8 closed behind the exit: «Check» says it works", f"{got} in {s}s")
        edrop(True, "INPUT", "-i", "dx1", "-d", "77.88.8.8", "-j", "DROP")
        got, s = lask(u1)
        res(not got.get("ok") and got.get("error") == "probe.no_connection" and s < 14, "WireGuard, everything closed: «Check» says so, and not later than before", f"{got} in {s}s")
        edrop(False, "INPUT", "-i", "dx1", "-d", "77.88.8.8", "-j", "DROP")
    finally:
        for x in ("1.1.1.1", "8.8.8.8"):
            edrop(False, "INPUT", "-i", "dx1", "-d", x, "-j", "DROP")
    pctl(drop=["1.1.1.1", "8.8.8.8"])
    w, t0 = Watch(P.a), time.time()
    time.sleep(140)
    st, v = esay(P.a), bad(T.iv, SX, t0)
    res(st[1] and not v, "SOCKS5, 1.1.1.1 and 8.8.8.8 silent behind the proxy for 140 s: the exit stays", f"{st}, states {w.end()}, {span(v)}")
    got, s = lask(P.a)
    res(got.get("ok") is True and s < 30, "SOCKS5, 1.1.1.1 and 8.8.8.8 silent behind the proxy: «Check» says it works", f"{got} in {s}s")
    # за прокси нет ничего: через сколько клиенты на резерве
    t0 = time.time()
    pctl(drop=["1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5"])
    ok = settle(T.iv, D, 150)
    res(ok is not None, "nothing answers the check behind the proxy: the clients go to the fallback", f"in {ok}s, the card {esay(P.a)}")
    pctl()
    res(settle(T.iv + T.bo, SX, 90) is not None, "…and back", f"{round(time.time() - t0)}s")
    # настоящий интернет машины: с адреса самого сервера
    code = "import json,subprocess,sys; print(subprocess.run([sys.executable, '/app/app/probe.py', '0', *sys.argv[1:]], capture_output=True, text=True).stdout)"
    path = sh("docker", "exec", "awg-router", "sh", "-c", "find / -name probe.py -path '*app/probe.py' 2>/dev/null | head -1").stdout.strip()
    ip = sh("getent", "ahostsv4", "ipinfo.io", check=False).stdout.split(" ")[0]

    def own():
        t0 = time.time()
        r = sh("docker", "exec", "awg-router", "python3", "-c", code.replace("/app/app/probe.py", path), f"ipinfo.io={ip}", check=False, timeout=90).stdout.strip()
        r = json.loads(r or "{}")
        return {k: bool(v) if k in ("ip", "isp", "cc") else v for k, v in r.items()}, round(time.time() - t0, 1)
    a = own()
    for x in ("1.1.1.1", "8.8.8.8"):
        sh("iptables", "-w", "-I", "OUTPUT", "-d", x, "-p", "tcp", "--dport", "443", "-j", "DROP")
    try:
        b = own()
        for x in ("77.88.8.8", "223.5.5.5"):
            sh("iptables", "-w", "-I", "OUTPUT", "-d", x, "-p", "tcp", "--dport", "443", "-j", "DROP")
        c = own()
    finally:
        for x in ("1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5"):
            sh("iptables", "-w", "-D", "OUTPUT", "-d", x, "-p", "tcp", "--dport", "443", "-j", "DROP", check=False)
    res(a[0].get("ok") and b[0].get("ok") and not c[0].get("ok") and c[1] < 13, "the real internet of this machine: open; 1.1.1.1 and 8.8.8.8 closed; all four closed", f"{a}; {b}; {c}")


def lerr(uid):
    for u in state()["upstreams"]:
        if u["id"] == uid:
            return (u.get("health") or {}).get("error")


def llocal():
    """Я4б.18: прокси на 127.0.0.1 этого сервера. Режим контейнера — карточка называет адрес, с ним выход работает; хост — работает и так."""
    pset()
    f = f"{W}/px3.json"
    open(f, "w").write("{}")
    p = subprocess.Popen([sys.executable, "-I", f"{HERE}/px.py", "127.0.0.1", "1083", "dvu", "dvp", f, "0.0.0.0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    x = api("POST", "upstreams", {"name": "px-local", "config": "socks5://dvu:dvp@localhost:1083", "fallback": "block"})["id"]
    t = ewait(x, True, 45)
    e = lerr(x)
    p2 = None
    if MODE == "host":
        res(t is not None, "host mode, a proxy at 127.0.0.1 of this server works", f"in {t}s, {e}")
    else:
        addr = ((e or {}).get("p") or {}).get("addr")
        res(t is None and (e or {}).get("$t") == "socks.loopback" and bool(addr), "container mode, a proxy at 127.0.0.1 of this server: the card names the address to enter", mask(json.dumps(e, ensure_ascii=False)))
        if addr:
            p2 = subprocess.Popen([sys.executable, "-I", f"{HERE}/px.py", addr, "1083", "dvu", "dvp", f, "0.0.0.0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            sh("iptables", "-w", "-I", "INPUT", "-p", "tcp", "--dport", "1083", "-j", "ACCEPT")
            time.sleep(1)
            api("PUT", f"upstreams/{x}", {"config": f"socks5://dvu:dvp@{addr}:1083"})
            t = ewait(x, True, 45)
            res(t is not None, "…and with that address the exit works", f"in {t}s, {lerr(x)}")
            sh("iptables", "-w", "-D", "INPUT", "-p", "tcp", "--dport", "1083", "-j", "ACCEPT")
    api("DELETE", f"upstreams/{x}", {"replace": "block"})
    for z in (p, p2):
        if z:
            z.kill()
