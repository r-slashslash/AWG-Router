# ВРЕМЕННЫЕ сценарии исправлений Я, чат 4г: свой прокси SOCKS5 (исполняется в dv.py). Сценарии части 7 проверки — y7.py, имена с приставкой «g7»
MSITE = "198.51.100.90"
MSRV = r'''
import resource, socket, sys, threading, time
resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)
IP, KEEP = sys.argv[1], []
def echo(c, a):
    first = True
    try:
        while d := c.recv(65536):
            c.sendall((a[0].encode() + b" " if first else b"") + d); first = False
    except OSError: pass
    c.close()
def source(c, a):
    try:
        while True: c.sendall(bytes(65536))
    except OSError: pass
    c.close()
def keep(c, a): KEEP.append(c)              # своего конца не шлёт никогда
def serve(port, fn):
    s = socket.create_server((IP, port), backlog=4096)
    while True:
        c, a = s.accept()
        if fn is keep: keep(c, a)
        else: threading.Thread(target=fn, args=(c, a), daemon=True).start()
for p, f in ((80, echo), (6003, echo), (6002, source), (6090, keep)): threading.Thread(target=serve, args=(p, f), daemon=True).start()
time.sleep(1e6)
'''
MCLI = r'''
import json, resource, socket, struct, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (resource.getrlimit(resource.RLIMIT_NOFILE)[1],) * 2)
S = {}
def rx(s, n):
    b = b""
    while len(b) < n:
        p = s.recv(n - len(b))
        if not p: raise EOFError
        b += p
    return b
def con(to, port, via=None, wait=15):
    if not via:
        s = socket.create_connection((to, port), wait); s.settimeout(wait); return s
    s = socket.create_connection((via[0], via[1]), wait); s.settimeout(wait); l, w = via[2].encode(), via[3].encode()
    s.sendall(b"\5\1\2"); rx(s, 2); s.sendall(b"\1" + bytes([len(l)]) + l + bytes([len(w)]) + w)
    if rx(s, 2)[1]: raise OSError("login refused")
    s.sendall(b"\5\1\0\1" + socket.inet_aton(to) + struct.pack("!H", port)); r = rx(s, 10)[1]
    if r: raise OSError("reply %d" % r)
    return s
def open_(k, **kw): S[k] = con(**kw); return "OPEN"
def say(k, data, secs=10):
    s = S[k]; s.settimeout(secs); t = time.time(); s.sendall(data.encode()); r = s.recv(65536)
    return [r.decode("latin-1")[:90], round(time.time() - t, 1)] if r else "END"
def drain(k, secs):
    s, n, end = S[k], 0, time.time() + secs
    while time.time() < end:
        s.settimeout(max(0.05, end - time.time()))
        try: d = s.recv(1 << 18)
        except socket.timeout: return [n, "silent"]
        if not d: return [n, "END"]
        n += len(d)
    return [n, "goes on"]
def many(n, **kw):
    """Открыть и закрыть n соединений подряд → сколько открылось и на чём остановилось."""
    for i in range(n):
        try: s = con(**kw); s.sendall(b"hi"); s.close()
        except (OSError, EOFError) as e: return [i, type(e).__name__ + " " + str(e)]
    return [n, ""]
OPS = {"open": open_, "say": say, "drain": drain, "many": many}
for line in sys.stdin:
    q_ = json.loads(line)
    try: r = OPS[q_.pop("op")](**q_)
    except (OSError, EOFError) as e: r = type(e).__name__ + " " + str(e)[:40]
    print(json.dumps(r), flush=True)
'''
MP = types.SimpleNamespace(site=None)


class Mc:
    """Программа на устройстве клиента: открытые соединения живут, пока её не закроют."""

    def __init__(self, ns):
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-uc", MCLI], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, op, **kw):
        self.p.stdin.write(json.dumps({"op": op, **kw}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline() or '"the program died"')

    def close(self):
        self.p.kill()
        self.p.wait()


def msite():
    if MP.site is None:
        nx("ds", "ip", "addr", "add", f"{MSITE}/24", "dev", "eth0", check=False)
        open(f"{W}/msrv.py", "w").write(MSRV)
        MP.site = spawn("ds", sys.executable, "-I", f"{W}/msrv.py", MSITE, log=f"{W}/msrv.err")
        time.sleep(0.7)


def moff(ns, on):
    """Ноутбук закрыт, телефон без сети: к устройству и от него — ничего. Отбрасывает само устройство, а не сервер."""
    for c, i in (("INPUT", "-i"), ("OUTPUT", "-o")):
        nx(ns, "iptables", "-w", "-I" if on else "-D", c, i, "eth0", "-j", "DROP")


def mseen(pk):
    """Сколько секунд назад клиент прокси был подключён — как видит список клиентов; «в сети» — меньше 180."""
    c = next((c for c in state()["clients"] if c["public_key"] == pk), {})
    h = (c.get("live") or {}).get("handshake")
    return round(time.time() - h) if h else None


def mstats():
    code = "import json,sys;sys.path.insert(0,'/opt/awg-router');from app import socksbox;print(json.dumps(socksbox.control(socksbox.host_dir(),{'op':'stats'})))"
    r = sh("docker", "exec", "awg-router", "python3", "-c", code, check=False)
    try:
        return json.loads(r.stdout.strip().split("\n")[-1])
    except ValueError:
        return {"err": mask((r.stderr or r.stdout)[-200:])}


def mroads(u):
    """Четыре дороги одного молчащего соединения: [(как называть, устройство, как открыть)]."""
    A = T.pe[0]
    rows = [("the proxy, Direct", A, dict(to=MSITE, port=6003, via=[A.host, u.port, u.login, u.pw]), "hello"),
            ("VPN, Direct", A, dict(to=MSITE, port=6003), "hello"),
            ("VPN, a SOCKS5 exit", T.iv[0], dict(to=MSITE, port=6003), "hello")]
    if T.gl:
        rows.append(("VPN, a site of a domain rule", T.gl[0], dict(to=MSITE, port=80), "GET / HTTP/1.1\r\nHost: rule.t.test\r\n\r\n"))
    return rows


def mopen(u):
    cs, rows = {}, []
    for name, d, kw, hi in mroads(u):
        c = cs.setdefault(d.ns, Mc(d.ns)) if d.ns not in cs else cs[d.ns]
        a = c("open", k=name, **kw)
        b = c("say", k=name, data=hi) if a == "OPEN" else a
        ip = str(b[0]).split(" ")[0] if isinstance(b, list) else ""
        src = "D" if ip.startswith("10.8.") else NAMES.get(ip, b)        # на хосте сети стенда не за NAT: «Напрямую» видно под своим адресом
        rows.append((name, d, c, src))
    want = {"the proxy, Direct": "D", "VPN, Direct": "D", "VPN, a SOCKS5 exit": "SX", "VPN, a site of a domain rule": "E2"}
    res(all(src == want[n] for n, _, _, src in rows), "the four roads are open and go where chosen", {n: s for n, _, _, s in rows})
    return cs, rows


def msleep():
    """Я7.03, Я4б.04: ноутбук закрыт 6,5 минуты — открытые соединения живы на всех дорогах; «в сети» он всё это время не числится. Рядом загрузка через
    выход SOCKS5 на паузе 5,5 минуты — идёт дальше."""
    pset()
    msite()
    u = guser("msleep", {"outbound": "direct"})
    cs, rows = mopen(u)
    pz = Mc(T.iv[1].ns)
    off = sorted({d.ns for _, d, _, _ in rows})
    try:
        note(f"the paused download through a SOCKS5 exit: {pz('open', k='p', to=MSITE, port=6002)}, {pz('drain', k='p', secs=1)}")
        t0 = time.time()
        time.sleep(12)
        res((mseen(u.pk) or 999) < 180, "the proxy's user is online", f"{mseen(u.pk)}s ago, {(mstats() or {}).get('online')} online in the program")
        for ns in off:
            moff(ns, True)
        t1 = time.time()
        time.sleep(275)
        ago, st = mseen(u.pk), mstats()
        res(ago is not None and ago > 180, "275 s without the network: the list says he is not online any more", f"seen {ago}s ago, the program {({k: st.get(k) for k in ('online', 'sessions', 'err')})}")
        time.sleep(max(0, t0 + 335 - time.time()))
        got = pz("drain", k="p", secs=4)
        res(isinstance(got, list) and got[1] == "goes on" and got[0] > 1 << 20, "a download paused for 335 s through a SOCKS5 exit goes on", got)
        time.sleep(max(0, t1 + 390 - time.time()))
        for ns in off:
            moff(ns, False)
        out = {n: c("say", k=n, data="again", secs=60) for n, _, c, _ in rows}
        res(all(isinstance(x, list) and x[0].endswith("again") for x in out.values()), "390 s without the network: every open connection goes on", out)
        time.sleep(15)
        res((mseen(u.pk) or 999) < 180, "and he is online again", f"{mseen(u.pk)}s ago")
    finally:
        for c in (*cs.values(), pz):
            c.close()
        gdel(u)


def mquarter():
    """Дольше 15 минут: пропавшего всё-таки не ждут — место освобождается. Без сети 17 минут."""
    pset()
    msite()
    u = guser("mquarter", {"outbound": "direct"})
    cs, rows = mopen(u)
    rows = [r for r in rows if r[0] != "VPN, Direct"]
    off = sorted({d.ns for _, d, _, _ in rows})
    try:
        for ns in off:
            moff(ns, True)
        time.sleep(1020)
        for ns in off:
            moff(ns, False)
        out = {n: c("say", k=n, data="again", secs=30) for n, _, c, _ in rows}
        res(all(not isinstance(x, list) for x in out.values()), "1020 s without the network: nobody waits any longer", out)
    finally:
        for c in cs.values():
            c.close()
        gdel(u)


def mforget():
    """Я7.01, Я2а.21: человек соединения закрыл, а сайт своё — никогда. 2060 таких у прокси; 60 — у выхода SOCKS5."""
    pset()
    pctl(hold=True)
    msite()
    u = guser("mforget", {"outbound": "direct"})
    a, e = Mc(T.pe[0].ns), Mc(T.iv[0].ns)
    via = [T.pe[0].host, u.port, u.login, u.pw]
    for d in T.iv + T.bo:                       # прокси не закрывает ничего и за ними: считать только своё
        d.halt()
    try:
        time.sleep(5)
        base = soxstat()["exits"][P.a]["tcp"]
        x = e("many", n=60, to=MSITE, port=6090)
        time.sleep(3)
        note(f"the exit: opened and closed {x}; connections of the program {base} → {soxstat()['exits'][P.a]['tcp']}")
        t0 = time.time()
        n, why = a("many", n=2060, to=MSITE, port=6090, via=via)
        note(f"the proxy: {n} opened and closed in {time.time() - t0:.0f}s, then: {why or 'all of them'}; {({k: mstats().get(k) for k in ('sessions', 'user_full')})}")
        res(n >= 2000, "the login has reached its limit (or nearly)", n)
        ok = None
        while time.time() - t0 < 320 and ok is None:
            time.sleep(10)
            if a("open", k="x", to=MSITE, port=6003, via=via) == "OPEN":
                ok = round(time.time() - t0)
        res(ok is not None, "the proxy works for him again by itself", f"after {ok}s; {({k: mstats().get(k) for k in ('sessions', 'user_full')})}")
        left = soxstat()["exits"][P.a]["tcp"]
        while left > base + 6 and time.time() - t0 < 320:      # и проверки самой панели ходят через этот прокси
            time.sleep(10)
            left = soxstat()["exits"][P.a]["tcp"]
        res(left <= base + 6, "the exit has forgotten its sixty too", f"{base} → {left} in {time.time() - t0:.0f}s")
    finally:
        pctl()
        for d in T.iv + T.bo:
            d.start()
        a.close()
        e.close()
        gdel(u)


def mline():
    """Я7.02: «Одной строкой» в curl и git, у компьютера есть IPv6, у сайта — адреса обоих видов. Строка — какую отдала панель."""
    u = guser("mline", {"outbound": "direct"})
    A = T.pe[0]
    url = gcfg(u.pk)["url"]
    mine = re.sub(r"@.*:", f"@{A.host}:", url)
    try:
        out = {}
        for k, s in (("the panel's line", mine), ("the same with socks5://", re.sub("^socks5h?:", "socks5:", mine))):
            r = nx(A.ns, "curl", "-sS", "-m", "12", "--noproxy", "none.invalid", "--resolve", f"x.t.test:80:[2001:db8::2],{SITE}", "-x", s, "http://x.t.test/", check=False)
            out[k] = (r.returncode, mask((r.stdout or r.stderr).strip()[:90]))
        res(out["the panel's line"][0] == 0, "curl with the panel's line opens a site with addresses of both kinds", out)
        res(url.startswith("socks5h://") or url.startswith("socks5://"), "the line", mask(url.split("//")[0]))
    finally:
        gdel(u)


def mbbr():
    """Я7.05: каждое соединение к человеку — с BBR, настройка сервера прежняя; программа перезапущена, порт сменён — тоже."""
    msite()
    u = guser("mbbr", {"outbound": "direct"})
    usual = sh("sysctl", "-n", "net.ipv4.tcp_congestion_control").stdout.strip()

    def look(what, port):
        c = Mc("de")
        try:
            a = [c("open", k=i, to=MSITE, port=6003, via=[NETV4, port, u.login, u.pw]) for i in range(3)]
            got = [x for x in sh("ss", "-Hnti", "state", "established", f"( sport = :{port} )").stdout.split("\n") if "cwnd" in x]
            same = sh("sysctl", "-n", "net.ipv4.tcp_congestion_control").stdout.strip()
            res(a == ["OPEN"] * 3 and len(got) >= 3 and all(" bbr " in f" {x} " for x in got) and same == usual != "bbr", f"{what}: connections to the client go by BBR, the server's own setting is the same",
                f"{a}, {len(got)} connections, {sorted({x.split()[0] for x in got})}, the server {same}")
        finally:
            c.close()
    try:
        look("as it is", u.port)
        sh("docker", "kill", "awg-router-socks")
        time.sleep(20)
        look("the program was killed", u.port)
        new = u.port + 21 if u.port < 65000 else u.port - 21
        api("PUT", "server", {"socks": {"port": new}})
        time.sleep(15)
        look("a new port", new)
        api("PUT", "server", {"socks": {"port": u.port}})
        time.sleep(15)
        for d in T.devs.values():
            if d.proto == "socks":
                d.halt()
                d.start()
    finally:
        gdel(u)


# сценарии части 7 проверки — в своём пространстве имён: там есть имена, занятые другими частями
Y7 = dict(globals())
exec(compile(open(f"{HERE}/y7.py", encoding="utf-8").read(), "y7.py", "exec"), Y7)
guser, gdel, gcfg, NETV4 = Y7["guser"], Y7["gdel"], Y7["gcfg"], Y7["NETV4"]


def y7run(n):
    def run():
        Y7.update(seen=seen)                    # появляется только в setup
        Y7[n]()
    return run


for _n in ("gports", "gdest", "gup", "gusers", "gbad", "gmtu", "gsee", "gcc", "grst", "gdie", "gbans", "gro", "gmany", "ghang", "gweak"):
    globals()["g7" + _n[1:]] = y7run(_n)
