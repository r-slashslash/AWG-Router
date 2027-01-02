# ВРЕМЕННЫЙ стенд проверки Я, часть 4а: выходы AmneziaWG, WireGuard и обратные на настоящей панели. Подключается в конце dv.py (exec). Удалить с веткой.
import contextlib
import random


def euh(uid):
    """Что панель говорит о выходе: (состояние, работает, возраст рукопожатия, ошибка)."""
    for u in (api("GET", "state", quiet=True, tries=5) or {}).get("upstreams") or []:
        if u["id"] == uid:
            h = u.get("health") or {}
            e = h.get("error")
            return h.get("state"), bool(h.get("healthy")), round(h.get("handshake_age") or -1), (e.get("$t") if isinstance(e, dict) else e)
    return None, False, -1, None


class Watch:
    """Состояние выхода раз в 0,5 с: [(секунда, состояние)] — только смены."""

    def __init__(self, *uids):
        self.uids, self.t0, self.rows, self.stop = uids, time.time(), {u: [] for u in uids}, threading.Event()
        self.th = threading.Thread(target=self.run, daemon=True)
        self.th.start()

    def run(self):
        while not self.stop.wait(0.5):
            for u in self.uids:
                with contextlib.suppress(Exception):
                    s = euh(u)
                    k = (s[0], s[3])
                    if not self.rows[u] or self.rows[u][-1][1] != k:
                        self.rows[u].append((round(time.time() - self.t0, 1), k))

    def end(self):
        self.stop.set()
        self.th.join(20)
        return [self.rows[u] for u in self.uids]


def ewait(uid, want=True, secs=120):
    t0 = time.time()
    while time.time() - t0 < secs:
        if euh(uid)[1] == want:
            return round(time.time() - t0, 1)
        time.sleep(0.4)
    return None


def ehole(devs, t0, t1=None, src=None, kinds_="nthr"):
    """Самый долгий перерыв без ответа сайта у каждого устройства (src — считать только эту дорогу)."""
    out = {}
    end = t1 or time.time()
    for d in devs:
        last, h = t0, 0.0
        for e in seen.of({d.tag}, t0, t1):
            if e[2] in kinds_ and (src is None or e[3] == src):
                h, last = max(h, e[0] - last), e[0]
        out[d.tag] = round(max(h, end - last), 1)
    return out


def eroads(devs, t0, t1=None):
    """Какими дорогами приходили и когда: {дорога: (первая, последняя, сколько)} — секунды от t0."""
    out = {}
    for e in seen.of({d.tag for d in devs}, t0, t1):
        a = out.setdefault(e[3], [e[0] - t0, 0, 0])
        a[1], a[2] = e[0] - t0, a[2] + 1
    return {k: (round(v[0], 1), round(v[1], 1), v[2]) for k, v in out.items()}


def enum(uid):
    return next(u["num"] for u in disk()["upstreams"] if u["id"] == uid)


def ens():
    """Чем зайти в сеть, где живут туннели выходов."""
    if MODE == "host":
        return []
    return ["nsenter", "-t", sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net").stdout.strip(), "-n", "--"]


def evpn(ds):
    return [d for d in ds if d.proto != "socks"]


def eout(cid, uid):
    return api("PUT", f"clients/{q(cid)}", {"outbound": f"up:{uid}"})


class Ex(Exit):
    """Ещё один выходной сервер в «de»: ядро (WireGuard) или amneziawg-go; rev — звонит сам; src — каким адресом выпускает."""

    def __init__(self, n, masked=False, src="198.51.101.13", rev=0, kern=False, peers=1):
        self.n, self.masked, self.dev, self.port, self.src, self.rev, self.kern = n, masked, f"dx{n}", 51820 + n, src, rev, kern
        self.tool = "awg"
        k = {}
        for w in ("s", "c"):
            k[w] = sh(f"{W}/awg", "genkey").stdout.strip()
            k[w + "p"] = sh(f"{W}/awg", "pubkey", input=k[w] + "\n").stdout.strip()
        self.k, self.uid, self.proc, self.more = k, "", None, []
        for i in range(1, peers):
            s = sh(f"{W}/awg", "genkey").stdout.strip()
            self.more.append((s, sh(f"{W}/awg", "pubkey", input=s + "\n").stdout.strip()))
        self.born()
        nx("de", "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", f"10.97.{n}.0/24", "-o", "eth0", "-j", "SNAT", "--to-source", src)

    def born(self):
        nx("de", "ip", "link", "del", self.dev, check=False)
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        if self.kern:
            if not os.path.exists(f"{W}/wg"):
                sh("docker", "cp", "-L", "awg-router:/usr/bin/wg", f"{W}/wg")
                os.chmod(f"{W}/wg", 0o755)
            self.tool = "wg"
            nx("de", "ip", "link", "add", self.dev, "type", "wireguard")
        else:
            no_sock(self.dev)
            self.proc = subprocess.Popen(["ip", "netns", "exec", "de", f"{W}/awg-go", "-f", self.dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(self.proc)
            for _ in range(100):
                if os.path.exists(f"/var/run/amneziawg/{self.dev}.sock"):
                    break
                time.sleep(0.05)
        t = f"[Interface]\nPrivateKey = {self.k['s']}\n" + ("" if self.rev else f"ListenPort = {self.port}\n") + (MASK if self.masked else "")
        t += f"\n[Peer]\nPublicKey = {self.k['cp']}\nAllowedIPs = 10.97.{self.n}.2/32\n"
        if self.rev:
            t += f"Endpoint = 198.51.101.1:{self.rev}\nPersistentKeepalive = 5\n"
        for i, (_, p) in enumerate(self.more):
            t += f"\n[Peer]\nPublicKey = {p}\nAllowedIPs = 10.97.{self.n}.{i + 3}/32\n"
        with tempfile.NamedTemporaryFile("w", dir=W, delete=False) as f:
            f.write(t)
        nx("de", f"{W}/{self.tool}", "setconf", self.dev, f.name)
        os.unlink(f.name)
        nx("de", "ip", "addr", "add", f"10.97.{self.n}.1/24", "dev", self.dev)
        nx("de", "ip", "link", "set", self.dev, "up")

    def conf(self, key=None, ip=2, ep=None):
        end = "" if self.rev else f"Endpoint = {ep or '198.51.101.2'}:{self.port}\nPersistentKeepalive = 5\n"
        return (f"[Interface]\nPrivateKey = {key or self.k['c']}\nAddress = 10.97.{self.n}.{ip}/32\n" + (f"ListenPort = {self.rev}\n" if self.rev else "")
                + f"{MASK if self.masked else ''}\n[Peer]\nPublicKey = {self.k['sp']}\nAllowedIPs = 0.0.0.0/0\n{end}")

    def add(self, fallback="direct", **kw):
        self.uid = api("POST", "upstreams", {"name": f"ye{self.n}", "config": self.conf(), "fallback": fallback, **kw})["id"]
        return self

    def roam(self):
        """Тот же сеанс — с другого порта: как NAT, который сменил отображение."""
        nx("de", f"{W}/{self.tool}", "set", self.dev, "listen-port", str(random.randint(20000, 60000)))

    def gone(self):
        nx("de", "ip", "link", "del", self.dev, check=False)
        if self.proc:
            self.proc.kill()


def edrop(on, *rule):
    """Правило в сети выходных серверов: поставить или убрать."""
    nx("de", "iptables", "-I" if on else "-D", *rule, check=on)


# ---------------------------------------------------------------- живость (Ф4.4), «Проверить» (Ф4.5)
def elife():
    iv, u1 = evpn(T.iv), T.e1.uid
    # 1. сервер выхода замолчал и вернулся: резерв E1 — «Напрямую»
    w, t0 = Watch(u1), time.time()
    T.e1.link(False)
    ok = settle(iv, D, 330)
    v = eroads(iv, t0)
    T.e1.link(True)
    t1 = time.time()
    back = settle(iv, E1, 200)
    note(f"the server of the exit is silent: on the fallback in {ok}s, roads {v}; it is back — clients on it in {back}s; states {w.end()[0]}; events {evc(t0)}")
    res(ok is not None and back is not None, "an exit falls and comes back", f"{ok} / {back}")
    # 2. сервер отвечает, интернета за ним нет
    w, t0 = Watch(u1), time.time()
    for r in (("FORWARD", "-i", "dx1", "-j", "DROP"), ("INPUT", "-i", "dx1", "-d", "1.1.1.1", "-j", "DROP")):
        edrop(True, *r)
    ok = settle(iv, D, 420)
    for r in (("FORWARD", "-i", "dx1", "-j", "DROP"), ("INPUT", "-i", "dx1", "-d", "1.1.1.1", "-j", "DROP")):
        edrop(False, *r)
    t1 = time.time()
    back = settle(iv, E1, 200)
    note(f"no internet behind the exit: on the fallback in {ok}s, back in {back}s ({round(time.time() - t1)}); states {w.end()[0]}; events {evc(t0)}")
    res(ok is not None and back is not None, "no internet behind an exit: the fallback, and back", f"{ok} / {back}")


def eloss():
    """Путь «через раз»: теряется часть пакетов туннеля в обе стороны — не скачет ли выход."""
    iv, u1 = evpn(T.iv), T.e1.uid
    for p in (0.3, 0.6):
        rs = [(c, "-i" if c == "INPUT" else "-o", "eth0", "-p", "udp", "--dport" if c == "INPUT" else "--sport", str(T.e1.port), "-m", "statistic", "--mode", "random", "--probability", str(p), "-j", "DROP") for c in ("INPUT", "OUTPUT")]
        w, t0 = Watch(u1), time.time()
        for r in rs:
            edrop(True, *r)
        time.sleep(300)
        for r in rs:
            edrop(False, *r)
        st = w.end()[0]
        note(f"loss {int(p * 100)} % each way for 300 s: states {st}; roads {eroads(iv, t0)}; events {evc(t0)}")
        settle(iv, E1, 200)


def echeck():
    """«Проверить»: за выходом закрыты 1.1.1.1 и 8.8.8.8, открыт 77.88.8.8; лежащий выход с резервом «Напрямую»."""
    u1 = T.e1.uid
    ask = lambda u: {k: (mask(json.dumps(v, ensure_ascii=False))[:160] if k != "ip" else bool(v)) for k, v in (api("POST", "probe", {"outbound": f"up:{u}"}, quiet=True) or {}).items()}  # noqa: E731
    note(f"control, everything is open: the card {euh(u1)}, «Check» {ask(u1)}")
    nx("de", "ip", "addr", "add", "77.88.8.8/32", "dev", "lo")
    spawn("de", sys.executable, "-I", f"{HERE}/../../tests/e2e_servers.py", "http", "chk", "77.88.8.8")
    time.sleep(1)
    edrop(True, "INPUT", "-d", "1.1.1.1", "-j", "DROP")
    try:
        t0 = time.time()
        w = Watch(u1)
        time.sleep(260)
        got = ask(u1)
        s = euh(u1)
        note(f"1.1.1.1 and 8.8.8.8 closed behind the exit for {round(time.time() - t0)} s: the card {s}, «Check» {got}; states {w.end()[0]}")
        res(not (s[1] and not got.get("ok")), "the card and «Check» say the same", f"card works {s[1]}, check ok {got.get('ok')}")
    finally:
        edrop(False, "INPUT", "-d", "1.1.1.1", "-j", "DROP")
    # сеть офиса: интернета нет, однажды появился на минуту и пропал
    x = Ex(6)
    edrop(True, "INPUT", "-i", "dx6", "-d", "1.1.1.1", "-j", "DROP")
    edrop(True, "INPUT", "-i", "dx6", "-d", "77.88.8.8", "-j", "DROP")
    x.add("direct")
    ewait(x.uid, True, 60)
    time.sleep(270)
    a = euh(x.uid)
    for ip in ("1.1.1.1", "77.88.8.8"):
        edrop(False, "INPUT", "-i", "dx6", "-d", ip, "-j", "DROP")
    time.sleep(75)
    for ip in ("1.1.1.1", "77.88.8.8"):
        edrop(True, "INPUT", "-i", "dx6", "-d", ip, "-j", "DROP")
    w = Watch(x.uid)
    time.sleep(330)
    b = euh(x.uid)
    note(f"an exit into a network without internet: after 4.5 min {a}; internet was there for 75 s once, 5.5 min later {b}; states {w.end()[0]}")
    res(a[1] and b[1], "an exit into a network without internet keeps working", f"before {a[1]}, after a minute with internet {b[1]}")
    for ip in ("1.1.1.1", "77.88.8.8"):
        edrop(False, "INPUT", "-i", "dx6", "-d", ip, "-j", "DROP")
    api("DELETE", f"upstreams/{x.uid}", {})
    x.gone()


# ---------------------------------------------------------------- чужие руки и падения (Ф4.3)
def ehands():
    """amneziawg-go убит и завис, туннель убран руками: клиент со своим выходом (E1, резерв «Напрямую») и правила на E2 (резерв «Блокировать»)."""
    all_ = evpn(T.iv + T.gl)
    n1, n2 = f"awgr{enum(T.e1.uid)}", f"awgr{enum(T.e2.uid)}"
    kinds_ = {d.tag: GL if d in T.gl else E1 for d in all_}

    def past(t0):
        return bad(evpn(T.iv), E1, t0) + (bad(evpn(T.gl), GL, t0) if T.gl else [])

    def one(what, act, secs, undo=None):
        w, t0 = Watch(T.e1.uid, T.e2.uid), time.time()
        act()
        time.sleep(secs)
        if undo:
            undo()
            time.sleep(25)
        v = past(t0)
        h1 = ehole(evpn(T.iv), t0, src="E1")
        h2 = ehole(evpn(T.gl), t0, src="E2", kinds_="rh") if T.gl else {}
        res(not v, f"{what}: nobody past", f"{span(v)}; longest holes E1 {h1}, E2 {h2}; states {w.end()}; events {evc(t0)}")
        settle(evpn(T.iv), E1, 120)
    pid = lambda: sh("pgrep", "-f", f"amneziawg-go -f {n2}$", check=False).stdout.split()  # noqa: E731
    note(f"tunnels {n1} (WireGuard) and {n2} (AmneziaWG), processes {len(pid())}, kinds {len(kinds_)}")
    one("amneziawg-go of the exit killed", lambda: [os.kill(int(p), signal.SIGKILL) for p in pid()], 40)
    one("amneziawg-go of the exit frozen for 60 s", lambda: [os.kill(int(p), signal.SIGSTOP) for p in pid()], 60, lambda: [os.kill(int(p), signal.SIGCONT) for p in pid()])
    one("both tunnels deleted by hand", lambda: [sh(*ens(), "ip", "link", "del", x, check=False) for x in (n1, n2)], 45)
    one("the WireGuard tunnel turned down by hand", lambda: sh(*ens(), "ip", "link", "set", n1, "down"), 45)
    one("the WireGuard tunnel lost its key by hand", lambda: sh(*ens(), "ip", "route", "flush", "table", str(2000 + enum(T.e1.uid)), check=False), 75)


# ---------------------------------------------------------------- обратный выход (Ф4.7)
def erev():
    iv = evpn(T.iv)
    for masked, port in ((False, 47801), (True, 47802)):
        kind = "AmneziaWG" if masked else "WireGuard"
        x = Ex(3 + masked, masked, rev=port, kern=not masked)
        t0 = time.time()
        x.add("direct")
        up = ewait(x.uid, True, 60)
        change(f"reverse {kind}: the client goes to it", iv, lambda x=x: eout(T.ivan, x.uid), E1, W_("SX"), secs=90)
        note(f"reverse {kind}: up in {up}s after it was added; events {evc(t0)}")
        SXW = W_("SX")

        def one(what, act, x=x, SXW=SXW, kind=kind):
            """Не мимо — раньше 30 с после дела: потом «лежит», и резерв «Напрямую» выбран человеком."""
            t0 = time.time()
            act()
            ok = settle(iv, SXW, 260)
            v = [e for e in bad(iv, SXW, t0) if e[3] not in ("E1",)]
            early = [e for e in v if e[0] - t0 < 30]
            res(not early, f"reverse {kind}: {what}: nobody past in the first 30 s", f"back in {ok}s; holes {ehole(iv, t0, src='SX')}; other roads {eroads(iv, t0)}; events {evc(t0)}")
            return ok
        for i in range(3):
            one(f"the panel restarted, {i + 1}", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120))
        one("the panel killed", lambda: (sh("docker", "kill", "awg-router"), sh("docker", "start", "awg-router")))
        for i in range(2):
            one(f"its server changed the port 2 s before the panel restarted, {i + 1}", lambda x=x: (x.roam(), time.sleep(2), sh("docker", "restart", "-t", "15", "awg-router", timeout=120)))
        one("its server changed the port, the panel works", lambda x=x: x.roam())
        if MODE != "host":
            one("the router restarted", lambda: sh("docker", "restart", "awg-router-net", timeout=120))
            time.sleep(20)
            one("the router killed", lambda: (sh("docker", "kill", "awg-router-net"), sh("docker", "start", "awg-router-net", check=False)))
        one("its server restarted", lambda x=x: x.born())
        # порт сменили в окне
        def newport(x=x, port=port):
            x.rev = port + 10
            api("PUT", f"upstreams/{x.uid}", {"config": x.conf()})
            x.born()
        one("another port in the window", newport)
        left = sh("iptables", "-S", "INPUT").stdout
        res(str(port) not in left and str(port + 10) in left, f"reverse {kind}: the firewall rule follows the port", [mask(z) for z in left.split("\n") if "awgr-rexit" in z])
        change(f"reverse {kind}: removed with a replacement under traffic", iv, lambda x=x: api("DELETE", f"upstreams/{x.uid}", {"replace": f"up:{T.e1.uid}"}), SXW, E1, secs=90)
        time.sleep(12)
        left = sh("iptables", "-S", "INPUT").stdout
        ss = sh("ss", "-Huan").stdout
        res("awgr-rexit" not in left and str(port + 10) not in ss, f"reverse {kind}: removed — no rule, no port", "")
        x.gone()


def erkill():
    """Панель убита в миг, когда обратный туннель создаётся в сети хоста и переезжает: что остаётся на хосте (Г10)."""
    x = Ex(5, rev=47811, kern=True).add("block")
    ewait(x.uid, True, 60)
    n, left, moved = enum(x.uid), 0, 0
    for i in range(int(os.environ.get("N", "8")) * 3):
        x.rev = 47811 + i % 2
        api("PUT", f"upstreams/{x.uid}", {"config": x.conf()})
        time.sleep(random.random() * 0.5)
        sh("docker", "kill", "awg-router")
        here = sh("ip", "link", "show", f"awgr{n}", check=False).returncode == 0
        left += here
        sh("docker", "start", "awg-router")
        for _ in range(60):
            time.sleep(0.5)
            if api("GET", "state", quiet=True, tries=1):
                break
        time.sleep(3)
        moved += sh("ip", "link", "show", f"awgr{n}", check=False).returncode == 0
    note(f"the panel killed {int(os.environ.get('N', '8')) * 3} times while a reverse tunnel was being made: left in the host's network {left}, still there after the panel started {moved} ({MODE})")
    # выход удалён, а его туннель остался на хосте — как после такого убийства
    if MODE != "host":
        api("DELETE", f"upstreams/{x.uid}", {})
        sh("ip", "link", "add", f"awgr{n}", "type", "wireguard")
        sh(f"{W}/wg", "set", f"awgr{n}", "listen-port", "47811")
        sh("ip", "link", "set", f"awgr{n}", "up")
        time.sleep(25)
        sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
        time.sleep(40)
        here = sh("ip", "link", "show", f"awgr{n}", check=False).returncode == 0
        res(not here, "a tunnel of a removed reverse exit left in the host's network goes away", f"still there after a restart of the panel: {here}")
        sh("ip", "link", "del", f"awgr{n}", check=False)
    x.gone()


# ---------------------------------------------------------------- запасной адрес (Ф4.9)
def espare():
    iv = evpn(T.iv)
    for masked in (False, True):
        kind = "AmneziaWG" if masked else "WireGuard"
        x = Ex(7 + masked, masked, kern=not masked)
        x.add("direct", spare=f"198.51.101.12:{x.port}")
        ewait(x.uid, True, 60)
        SXW = W_("SX")
        change(f"spare {kind}: the client goes to it", iv, lambda x=x: eout(T.ivan, x.uid), E1, SXW, secs=90)
        main = ("INPUT", "-d", "198.51.101.2", "-p", "udp", "--dport", str(x.port), "-j", "DROP")
        time.sleep(12)

        def one(what, act, x=x, kind=kind, SXW=SXW):
            t0 = time.time()
            act()
            ok = settle(iv, SXW, 200)
            v = [e for e in bad(iv, SXW, t0) if e[3] != "E1"]
            on = next((u.get("health") or {}).get("spare") for u in state()["upstreams"] if u["id"] == x.uid)
            res(not v and ok is not None, f"spare {kind}: {what}", f"settled {ok}s, holes {ehole(iv, t0, src='SX')}, on the spare {on}, {span(v)}, events {evc(t0)}")
        one("control: the panel restarted, the main address lives", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120))
        one("the main address went silent", lambda main=main: edrop(True, *main))
        for i in range(2):
            one(f"the panel restarted while the main address is dead, {i + 1}", lambda: sh("docker", "restart", "-t", "15", "awg-router", timeout=120))
        t0 = time.time()
        edrop(False, *main)
        back = None
        while time.time() - t0 < 420 and back is None:
            time.sleep(1)
            if not next((u.get("health") or {}).get("spare") for u in state()["upstreams"] if u["id"] == x.uid):
                back = round(time.time() - t0)
        note(f"spare {kind}: the main address is alive again — back on it in {back}s; holes {ehole(iv, t0, src='SX')}; events {evc(t0)}")
        # потери 50 % на основной
        rs = [("INPUT", "-d", "198.51.101.2", "-p", "udp", "--dport", str(x.port), "-m", "statistic", "--mode", "random", "--probability", "0.5", "-j", "DROP")]
        t0 = time.time()
        for r in rs:
            edrop(True, *r)
        time.sleep(240)
        for r in rs:
            edrop(False, *r)
        note(f"spare {kind}: half of the packets to the main address lost for 240 s: holes {ehole(iv, t0, src='SX')}, roads {eroads(iv, t0)}, events {evc(t0)}")
        change(f"spare {kind}: removed", iv, lambda x=x: api("DELETE", f"upstreams/{x.uid}", {"replace": f"up:{T.e1.uid}"}), SXW, E1, secs=90)
        x.gone()


# ---------------------------------------------------------------- правки под нагрузкой (Ф4.1, Ф4.12)
def eedit():
    iv = evpn(T.iv)
    x = Ex(9, True).add("direct")
    ewait(x.uid, True, 60)
    SXW = W_("SX")
    change("edit: the client goes to a new exit", iv, lambda: eout(T.ivan, x.uid), E1, SXW, secs=60)

    def one(what, body):
        t0 = time.time()
        api("PUT", f"upstreams/{x.uid}", body)
        ok = settle(iv, SXW, 90)
        v = bad(iv, SXW, t0)
        res(not v and ok is not None, f"edit: {what}: nobody past", f"settled {ok}s, holes {ehole(iv, t0)}, {span(v)}, events {evc(t0)}")
    one("the name only", {"name": "ye9 renamed"})
    one("the fallback only", {"fallback": "block"})
    one("the fallback back", {"fallback": "direct"})
    one("the MTU in the config", {"config": x.conf().replace("[Interface]\n", "[Interface]\nMTU = 1300\n")})
    one("the keepalive in the config", {"config": x.conf().replace("PersistentKeepalive = 5", "PersistentKeepalive = 7")})
    # десять раз выключить и включить; десять правок разом
    t0 = time.time()
    for i in range(20):
        api("PUT", f"upstreams/{x.uid}", {"enabled": bool(i % 2)})
    ok = settle(iv, SXW, 90)
    note(f"off and on ten times in a row ({round(time.time() - t0, 1)}s): on it again in {ok}s; roads {eroads(iv, t0)}; events {evc(t0)}")
    res(ok is not None, "off and on ten times: works at the end", f"{ok}")
    errs = []

    def put(i):
        try:
            a = Api()
            a("PUT", f"upstreams/{x.uid}", {"name": f"n{i}", "enabled": True, "fallback": "direct"})
        except Exception as e:  # noqa: BLE001
            errs.append(str(e)[:120])
    th = [threading.Thread(target=put, args=(i,)) for i in range(10)]
    t0 = time.time()
    [z.start() for z in th]
    [z.join() for z in th]
    ok = settle(iv, SXW, 60)
    res(not errs and ok is not None and not bad(iv, SXW, t0), "ten edits at once", f"errors {errs[:3]}, settled {ok}s, {span(bad(iv, SXW, t0))}")
    change("removed with a replacement under traffic", iv, lambda: api("DELETE", f"upstreams/{x.uid}", {"replace": f"up:{T.e1.uid}"}), SXW, E1, secs=60)
    x.gone()


# ---------------------------------------------------------------- много выходов (Г7, Г6)
def emany():
    n = int(os.environ.get("MANY", "50"))
    iv = evpn(T.iv)
    x = Ex(8, peers=n)
    ids = []
    t0 = time.time()
    for i, (key, _) in enumerate(x.more):
        ids.append(api("POST", "upstreams", {"name": f"m{i}", "config": x.conf(key, i + 3), "fallback": "block"})["id"])
    note(f"{len(ids)} exits added in {round(time.time() - t0)}s")
    for _ in range(200):
        hs = [(u.get("health") or {}).get("healthy") for u in state()["upstreams"]]
        if all(hs):
            break
        time.sleep(1)
    note(f"working {sum(map(bool, hs))} of {len(hs)} in {round(time.time() - t0)}s")

    def look(secs, what):
        lo, base, peak, cnt, t1 = 10 ** 9, None, 0, 0, time.time()
        c0 = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
        while time.time() - t1 < secs:
            m = {k: int(v.split()[0]) for k, v in (z.split(":", 1) for z in open("/proc/meminfo"))}
            lo, base = min(lo, m["MemAvailable"]), max(base or 0, m["MemAvailable"])
            ps = sh("pgrep", "-f", "probe.py", check=False).stdout.split()
            pss = 0
            for p in ps:
                with contextlib.suppress(OSError, StopIteration):
                    pss += next(int(z.split()[1]) for z in open(f"/proc/{p}/smaps_rollup") if z.startswith("Pss:"))
            peak, cnt = max(peak, pss), max(cnt, len(ps))
            time.sleep(0.1)
        c1 = [int(v) for v in open("/proc/stat").readline().split()[1:9]]
        idle = (c1[3] + c1[4] - c0[3] - c0[4]) / max(1, sum(c1) - sum(c0))
        note(f"{what}: checks at once up to {cnt}, their memory (PSS) {peak // 1024} MB, available memory dips by {(base - lo) // 1024} MB, processor busy {round(100 - 100 * idle)} % of {os.cpu_count()}; holes {ehole(iv, t1, src='E1')}")
    look(190, f"{len(ids)} exits, quiet")
    t2 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    ok = settle(iv, E1, 250)
    all_ok = None
    while time.time() - t2 < 300:
        hs = [(u.get("health") or {}).get("healthy") for u in (api("GET", "state", quiet=True, tries=5) or {}).get("upstreams") or [None]]
        if all(hs):
            all_ok = round(time.time() - t2)
            break
        time.sleep(1)
    note(f"the panel restarted with {len(ids) + 2} exits: the client is back in {ok}s, all exits in {all_ok}s; {span(bad(iv, E1, t2))}")
    look(130, "after the restart")
    # все проверки «за туннелем» первый раз — в один миг: каждая ли идёт дальше (Г6)
    try:
        b = json.loads(sh("docker", "exec", "awg-router", "cat", "/data/beyond-seen.json").stdout)
    except ValueError:
        b = None
    note(f"beyond-seen: {len(b) if b is not None else 'broken'} of {len(ids) + 2}")
    t3 = time.time()
    edrop(True, "INPUT", "-i", "dx8", "-d", "1.1.1.1", "-j", "DROP")
    time.sleep(260)
    st = collections.Counter((u.get("health") or {}).get("state") for u in state()["upstreams"] if u["id"] in ids)
    edrop(False, "INPUT", "-i", "dx8", "-d", "1.1.1.1", "-j", "DROP")
    res(st.get("up", 0) == 0, "no internet behind all of them: every one is noticed", f"{dict(st)} after {round(time.time() - t3)}s; events {evc(t3)}")
    t0 = time.time()
    for i in ids:
        api("DELETE", f"upstreams/{i}", {})
    note(f"removed in {round(time.time() - t0)}s; {span(bad(iv, E1, t0))}")
    x.gone()


# ---------------------------------------------------------------- скорость выхода (Ф4.10, Ю3.12)
def erate():
    d = T.iv[1]                 # роутер, WireGuard
    for y in T.iv + T.bo + T.ve + T.gl + T.pe:
        y.halt()
    if not os.path.exists(f"{W}/nt"):
        sox()
    y = Ex(7, True)
    y.add("direct")
    r = Ex(3, rev=47801, kern=True).add("direct")
    ewait(y.uid)
    ewait(r.uid)
    for name, uid in (("WireGuard", T.e1.uid), ("AmneziaWG", y.uid), ("reverse", r.uid)):
        eout(T.ivan, uid)
        time.sleep(8)
        for lim in (1, 5, 50):
            api("PUT", f"upstreams/{uid}", {"rate_down": lim, "rate_up": lim})
            time.sleep(4)
            a = nt(d.ns, "down", SITE, "4", "14", "4", secs=60).get("mbps", -1)
            b = nt(d.ns, "up", SITE, "4", "14", "4", secs=60).get("mbps", -1)
            res(0.6 * lim <= a <= 1.15 * lim, f"exit limit {lim} Mbit/s, {name}", f"down {a}, up {b}")
        api("PUT", f"upstreams/{uid}", {"rate_down": None, "rate_up": None})
    code = r"""
import socket, sys, time
s = socket.create_connection((sys.argv[1], 80), 5); s.settimeout(10); t = time.time(); s.sendall(b"GET /down HTTP/1.1\r\nHost: x.test\r\n\r\n"); n = 0
while n < 12000000: n += len(s.recv(262144))
print(round(time.time() - t, 3))
"""
    for name, uid in (("WireGuard", T.e1.uid), ("AmneziaWG", y.uid), ("reverse", r.uid), ("direct", None)):
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{uid}" if uid else "direct"})
        time.sleep(8)
        got = []
        for _ in range(int(os.environ.get("SERIES", "90"))):
            p = nx(d.ns, sys.executable, "-I", "-c", code, SITE, check=False, timeout=60)
            got.append(float(p.stdout.strip() or 99))
        s = sorted(got)
        med = s[len(s) // 2]
        odd = [(i, g) for i, g in enumerate(got) if g > 3 * med]
        note(f"{len(got)} downloads of 12 MB in a row, {name}: median {med}s, worst {s[-3:]}, three times slower than the median: {odd}")
    for z in (y, r):
        api("DELETE", f"upstreams/{z.uid}", {"replace": "direct"})
        z.gone()
    eout(T.ivan, T.e1.uid)
    for z in T.iv + T.bo + T.ve + T.gl + T.pe:
        z.start()
    settle(evpn(T.iv), E1, 60)


# ---------------------------------------------------------------- тестовый VPS: модуль ядра AmneziaWG, одно ядро, Россия
def eeng():
    e = (state() or {}).get("awg_engine") or {}
    f = e.get("fallback") or {}
    return {"server": e.get("server"), "exits": e.get("exits_now"), "wg": e.get("exits_wg"), "module": (e.get("module") or {}).get("version"), "fallback": f and {k: f.get(k) for k in ("iface", "conf")}}


def vkern():
    """Г3: один выход с конфигом, которого модуль не берёт. Г1: сервер AmneziaWG не поднимается, а его выход нужен клиенту WireGuard."""
    iv = evpn(T.iv)
    E2W = W_("E2")
    note(f"engines {eeng()}")
    change("the client goes to the AmneziaWG exit", iv, lambda: eout(T.ivan, T.e2.uid), E1, E2W, secs=60)
    t0 = time.time()
    x = Ex(9, True)
    uid = api("POST", "upstreams", {"name": "bad-i1", "config": x.conf().replace("H4 = 44\n", "H4 = 44\nI1 = <r 16><d>\n"), "fallback": "block"})["id"]
    time.sleep(45)
    note(f"an exit whose I1 the module refuses: {euh(uid)}; engines {eeng()}; holes of the clients of the other AmneziaWG exit {ehole(iv, t0, src='E2')}; {span(bad(iv, E2W, t0))}; events {evc(t0)}")
    api("DELETE", f"upstreams/{uid}", {})
    time.sleep(30)
    note(f"it is removed: engines {eeng()} (the module again only after the server restarts)")
    t0 = time.time()
    if MODE == "host":
        sh("systemctl", "restart", "awg-quick@awg0")
    else:
        sh("docker", "restart", "amnezia-awg2", timeout=90)
    settle(iv, E2W, 120)
    time.sleep(15)
    note(f"the server restarted: engines {eeng()}, holes {ehole(iv, t0, src='E2')}")
    x.gone()
    # Г1: конфиг сервера испорчен руками — awg0 не поднимается, контейнер работает
    path = "/etc/amnezia/amneziawg/awg0.conf" if MODE == "host" else f"{DIR}/awg-server/awg0.conf"
    if not os.path.exists(path):
        path = next((p for p in sh("find", f"{DIR}/awg-server", "-name", "awg0.conf", check=False).stdout.split()), "")
    old = open(path).read()
    rt = [d for d in iv if d.proto == "wg"]
    try:
        with open(path, "w") as f:
            f.write(old.replace("[Interface]\n", "[Interface]\nJc = nonsense\n", 1))
        sh("docker", "restart", "amnezia-awg2", timeout=90) if MODE != "host" else sh("systemctl", "restart", "awg-quick@awg0", check=False)
        t0 = time.time()
        sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
        rows, ok = [], None
        while time.time() - t0 < 600 and ok is None:
            time.sleep(5)
            k = (euh(T.e2.uid), eeng().get("server"), eeng().get("exits"), (eeng().get("module") or "-"))
            if not rows or rows[-1][1] != k:
                rows.append((round(time.time() - t0), k))
            if time.time() - t0 > 30 and any(e[3] == "E2" for e in seen.of({d.tag for d in rt}, time.time() - 4)):
                ok = round(time.time() - t0)
        res(ok is not None and ok < 60, "the AmneziaWG server doesn't come up: a WireGuard client still gets to its AmneziaWG exit", f"in {ok}s; states {rows}; roads {eroads(rt, t0)}; events {evc(t0)}")
    finally:
        with open(path, "w") as f:
            f.write(old)
        sh("docker", "restart", "amnezia-awg2", timeout=90) if MODE != "host" else sh("systemctl", "restart", "awg-quick@awg0", check=False)
    note(f"the config is right again: {settle(iv, E2W, 200)}s, engines {eeng()}")
    change("back to the WireGuard exit", iv, lambda: eout(T.ivan, T.e1.uid), E2W, E1, secs=60)


def vprobe():
    """Г2, Г16, Я2б.20: probe.py с самого сервера в России — «Проверить» (два адреса) и «за туннелем» (четыре)."""
    p = f"{HERE}/../../app/probe.py"
    c = collections.Counter()
    for _ in range(60):
        for how in ([], ["--beyond"], ["--udp-only"]):
            r = sh(sys.executable, "-I", p, "0", *how, check=False, timeout=60)
            try:
                v = json.loads(r.stdout)
            except ValueError:
                v = {}
            c[(how or ["check"])[0], str(v.get("ok", v.get("udp"))), v.get("host") or v.get("err") or v.get("warn") or ""] += 1
    code = "import sys; sys.path.insert(0, sys.argv[1]); import probe\nfor h in probe.BEYOND:\n n = 0\n for _ in range(40):\n  try: probe.answer_ms(h, timeout=4); n += 1\n  except OSError: pass\n print(h, n)"
    each = sh(sys.executable, "-I", "-c", code, os.path.dirname(p), check=False, timeout=900).stdout.split("\n")
    note(f"from this server, 60 times each: { {' '.join(k): v for k, v in c.items()} }; TLS answers of 40: {[z.split()[-1] for z in each if z]} in the order 1.1.1.1, 8.8.8.8, 77.88.8.8, 223.5.5.5")


def eport():
    """Опечатка в порту сервера (99999, abc): `wg setconf` ждёт — сколько стоит проход и что в это время у людей (замок движка)."""
    iv = evpn(T.iv)
    for port in ("99999", "abc", "51829"):
        x = Ex(9)
        t0 = time.time()
        uid = api("POST", "upstreams", {"name": f"port-{port}", "config": x.conf().replace(f":{x.port}\n", f":{port}\n"), "fallback": "block"})["id"]
        slow = {"state": 0.0, "config": 0.0, "edit": 0.0}
        while time.time() - t0 < 130:
            for k, f in (("state", lambda: api("GET", "state", quiet=True)), ("config", lambda: api("GET", f"users/{q(T.iv[0].key)}/config", quiet=True)), ("edit", lambda: api("PUT", f"upstreams/{T.e2.uid}", {"name": "dv-e2"}, quiet=True))):
                t = time.time()
                f()
                slow[k] = max(slow[k], round(time.time() - t, 1))
            time.sleep(0.5)
        # сколько ждёт человек, который в это время ставит клиенту «Блокировать»
        t1 = time.time()
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": "block"})
        ok = settle(iv, NONE, 150)
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.e1.uid}"})
        settle(iv, E1, 150)
        note(f"port {port}: {euh(uid)}; the longest answers, s: {slow}; «Block» for another client took {ok}s; events {evc(t0)}; {round(time.time() - t1)}s")
        api("DELETE", f"upstreams/{uid}", {})
        x.gone()


def espare2():
    """Почему запасной не включился: обрыв в одну или в обе стороны × DNS за выходом есть или закрыт × сервер выхода на ядре или на amneziawg-go (и он же за DNAT)."""
    iv = evpn(T.iv)
    SXW = W_("SX")
    dnsp = subprocess.Popen(["ip", "netns", "exec", "de", sys.executable, "-I", "-c", "import socket\ns=socket.socket(2,2);s.bind(('1.1.1.1',53))\nwhile 1:\n q,a=s.recvfrom(900);s.sendto(q[:2]+b'\\x81\\x80'+q[4:12]+q[12:],a)"])
    procs.append(dnsp)
    shut = ("INPUT", "-d", "1.1.1.1", "-p", "udp", "--dport", "53", "-j", "DROP")
    out = {}
    for name, kern, dnat in (("WireGuard, a kernel server", True, False), ("AmneziaWG, a kernel-like server behind DNAT", False, True), ("AmneziaWG, amneziawg-go with two addresses", False, False)):
        x = Ex(7 + (not kern) + dnat, not kern, kern=kern)
        nat = ("PREROUTING", "-d", "198.51.101.12", "-p", "udp", "--dport", str(x.port), "-j", "DNAT", "--to-destination", "198.51.101.2")
        if dnat:
            nx("de", "iptables", "-t", "nat", "-I", *nat)
        x.add("direct", spare=f"198.51.101.12:{x.port}")
        ewait(x.uid, True, 60)
        eout(T.ivan, x.uid)
        settle(iv, SXW, 90)
        n = f"awgr{enum(x.uid)}"
        tool = f"{W}/{x.tool}"
        ep = lambda n=n, tool=tool: (sh(*ens(), tool, "show", n, "endpoints", check=False).stdout.split() or ["-"])[-1]  # noqa: E731
        rx = lambda n=n, tool=tool: int((sh(*ens(), tool, "show", n, "transfer", check=False).stdout.split() or [0, 0, 0])[1])  # noqa: E731
        for dns in (True, False):
            for both in (True, False):
                if not dns:
                    edrop(True, *shut)
                time.sleep(20)
                # счёт известных ответов DNS у дороги — с начала: выход заново
                api("PUT", f"upstreams/{x.uid}", {"enabled": False})
                time.sleep(3)
                api("PUT", f"upstreams/{x.uid}", {"enabled": True})
                settle(iv, SXW, 60)
                time.sleep(25)
                rs = [("raw", "PREROUTING" if not dnat else "PREROUTING", "-d", "198.51.101.2", "-p", "udp", "--dport", str(x.port), "-j", "DROP")]
                if both:
                    rs.append(("mangle", "POSTROUTING", "-s", "198.51.101.2", "-p", "udp", "--sport", str(x.port), "-j", "DROP"))
                t0 = time.time()
                for r in rs:
                    nx("de", "iptables", "-t", r[0], "-I", *r[1:])
                rows, flips, last, r0 = [], 0, ep(), rx()
                while time.time() - t0 < 100:
                    time.sleep(1)
                    e, r1 = ep(), rx()
                    if e != last:
                        flips += 1
                        if len(rows) < 6:
                            rows.append((round(time.time() - t0, 1), e.replace("198.51.101.", ".")))
                        last = e
                    if time.time() - t0 < 40:
                        out.setdefault("rx", []).append(r1 - r0)
                    r0 = r1
                on = next((u.get("health") or {}).get("spare") for u in state()["upstreams"] if u["id"] == x.uid)
                quiet_ = sum(1 for v in out.pop("rx", []) if v == 0)
                note(f"{name}; DNS behind the exit {'answers' if dns else 'closed'}; cut {'both ways' if both else 'only to the server'}: on the spare {on}, endpoint moves {flips}: {rows}, seconds without a byte from the server (first 40) {quiet_}; holes {ehole(iv, t0, src='SX')}; roads {eroads(iv, t0)}; events {evc(t0)}")
                for r in rs:
                    nx("de", "iptables", "-t", r[0], "-D", *r[1:], check=False)
                if not dns:
                    edrop(False, *shut)
        if dnat:
            nx("de", "iptables", "-t", "nat", "-D", *nat, check=False)
        api("DELETE", f"upstreams/{x.uid}", {"replace": f"up:{T.e1.uid}"})
        settle(iv, E1, 60)
        x.gone()
    dnsp.kill()


def eport2():
    """Пока `wg setconf` ждёт порт с опечаткой, проход стоит под замком: когда подействует «Блокировать», поставленное в эти секунды другому клиенту."""
    iv, got = evpn(T.iv), []
    for i in range(3):
        x = Ex(9)
        uid = api("POST", "upstreams", {"name": "port-typo", "config": x.conf().replace(f":{x.port}\n", ":99999\n"), "fallback": "block"})["id"]
        time.sleep(1.5)
        t0 = time.time()
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": "block"})
        a = round(time.time() - t0, 1)
        ok = settle(iv, NONE, 150)
        last = max([e[0] - t0 for e in seen.of({d.tag for d in iv}, t0)] or [0])
        got.append((a, ok, round(last, 1)))
        api("DELETE", f"upstreams/{uid}", {})
        x.gone()
        api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.e1.uid}"})
        settle(iv, E1, 150)
        time.sleep(35)
    note(f"«Block» put on a client 1.5 s after an exit with port 99999 was added: (answer, settled, the last packet that still went through), s: {got}")
    res(all(z[2] < 5 for z in got), "«Block» acts at once while another exit has a typo in its port", f"{got}")


# ---------------------------------------------------------------- остаток плана 4а
def eswitch():
    """Ф4.3: выключатель сервера AmneziaWG при живых выходах; маршрутизатор перезапущен дважды с промежутком 45 с."""
    rt = [d for d in T.iv if d.proto == "wg"]
    E2W = W_("E2")
    for name, uid, w in (("WireGuard", T.e1.uid, E1), ("AmneziaWG", T.e2.uid, E2W)):
        eout(T.ivan, uid)
        settle(rt, w, 60)
        for on in (False, True):
            t0 = time.time()
            setp("awg", on)
            ok = settle(rt, w, 120)
            time.sleep(15)
            v = bad(rt, w, t0)
            res(ok is not None and not v, f"the AmneziaWG server is switched {'on' if on else 'off'}, a WireGuard client on its {name} exit: nobody past", f"settled {ok}s, holes {ehole(rt, t0)}, {span(v)}, events {evc(t0)}")
    eout(T.ivan, T.e1.uid)
    settle(evpn(T.iv), E1, 90)
    if MODE != "host":
        t0 = time.time()
        sh("docker", "restart", "awg-router-net", timeout=120)
        time.sleep(max(0, 45 - (time.time() - t0)))
        t1 = time.time()
        sh("docker", "restart", "awg-router-net", timeout=120)
        ok = settle(evpn(T.iv), E1, 200)
        v = bad(evpn(T.iv), E1, t0)
        res(ok is not None and not v, "the router restarted twice, 45 s apart: nobody past", f"back in {ok}s after the second; holes after the first {ehole(evpn(T.iv), t0, t1)}, after the second {ehole(evpn(T.iv), t1)}; {span(v)}; events {evc(t0)}")


def eswap():
    """Ф4.7: два обратных выхода меняются портами; правило файрвола стёрто; десять обратных сразу."""
    iv = evpn(T.iv)
    SXW = W_("SX")
    a, b = Ex(3, rev=47801, kern=True).add("block"), Ex(4, True, rev=47802).add("block")
    ewait(a.uid), ewait(b.uid)
    eout(T.ivan, a.uid)
    settle(iv, SXW, 90)
    got = []
    for x, p in ((a, 47802), (a, 47809), (b, 47801), (a, 47802)):
        x.rev = p
        try:
            api("PUT", f"upstreams/{x.uid}", {"config": x.conf()})
            got.append((x.n, p, "saved"))
            x.born()
        except Exception as e:  # noqa: BLE001
            got.append((x.n, p, str(e)[:120]))
    t0 = time.time()
    u1, u2 = ewait(a.uid, True, 90), ewait(b.uid, True, 90)
    ok = settle(iv, SXW, 90)
    rules = [mask(z) for z in sh("iptables", "-S", "INPUT").stdout.split("\n") if "awgr-rexit" in z]
    res(ok is not None and u1 is not None and u2 is not None, "two reverse exits swap their ports through a third one", f"{got}; up in {u1}s and {u2}s, the client in {ok}s; rules {rules}")
    # правило стёрли (ufw reload, iptables -F): за сколько вернётся и рвётся ли живой туннель
    for z in sh("iptables", "-S", "INPUT").stdout.split("\n"):
        if "awgr-rexit" in z:
            sh("iptables", "-D", *z.split()[1:], check=False)
    t0, back = time.time(), None
    while time.time() - t0 < 150 and back is None:
        time.sleep(1)
        if "awgr-rexit" in sh("iptables", "-S", "INPUT").stdout:
            back = round(time.time() - t0)
    res(back is not None, "the INPUT rule of the reverse ports erased by hand is put back", f"in {back}s; holes {ehole(iv, t0)}")
    more = [Ex(20 + i, bool(i % 2), rev=47820 + i, kern=not i % 2) for i in range(8)]
    t0 = time.time()
    for x in more:
        x.add("block")
    ups = [ewait(x.uid, True, 90) for x in more]
    t1 = time.time()
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    ok = settle(iv, SXW, 200)
    again = [ewait(x.uid, True, 120) for x in (a, b, *more)]
    res(all(z is not None for z in ups + again) and ok is not None, "ten reverse exits at once", f"all up {round(t1 - t0, 1)}s after the first was added; the panel restarted: the client back in {ok}s, all of them in {round(time.time() - t1, 1)}s; {span(bad(iv, SXW, t1))}; events {evc(t0)}")
    eout(T.ivan, T.e1.uid)
    settle(iv, E1, 60)
    for x in (a, b, *more):
        api("DELETE", f"upstreams/{x.uid}", {})
        x.gone()


def esplive():
    """Ф4.9: поле «Запасной адрес» меняют на ходу; выход правят, пока он на запасном; двадцать выходов с запасным: чего стоит присмотр."""
    iv = evpn(T.iv)
    SXW = W_("SX")
    dnsp = subprocess.Popen(["ip", "netns", "exec", "de", sys.executable, "-I", "-c", "import socket\ns=socket.socket(2,2);s.bind(('1.1.1.1',53))\nwhile 1:\n q,a=s.recvfrom(900);s.sendto(q[:2]+b'\\x81\\x80'+q[4:12]+q[12:],a)"])
    procs.append(dnsp)
    n = 20
    x = Ex(6, kern=True, peers=n)
    x.add("block")
    ewait(x.uid)
    eout(T.ivan, x.uid)
    settle(iv, SXW, 60)
    on = lambda: next((u.get("health") or {}).get("spare") for u in state()["upstreams"] if u["id"] == x.uid)  # noqa: E731
    put = lambda **kw: api("PUT", f"upstreams/{x.uid}", kw)  # noqa: E731
    cut = ("raw", "PREROUTING", "-d", "198.51.101.2", "-p", "udp", "--dport", str(x.port), "-j", "DROP")

    def step(what, act, good=lambda ok, h: ok is not None and h < 20, secs=60):
        t0 = time.time()
        act()
        ok = settle(iv, SXW, secs)
        time.sleep(6)
        h = max(ehole(iv, t0, src="SX").values())
        res(good(ok, h) and not bad(iv, SXW, t0), f"spare on the fly: {what}", f"settled {ok}s, hole {h}s, on the spare {on()}, {span(bad(iv, SXW, t0))}, events {evc(t0)}")
    step("the field is filled in, the exit works", lambda: put(spare=f"198.51.101.12:{x.port}"))
    step("the field is changed to a dead address", lambda: put(spare="198.51.101.77"))
    step("the main one goes silent with a dead spare, then the right spare is written", lambda: (nx("de", "iptables", "-t", cut[0], "-I", *cut[1:]), time.sleep(8), put(spare=f"198.51.101.12:{x.port}")), lambda ok, h: ok is not None)
    step("on the spare: the name is changed", lambda: put(name="renamed"))
    step("on the spare: the fallback is changed", lambda: put(fallback="direct"))
    step("on the spare: the MTU in the config", lambda: put(config=x.conf().replace("[Interface]\n", "[Interface]\nMTU = 1300\n")), lambda ok, h: ok is not None)
    step("on the spare: the main is alive again and the field is emptied", lambda: (nx("de", "iptables", "-t", cut[0], "-D", *cut[1:]), put(spare="")))
    time.sleep(14)
    res(on() in (False, None), "spare on the fly: with an empty field the exit is on the main address", on())
    ids = [api("POST", "upstreams", {"name": f"s{i}", "config": x.conf(key, i + 3), "fallback": "block", "spare": f"198.51.101.12:{x.port}"})["id"] for i, (key, _) in enumerate(x.more)]
    for i in ids:
        ewait(i, True, 60)

    def cost(secs):
        c = lambda: int(open(sh("sh", "-c", "find /sys/fs/cgroup -path '*'$(docker inspect -f '{{.Id}}' awg-router)'*' -name cpu.stat | head -1").stdout.strip()).readline().split()[1])  # noqa: E731
        r = lambda: sum(int(z.split()[1]) for z in sh(*ens(), "cat", "/proc/net/dev").stdout.split("\n") if z.strip().startswith("awgr"))  # noqa: E731
        c0, r0 = c(), r()
        time.sleep(secs)
        return round((c() - c0) / 1e6 / secs * 100, 1), round((r() - r0) / secs)
    eout(T.ivan, T.e1.uid)
    settle(iv, E1, 60)
    a = cost(60)
    for i in ids:
        api("PUT", f"upstreams/{i}", {"spare": ""})
    time.sleep(20)
    b = cost(60)
    note(f"{len(ids)} idle exits with a spare address: the panel's processor {a[0]} % of a core, {a[1]} bytes/s come through the tunnels; without the field {b[0]} %, {b[1]} bytes/s")
    t0 = time.time()
    for i in ids:
        api("DELETE", f"upstreams/{i}", {})
    api("DELETE", f"upstreams/{x.uid}", {})
    x.gone()
    dnsp.kill()


def elimit():
    """Ф4.10: предел меняют под загрузкой; очередь стёрта руками; туннель перезапущен; предел у двадцати выходов; ширина рядом с пределом."""
    d = T.iv[1]
    for y in T.iv + T.bo + T.ve + T.gl + T.pe:
        y.halt()
    if not os.path.exists(f"{W}/nt"):
        sox()
    n = 20
    x = Ex(6, kern=True, peers=n)
    x.add("direct")
    ewait(x.uid)
    eout(T.ivan, x.uid)
    time.sleep(8)
    dev = f"awgr{enum(x.uid)}"
    down = lambda secs="8": nt(d.ns, "down", SITE, "4", secs, "2", secs=60).get("mbps", -1)  # noqa: E731
    put = lambda uid=x.uid, **kw: api("PUT", f"upstreams/{uid}", kw)  # noqa: E731
    free = down()
    near = lambda v, lim: 0.6 * lim <= v <= 1.15 * lim  # noqa: E731
    put(rate_down=20)
    time.sleep(3)
    long = threading.Thread(target=lambda: T.__setattr__("lt", nt(d.ns, "down", SITE, "4", "40", "2", secs=90)))
    long.start()
    got = []
    for lim in (5, 30, 10, None, 20):
        put(rate_down=lim)
        time.sleep(7)
        a = int(next(z.split()[1] for z in sh(*ens(), "cat", "/proc/net/dev").stdout.split("\n") if z.strip().startswith(dev + ":")))
        time.sleep(1)
        b = int(next(z.split()[1] for z in sh(*ens(), "cat", "/proc/net/dev").stdout.split("\n") if z.strip().startswith(dev + ":")))
        got.append((lim, round((b - a) * 8 / 1e6, 1)))
    long.join()
    note(f"without a limit {free} Mbit/s; the limit changed under a long download: {got} (the limit, Mbit/s in the tunnel a second later); the download as a whole {getattr(T, 'lt', {}).get('mbps')}")
    put(rate_down=10)
    time.sleep(3)
    a = down()
    q0 = sh(*ens(), "tc", "qdisc", "show", "dev", dev, check=False).stdout
    sh(*ens(), "tc", "qdisc", "del", "dev", dev, "root", check=False)
    sh(*ens(), "tc", "qdisc", "del", "dev", dev, "ingress", check=False)
    b = down("5")
    time.sleep(70)
    c = down()
    res(near(a, 10), "exit limit 10 Mbit/s", a)
    note(f"its queue deleted by hand ({len(q0.splitlines())} lines): at once {b} Mbit/s, 70 s later {c}")
    put(enabled=False)
    time.sleep(2)
    put(enabled=True)
    time.sleep(8)
    e = down()
    res(near(e, 10), "exit limit after the exit was switched off and on", e)
    sh("docker", "restart", "-t", "15", "awg-router", timeout=120)
    time.sleep(12)
    e = down()
    res(near(e, 10), "exit limit after the panel restarted", e)
    ids = [api("POST", "upstreams", {"name": f"l{i}", "config": x.conf(key, i + 3), "fallback": "block", "rate_down": 5 + i, "rate_up": 5 + i})["id"] for i, (key, _) in enumerate(x.more)]
    for i in ids:
        ewait(i, True, 60)
    time.sleep(12)
    out = []
    for k in (0, 7, 18):
        eout(T.ivan, ids[k])
        time.sleep(5)
        out.append((5 + k, down()))
    res(all(near(v, lim) for lim, v in out), f"limits at {len(ids) + 1} exits, three of them measured", out)
    eout(T.ivan, T.e1.uid)
    for i in (*ids, x.uid):
        api("DELETE", f"upstreams/{i}", {"replace": "direct"})
    x.gone()
    for z in T.iv + T.bo + T.ve + T.gl + T.pe:
        z.start()
    settle(evpn(T.iv), E1, 60)


def esites():
    """Ф4.12: сайты и «остальной трафик» из окна выхода; два окна; двадцать тысяч доменов; два выхода с одним ключом; удаление, пока другой ставит его резервом."""
    pe = T.pe
    DSX = W_("D", h=["SX"])
    x = Ex(7, True)
    x.add("block")
    ewait(x.uid)
    r = lambda **kw: api("PUT", f"upstreams/{x.uid}", {"routing": {"domains": "", "domain_lists": [], "net_lists": [], **kw}})  # noqa: E731
    change("exit window: its own site goes through it, the rest Direct", pe, lambda: r(domains="rule.t.test"), D, DSX, secs=60)
    change("exit window: «the rest of the traffic» for AmneziaWG only", pe, lambda: r(domains="rule.t.test", default=["awg"]), DSX, W_("SX"), secs=60)
    s = api("GET", "state")["routing"]
    note(f"what is stored: {json.dumps({k: s.get(k) for k in ('default', 'protos', 'rules')})[:500]}")
    change("exit window: the box is off again", pe, lambda: r(domains="rule.t.test", default=[]), W_("SX"), DSX, secs=60)
    # правило тем временем изменили на «Маршрутизации», а окно выхода открыто со старым
    s = api("GET", "state")
    own = next(u for u in s["upstreams"] if u["id"] == x.uid).get("own_list")
    rules = s["routing"]["rules"]
    api("PUT", "routing", {"default": "direct", "rules": [*rules, {"lists": [T.lip], "enabled": True, "outbound": f"up:{T.e1.uid}"}]})
    r(domains="rule.t.test")
    s = api("GET", "state")["routing"]["rules"]
    res(any(T.lip in z["lists"] and z["outbound"] == f"up:{T.e1.uid}" for z in s) and any(own in z["lists"] for z in s), "an old exit window saved after the rules were changed elsewhere keeps the other rule", f"{len(rules)} → {len(s)} rules")
    big = "\n".join(f"s{i}.example-{i % 97}.test" for i in range(20000)) + "\nrule.t.test"
    t0 = time.time()
    r(domains=big)
    a = round(time.time() - t0, 1)
    ok = settle(pe, W_("D", h=["SX"], r=["E1"]), 120)
    res(ok is not None, "20 000 own sites of an exit", f"answer {a}s, settled {ok}s, {span(bad(pe, W_('D', h=['SX', 'D'], r=['E1']), t0))}")
    change("exit window: the sites are erased", pe, lambda: r(), W_("D", h=["SX"], r=["E1"]), W_("D", r=["E1"]), secs=60)
    api("PUT", "routing", {"default": "direct", "rules": []})
    settle(pe, D, 60)
    # два выхода с одним ключом
    y = api("POST", "upstreams", {"name": "twin", "config": x.conf(), "fallback": "block"})["id"]
    w = Watch(x.uid, y)
    time.sleep(100)
    st = w.end()
    note(f"two exits with one key: states {[z[-6:] for z in st]}, changes {[len(z) for z in st]}")
    api("DELETE", f"upstreams/{y}", {})
    # удаляют выход, а другой в тот же миг ставит его резервом; и клиент ставит его выходом
    left = []
    for _ in range(25):
        z = api("POST", "upstreams", {"name": "gone", "config": x.conf(), "fallback": "block", "enabled": False})["id"]
        errs = []

        def go(m, p, b, errs=errs):
            try:
                api(m, p, b, quiet=True)
            except Exception as e:  # noqa: BLE001
                errs.append(str(e)[:80])
        th = [threading.Thread(target=go, args=a) for a in (("DELETE", f"upstreams/{z}", {}), ("PUT", f"upstreams/{x.uid}", {"fallback": f"up:{z}"}), ("PUT", f"clients/{q(T.boris)}", {"outbound": f"up:{z}"}))]
        random.shuffle(th)
        for t in th:
            t.start()
        for t in th:
            t.join()
        text = json.dumps(api("GET", "state"))
        if z in text.replace(f'"forgotten": "{z}"', ""):
            left.append([k for k in ("fallback", "outbound") if f'"{k}": "up:{z}"' in text])
        api("PUT", f"clients/{q(T.boris)}", {"outbound": "block"})
        api("PUT", f"upstreams/{x.uid}", {"fallback": "block"})
    res(not left, "an exit deleted while another takes it as its fallback and a client as its exit, 25 times: nothing points to it", left[:4])
    api("DELETE", f"upstreams/{x.uid}", {})
    x.gone()
    settle(T.pe, D, 60)


def eswap2():
    """Ф4.7: порт обратного выхода освободили — через сколько его дадут другому выходу и как панель это называет."""
    a, b = Ex(3, rev=47801, kern=True).add("block"), Ex(4, True, rev=47802).add("block")
    ewait(a.uid), ewait(b.uid)
    out = []
    for x, y, free, to in ((a, b, 47801, 47809), (b, a, 47802 if False else None, None)):
        if free is None:
            continue
        for k in range(4):
            x.rev = to + k
            api("PUT", f"upstreams/{x.uid}", {"config": x.conf()})
            t0, err = time.time(), []
            want = free if not k else to + k - 1
            y.rev = want
            while time.time() - t0 < 150:
                try:
                    api("PUT", f"upstreams/{y.uid}", {"config": y.conf()})
                    break
                except RuntimeError as e:
                    err.append(str(e)[-90:])
                    time.sleep(0.5)
            took = round(time.time() - t0, 1)
            x.born()
            y.born()
            out.append((want, took, len(err), sorted(set(err))[:1], ewait(x.uid, True, 60), ewait(y.uid, True, 60)))
    res(all(z[1] < 3 for z in out), "the port that one reverse exit has just left can be given to another at once", f"(port, given after s, refusals, the answer, both up): {out}")
    for x in (a, b):
        api("DELETE", f"upstreams/{x.uid}", {})
        x.gone()
