# часть pa.py: своим портам меняют всё подряд при живых клиентах — таблица ядра против того, что вписано, и клиенты
import random


def expect():
    """Какие строки обязаны стоять — по ответу API."""
    s = S()
    out = set()
    for h, r in s["hosts"]["ports"].items():
        for p in ("awg", "wg"):
            srv = s["hosts"]["by_proto"][p]["port"]
            if r.get("relay") or not r.get(p) or s["servers"].get(p) != "on" or r[p] == srv:
                continue
            out.add(f"{p} {h if h in (A2, MAIN) else '*'} {r[p]} {srv}")
    return out


def stands():
    return {" ".join(e.split()[:4]) for e in mine()}


def model(n=40, seed=5):
    R = random.Random(seed)
    HOSTS_ = [A2, MAIN, DOM]
    PORTS_ = [443, 53, 8443, 4500, 1194, 2408, 500]
    bad_, refused, conns, worst = [], 0, 0, 0.0
    want = {h: {} for h in HOSTS_}
    own({h: {} for h in HOSTS_}, {}, wait=False)
    for i in range(n):
        kind = R.choice(["port"] * 6 + ["relay", "off", "srvport", "drop"])
        h, p = R.choice(HOSTS_), R.choice(["awg", "wg"])
        what = kind
        try:
            if kind == "port":
                rec = {k: v for k, v in (S()["hosts"]["ports"].get(h) or {}).items() if k in ("awg", "wg")}
                rec[p] = R.choice(PORTS_ + [""])
                what = f"{h} {rec}"
                api("PUT", "addr-in", {"host": h, "main": False, "clients": [KA] if h == A2 else [], "ports": rec, "relay": False})
            elif kind == "relay":
                what = "relay on the domain"
                api("PUT", "addr-in", {"host": DOM, "main": False, "clients": [], "relay": R.random() < .5})
            elif kind == "off":
                body = {"awg_on": False} if p == "awg" else {"wg": {"on": False}}
                api("PUT", "server", {**body, "confirm": True})
                time.sleep(R.choice([0.5, 12]))
                body = {"awg_on": True} if p == "awg" else {"wg": {"on": True}}
                api("PUT", "server", {**body, "confirm": True})
                what = f"{p} off and on"
            elif kind == "srvport":
                port = R.randrange(20000, 30000)
                api("PUT", "server", {**({"port": port} if p == "awg" else {"wg": {"port": port}}), "confirm": True})
                what = f"{p}'s own server port {port}"
            else:
                hs = [x for x in HOSTS_ if x != h]
                extra(hs)
                time.sleep(R.choice([0, 1]))
                extra(HOSTS_)
                what = f"{h} removed and put back"
        except RuntimeError as e:
            refused += 1
            if " 400 " not in str(e):
                bad_.append((what, str(e)[:200]))
        t = time.time()
        while time.time() - t < 60 and (S()["servers"].get("awg"), S()["servers"].get("wg")) != ("on", "on"):
            time.sleep(1)
        k = wait(lambda: stands() == expect(), 40)
        if k is None:
            bad_.append((what, f"stands {sorted(stands())} must {sorted(expect())}"))
        else:
            worst = max(worst, k)
        rows = sorted(expect())
        if rows and i % 4 == 0:             # настоящий клиент на случайной строке
            pr, a, po, _ = R.choice(rows).split()
            c = Cli(conf_of(KA if pr == "awg" else KW), a if a != "*" else R.choice([A2, MAIN]), po)
            conns += 1
            if not c.up(25):
                bad_.append((what, f"no way in at {pr} {a}:{po}"))
            c.down()
        elif i % 4 == 2:                    # и на порту, которого нет
            free = [x for x in PORTS_ if all(r.split()[2] != str(x) for r in rows)]
            if free:
                c = Cli(conf_of(KA), A2, R.choice(free))
                conns += 1
                if c.up(6):
                    bad_.append((what, f"a way in at a port nobody set: {c.ep}"))
                c.down()
    res(bad_[:6], [], f"own ports: {n} random changes — what stands is what is set", mask(f"refused {refused}, real clients {conns}, the slowest {worst}s"))


def touched():
    """Таблицу трогает кто-то чужой: стёрта, стёрта цепочка, одна строка, дописана чужая — клиент живой."""
    own({A2: {"awg": 443, "wg": 8443}, MAIN: {"awg": 4443}}, {A2: [KA, KW]})
    c = Cli(conf_of(KA))
    w = Walk(c, "t")
    res(w.ready() is not None, True, "a client on its own port (control)")
    full = stands()

    def handle():
        t = sh("nft", "-a", "list", "table", "inet", TABLE).stdout
        return re.search(rf'"awg {re.escape(A2)} 443 [^"]*" # handle (\d+)', t).group(1)
    for what, f in (("the table is deleted", lambda: sh("nft", "delete", "table", "inet", TABLE)), ("its chain is flushed", lambda: sh("nft", "flush", "chain", "inet", TABLE, "c_in")),
                    ("one line is deleted", lambda: sh("nft", "delete", "rule", "inet", TABLE, "c_in", "handle", handle())),
                    ("somebody's line is put before ours in the table", lambda: sh("nft", "insert", "rule", "inet", TABLE, "c_in", "udp", "dport", "443", "drop")),
                    ("the records of connections are flushed", lambda: sh("conntrack", "-F", check=False)), ("ufw reload", lambda: sh("ufw", "reload", check=False)),
                    ("iptables -t nat -F PREROUTING", lambda: sh("iptables", "-t", "nat", "-F", "PREROUTING"))):
        t0 = time.time()
        f()
        time.sleep(1)
        k = wait(lambda: stands() == full and "dport 443 drop" not in table(), 40)
        n = Cli(conf_of(KW))         # другой ключ: второй телефон с тем же ключом сам оборвал бы первого
        ok = n.up(25)
        n.down()
        res([k is not None, ok, w.ready(30) is not None], [True, True, True], f"{what}: put back, the clients are connected", f"back in {k}s, gaps {w.gaps(t0)}")
        if "iptables" in what:
            sh("systemctl", "restart", "docker", timeout=200)
            time.sleep(40)
    w.stop()
    c.down()


def moves5():
    """Порт меняют под живым клиентом: другой, прежний, снят, вернули; два клиента на одном порту двух адресов."""
    own({A2: {"awg": 443}, MAIN: {"awg": 443}}, {A2: [KA]})
    c = Cli(conf_of(KA))
    w = Walk(c, "m")
    w.ready()
    put = lambda n: api("PUT", "addr-in", {"host": A2, "main": False, "clients": [KA], "ports": {"awg": n}, "relay": False})  # noqa: E731
    for what, n, alive in (("443 → 8443: whoever calls 443 is cut", 8443, False), ("back to 443", 443, True), ("the port is taken off", "", False), ("put again", 443, True)):
        t0 = time.time()
        put(n)
        time.sleep(25)
        now = w.ready(5)
        res(now is not None, alive, f"own port under a live client: {what}", f"{w.tally(t0)} gaps {w.gaps(t0)} {mine()}")
    w.stop()
    c.down()


def neighbour():
    """Сайт с HTTP/3 (udp 443) запустили после того, как порт отдали домену."""
    own({DOM: {"awg": 443}}, {})
    code = "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',443))\nwhile 1:\n d,a=s.recvfrom(2000);s.sendto(b'site',a)"
    p = subprocess.Popen([sys.executable, "-c", code])
    time.sleep(1)
    ask_ = f"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2);s.sendto(b'x',('{MAIN}',443));print(s.recv(9))"
    t0 = time.time()
    got = "site" in nx("nat", sys.executable, "-c", ask_, check=False).stdout
    time.sleep(25)
    note("a site's HTTP/3 started after its port went to the VPN: it answers from outside; the panel says", [got, S()["hosts"]["ports"], evs(t0, "ev.")])
    p.kill()


def many():
    """16 адресов × 2 протокола: таблица, время прохода, ответ панели."""
    hosts = [A2] + [f"h{i}.example.com" for i in range(15)]
    t0 = time.time()
    extra(hosts)
    for i, h in enumerate(hosts):
        api("PUT", "addr-in", {"host": h, "main": False, "clients": [KA] if h == A2 else [], "ports": {"awg": 5000 + i, "wg": 6000 + i}, "relay": False})
    k = wait(lambda: stands() == expect(), 60)
    c = Cli(conf_of(KA))
    t = time.time()
    S()
    res([k is not None, len(mine()) >= 31, c.up(25)], [True, True, True], "16 addresses with own ports of both protocols", f"saved in {time.time() - t0:.0f}s, stands in {k}s, the state answers in {time.time() - t:.2f}s")
    c.down()
    extra([])
    time.sleep(12)
    res(mine(), [], "all of them removed: nothing stands")


def live():
    time.sleep(12)
    moves5()
    touched()
    neighbour()
    many()
    model(int(os.environ.get("N", "40")), int(os.environ.get("SEED", "5")))


def ct443():
    o = sh("sh", "-c", f"conntrack -L -p udp 2>/dev/null | grep -E 'dport=443 |sport=443 |dport={PORTS['awg']} |sport={PORTS['awg']} '", check=False).stdout
    return [re.sub(r"\s+", " ", x).replace("udp 17 ", "") for x in o.splitlines() if NAT in x]


def line():
    """Открытое соединение, когда из таблицы убрали одну строку: по пять раз, с записями ядра до и после."""
    own({A2: {"awg": 443, "wg": 8443}, MAIN: {"awg": 4443}}, {A2: [KA, KW]})
    c = Cli(conf_of(KA))
    w = Walk(c, "l")
    w.ready()
    full = stands()
    for i in range(5):
        for what in ("line", "chain"):
            before = ct443()
            t0 = time.time()
            if what == "line":
                t = sh("nft", "-a", "list", "table", "inet", TABLE).stdout
                for h in re.findall(rf'"awg {re.escape(A2)} 443 [^"]*" # handle (\d+)', t):
                    sh("nft", "delete", "rule", "inet", TABLE, "c_in", "handle", h)
            else:
                sh("nft", "flush", "chain", "inet", TABLE, "c_in")
            time.sleep(1.5)
            mid = ct443()
            k = wait(lambda: stands() == full, 40)
            time.sleep(1)
            after = ct443()
            back = w.ready(30)
            g = w.gaps(t0)["l"]
            res(None, None, f"{what} {i + 1}: back in {k}s, gaps {g}", mask(f"before {before} | 1.5 s after {mid} | put back {after} | {back}"))
    w.stop()
    c.down()


GROUPS["live"] = live
GROUPS["line"] = line
