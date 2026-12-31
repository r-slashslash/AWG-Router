# ВРЕМЕННЫЙ стенд проверки Я, часть 6б: клиенты на настоящей панели. Подключается в конце dv.py (exec). Удалить с веткой audit-tmp-ya-6b.
import base64 as b64_


def hrow(key):
    return next((c for c in state()["clients"] if c["public_key"] == key), None)


def hsink():
    """Сайт и клиент замеров на C (nt)."""
    if getattr(T, "sink", False) or getattr(T, "sx", ""):
        return
    shutil.copy(f"{HERE}/nt", f"{W}/nt")
    os.chmod(f"{W}/nt", 0o755)
    spawn("ds", f"{W}/nt", "sink")
    time.sleep(0.5)
    T.sink = True


def hnew(tag, p, fast=False, pol=None, start=True, **kw):
    """Новый клиент с одним устройством и само устройство."""
    r = api("POST", "users", {"name": tag, "proto": p, **kw})
    if pol:
        api("PUT", f"clients/{q(r['public_key'])}", pol)
    d = Dev(tag, p, fast=fast)
    d.key = r["public_key"]
    if start:
        d.start()
    return d


def hdrop(*ds):
    for d in ds:
        d.kick(False)
        api("DELETE", f"users/{q(d.key)}", quiet=True)
        d.down()


def tool(p, *a, check=False):
    b = "awg" if p == "awg" else "wg"
    return sh(b, *a, check=check) if HOST else sh("docker", "exec", BOX[p], b, *a, check=check)


def peers_live(p):
    return set(tool(p, "show", IFN[p], "peers").stdout.split())


# ---------------------------------------------------------------- Ф6.6: добавить, отключить, включить, удалить — за сколько и мимо ли
def hcut():
    n = 4
    for p in ("awg", "wg", "socks"):
        d = hnew(f"cut{p}", p, fast=True)
        if p != "socks":
            d.kick()
        ok = settle([d], D, 40)
        t00 = time.time()
        off, on, ans = [], [], []
        for _ in range(n):
            t0 = time.time()
            api("PUT", f"users/{q(d.key)}", {"enabled": False})
            ta = time.time()
            ans.append(round(ta - t0, 2))
            time.sleep(4)
            ev = seen.of({d.tag}, ta)
            off.append(round(ev[-1][0] - ta, 3) if ev else 0)
            t1 = time.time()
            api("PUT", f"users/{q(d.key)}", {"enabled": True})
            time.sleep(6)
            ev = seen.of({d.tag}, t1)
            on.append(round(ev[0][0] - t1, 2) if ev else None)
        settle([d], D, 30)
        t0 = time.time()
        api("DELETE", f"users/{q(d.key)}")
        ta = time.time()
        time.sleep(4)
        ev = seen.of({d.tag}, ta)
        last = round(ev[-1][0] - ta, 3) if ev else 0
        res(max([*off, last]) <= 0.3 and None not in on, f"{p}: switched off and deleted — stops by the answer; switched on — goes by itself",
            f"answers {ans}, last packet after the answer «off» {off}, «delete» {last}; first after «on» {on}; the neighbours' hole {ehole(T.iv, t00)}; past {span(past_all(t00))}")
        d.key = ""
        d.down()


# ---------------------------------------------------------------- Ф6.9: Г1 — лимит подняли, пока сервер перезапускается; Г14 — на сколько превышен
def hlimit():
    for p in ("awg", "wg"):
        d = hnew(f"lim{p}", p)
        settle([d], D, 40)
        rows, stuck = [], 0
        for w in (0.0, 0.1, 0.25, 0.5, 0.8, 1.2, 1.8, 2.5):
            api("PUT", f"limits/{q(d.key)}", {"quota_gb": 0.00001})
            for _ in range(30):
                time.sleep(1)
                if not hrow(d.key)["enabled"]:
                    break
            time.sleep(1)
            th = threading.Thread(target=bounce, args=(p,))
            th.start()
            time.sleep(w)
            t0 = time.time()
            try:
                r = api("PUT", f"limits/{q(d.key)}", {"quota_gb": 50})
                a = f"ok enabled={r.get('enabled')}"
            except RuntimeError as e:
                a = mask(str(e))[-110:]
            dt = round(time.time() - t0, 1)
            th.join()
            wup(p)
            time.sleep(25)
            c = hrow(d.key)
            again = ""
            if not c["enabled"]:
                stuck += 1
                r = api("PUT", f"limits/{q(d.key)}", {"quota_gb": 51})
                time.sleep(12)
                again = f", «Save» again → enabled {hrow(d.key)['enabled']}"
                api("PUT", f"users/{q(d.key)}", {"enabled": True})
            rows.append(f"+{w}s: {a} in {dt}s → after 25 s enabled {c['enabled']}, limit {round((c['limits']['quota'] or 0) / 2**30)} GB, auto_off {c['limits']['auto_off']}{again}")
        res(not stuck, f"Г1 {p}: the limit is raised while the server restarts — the client is on again by itself", f"stuck {stuck} of 8")
        for x in rows:
            print("   ", x)
        hdrop(d)
    # Г14
    hsink()
    for p in ("awg", "wg", "socks"):
        d = hnew(f"ov{p}", p)
        settle([d], D, 40)
        d.halt()
        over = []
        for i in range(3):
            tr = hrow(d.key)["traffic"]
            used = tr["month_rx"] + tr["month_tx"]
            lim = used + 100e6
            api("PUT", f"limits/{q(d.key)}", {"quota_gb": lim / 2 ** 30})
            t0 = time.time()
            out = {}
            if p == "socks":
                c = api("GET", f"users/{q(d.key)}/config")
                try:
                    pull(d.ns, 24, out, warm=0, addr=f"{d.host}:{c['port']}", cred=(c["login"], c["password"]))
                except subprocess.TimeoutExpired:
                    print(f"    the {i + 1}th download through the proxy: no end in 54 s; row {hrow(d.key).get('enabled')}; events {evs_of(t0)}")
                sp = out.get(d.ns, "no end in 54 s, unknown")
            else:
                sp = nt(d.ns, "down", SITE, "4", "24", "0").get("mbps")
            time.sleep(12)
            c = hrow(d.key)
            tr = c["traffic"]
            got = tr["month_rx"] + tr["month_tx"]
            ev = [e for e in evs_of(t0) if e[1] == "ev.client_quota"]
            over.append((f"{sp} Mbit/s over the whole time", f"over by {round((got - lim) / 1e6)} MB", f"off {not c['enabled']}", f"said at {[e[0] for e in ev]}s"))
            api("PUT", f"limits/{q(d.key)}", {"quota_gb": 500})
            time.sleep(2)
        note(f"Г14 {p}: a limit of 100 MB at full speed: {over}")
        hdrop(d)


# ---------------------------------------------------------------- Ф6.15: файл сервера правит не только панель (Г2, Г3, Г4)
class Fake:
    """Программа, которой сервер поставлен: дописывает [Peer] в конец файла и режет файл по «[» — как в её исходном тексте (см. журнал задания src)."""

    def __init__(self):
        self.path = cfile("awg")
        self.names = os.path.dirname(self.path) + "/clientsTable"

    def sync(self):
        c = "awg syncconf awg0 <(awg-quick strip %s)" % ("awg0" if HOST else "/opt/amnezia/awg/awg0.conf")
        r = sh("bash", "-c", c, check=False) if HOST else sh("docker", "exec", BOX["awg"], "bash", "-c", c, check=False)
        return r.returncode, mask((r.stderr or r.stdout).strip())[-160:]

    def text(self):
        return open(self.path).read()

    def put(self, t):
        st = os.stat(self.path)
        with open(self.path, "w") as f:
            f.write(t)
        os.chmod(self.path, st.st_mode & 0o777)

    def rows(self, fn):
        try:
            t = json.load(open(self.names))
        except (OSError, ValueError):
            t = []
        json.dump(fn(t), open(self.names, "w"), indent=4)

    def add(self, name, like):
        """→ (ключ, конфиг устройства)"""
        priv = sh("awg" if HOST else f"{W}/awg", "genkey").stdout.strip()
        pub = subprocess.run([f"{W}/awg", "pubkey"], input=priv, capture_output=True, text=True).stdout.strip()
        psk = re.search(r"PresharedKey = (\S+)", like)[1]
        last = re.findall(r"AllowedIPs = (\d+\.\d+\.\d+\.)(\d+)", self.text())[-1]
        ip = last[0] + str(int(last[1]) + 1)
        with open(self.path, "a") as f:
            f.write(f"[Peer]\nPublicKey = {pub}\nPresharedKey = {psk}\nAllowedIPs = {ip}/32\n\n")
        r = self.sync()
        self.rows(lambda t: [*t, {"clientId": pub, "userData": {"clientName": name, "creationDate": "Mon Dec 28 12:00:00 2026"}}])
        conf = re.sub(r"PrivateKey = \S+", f"PrivateKey = {priv}", re.sub(r"Address = \S+", f"Address = {ip}/32", like))
        return pub, conf, r

    def revoke(self, pub):
        parts = [x for x in self.text().split("[") if x]
        parts.remove(next(x for x in parts if pub in x))
        self.put("[" + "[".join(parts))
        r = self.sync()
        self.rows(lambda t: [x for x in t if x["clientId"] != pub])
        return r


def tailof(text, *keys):
    """Файл с короткими именами вместо ключей."""
    t = text
    for name, k in keys:
        t = t.replace(k, f"<{name}>")
    t = re.sub(r"PresharedKey = \S+", "PresharedKey = <psk>", t)
    i = min([t.find(f"<{n}>") for n, _ in keys if f"<{n}>" in t] or [len(t) - 400])
    return t[max(0, i - 60):].replace("\n", " ⏎ ")[-700:]


def happ():
    f = Fake()
    old, names = f.text(), open(f.names).read() if os.path.exists(f.names) else None
    like = of_p("awg", T.pe)[0].conf
    kicks(True)
    try:
        # A: добавила — панель видит
        k1, c1, r1 = f.add("AppOne", like)
        a1 = Dev("appone", "awg")
        a1.key = k1
        a1.configure(c1)
        a1.run(dns_of(c1))
        ok = settle([a1], D, 40)
        time.sleep(14)
        row = hrow(k1) or {}
        res(ok is not None and row.get("name") == "AppOne" and row.get("enabled"), "a client added past the panel: works, in the list with his name", f"syncconf {r1}; {ok}s; row {[row.get(x) for x in ('name', 'ip', 'enabled', 'has_config')]}")
        # B (Г4): его отключили в панели — он последний в файле; добавили ещё одного мимо панели
        api("PUT", f"users/{q(k1)}", {"enabled": False})
        time.sleep(3)
        t0 = time.time()
        k2, c2, r2 = f.add("AppTwo", like)
        a2 = Dev("apptwo", "awg")
        a2.key = k2
        a2.configure(c2)
        a2.run(dns_of(c2))
        time.sleep(40)
        ev = seen.of({"apptwo"}, t0)
        r = hrow(k2) or {}
        res(bool(ev) and time.time() - ev[-1][0] < 4 and r.get("enabled") and hrow(k1) is not None, "Г4: the last client is off in the panel, one more is added past it — the new one works, the old one is still in the list",
            f"syncconf {r2}; the new one went from +{round(ev[0][0] - t0, 1) if ev else None}s to +{round(ev[-1][0] - t0, 1) if ev else None}s of 40; in the panel: new enabled={r.get('enabled')}, the switched-off one in the list {hrow(k1) is not None}; live {k2 in peers_live('awg')}; events {evc(t0)}")
        t1 = time.time()
        u = api("POST", "users", {"name": "Any"})
        time.sleep(3)
        print("    the file after the panel's next write:", tailof(f.text(), ("one", k1), ("two", k2)))
        api("DELETE", f"users/{q(u['public_key'])}")
        for a in (a1, a2):
            a.down()
    finally:
        f.put(old)
        if names is not None:
            open(f.names, "w").write(names)
        f.sync()
        time.sleep(12)
        note(f"the file as it was: {settle(T.iv, E1, 60)}s; {len(state()['clients'])} rows")
    # C (Г2) и D (Г3): трое подряд, средний отключён в панели
    for what, victim in (("Г2: the one before the switched-off client is removed past the panel", 0), ("Г3: the switched-off client himself is removed past the panel", 1)):
        ds = [hnew(f"{'pq'[victim]}{i}app", "awg") for i in range(3)]
        try:
            settle(ds, D, 60)
            api("PUT", f"users/{q(ds[1].key)}", {"enabled": False})
            time.sleep(3)
            t0 = time.time()
            r = f.revoke(ds[victim].key)
            keys = [(f"c{i}", d.key) for i, d in enumerate(ds)]
            time.sleep(30)
            live = peers_live("awg")
            stay = [d for i, d in enumerate(ds) if i not in (1, victim)]
            ok = settle(stay, D, 15)
            rows = [(f"c{i}", None if hrow(d.key) is None else hrow(d.key)["enabled"]) for i, d in enumerate(ds)]
            res(r[0] == 0 and ok is not None and not (victim == 0 and ds[0].key in live), what + " — the rest work, he does not",
                f"syncconf rc={r[0]} {r[1]!r}; live {[n for n, k in keys if k in live]}; rows {rows}; others back {ok}s, holes {ehole(stay + T.iv + T.pe, t0)}; events {evc(t0)}")
            print("    the file:", tailof(f.text(), *keys))
            t1 = time.time()
            bounce("awg")
            up = wup("awg", secs=40)
            time.sleep(20)
            back = settle(T.iv + T.pe, plus(E1, D), 25)
            res(up is not None and back is not None, "…and the server restarts (a reboot, an update): it comes up", f"up {up}, clients {back}; head {head()}; events {evc(t1)}; holes {ehole(T.iv + T.pe, t1)}")
            if up is None or back is None:
                time.sleep(90)
                note(f"two minutes later: interface {iup('awg')}, clients {settle(T.iv + T.pe, plus(E1, D), 5)}; head {head()}; events {evc(t1)}")
                t2 = time.time()
                try:
                    u = api("POST", "users", {"name": "Fix"})
                    a = "ok"
                    api("DELETE", f"users/{q(u['public_key'])}", quiet=True)
                except RuntimeError as e:
                    a = mask(str(e))[-200:]
                time.sleep(40)
                note(f"a client added in the panel: {a} in {round(time.time() - t2 - 40, 1)}s; interface {iup('awg')}; clients {settle(T.iv + T.pe, plus(E1, D), 20)}; the file: {tailof(f.text(), *keys)[-300:]}")
        finally:
            f.put(old)
            if names is not None:
                open(f.names, "w").write(names)
            bounce("awg")
            wup("awg")
            time.sleep(12)
            note(f"the file as it was: {settle(T.iv, E1, 90)}s")
            for d in ds:
                d.down()
    kicks(False)


# ---------------------------------------------------------------- Г9: сеть за клиентом (роутер без подмены адреса)
LANC = ("import socket,sys,time\n"
        "tag,site,secs=sys.argv[1],sys.argv[2],float(sys.argv[3]);t=time.time();n=0;ok=0\n"
        "while time.time()-t<secs:\n"
        "    n+=1;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(0.7)\n"
        "    s.sendto(f'{tag}|n|{n}'.encode(),(site,5353))\n"
        "    try: s.recvfrom(100);ok+=1\n"
        "    except OSError: pass\n"
        "    s.close();time.sleep(0.2)\n"
        "print(n,ok)\n")


def hlan():
    hsink()
    old = {p: open(cfile(p)).read() for p in ("awg", "wg")}
    kicks(True)
    pick = [(T.iv[0], "own exit", 101), (T.bo[0], "Block", 102), (T.pe[0], "Direct", 103), (T.iv[1], "own exit", 104), (T.bo[1], "Block", 105)]
    try:
        for p in ("awg", "wg"):
            t = old[p]
            for d, _, net in pick:
                if d.proto == p:
                    ip = re.search(rf"PublicKey = {re.escape(d.key)}\n(?:PresharedKey = .*\n)?AllowedIPs = (\S+)\n", t)[1]
                    t = t.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}, 192.168.{net}.0/24\n")
            wrote(p, t)
            bounce(p)
        settle(T.iv, E1, 90)
        time.sleep(15)
        for d, what, net in pick:
            lan, veth = f"lan{d.n}", f"lanr{d.n}"
            sh("ip", "netns", "add", lan)
            sh("ip", "link", "add", veth, "netns", d.ns, "type", "veth", "peer", "name", "eth0", "netns", lan)
            for c in (["ip", "addr", "add", f"192.168.{net}.1/24", "dev", veth], ["ip", "link", "set", veth, "up"], ["sysctl", "-qw", "net.ipv4.ip_forward=1"]):
                nx(d.ns, *c)
            for c in (["ip", "addr", "add", f"192.168.{net}.2/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"], ["ip", "route", "add", "default", "via", f"192.168.{net}.1"]):
                nx(lan, *c)
        for d, what, net in pick:
            tag = f"lan{d.tag}"
            t0 = time.time()
            r = nx(f"lan{d.n}", sys.executable, "-I", "-c", LANC, tag, SITE, "8", check=False).stdout.strip()
            src = collections.Counter(e[3] for e in seen.of({tag}, t0))
            w = {"own exit": {"E1"}, "Block": set(), "Direct": {"D"}}[what]
            res(set(src) <= w, f"Г9 {d.proto}: a computer behind a router-client ({what}), its network in AllowedIPs — goes by the client's exit or nowhere", f"asked, answered {r}; the site saw {dict(src)}")
        # предел скорости и лимит — для компьютера за роутером
        d, lan = T.pe[0], f"lan{T.pe[0].n}"
        nx(lan, "ip", "link", "set", "eth0", "mtu", "1280")
        nx(d.ns, "ip", "link", "set", f"lanr{d.n}", "mtu", "1280")
        free = nt(lan, "down", SITE, "2", "8", "2")
        api("PUT", f"limits/{q(d.key)}", {"rate_down": 5, "rate_up": 5})
        time.sleep(4)
        tr0 = hrow(d.key)["traffic"]
        a, b = nt(d.ns, "down", SITE, "2", "8", "2"), nt(lan, "down", SITE, "2", "8", "2")
        time.sleep(12)
        tr1 = hrow(d.key)["traffic"]
        note(f"Г9: no limit — the computer {free.get('mbps')}; the client's limit of 5 Mbit/s: the router itself {a.get('mbps')}, the computer behind it {b.get('mbps')} Mbit/s; the panel counted {round((tr1['month_tx'] - tr0['month_tx']) / 1e6, 1)} MB more")
        api("PUT", f"limits/{q(d.key)}", {"rate_down": "", "rate_up": ""})
        # Г10: адрес новому клиенту — из сети, записанной за другим
        t = old["awg"]
        ip = re.search(rf"PublicKey = {re.escape(T.pe[0].key)}\n(?:PresharedKey = .*\n)?AllowedIPs = (\S+)\n", t)[1]
        used = sorted(int(x) for x in re.findall(r"AllowedIPs = \d+\.\d+\.\d+\.(\d+)", t))
        free_ = next(i for i in range(2, 250) if i not in used)
        base = ip.rsplit(".", 1)[0]
        wrote("awg", t.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}, {base}.{free_ & ~7}/29\n") if False else t.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}, {base}.{free_}/32\n"))
        bounce("awg")
        wup("awg")
        time.sleep(14)
        x = hnew("net10", "awg")
        ok = settle([x], D, 30)
        note(f"Г10: another client's second address is {free_}; the new client got {hrow(x.key)['ip'].rsplit('.', 1)[1]}, works {ok}")
        hdrop(x)
    finally:
        for d, _, net in pick:
            sh("ip", "netns", "del", f"lan{d.n}", check=False)
        for p in ("awg", "wg"):
            wrote(p, old[p])
            bounce(p)
        note(f"files as they were: {settle(T.iv, E1, 120)}s")
        kicks(False)


# ---------------------------------------------------------------- Ф6.10: скорость — точность на малых и больших; Г8 — чужая правка под загрузкой
def hrate():
    hsink()
    for p in ("awg", "wg"):
        d = hnew(f"rt{p}", p)
        settle([d], D, 40)
        d.halt()
        free = [nt(d.ns, w, SITE, "4", "8", "2").get("mbps") for w in ("down", "up")]
        rows, bad_ = [], []
        for lim in (0.5, 1, 2, 5, 20, 100):
            api("PUT", f"limits/{q(d.key)}", {"rate_down": lim, "rate_up": lim})
            time.sleep(3)
            one = [nt(d.ns, w, SITE, n, "10", "3").get("mbps") for w in ("down", "up") for n in ("1", "8")]
            u = nt(d.ns, "udp", SITE, "1", str(max(20, int(lim * 1.6e6 / 8 / 1000))), "1000", "6")
            rows.append((lim, one, {k: u.get(k) for k in list(u)[:6]}))
            if any(x is None or not 0.7 * lim <= x <= 1.12 * lim for x in one):
                bad_.append((lim, one))
        res(not bad_, f"{p}: a client's own limit holds — down and up, one stream and eight", f"without a limit {free}; [down×1, down×8, up×1, up×8]: {[(a, b) for a, b, _ in rows]}; wrong {bad_}")
        note(f"{p}: UDP over the limit by 1.6: {[(a, c) for a, _, c in rows]}")
        hdrop(d)


def sample(d, secs, step=0.1):
    """Байты к устройству за каждые step с (счётчик его интерфейса)."""
    path = f"/sys/class/net/{d.dev}/statistics/rx_bytes"
    p = subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c",
                          f"import time\nf=open({path!r});t=time.time();l=None\nwhile time.time()-t<{secs}:\n f.seek(0);v=int(f.read());n=time.time()\n"
                          f" if l: print(round(n,3),round((v-l[1])*8/1e6/(n-l[0]),1),flush=True)\n l=(n,v);time.sleep({step})"], stdout=subprocess.PIPE, text=True)
    return p


def hshape():
    """Г8: у протокола общий предел; у соседа добавили, отключили, удалили, переименовали клиента — что с загрузкой остальных."""
    hsink()
    lim = 50
    for p in ("awg", "wg"):
        put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
        a, b = hnew(f"sa{p}", p), hnew(f"sb{p}", p)
        settle([a, b], D, 40)
        a.halt()
        b.halt()
        x = {}
        acts = (("nothing", lambda: None), ("a client added", lambda: x.update(api("POST", "users", {"name": "X", "proto": p}))),
                ("a client switched off", lambda: api("PUT", f"users/{q(x['public_key'])}", {"enabled": False})),
                ("a client's own limit set", lambda: api("PUT", f"limits/{q(x['public_key'])}", {"rate_down": 7})),
                ("a client deleted", lambda: api("DELETE", f"users/{q(x['public_key'])}")),
                ("a client renamed", lambda: api("PUT", f"users/{q(b.key)}", {"name": "Other"})))
        for who, what in ((a, "alone"),):
            rows = []
            for name, act in acts:
                dl = subprocess.Popen(["ip", "netns", "exec", a.ns, f"{W}/nt", "down", SITE, "4", "16", "1"], stdout=subprocess.PIPE, text=True)
                time.sleep(3)
                s = sample(a, 12)
                time.sleep(3)
                t0 = time.time()
                act()
                out = [tuple(map(float, l.split())) for l in s.communicate()[0].split("\n") if l]
                dl.wait()
                pre, post = [v for t, v in out if t < t0], [v for t, v in out if t0 <= t < t0 + 8]
                low = sorted(post)[:max(1, len(post) // 20)]
                dead = max((n for n in range(1, len(post) + 1) if any(all(v < lim * 0.3 for v in post[i:i + n]) for i in range(len(post) - n + 1))), default=0)
                rows.append((name, f"before {sum(pre) / max(1, len(pre)):.0f}", f"after {sum(post) / max(1, len(post)):.0f}", f"slowest 0.1 s {low[0]:.0f}", f"fastest {max(post):.0f}", f"below 30% for {dead / 10:.1f} s"))
            note(f"Г8 {p}: a shared limit of {lim} Mbit/s, one downloads: {rows}")
        # звонок под общим пределом: сколько датаграмм пропало
        rows = []
        for name, act in acts[:5]:
            box = {}
            th = threading.Thread(target=lambda b_=box: b_.update(nt(a.ns, "udp", SITE, "1", "500", "200", "12")))
            th.start()
            time.sleep(4)
            act()
            th.join()
            rows.append((name, {k: box.get(k) for k in list(box)[:7]}))
        note(f"Г8 {p}: a call (500 datagrams a second, no load) while: {rows}")
        put(pbody(p, {"shaping": {"down": None, "up": None}}))
        hdrop(a, b)


# ---------------------------------------------------------------- Ф6.11: счёт против ядра
def hcount():
    hsink()

    def rx(d):
        return sum(int(nx(d.ns, "cat", f"/sys/class/net/{d.dev}/statistics/{w}_bytes").stdout) for w in ("rx", "tx"))

    def used(d):
        tr = hrow(d.key)["traffic"]
        return tr["month_rx"] + tr["month_tx"]
    for p in ("awg", "wg"):
        d = hnew(f"cn{p}", p)
        settle([d], D, 40)
        d.halt()
        time.sleep(12)
        rows = []

        def one(name, act, wait=13):
            k0, u0 = rx(d), used(d)
            act()
            time.sleep(wait)
            k, u = rx(d) - k0, used(d) - u0
            rows.append((name, f"{k / 1e6:.0f} MB went, {u / 1e6:.0f} counted, {100 * u / max(1, k):.0f}%"))
            return u / max(1, k)
        ok = [one("a download and an upload", lambda: [nt(d.ns, w, SITE, "2", "6", "0") for w in ("down", "up")])]

        def rst():
            nt(d.ns, "rate", "down", SITE, "60", "8")
            bounce(p)
            wup(p)
            nx(d.ns, f"{W}/awg", "setconf", d.dev, d.path)
            nt(d.ns, "down", SITE, "4", "14", "0")
        one("the server restarted in between, then full speed", rst)

        def pan():
            sh("docker", "stop", "-t", "20", "awg-router", check=False)
            nt(d.ns, "down", SITE, "2", "8", "0")
            sh("docker", "start", "awg-router")
            api.op = None
            state()
        ok.append(one("the panel was not there", pan, 20))

        def onoff():
            for _ in range(3):
                nt(d.ns, "rate", "down", SITE, "80", "4")
                api("PUT", f"users/{q(d.key)}", {"enabled": False})
                api("PUT", f"users/{q(d.key)}", {"enabled": True})
                nx(d.ns, f"{W}/awg", "setconf", d.dev, d.path)
        one("switched off and on three times under load", onoff)
        res(all(0.95 <= x <= 1.15 for x in ok), f"{p}: the client's traffic against the kernel's count at the device", rows)
        hdrop(d)


# ---------------------------------------------------------------- Ф6.12: сервер звонит клиенту сам
def hdial():
    for p, port in (("awg", 41001), ("wg", 41002)):
        r = api("POST", "users", {"name": f"Dial {p}", "proto": p})
        d = Dev(f"dial{p}", p)
        d.key = r["public_key"]
        addr = f"10.251.{d.n}.2"
        t0 = time.time()
        api("PUT", f"dial/{q(d.key)}", {"dial": f"{addr}:{port}"})
        c = api("GET", f"users/{q(d.key)}/config")["conf"]
        ip = re.search(r"^Address *= *([^,\s]+)", c, re.M).group(1)

        def lift(c=c, ip=ip, d=d):
            text = re.sub(r"^(DNS|Address|MTU|Table|PersistentKeepalive|AllowedIPs) *=.*\n?", "", c, flags=re.M).rstrip() + "\nAllowedIPs = 0.0.0.0/0\n"
            d.path, d.conf = f"{W}/{d.tag}.conf", c
            open(d.path, "w").write(text)
            nx(d.ns, "ip", "addr", "replace", ip.split("/")[0] + "/32", "dev", d.dev)
            d.routes()
            nx(d.ns, f"{W}/awg", "setconf", d.dev, d.path)
        lift()
        nx(d.ns, "iptables", "-A", "OUTPUT", "-p", "udp", "--sport", str(port), "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP", check=False)
        d.run(dns_of(c))
        ok = settle([d], D, 60)
        res("Endpoint" not in c and f"ListenPort = {port}" in c and ok is not None, f"{p}: the server calls the client itself: a device that only listens", f"{ok}s; {hrow(d.key).get('dial')}")
        t0 = time.time()
        bounce(p)
        wup(p)
        res(settle([d], D, 40) is not None, f"{p}: the server restarted — it calls again", f"hole {ehole([d], t0)}")
        t0 = time.time()
        api("PUT", f"users/{q(d.key)}", {"enabled": False})
        time.sleep(5)
        n = len(seen.of({d.tag}, t0 + 1))
        api("PUT", f"users/{q(d.key)}", {"enabled": True})
        res(n == 0 and settle([d], D, 60) is not None, f"{p}: switched off — no call, on — calls again", f"arrivals while off {n}; hole {ehole([d], t0)}")
        api("PUT", f"users/{q(d.key)}", {"enabled": False})
        # Г12: адреса, куда звонить нет смысла
        for what, to in (("127.0.0.1", f"127.0.0.1:{port}"), ("the server's own VPN port", f"{d.host}:{sview(p)['port']}"), ("another client's VPN address", f"{hrow(T.iv[0 if p == 'awg' else 1].key)['ip']}:{port}"), ("no such name", f"nobody.invalid:{port}")):
            u = api("POST", "users", {"name": "W", "proto": p})
            t0 = time.time()
            c0 = open("/proc/stat").readline().split()
            try:
                a = api("PUT", f"dial/{q(u['public_key'])}", {"dial": to})
            except RuntimeError as e:
                a = mask(str(e))[-100:]
            time.sleep(25)
            c1 = open("/proc/stat").readline().split()
            busy = sum(int(y) - int(x) for x, y in zip(c0[1:4], c1[1:4]))
            row = hrow(u["public_key"])
            note(f"Г12 {p}: call {what}: answer {'ok' if isinstance(a, dict) and a.get('ok') else a}; the row {json.dumps(row.get('dial')) if row else None}; others' hole {ehole(of_p(p, T.iv), t0)}; cpu ticks {busy}; events {evc(t0)}")
            api("DELETE", f"users/{q(u['public_key'])}")
        # сменить протокол устройству со звонком
        o = "wg" if p == "awg" else "awg"
        r = api("PUT", f"device-proto/{q(d.key)}", {"proto": o})
        c = api("GET", f"users/{q(r['public_key'])}/config")["conf"]
        res(f"ListenPort = {port}" in c and "Endpoint" not in c, f"{p} → {o}: the call goes with the device", hrow(r["public_key"]).get("dial"))
        d.key = r["public_key"]
        hdrop(d)


# ---------------------------------------------------------------- Ф6.14: своя маскировка клиента
def hcps():
    d = hnew("cps", "awg")
    settle([d], D, 40)
    d.halt()
    cat = api("GET", "cps")
    size = {x["id"]: x["sizes"] for x in cat["presets"]}
    rows, bad_ = [], []
    todo = [(x["id"], {"preset": x["id"]}, x["sizes"]) for x in cat["presets"]] + [
        ("own, five", {"preset": "custom", "values": {"I1": "<b 0xaa><r 99>", "I2": "<rc 200>", "I3": "<rd 300>", "I4": "<t><r 396>", "I5": "<r 1400>"}}, {"I1": 100, "I2": 200, "I3": 300, "I4": 400, "I5": 1400}), ("server", {"preset": "server"}, None)]
    for name, body, want_ in todo:
        api("PUT", f"cps/{q(d.key)}", body)
        c = api("GET", f"users/{q(d.key)}/config")
        renew_ = d.go
        if renew_:
            renew_.kill()
            renew_.wait()
        nx(d.ns, "ip", "link", "del", d.dev, check=False)
        d.link()
        cap = subprocess.Popen(["timeout", "9", "tcpdump", "-lnni", f"dch{d.n}", "-c", "14", "udp and src host 10.251.%d.2" % d.n], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        time.sleep(1.2)
        d.start()
        ok = settle([d], D, 20)
        d.halt()
        got = [int(x) for x in re.findall(r"length (\d+)", cap.communicate()[0])]
        if want_ is None:
            rows.append((name, ok, got[:8]))
            continue
        exp = [want_[k] for k in ("I1", "I2", "I3", "I4", "I5") if k in want_]
        rows.append((name, ok, exp, got[:8]))
        if ok is None or got[:len(exp)] != exp:
            bad_.append(name)
    res(not bad_, "every masking of a client's own: connects, and what was promised is on the wire first", f"{rows}; wrong {bad_}")
    hdrop(d)


# ---------------------------------------------------------------- вид 5: тысяча клиентов
def hmany():
    """1000 клиентов AmneziaWG: добавить, отключить, удалить, срок у всех разом, личная страница; что с загрузкой одного при общем пределе."""
    hsink()
    for d in of_p("awg"):
        d.halt()
        api("DELETE", f"users/{q(d.key)}", quiet=True)
    T.iv, T.bo, T.ve, T.gl, T.pe = [x for x in T.iv if x.proto != "awg"], [], [], [], []
    time.sleep(3)
    put({"address": "10.77.0.0/16"})
    time.sleep(5)
    ks = [b64_.b64encode(os.urandom(31) + bytes([4 * 7])).decode() for _ in range(1000)]
    t = open(cfile("awg")).read().rstrip("\n")
    t += "".join(f"\n\n[Peer]\nPublicKey = {k}\nPresharedKey = {b64_.b64encode(os.urandom(32)).decode()}\nAllowedIPs = 10.77.{1 + i // 250}.{1 + i % 250}/32" for i, k in enumerate(ks)) + "\n"
    wrote("awg", t)
    bounce("awg")
    wup("awg", secs=120)
    a = hnew("oneawg", "awg")
    note(f"1000 clients; one more connects in {settle([a], D, 120)}s; cores {os.cpu_count()}; passes {pass_lens(4)}")
    a.halt()

    def took(fn):
        t0 = time.time()
        r = fn()
        return round(time.time() - t0, 2), r
    ts = collections.defaultdict(list)
    for _ in range(4):
        s, u = took(lambda: api("POST", "users", {"name": "N"}))
        ts["add"].append(s)
        for n, b in (("off", False), ("on", True)):
            ts[n].append(took(lambda b=b: api("PUT", f"users/{q(u['public_key'])}", {"enabled": b}))[0])
        ts["limits"].append(took(lambda: api("PUT", f"limits/{q(u['public_key'])}", {"quota_gb": 5}))[0])
        ts["config"].append(took(lambda: api("GET", f"users/{q(u['public_key'])}/config"))[0])
        ts["delete"].append(took(lambda: api("DELETE", f"users/{q(u['public_key'])}"))[0])
    note(f"1000 clients, seconds of an answer: {dict(ts)}")
    # общий предел и правка соседа
    for total in (None, 50):
        put({"shaping": {"down": total, "up": total}})
        time.sleep(15)
        for name, act in (("nothing", lambda: None), ("a client added", lambda: api("POST", "users", {"name": "N2"})), ("a client deleted", lambda: api("DELETE", f"users/{q(ks[-1 if total else -2])}"))):
            dl = subprocess.Popen(["ip", "netns", "exec", a.ns, f"{W}/nt", "down", SITE, "4", "26", "1"], stdout=subprocess.PIPE, text=True)
            time.sleep(5)
            s = sample(a, 20)
            time.sleep(4)
            t0 = time.time()
            act()
            out = [tuple(map(float, l.split())) for l in s.communicate()[0].split("\n") if l]
            dl.wait()
            pre, post = [v for t_, v in out if t_ < t0], [v for t_, v in out if t0 <= t_]
            top = max(pre + [1])
            dead = [round(t_ - t0, 1) for t_, v in out if t_ >= t0 and v < 0.3 * (total or sum(pre) / max(1, len(pre)))]
            fast = [round(t_ - t0, 1) for t_, v in out if t_ >= t0 and total and v > 1.5 * total]
            note(f"1000 clients, shared limit {total}: {name}: before {sum(pre) / max(1, len(pre)):.0f} Mbit/s (max {top:.0f}), after {sum(post) / max(1, len(post)):.0f}; almost stopped at {dead[:12]} ({len(dead) / 10:.1f} s); above 1.5 of the limit at {fast[:12]} ({len(fast) / 10:.1f} s)")
    put({"shaping": {"down": None, "up": None}})
    # срок у 300 клиентов кончается в один миг
    t0 = time.time()
    exp = int(time.time()) + 150
    for k in ks[:300]:
        api("PUT", f"limits/{q(k)}", {"expires": exp})
    note(f"300 clients given an expiry in {round(time.time() - t0, 1)}s")
    a.start()
    settle([a], D, 60)
    while time.time() < exp:
        time.sleep(1)
    t0 = time.time()
    off = None
    while time.time() < t0 + 90:
        n = sum(not c["enabled"] for c in state()["clients"])
        if n >= 300:
            off = round(time.time() - exp, 1)
            break
        time.sleep(1)
    res(off is not None and off < 25, "300 clients expire at one moment — all are off", f"after {off}s; the neighbour's hole {ehole([a], t0)}; passes {pass_lens(3)}")
    # личные страницы: 200 открытых разом
    tok = [api("POST", f"shares/{q(k)}")["url"].rsplit("/", 1)[1] for k in [a.key]]
    base = f"http://127.0.0.1:{env('PANEL_PORT')}/s/api/{tok[0]}"
    got = []

    def page():
        t1 = time.time()
        try:
            with urllib.request.urlopen(base, timeout=60) as f:
                f.read()
            got.append(round(time.time() - t1, 2))
        except OSError as e:
            got.append(str(e)[:40])
    th = [threading.Thread(target=page) for _ in range(200)]
    t0 = time.time()
    [x.start() for x in th]
    [x.join() for x in th]
    good = sorted(x for x in got if isinstance(x, float))
    note(f"200 personal pages at once, 1000 clients: {round(time.time() - t0, 1)}s in all, median {good[len(good) // 2] if good else None}, worst {good[-1:]}, refused {collections.Counter(x for x in got if isinstance(x, str))}")
    a.halt()
    T.iv = []


# ---------------------------------------------------------------- Г9, хост: сервер, поставленный руками, с NAT «как в руководствах» (без -s)
def hlan2():
    if not HOST:
        return note("host mode only")
    old = open(cfile("awg")).read()
    wan = sh("sh", "-c", "ip -4 route show default | awk '{print $5; exit}'").stdout.strip()
    pick = [(T.iv[0], "own exit", 101), (T.bo[0], "Block", 102)]
    kicks(True)
    try:
        t = re.sub(r"^(PostUp|PostDown) = .*\n", "", old, flags=re.M)
        t = t.replace("[Interface]\n", "[Interface]\n" + "".join(f"Post{w} = iptables -{a} FORWARD -i %i -j ACCEPT; iptables -t nat -{b} POSTROUTING -o dsh ! -s 198.51.101.0/24 -j MASQUERADE; iptables -t nat -{b} POSTROUTING -o {wan} -j MASQUERADE\n"
                                                             for w, a, b in (("Up", "A", "A"), ("Down", "D", "D"))), 1)
        for d, _, net in pick:
            ip = re.search(rf"PublicKey = {re.escape(d.key)}\n(?:PresharedKey = .*\n)?AllowedIPs = (\S+)\n", t)[1]
            t = t.replace(f"AllowedIPs = {ip}\n", f"AllowedIPs = {ip}, 192.168.{net}.0/24\n")
        sh("systemctl", "stop", UNIT["awg"], check=False, timeout=60)
        wrote("awg", t)
        bounce("awg")
        settle(T.iv, E1, 90)
        time.sleep(15)
        for d, what, net in pick:
            lan, veth = f"lan{d.n}", f"lanr{d.n}"
            sh("ip", "netns", "add", lan)
            sh("ip", "link", "add", veth, "netns", d.ns, "type", "veth", "peer", "name", "eth0", "netns", lan)
            for c in (["ip", "addr", "add", f"192.168.{net}.1/24", "dev", veth], ["ip", "link", "set", veth, "up"], ["sysctl", "-qw", "net.ipv4.ip_forward=1"]):
                nx(d.ns, *c)
            for c in (["ip", "addr", "add", f"192.168.{net}.2/24", "dev", "eth0"], ["ip", "link", "set", "eth0", "up"], ["ip", "route", "add", "default", "via", f"192.168.{net}.1"]):
                nx(lan, *c)
            tag, t0 = f"lan{d.tag}", time.time()
            r = nx(lan, sys.executable, "-I", "-c", LANC, tag, SITE, "8", check=False).stdout.strip()
            src = collections.Counter(e[3] for e in seen.of({tag}, t0))
            own = tally(seen.of({d.tag}, t0))[:120]
            res(set(src) <= ({"E1"} if what == "own exit" else set()), f"Г9 host, NAT without -s: a computer behind a router-client ({what}) — by the client's exit or nowhere", f"asked, answered {r}; the site saw {dict(src)}; the router itself: {own or 'nothing'}")
    finally:
        for d, _, _ in pick:
            sh("ip", "netns", "del", f"lan{d.n}", check=False)
        sh("systemctl", "stop", UNIT["awg"], check=False, timeout=60)          # PostDown — ещё с этим файлом: подмена стенда уходит
        wrote("awg", old)
        bounce("awg")
        note(f"the file as it was: {settle(T.iv, E1, 120)}s")
        kicks(False)


# ---------------------------------------------------------------- хвост 6а: секунды без VPN (1 vCPU на тестовом VPS)
def vtimes():
    for kick in (True, False):
        for p in ("awg", "wg"):
            ds = of_p(p, T.iv + T.pe)
            other = of_p("wg" if p == "awg" else "awg", T.iv + T.pe)
            on = "awg_on" if p == "awg" else "on"
            for d in ds:
                d.kick(kick)
            for name, act in (("off and on at once", lambda: (put(pbody(p, {on: False})), put(pbody(p, {on: True})))), ("a new port", lambda: put(pbody(p, {"port": free_port()}))),
                              ("«Generate new»", lambda: put({"params": api("POST", "server/generate", {})["params"]})), ("the restart button", lambda: api("POST", "server/restart", {}))):
                if p == "wg" and name in ("«Generate new»", "the restart button"):
                    continue
                rows = []
                for _ in range(2):
                    t0 = time.time()
                    act()
                    a = round(time.time() - t0, 1)
                    if name == "a new port":
                        fresh_conf(ds)
                    elif name == "«Generate new»":
                        renew(ds)
                        for d in ds:
                            d.kick(kick)
                    ok = settle(ds, plus(E1, D), 120)
                    rows.append((a, ok, max(ehole(ds, t0).values()), max(ehole(other, t0).values())))
                    time.sleep(12)
                note(f"{p}: {name}{'' if kick else ' (a client that does not knock by itself)'}: [answer s, settled s, the longest hole of its clients, of the other protocol's] {rows}")
    for d in of_p("awg", T.iv + T.pe) + of_p("wg", T.iv + T.pe):
        d.kick(False)


# ---------------------------------------------------------------- звонок у клиента с пределом скорости, пока он сам и другой его телефон качают
def hcall():
    hsink()
    for p in ("awg", "wg"):
        d = hnew(f"cl{p}", p)
        settle([d], D, 40)
        d.halt()
        rows, bad_ = [], []
        for lim in (None, 2, 5, 20, 100):
            api("PUT", f"limits/{q(d.key)}", {"rate_down": lim, "rate_up": lim})
            time.sleep(3)
            for way in (None, "down", "up"):
                box = {}
                th = threading.Thread(target=lambda b_=box, w=way: b_.update(nt(d.ns, w, SITE, "6", "9", "1"))) if way else None
                if th:
                    th.start()
                    time.sleep(2)
                g = nt(d.ns, "udp", SITE, "1", "50", "200", "6")
                if th:
                    th.join()
                rows.append((lim, way or "no load", {k: g.get(k) for k in ("loss", "p50", "p95", "max")}, box.get("mbps")))
                if lim and way and (g.get("loss", 1) > 0.02 or g.get("p95", 999) > 150):
                    bad_.append(rows[-1])
        res(not bad_, f"{p}: a call of a client with a speed limit while he downloads or uploads — not broken (loss under 2%, 95% under 150 ms)", f"{rows}; wrong {bad_}")
        hdrop(d)
    # общий предел протокола: звонит один, качает другой
    for p in ("awg", "wg"):
        put(pbody(p, {"shaping": {"down": 20, "up": 20}}))
        a, b = hnew(f"ca{p}", p), hnew(f"cb{p}", p)
        settle([a, b], D, 40)
        a.halt()
        b.halt()
        rows = []
        for way in ("down", "up"):
            box = {}
            th = threading.Thread(target=lambda b_=box, w=way: b_.update(nt(b.ns, w, SITE, "8", "9", "1")))
            th.start()
            time.sleep(2)
            g = nt(a.ns, "udp", SITE, "1", "50", "200", "6")
            th.join()
            rows.append((way, {k: g.get(k) for k in ("loss", "p50", "p95", "max")}, box.get("mbps")))
        res(all(r[1]["loss"] <= 0.02 and r[1]["p95"] < 150 for r in rows), f"{p}: a shared limit of 20 Mbit/s, one client loads it, another one calls", rows)
        put(pbody(p, {"shaping": {"down": None, "up": None}}))
        hdrop(a, b)


# ---------------------------------------------------------------- Ф6.10, вид 3: очереди сняли, заменили, модуля нет, интерфейс новый
def hqdisc():
    hsink()
    mine = set()

    def tc(*a, check=False):
        if HOST:
            return sh(*a, check=check)
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-net").stdout.strip()
        return sh("nsenter", "-t", pid, "-n", *a, check=check)

    def view():
        qs = json.loads(tc("tc", "-j", "qdisc", "show").stdout or "[]")
        mine.update(x["dev"] for x in qs if x.get("handle") == "7a77:" or x["kind"] in ("ingress", "clsact") and x["dev"][:3] in ("awg", "wg0"))
        return sorted({f"{x['dev']}:{x['kind']}" for x in qs if x["dev"] in mine and (x.get("root") or x["kind"] in ("ingress", "clsact"))})

    def sh_state():
        s = state()
        return {k: s.get(k) for k in s if "shap" in k or "speed" in k}
    lim = 20
    p = "awg"
    d, call = hnew("qd", p), hnew("qc", p)
    settle([d, call], D, 40)
    d.halt()
    put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
    time.sleep(12)
    note(f"queues as the panel made them: {view()}")
    dev = next(x.split(":")[0] for x in view() if x.endswith(":ingress"))
    ifb = "awgq0"

    def speed_now(sec="2"):
        return [nt(d.ns, w, SITE, "4", sec, "0").get("mbps") for w in ("down", "up")]

    def watch(what, harm, undo=None):
        base = speed_now("3")
        t0 = time.time()
        harm()
        rows, ok = [], None
        while time.time() < t0 + 75:
            r = speed_now()
            rows.append((round(time.time() - t0), *r))
            good = [x is not None and 0.7 * lim <= x <= 1.7 * lim for x in r]        # отдача за 2 с: первые мегабайты лежат в очереди
            if all(good) and time.time() > t0 + 3:
                ok = round(time.time() - t0)
                break
        hole = ehole([call], t0)
        res(ok is not None and max(hole.values()) < 20, f"{what}: the limit is back by itself and nobody is cut off", f"before {base}; back after {ok}s; [s, down, up] {rows[:3]}…{rows[-3:]}; the neighbour's hole {hole}; queues {view()}; {sh_state()}; events {evc(t0)}")
        if undo:
            undo()
        if ok is None:
            put(pbody(p, {"shaping": {"down": None, "up": None}}))
            time.sleep(12)
            put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
            time.sleep(12)
            note(f"after the limit was taken off and set again: {speed_now('3')}")
    watch("the download queue removed by hand", lambda: tc("tc", "qdisc", "del", "dev", dev, "root"))
    watch("the upload queue removed by hand", lambda: tc("tc", "qdisc", "del", "dev", ifb, "root"))
    watch("the redirection removed by hand", lambda: tc("tc", "qdisc", "del", "dev", dev, "ingress"))
    watch("the ifb device removed by hand (rmmod ifb does the same)", lambda: tc("ip", "link", "del", ifb))
    watch("another program put its own queue instead", lambda: tc("tc", "qdisc", "replace", "dev", dev, "root", "fq_codel"))
    watch("another program put its own ingress instead", lambda: (tc("tc", "qdisc", "del", "dev", dev, "ingress"), tc("tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress")))
    watch("the server restarted", lambda: bounce(p))
    # чужой clsact на интерфейсе клиентов: предел отдачи поставить некуда
    put(pbody(p, {"shaping": {"down": None, "up": None}}))
    time.sleep(12)
    r = tc("tc", "qdisc", "add", "dev", dev, "clsact")
    t0 = time.time()
    put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
    time.sleep(15)
    note(f"somebody's clsact on the clients' interface (rc {r.returncode}), then a limit: {speed_now('4')}; {sh_state()}; events {evc(t0)}; the neighbour {ehole([call], t0)}")
    tc("tc", "qdisc", "del", "dev", dev, "clsact")
    time.sleep(75)
    note(f"…removed: {speed_now('4')}; {sh_state()}; events {evc(t0)}")
    # модуля ifb нет вовсе
    put(pbody(p, {"shaping": {"down": None, "up": None}}))
    time.sleep(12)
    open("/etc/modprobe.d/no-ifb.conf", "w").write("install ifb /bin/false\n")
    r = sh("modprobe", "-r", "ifb", check=False)
    t0 = time.time()
    put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
    time.sleep(15)
    got = speed_now("4")
    res(got[0] is not None and got[0] <= 1.12 * lim and got[1] is not None and got[1] > 1, "no ifb module: downloads are limited, uploads go on, the panel says why", f"rmmod rc {r.returncode}; {got}; {sh_state()}; events {evc(t0)}; the neighbour {ehole([call], t0)}")
    os.unlink("/etc/modprobe.d/no-ifb.conf")
    put(pbody(p, {"shaping": {"down": None, "up": None}}))
    hdrop(d, call)


# ---------------------------------------------------------------- Ф6.15, вид 2: клиенты без адреса, только с IPv6, без имён; clientsTable старого вида и битый
def hodd():
    f = Fake()
    old, names = f.text(), open(f.names).read() if os.path.exists(f.names) else "[]"
    keys = []
    for _ in range(3):
        priv = subprocess.run([f"{W}/awg", "genkey"], capture_output=True, text=True).stdout
        keys.append(subprocess.run([f"{W}/awg", "pubkey"], input=priv, capture_output=True, text=True).stdout.strip())
    kicks(True)

    def tryit(*a):
        try:
            r = api(*a)
            return "ok" if isinstance(r, dict) else type(r).__name__
        except RuntimeError as e:
            return mask(str(e))[-110:]
    try:
        note(f"the control client is back after the scenario before: {settle(T.pe, D, 60)}s")      # он не стучится сам: после перезапуска сервера — до 22 с
        t0 = time.time()
        f.put(old.rstrip() + f"\n\n[Peer]\nPublicKey = {keys[0]}\n\n[Peer]\nPublicKey = {keys[1]}\nAllowedIPs = fd00:77::5/128\n\n[Peer]\nPublicKey = {keys[2]}\nAllowedIPs = 10.8.1.200/32\n")
        r = f.sync()
        time.sleep(25)
        rows = [(hrow(k) or {}).get("name", "-") for k in keys], [(hrow(k) or {}).get("ip", "-") for k in keys]
        any_ = tryit("POST", "users", {"name": "Another"})
        petya = q(of_p("awg", T.pe)[0].key)
        ren = tryit("PUT", "users/" + petya, {"name": "Petya"})
        note(f"another client while one has no address: added: {any_}; Petya renamed: {ren}")
        for c in state()["clients"]:
            if c["name"] == "Another":
                api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
        did = {}
        for w, k in zip(("no address", "IPv6 only", "no name"), keys):
            did[w] = [("config", tryit("GET", f"users/{q(k)}/config")), ("block", tryit("PUT", f"clients/{q(k)}", {"outbound": "block"})), ("speed", tryit("PUT", f"limits/{q(k)}", {"rate_down": 5})),
                      ("link", tryit("POST", f"shares/{q(k)}")), ("call", tryit("PUT", f"dial/{q(k)}", {"dial": "10.251.250.2:5000"})), ("masking", tryit("PUT", f"cps/{q(k)}", {"preset": "stun"})),
                      ("name", tryit("PUT", f"users/{q(k)}", {"name": "Named"})), ("off", tryit("PUT", f"users/{q(k)}", {"enabled": False})), ("on", tryit("PUT", f"users/{q(k)}", {"enabled": True}))]
            time.sleep(12)
        note(f"peers without an address, with IPv6 only, without a name: sync {r}; names, addresses {rows}; {did}")
        time.sleep(12)
        res(max(ehole(T.iv + T.pe, t0).values()) < 5 and not evc(t0).get("ev.apply_failed") and iup("awg") and set(keys) <= peers_live("awg"), "…the others notice nothing, the server holds, the panel works on",
            f"holes {ehole(T.iv + T.pe, t0)}; past {bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)}; head {head()}; events {evc(t0)}; on the server {[k in peers_live('awg') for k in keys]}")
        note(f"deleted: {[tryit('DELETE', f'users/{q(k)}') for k in keys]}; rows left {[hrow(k) is not None for k in keys]}")
        # имена: старый вид, битый файл, пусто
        was = {c["public_key"]: c["name"] for c in state()["clients"]}
        good = open(f.names).read()
        for what, text in (("the old form (a dictionary)", json.dumps({x["clientId"]: {"clientName": x["userData"]["clientName"], "creationDate": ""} for x in json.loads(good)})), ("cut in the middle", good[: len(good) // 2]), ("empty", "")):
            t1 = time.time()
            open(f.names, "w").write(text)
            time.sleep(14)
            now = {c["public_key"]: c["name"] for c in state()["clients"]}
            a = tryit("POST", "users", {"name": "Probe"})
            time.sleep(12)
            after = {c["public_key"]: c["name"] for c in state()["clients"]}
            note(f"clientsTable: {what}: names kept {sum(now.get(k) == v for k, v in was.items())} of {len(was)}, clients shown {len(now)}; a client added: {a}; names after it {sum(after.get(k) == v for k, v in was.items())}; the table is {len(json.loads(open(f.names).read() or '[]')) if a == 'ok' else '—'} long; holes {max(ehole(T.iv + T.pe, t1).values())}; events {evc(t1)}")
            for c in state()["clients"]:
                if c["public_key"] not in was:
                    api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
            open(f.names, "w").write(good)
            time.sleep(12)
        # приложение и панель правят файл в один и тот же миг: чья правка пропала
        lost = collections.Counter()
        like = of_p("awg", T.pe)[0].conf
        for i in range(8):
            box = {}
            th = threading.Thread(target=lambda b_=box, n_=i: b_.update(k=f.add(f"App{n_}", like)[0]))
            th2 = threading.Thread(target=lambda b_=box, n_=i: b_.update(p=api("POST", "users", {"name": f"Pan{n_}"})["public_key"]))
            th.start()
            time.sleep(0.02 * i)
            th2.start()
            th.join()
            th2.join()
            time.sleep(1)
            txt = f.text()
            lost["app's client lost" if box["k"] not in txt else "panel's client lost" if box["p"] not in txt else "both there"] += 1
            for k in box.values():
                api("DELETE", f"users/{q(k)}", quiet=True)
        note(f"the panel and another program write the file at one moment ×8: {dict(lost)}")
    finally:
        f.put(old)
        open(f.names, "w").write(names)
        f.sync()
        kicks(False)
        time.sleep(12)
        note(f"the file as it was: {settle(T.iv, E1, 60)}s; {len(state()['clients'])} rows")


# ---------------------------------------------------------------- Я0.01, Я0.02 на живом сервере: скорость «сейчас»
def hnow():
    hsink()
    who = T.iv
    c = api("GET", f"users/{q(who[2].key)}/config")
    for d in who:
        d.halt()

    def ask():
        """Состояние, как его просит вкладка «Клиенты»: со скоростями (X-Speeds)."""
        state()
        base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/state"
        with api.op.open(urllib.request.Request(base, headers={"X-Speeds": "1"}), timeout=30) as f:
            return json.loads(f.read())

    def view():
        ask()
        time.sleep(4)
        s = ask()
        sp = s.get("speeds") or {}
        return {n: [round(x * 8 / 1e6, 1) for x in sp[d.key]] if d.key in sp else None for n, d in zip(("AmneziaWG", "WireGuard", "SOCKS5"), who)}
    ps = [subprocess.Popen(["ip", "netns", "exec", d.ns, f"{W}/nt", "down", SITE, "2", "60", "0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for d in who[:2]]
    out = {}
    th = threading.Thread(target=pull, args=(who[2].ns, 25, out), kwargs={"warm": 0, "addr": f"{who[2].host}:{c['port']}", "cred": (c["login"], c["password"])})
    th.start()
    time.sleep(12)
    note(f"all three download, speed «now» in the list after 12 s: {view()}")
    time.sleep(8)
    note(f"…after 20 s: {view()}")
    th.join()
    put(pbody("awg", {"awg_on": False}))
    time.sleep(25)
    note(f"AmneziaWG switched off during the phone's download, 25 s later: {view()}; its row enabled {hrow(who[0].key)['enabled']}, handshake {(hrow(who[0].key).get('live') or {}).get('handshake')}")
    time.sleep(60)
    note(f"…85 s later: {view()}")
    [p.kill() for p in ps]
    put(pbody("awg", {"awg_on": True}))
    wup("awg")
    for d in who:
        d.start()
    settle(who, E1, 60)
