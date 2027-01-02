# ВРЕМЕННЫЙ стенд проверки Я, часть 7: вход SOCKS5 на настоящей панели. Подключается в конце dv.py (exec). Удалить с веткой.
G = types.SimpleNamespace(n=0, sink=None)
NETV4, NETV6 = "198.51.101.1", "2001:db8:7::1"


def gcfg(pk):
    return api("GET", f"users/{q(pk)}/config", tries=5)


def guser(name, policy=None, **kw):
    r = api("POST", "users", {"name": name, "proto": "socks", **kw})
    pk = r["public_key"]
    if policy:
        api("PUT", f"clients/{q(pk)}", policy)
    c = gcfg(pk)
    return types.SimpleNamespace(pk=pk, login=c["login"], pw=c["password"], port=c["port"], name=name)


def gdel(*us):
    for u in us:
        api("DELETE", f"users/{q(u.pk)}", quiet=True)


CON = r'''
import json, socket, struct, sys, time
a = json.loads(sys.argv[1])
def rx(s, n):
    b = b""
    while len(b) < n:
        p = s.recv(n - len(b))
        if not p: raise EOFError
        b += p
    return b
def one(host, port, login, pw, dst=None, dport=0, wait=3, say=b""):
    t = time.time()
    try:
        s = socket.create_connection((host, port), wait); s.settimeout(wait)
    except (TimeoutError, socket.timeout): return "SILENT"
    except ConnectionRefusedError: return "RST"
    except OSError as e: return type(e).__name__
    try:
        s.sendall(b"\5\1\2"); rx(s, 2); s.sendall(b"\1" + bytes([len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
        if rx(s, 2)[1]: return "DENY"
        if dst is None: return "OK"
        try: d = b"\1" + socket.inet_aton(dst)
        except OSError: d = b"\3" + bytes([len(dst)]) + dst.encode()
        s.settimeout(12); s.sendall(b"\5\1\0" + d + struct.pack("!H", dport)); r = rx(s, 10)[1]
        if r: return f"reply {r} in {time.time() - t:.1f}s"
        if say: s.sendall(say)
        s.settimeout(3)
        try: return "OPEN " + s.recv(60).split(b"\r\n")[0].decode("ascii", "replace")
        except OSError: return "OPEN, silent"
    except (EOFError, ConnectionResetError, BrokenPipeError): return "CLOSED"
    except OSError as e: return type(e).__name__
    finally: s.close()
print(json.dumps([one(**x) for x in a]))
'''


def gcon(ns, rows, pre=None):
    cmd = pre or (["ip", "netns", "exec", ns] if ns else [])
    r = sh(*cmd, "python3", "-c", CON, json.dumps(rows), check=False, timeout=200)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return ["ERR " + mask(r.stderr.strip()[-160:])] * len(rows)


def gnet6():
    """Чужой IPv6 («интернет») и частный IPv6 — в сети «de»; у сервера — их концы."""
    if G.n:
        return
    G.n = 1
    for a in (NETV6 + "/64", "fd07::1/64"):
        sh("ip", "-6", "addr", "add", a, "dev", "deh", "nodad", check=False)
    for a in ("2001:db8:7::2/64", "fd07::2/64"):
        nx("de", "ip", "-6", "addr", "add", a, "dev", "eth0", "nodad", check=False)
    time.sleep(1)


def gsink():
    if G.sink is None:
        G.sink = spawn("ds", f"{HERE}/nt", "sink", log=f"{W}/sink.err")
        time.sleep(0.5)


def gaccept(net, loc):
    api("PUT", "server", {"socks": {"accept": {"internet": net, "local": loc}}})


def gports():
    """Кто доходит до порта при каждом наборе галочек; отпечатки: SILENT — файрвол, CLOSED — программа, OK — вошёл."""
    gnet6()
    u = guser("gports", {"outbound": "direct"})
    dock = sh("docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}").stdout.strip()
    img = sh("docker", "inspect", "-f", "{{.Image}}", "awg-router").stdout.strip()
    vpn = T.pe[0]
    src = {"internet IPv4": ("de", NETV4, None), "internet IPv6": ("de", NETV6, None), "private IPv6": ("de", "fd07::1", None),
           "a neighbour in a private network": (T.iv[2].ns, T.iv[2].host, None), "the server itself, 127.0.0.1": (None, "127.0.0.1", None),
           "the server itself, its outer address": (None, NETV4, None), "a Docker container": (None, dock, ["docker", "run", "--rm", "--entrypoint", "", img]),
           "a VPN client of this server": (vpn.ns, "198.51.100.1", None)}
    local = {k for k in src if not k.startswith("internet")}
    try:
        for net, loc in ((True, True), (True, False), (False, True)):
            gaccept(net, loc)
            got = {}
            for k, (ns, h, pre) in src.items():
                got[k] = gcon(ns, [dict(host=h, port=u.port, login=u.login, pw=u.pw)], pre)[0]
            bad_ = {k: v for k, v in got.items() if (v == "OK") != (loc if k in local else net) or (v not in ("OK", "SILENT"))}
            res(not bad_, f"who reaches the port — from the internet {net}, from the local network {loc}", got if bad_ else "; ".join(f"{k}: {v}" for k, v in got.items()))
        # таблицу стёрли при одной «Из локальной сети»
        sh("nft", "delete", "table", "inet", "awgr_sport")
        t = time.time()
        first = gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, wait=1)])[0]
        while time.time() - t < 40 and sh("nft", "list", "table", "inet", "awgr_sport", check=False).returncode:
            time.sleep(0.2)
        res(first != "OK", "the port's table is deleted with «From the local network» only: the internet still can't log in", f"answer {first}; the table is back in {time.time() - t:.1f}s")
        # закрыли сторону при живом соединении — см. ch3a, p5c
    finally:
        gaccept(True, True)
        gdel(u)


def gdest():
    """Куда может пользователь прокси «Напрямую» и куда — клиент VPN «Напрямую»: одинаково ли; галочка «видят контейнеры»."""
    u, v = guser("gdest", {"outbound": "direct"}), guser("gdest2", {"outbound": "direct"})
    img = sh("docker", "inspect", "-f", "{{.Image}}", "awg-router").stdout.strip()
    web = "import http.server as h; h.test(h.SimpleHTTPRequestHandler, port=8099, bind='0.0.0.0')"
    host = subprocess.Popen(["python3", "-c", web], cwd="/usr/share/doc", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sh("docker", "run", "-d", "--rm", "--name", "gweb", "--entrypoint", "", img, "python3", "-c", web)
    sh("docker", "run", "-d", "--rm", "--name", "gpub", "-p", "8098:8099", "--entrypoint", "", img, "python3", "-c", web)
    time.sleep(2)

    def ip(c):
        return sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", c, check=False).stdout.split()
    link = [x for c in ("awg-router-net", "awg-router-wg", "amnezia-awg2", "awg-router-socks") for x in ip(c)]
    gw = sh("docker", "network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}").stdout.strip()
    cl = {c["name"]: c["ip"] for c in state()["clients"]}
    vip = next(c["ip"] for c in state()["clients"] if c["public_key"] == T.pe[0].key)
    pp = int(env("PANEL_PORT"))
    to = {"localhost 8099": ("127.0.0.1", 8099), "Docker gateway 8099": (gw, 8099), "the server's outer address 8099": ("198.51.100.1", 8099), "the panel's port on the outer address": ("198.51.100.1", pp), "the panel's port on the Docker gateway": (gw, pp),
          "a container, not published": (ip("gweb")[0], 8099), "a published port": ("198.51.100.1", 8098), "cloud metadata": ("169.254.169.254", 80), "Azure address": ("168.63.129.16", 80),
          "another proxy user": (cl["gdest2"], 8099), "itself": (cl["gdest"], 8099), "a VPN client": (vip, 8099), "SSH of the server": ("198.51.100.1", 22), "the site": (SITE, 80), **{f"a link address {i}": (x, 53) for i, x in enumerate(link)}}
    say_ = b"GET / HTTP/1.0\r\n\r\n"
    try:
        for dock in (False, True):
            api("PUT", "server", {"docker_visible": dock, "socks": {"docker_visible": dock}, "confirm": True}, quiet=True)
            time.sleep(7)
            a = gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, dst=d, dport=p, say=say_.decode()) if False else dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, dst=d, dport=p) for d, p in to.values()])
            code = ("import socket,sys,json\nout=[]\nfor d,p in json.loads(sys.argv[1]):\n try:\n  s=socket.create_connection((d,p),4); out.append('OPEN'); s.close()\n except Exception as e: out.append(type(e).__name__)\nprint(json.dumps(out))")
            nsv = T.pe[0].ns
            for d, _ in to.values():
                if not d.startswith(("127.", "10.")):
                    nx(nsv, "ip", "route", "replace", d + "/32", "dev", T.pe[0].dev, check=False)
            b = json.loads(nx(nsv, "python3", "-c", code, json.dumps(list(to.values())), check=False, timeout=200).stdout or "[]")
            rows = list(zip(to, a, b))
            diff = [(k, x, y) for k, x, y in rows if x.startswith("OPEN") != (y == "OPEN")]
            note(f"where they get, «containers are visible» {dock}: " + "; ".join(f"{k}: proxy {x} / VPN {y}" for k, x, y in rows))
            res(not diff, f"a proxy user gets where a VPN client does, «containers are visible» {dock}", diff or "the same")
            res(not [x for k, x, _ in rows if k in ("localhost 8099", "cloud metadata", "Azure address", "another proxy user", "itself") and x.startswith("OPEN")] and (dock or not a[list(to).index("a container, not published")].startswith("OPEN")), f"never: localhost, cloud addresses, other users{'' if dock else ', containers'}")
    finally:
        host.kill()
        sh("docker", "rm", "-f", "gweb", "gpub", check=False)
        api("PUT", "server", {"docker_visible": False, "socks": {"docker_visible": False}, "confirm": True}, quiet=True)
        gdel(u, v)


class Probe:
    """Снаружи раз в 20 мс: вошёл ли; и одно долгое соединение к эху."""

    def __init__(self, u):
        self.rows, self.stop, self.long = [], threading.Event(), []
        code = CON.split("print(json.dumps")[0] + ("\nimport threading\nu=a\ndef lg():\n while True:\n  try:\n   s=socket.create_connection((u['host'],u['port']),2); s.settimeout(3); s.sendall(b'\\5\\1\\2'); rx(s,2); s.sendall(b'\\1'+bytes([len(u['login'])])+u['login'].encode()+bytes([len(u['pw'])])+u['pw'].encode()); rx(s,2); s.sendall(b'\\5\\1\\0\\1'+socket.inet_aton(u['site'])+struct.pack('!H',5003)); r=rx(s,10)\n   if r[1]: raise OSError('reply')\n   print(f'L {time.time():.3f} OPEN',flush=True)\n   while True:\n    s.sendall(b'x'); rx(s,1); time.sleep(0.05)\n  except (OSError,EOFError) as e: print(f'L {time.time():.3f} {type(e).__name__}',flush=True); time.sleep(0.05)\nthreading.Thread(target=lg,daemon=True).start()\nwhile True:\n t=time.time(); print(f'P {t:.3f}',one(u['host'],u['port'],u['login'],u['pw'],u['site'],5005,1),flush=True); time.sleep(max(0,0.02-(time.time()-t)))\n")
        self.p = subprocess.Popen(["ip", "netns", "exec", "de", "python3", "-uc", code, json.dumps(dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, site=SITE))], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for ln in self.p.stdout:
            m = re.fullmatch(r"([PL]) (\d+\.\d+) (.+)", ln.strip())        # две нити пишут разом — рваную строку пропустить
            if m:
                (self.rows if m[1] == "P" else self.long).append((float(m[2]), m[3]))

    def gap(self, t0):
        """(самый долгий перерыв новых соединений, чем отвечал порт, сколько раз порвалось долгое)"""
        ok = [t for t, r in self.rows if t >= t0 - 1 and r.startswith("OPEN")]
        g = max(((b - a, a) for a, b in zip(ok, ok[1:])), default=(999, t0))
        bad_ = collections.Counter(r for t, r in self.rows if t >= t0 and not r.startswith("OPEN"))
        tail = time.time() - ok[-1] if ok else 999
        return round(max(g[0], tail), 1), dict(bad_.most_common(4)), sum(1 for t, r in self.long if t >= t0 and r != "OPEN")

    def close(self):
        self.p.kill()
        self.p.wait()


def gup():
    """Сколько прокси лежит: перезапуск панели, упала программа, остановили, убрали, зависла, новый образ, перезапуск Docker."""
    gsink()
    u = guser("gup", {"outbound": T.up1})
    p = Probe(u)
    time.sleep(3)

    def step(what, act, wait=30, most=None, cut=None):
        t0 = time.time()
        act()
        time.sleep(wait)
        g, bad_, l = p.gap(t0)
        ok = (most is None or g <= most) and (cut is None or bool(l) == cut)
        (res(ok, what, f"new connections: the longest break {g}s {bad_}; the open one broke {l} times") if most is not None else note(f"{what}: the longest break {g}s {bad_}; the open one broke {l} times"))
        return g
    try:
        step("nothing happens", lambda: None, 8, 0.5, False)
        step("the panel restarted: the proxy doesn't notice", lambda: sh("docker", "restart", "-t", "10", "awg-router", timeout=120), 25, 0.5, False)
        step("the proxy's program killed", lambda: sh("docker", "kill", "awg-router-socks"), 25, 10, True)
        step("docker stop of the proxy", lambda: sh("docker", "stop", "awg-router-socks"), 35, 15)
        step("the proxy's container removed by hand", lambda: sh("docker", "rm", "-f", "awg-router-socks"), 35, 15)
        step("«New password» of another user", lambda: api("POST", f"socks-password/{q(T.iv[2].key)}", {}), 6, 0.5, False)
        T.iv[2].halt(); T.iv[2].start()
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-socks").stdout.strip()
        step("the program hangs for 40 s, then goes on", lambda: (sh("kill", "-STOP", pid), time.sleep(40), sh("kill", "-CONT", pid)), 20)
        ev = [json.dumps(e, ensure_ascii=False)[:200] for e in state()["events"][:4]]
        note(f"events after the hang: {mask(str(ev))[:700]}")
        img = sh("docker", "inspect", "-f", "{{.Config.Image}}", "awg-router").stdout.strip()

        def newimg():
            sh("docker", "build", "-q", "-t", "awg-router:latest", "-", input=f"FROM {img}\nLABEL ya7=1\n", timeout=300)
            sh("docker", "restart", "-t", "10", "awg-router", timeout=120)
        if not SMALL:           # на тестовом VPS чужого не трогать: ни лишнего образа, ни перезапуска Docker
            step("an update (another image of the panel): the input is made again", newimg, 45, 20, True)
            step("Docker restarted", lambda: sh("systemctl", "restart", "docker", timeout=180), 70)
        g = step("after that", lambda: None, 10, 0.5, False)
        # панель стоит, программа умерла: порт никто не вернёт
        sh("docker", "stop", "-t", "10", "awg-router", timeout=60)
        t0 = time.time()
        sh("docker", "kill", "awg-router-socks", check=False)
        time.sleep(12)
        g, bad_, _ = p.gap(t0)
        note(f"the panel is stopped and the program died: {g}s without the proxy {bad_}")
        t0 = time.time()
        sh("docker", "start", "awg-router")
        time.sleep(40)
        ok = next((round(t - t0, 1) for t, r in p.rows if t > t0 and r.startswith("OPEN")), None)
        res(ok is not None, "the panel started again — the proxy is back", f"in {ok}s")
    finally:
        p.close()
        gdel(u)


def gusers():
    """253 пользователя в /24 и 254-й; два «Новых пароля» разом; одинаковые логины разом; наследник адреса; подсеть при пользователях; порт дважды подряд."""
    v0 = api("GET", "server")["socks"]
    old = json.loads(json.dumps({k: v0[k] for k in ("port", "address")}))
    us, t0, last = [], time.time(), ""
    try:
        # наследник: у прежнего — выход E1 и живые потоки, у нового на том же адресе — «Блокировать»
        a = guser("heir-a", {"outbound": T.up1})
        d = Dev("heira", "socks")
        d.start(a.pk)
        res(settle([d], E1, 40) is not None, "a user on its exit")
        ip = next(c["ip"] for c in state()["clients"] if c["public_key"] == a.pk)
        t1 = time.time()
        gdel(a)
        b = guser("heir-b", {"outbound": "block"})
        ip2 = next(c["ip"] for c in state()["clients"] if c["public_key"] == b.pk)
        d2 = Dev("heirb", "socks")
        time.sleep(2)           # «Сохранить» отвечает раньше, чем правила встали (0,3 с у любого клиента)
        t1 = time.time()
        d2.start(b.pk)
        time.sleep(12)
        res(ip == ip2 and not bad([d2], NONE, t1) and not bad([d], E1, t1) and not [e for e in seen.of({"heira"}, t1 + 1.5)], "a new user got the address of a deleted one: his Block holds, the old one's connections are gone",
            f"same address {ip == ip2}; past {tally(bad([d2], NONE, t1))}; the old one after the deletion {tally(seen.of({'heira'}, t1 + 1.5))}")
        d.down(); d2.down(); us.append(b)
        # пароли и логины разом
        out = []
        ths = [threading.Thread(target=lambda: out.append(Api()("POST", f"socks-password/{q(b.pk)}", {}, quiet=True))) for _ in range(6)]
        [t.start() for t in ths]; [t.join() for t in ths]
        c = gcfg(b.pk)
        ok = gcon("de", [dict(host=NETV4, port=c["port"], login=c["login"], pw=c["password"])] + [dict(host=NETV4, port=c["port"], login=c["login"], pw=x["password"]) for x in out if x and x["password"] != c["password"]][:5])
        res(ok[0] == "OK" and "OK" not in ok[1:], "six «New password» at once: the shown one works, no other does", ok)
        time.sleep(1)
        out = []
        ths = [threading.Thread(target=lambda i=i: out.append(Api()("POST", "users", {"name": f"twin{i}", "proto": "socks", "login": "twin", "password": "twin-pass-1"}, quiet=True))) for i in range(5)]
        [t.start() for t in ths]; [t.join() for t in ths]
        res(sum(bool(x) for x in out) == 1, "five clients with one login at once — one is made", [bool(x) for x in out])
        us += [types.SimpleNamespace(pk=x["public_key"]) for x in out if x]
        weak = api("POST", "users", {"name": "weak", "proto": "socks", "login": "admin", "password": "12345678"}, quiet=True)
        note(f"login admin with password 12345678 from the internet: {'taken' if weak else 'refused'}")
        us += [types.SimpleNamespace(pk=weak["public_key"])] if weak else []
        # полная подсеть
        n0 = len([c for c in state()["clients"] if c.get("proto") == "socks"])
        t = time.time()
        for i in range(260):
            try:
                r = api("POST", "users", {"name": f"many{i}", "proto": "socks"})
                us.append(types.SimpleNamespace(pk=r["public_key"]))
            except RuntimeError as e:
                last = str(e)[-200:]
                break
        n = len([c for c in state()["clients"] if c.get("proto") == "socks"])
        res(n == 253, "a /24 holds 253 users, the next one is refused in words", f"{n0} → {n} in {time.time() - t:.0f}s; {last}")
        f = Dev("glb2", "socks")
        f.start(T.gl[2].key if T.gl else T.iv[2].key)
        time.sleep(4)
        t = time.time()
        r = api("PUT", "server", {"socks": {"address": "10.66.0.0/22"}, "confirm": True}, quiet=True)
        time.sleep(15)
        w = GL if T.gl else E1
        res(bool(r) and settle([f], w, 40) is not None and not bad([f], w, t), "a wider subnet with 253 users: the same logins, the same rules, nothing past them", f"{time.time() - t:.0f}s, {bool(r)}")
        try:
            api("PUT", "server", {"socks": {"address": "10.66.0.0/29"}, "confirm": True})
            res(False, "a subnet too small is taken")
        except RuntimeError as e:
            res("29" in str(e) or "253" in str(e), "a subnet too small — refused in words", str(e)[-160:])
        for x in ("8.8.8.0/24", "10.66.0.0/31", "abc", "127.0.0.0/8", "0.0.0.0/0", "10.8.1.0/24", "fd00::/64", "224.0.0.0/24"):
            try:
                api("PUT", "server", {"socks": {"address": x}, "confirm": True})
                note(f"subnet {x}: TAKEN")
            except RuntimeError as e:
                note(f"subnet {x}: {str(e)[-120:]}")
        # порт
        hold = socket.socket(); hold.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); hold.bind(("127.0.0.7", 6123)); hold.listen()
        hu = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); hu.bind(("127.0.0.7", 6124))
        wgp = (api("GET", "server").get("wg") or {}).get("port")
        for x in (0, 53, 65536, -1, "abc", 6123, 6124, wgp, int(env("PANEL_PORT")), None, 1.5):
            try:
                api("PUT", "server", {"socks": {"port": x}, "confirm": True})
                note(f"port {'WireGuard' if x == wgp else x}: TAKEN")
            except RuntimeError as e:
                note(f"port {'WireGuard' if x == wgp else x}: {str(e)[-110:]}")
        hold.close(); hu.close()
        t = time.time()
        for x in (7311, 7411, 7511):
            api("PUT", "server", {"socks": {"port": x}, "confirm": True})
        for _ in range(100):
            if gcon("de", [dict(host=NETV4, port=7511, login=c["login"], pw=c["password"], wait=1)])[0] == "OK":
                break
            time.sleep(0.2)
        t = time.time() - t
        time.sleep(3)
        g = gcon("de", [dict(host=NETV4, port=x, login=c["login"], pw=c["password"], wait=1) for x in (old["port"], 7311, 7411, 7511)])
        rules = sh("sh", "-c", "iptables -S INPUT | grep -o 'awgr-socks-[0-9]*' | sort | uniq -c").stdout.split()
        res(g[3] == "OK" and "OK" not in g[:3], "the port changed three times in a row: only the last one answers", f"{t:.1f}s, {g}, rules {rules}")
        api("PUT", "server", {"socks": {"port": 65535}, "confirm": True}); time.sleep(4)
        res(gcon("de", [dict(host=NETV4, port=65535, login=c["login"], pw=c["password"], wait=1)])[0] == "OK", "port 65535 (no room for the reserve)")
        f.down()
    finally:
        api("PUT", "server", {"socks": {"port": old["port"]}, "confirm": True}, quiet=True)
        t = time.time()
        for u in us:
            api("DELETE", f"users/{q(u.pk)}", quiet=True)
        note(f"{len(us)} users deleted one by one in {time.time() - t:.0f}s")
        api("PUT", "server", {"socks": {"address": old["address"]}, "confirm": True}, quiet=True)
        time.sleep(8)


def gbad():
    """Чужие руки: файлы входа испорчены, удалены, права другие; пауза контейнера. Кто что видит и вернулось ли само."""
    gsink()
    hd = f"{DIR}/awg-server/socks"
    u = guser("gbad", {"outbound": T.up1})
    p = Probe(u)
    b = T.iv[2]
    settle([b], E1, 30)

    def step(what, act, wait=25, back=None):
        t0 = time.time()
        act()
        time.sleep(wait)
        g, bad_, l = p.gap(t0)
        if back:
            back()
        now = gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, dst=SITE, dport=5005)])[0]
        ev = [e.get("msg", e) for e in state()["events"][:3] if time.time() - float(e.get("ts") or e.get("time") or 0) < wait + 20]
        res(not bad([b], plus(E1, NONE), t0) and now.startswith("OPEN"), what, f"break {g}s {bad_}, open one broke {l}; now {now}; events {mask(json.dumps(ev, ensure_ascii=False))[:240]}")
    try:
        step("input.json with garbage", lambda: open(f"{hd}/run/input.json", "w").write("{garbage"))
        step("input.json removed", lambda: os.unlink(f"{hd}/run/input.json"))
        step("input.json with somebody's own user added by hand", lambda: (lambda c: (c["users"].update({"evil": dict(next(iter(c["users"].values())))}), open(f"{hd}/run/input.json", "w").write(json.dumps(c))))(json.load(open(f"{hd}/run/input.json"))))
        step("guard.nft removed and the program killed", lambda: (os.unlink(f"{hd}/run/guard.nft"), sh("docker", "kill", "awg-router-socks")))
        step("run/ closed for the program, then killed", lambda: (os.chmod(f"{hd}/run", 0o700), sh("docker", "kill", "awg-router-socks")), 40)
        step("docker pause for 30 s", lambda: (sh("docker", "pause", "awg-router-socks"), time.sleep(30), sh("docker", "unpause", "awg-router-socks")), 15)
        conf = open(f"{hd}/socks.conf").read()

        def put(x):
            with open(f"{hd}/socks.conf", "w") as f:
                f.write(x)
        step("socks.conf with garbage for 40 s", lambda: put("garbage\x00\n[[["), 40, lambda: (put(conf), time.sleep(12)))
        step("socks.conf: the subnet as AmneziaWG's for 30 s", lambda: put(re.sub(r"^Address *=.*$", "Address = " + (api("GET", "server").get("address") or "10.8.1.0/24").replace(".0/", ".1/"), conf, flags=re.M)), 30, lambda: (put(conf), time.sleep(20)))
    finally:
        p.close()
        gdel(u)


def gmtu():
    """Датаграммы разной величины через «Напрямую» и выходы (их сети меньше): туда и обратно."""
    gsink()
    code = CON.split("def one(")[0] + ("""
u=a; c=socket.create_connection((u['host'],u['port']),3); c.settimeout(5); c.sendall(b'\\5\\1\\2'); rx(c,2)
c.sendall(b'\\1'+bytes([len(u['login'])])+u['login'].encode()+bytes([len(u['pw'])])+u['pw'].encode()); rx(c,2); c.sendall(b'\\5\\3\\0\\1'+bytes(6)); r=rx(c,10)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); to=(u['host'],struct.unpack('!H',r[8:10])[0]); out=[]
for n in u['sizes']:
    got=0
    for i in range(4):
        s.sendto(b'\\0\\0\\0\\1'+socket.inet_aton(u['site'])+struct.pack('!H',5004)+bytes([i])*n,to)
        try:
            while True:
                d=s.recv(70000)
                if len(d)-10==n and d[10:]==bytes([i])*n: got+=1; break
        except OSError: pass
    out.append([n,got])
print(json.dumps(out))""")
    for name, pol in (("Direct", "direct"), ("exit WireGuard", T.up1), ("exit AmneziaWG", T.up2)):
        u = guser("gmtu", {"outbound": pol})
        time.sleep(1.5)
        r = sh("ip", "netns", "exec", "de", "python3", "-c", code, json.dumps(dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, site=SITE, sizes=[100, 1200, 1350, 1372, 1400, 1450, 1472, 2000, 8000])), check=False, timeout=120)
        try:
            got = json.loads(r.stdout)
        except ValueError:
            got = mask(r.stderr[-200:])
        res(isinstance(got, list) and all(g >= 3 for _, g in got), f"datagrams of every size through {name}", f"[size, came back of 4]: {got}")
        gdel(u)


def gsee():
    """Адрес закрыт за подбор: что видит владелец."""
    u = guser("gsee", {"outbound": "direct"})
    v0 = api("GET", "server")["socks"]
    r = gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=f"wrong-{i}-xx") for i in range(8)] + [dict(host=NETV4, port=u.port, login=u.login, pw=u.pw)])
    pw = api("POST", f"socks-password/{q(u.pk)}", {})["password"]
    r2 = gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=pw)])
    v = api("GET", "server")["socks"]
    st = json.dumps(state(), ensure_ascii=False)
    note(f"eight wrong, then the right one: {r[8]}; after «New password» — {r2[0]}; the Server tab: {({k: v[k] for k in v if v0.get(k) != v[k]})}; a word of it in the state or events: {'block' in st.lower() and 'socks' in st and any('fail' in json.dumps(e) for e in state()['events'][:5])}")
    gdel(u)


def gcc():
    """Г2 на настоящей панели: загрузка через прокси у клиента с задержкой 80 мс и потерями; сейчас (cubic сервера) и с пробой (bbr на слушающем сокете, ставит панель)."""
    gsink()
    sh("modprobe", "sch_netem", check=False)
    u = guser("gcc", {"outbound": "direct"})
    s5 = f"{HERE}/../ya7/s5"

    def go(n=1):
        r = sh("ip", "netns", "exec", "de", "env", f"PROXY={NETV4}:{u.port}", f"LOGIN={u.login}", f"PW={u.pw}", f"SITE={SITE}", s5, "down", n, 10, 2, check=False, timeout=60)
        return (r.stdout or r.stderr).split(",")[0].strip()
    note(f"the system: {sh('sysctl', '-n', 'net.ipv4.tcp_congestion_control').stdout.strip()}")
    try:
        rows = {}
        for probe in ("now", "with the trial fix"):
            if probe != "now":
                sh("docker", "exec", "awg-router", "python3", "-c", "import app.socksinput as m\nfor p in [m.__file__]:\n s=open(p).read(); a='        s.bind((host, int(port)))\\n'; assert s.count(a)==1\n open(p,'w').write(s.replace(a, a+'        if typ == socket.SOCK_STREAM:\\n            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b\"bbr\")\\n'))")
                sh("docker", "restart", "-t", "10", "awg-router", timeout=120)
                time.sleep(15)
                sh("docker", "kill", "awg-router-socks")
                time.sleep(20)
            for loss in ("0%", "0.5%", "1%"):
                sh("tc", "qdisc", "replace", "dev", "deh", "root", "netem", "delay", "40ms", "loss", loss, "limit", "20000")
                nx("de", "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", "40ms", "limit", "20000")
                rows.setdefault(loss, []).append(f"{probe}: {go()}, eight {go(8)}")
        for k, v in rows.items():
            note(f"a download through the proxy, 80 ms, losses {k}: " + " | ".join(v))
    finally:
        sh("tc", "qdisc", "del", "dev", "deh", "root", check=False)
        nx("de", "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
        gdel(u)


def gpatch():
    """Проба Г2 на работающей панели: bbr на слушающем сокете."""
    sh("docker", "exec", "awg-router", "python3", "-c", "import app.socksinput as m\nfor p in [m.__file__]:\n s=open(p).read(); a='        s.bind((host, int(port)))\\n'; assert s.count(a)==1\n open(p,'w').write(s.replace(a, a+'        if typ == socket.SOCK_STREAM:\\n            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b\"bbr\")\\n'))")
    sh("docker", "restart", "-t", "10", "awg-router", timeout=120)
    time.sleep(25)
    sh("docker", "kill", "awg-router-socks")
    time.sleep(25)


def gweak():
    """Слабый сервер (1 vCPU, 1 ГБ): скорость прокси рядом с «мимо», процессор, UDP, память с 2000 соединений; bbr — сколько стоит."""
    gsink()
    sh("modprobe", "sch_netem", check=False)
    T.sx = 1
    for d in T.iv + T.bo + T.gl + T.pe:         # устройства стенда — молчат: меряем прокси
        d.halt()
    u = guser("gweak", {"outbound": "direct"})
    s5 = f"{HERE}/../ya7/s5"
    env_ = [f"PROXY={NETV4}:{u.port}", f"LOGIN={u.login}", f"PW={u.pw}", f"SITE={SITE}"]

    def cpu():
        f = [int(x) for x in open("/proc/stat").readline().split()[1:9]]
        return sum(f), f[3] + f[4]

    def pcpu():
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-socks").stdout.strip()
        w = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(w[11]) + int(w[12])) / 100, pid

    def go(*a, direct=False, secs=10):
        c0, p0, t0 = cpu(), pcpu()[0], time.time()
        r = sh("ip", "netns", "exec", "de", "env", *(env_[3:] if direct else env_), s5, *a, check=False, timeout=120)
        c1, p1 = cpu(), pcpu()[0]
        return f"{(r.stdout or r.stderr).strip()[:110]} [cpu {100 - 100 * (c1[1] - c0[1]) / max(1, c1[0] - c0[0]):.0f}%, the program {(p1 - p0) / (time.time() - t0) * 100:.0f}%]"
    try:
        nx("de", "ip", "route", "replace", "198.51.100.0/24", "via", "198.51.101.1")
        for probe in ("now", "bbr"):
            if probe == "bbr":
                gpatch()
            for loss in ("none", "0%", "0.5%"):
                if loss != "none":
                    sh("tc", "qdisc", "replace", "dev", "deh", "root", "netem", "delay", "40ms", "loss", loss, "limit", "20000")
                    nx("de", "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", "40ms", "limit", "20000")
                for n in (1, 8, 32):
                    note(f"{probe}, {'no delay' if loss == 'none' else '80 ms, losses ' + loss}, {n} downloads: {go('down', n, 10, 2)}" + (f" | past the proxy: {go('down', n, 6, 1, direct=True)}" if probe == "now" else ""))
            sh("tc", "qdisc", "del", "dev", "deh", "root", check=False)
            nx("de", "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
            if probe == "now":
                note(f"uploads: {go('up', 1, 8, 2)}; {go('up', 8, 8, 2)}")
                note(f"new connections: {go('cps', 16, 8)}")
                for pps, size in ((50, 160), (2000, 1200), (8000, 1200)):
                    note(f"{go('udp', pps, size, 6)} | past the proxy: {go('udp', pps, size, 6, direct=True)}")
                [note(f"{n} people at 0.1 Mbit/s: {go('down', n, 12, 4, 0.1)} | past the proxy: {go('down', n, 12, 4, 0.1, direct=True)}") for n in (250, 1000)]
                pid = pcpu()[1]
                m = lambda: (int(re.search(r"MemAvailable: *(\d+)", open("/proc/meminfo").read())[1]) // 1024, int(re.search(r"VmRSS:\s*(\d+)", open(f"/proc/{pid}/status").read())[1]) // 1024)  # noqa: E731
                a = m()
                h = subprocess.Popen(["ip", "netns", "exec", "de", "env", *env_, s5, "hold", "2000", "12"], stdout=subprocess.PIPE, text=True)
                time.sleep(9)
                b = m()
                out = h.communicate(timeout=60)[0].strip()
                time.sleep(3)
                note(f"2000 open connections: {out}; free memory {a[0]} → {b[0]} → {m()[0]} MB, the program {a[1]} → {b[1]} → {m()[1]} MB")
    finally:
        sh("tc", "qdisc", "del", "dev", "deh", "root", check=False)
        nx("de", "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
        gdel(u)
        for d in T.iv + T.bo + T.gl + T.pe:
            d.start()


def grst():
    """Перезапуск панели ×4: пользователь прокси и клиент VPN рядом, оба на выходе E1 и «Напрямую»: новые соединения и открытое (терпит 60 с тишины)."""
    gsink()
    code = CON.split("print(json.dumps")[0] + ("""
import threading
u=a
def con():
    if not u.get('host'):
        s=socket.create_connection((u['site'],u['port2']),4); return s
    s=socket.create_connection((u['host'],u['port']),4); s.settimeout(12); s.sendall(b'\\5\\1\\2'); rx(s,2); s.sendall(b'\\1'+bytes([len(u['login'])])+u['login'].encode()+bytes([len(u['pw'])])+u['pw'].encode()); rx(s,2)
    s.sendall(b'\\5\\1\\0\\1'+socket.inet_aton(u['site'])+struct.pack('!H',u['port2'])); r=rx(s,10)
    if r[1]: raise OSError('reply %d'%r[1])
    return s
def lg():
    while True:
        try:
            s=con(); s.settimeout(60); print(f'L {time.time():.3f} OPEN\\n',end='',flush=True)
            while True:
                t=time.time(); s.sendall(b'x'); rx(s,1)
                if time.time()-t>0.7: print(f'L {time.time():.3f} WAIT {time.time()-t:.1f}\\n',end='',flush=True)
                time.sleep(0.05)
        except (OSError,EOFError) as e: print(f'L {time.time():.3f} {type(e).__name__} {str(e)[:30]}\\n',end='',flush=True); time.sleep(0.05)
threading.Thread(target=lg,daemon=True).start()
while True:
    t=time.time()
    try: con().close(); r='OPEN'
    except (OSError,EOFError) as e: r=f'{type(e).__name__} {str(e)[:30]}'
    print(f'P {t:.3f} {r} after {time.time()-t:.1f}\\n' if r!='OPEN' else f'P {t:.3f} OPEN\\n',end='',flush=True); time.sleep(max(0,0.05-(time.time()-t)))
""")

    def probe(ns, **kw):
        p = object.__new__(Probe)
        p.rows, p.long = [], []
        p.p = subprocess.Popen(["ip", "netns", "exec", ns, "python3", "-uc", code, json.dumps(dict(site=SITE, port2=5003, **kw))], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=p.read, daemon=True).start()
        return p
    ps, us = {}, []
    try:
        for tag, out in (("Direct", "direct"), ("exit E1", T.up1)):
            u = guser("grst", {"outbound": out})
            us.append(u)
            ps[f"proxy, {tag}"] = probe("de", host=NETV4, port=u.port, login=u.login, pw=u.pw)
        ps["VPN (AmneziaWG), exit E1"] = probe(T.iv[0].ns)
        ps["VPN (AmneziaWG), Direct"] = probe(T.pe[0].ns)
        time.sleep(5)
        for i in range(4):
            t0 = time.time()
            sh("docker", "restart", "-t", "10", "awg-router", timeout=120)
            time.sleep(25)
            for k, p in ps.items():
                g, bad_, _ = p.gap(t0)
                lg_ = [r for t, r in p.long if t >= t0]
                note(f"the panel restarted, round {i}, {k}: new connections — the longest break {g}s {bad_}; the open one {lg_ or 'goes on'}")
    finally:
        for p in ps.values():
            p.close()
        gdel(*us)


def ghang():
    """Программа входа зависла совсем (SIGSTOP) на четыре минуты: что говорит панель, чинит ли сама; то же у программы выходов — для сравнения нет: проверена в части 4б."""
    gsink()
    u = guser("ghang", {"outbound": "direct"})
    p = Probe(u)
    time.sleep(3)
    try:
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-socks").stdout.strip()
        t0 = time.time()
        sh("kill", "-STOP", pid)
        said = None
        while time.time() - t0 < 240:
            time.sleep(5)
            v = state()
            if said is None and any(e["t"] > t0 and "socks_input_failed" in json.dumps(e) for e in v["events"][:12]):
                said = round(time.time() - t0)
            now = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-socks", check=False).stdout.strip()
            if now != pid:
                note(f"the panel restarted the hung program after {time.time() - t0:.0f} s")
                break
        else:
            note("240 s: the hung program is still the same, nobody restarted it")
        v = api("GET", "server")["socks"]
        note(f"said in Events after {said} s; the Server tab: running {v.get('running')}, listening {v.get('listening')}, failed {v.get('failed')}; servers {state()['servers']}; what clients saw: {p.gap(t0)}")
        api("PUT", "server", {"socks": {"on": False}, "confirm": True}, quiet=True)
        time.sleep(8)
        api("PUT", "server", {"socks": {"on": True}, "confirm": True}, quiet=True)
        t1 = time.time()
        time.sleep(15)
        ok = next((round(t - t1, 1) for t, r in p.rows if t > t1 and r.startswith("OPEN")), None)
        note(f"«off» and «on» by hand: back in {ok} s")
    finally:
        sh("kill", "-CONT", pid, check=False)
        p.close()
        gdel(u)


def gdie():
    """Сколько прокси лежит после одного падения (между падениями — минута покоя): kill -9 самой программы, docker kill, docker stop, панель стоит."""
    gsink()
    u = guser("gdie", {"outbound": "direct"})
    p = Probe(u)
    time.sleep(3)
    pid = lambda: sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router-socks", check=False).stdout.strip()  # noqa: E731
    acts = (("kill -9 of the program", lambda: sh("kill", "-9", pid(), check=False)), ("docker kill", lambda: sh("docker", "kill", "awg-router-socks", check=False)), ("docker stop", lambda: sh("docker", "stop", "awg-router-socks", check=False)))
    try:
        for i in range(3):
            for what, act in acts:
                time.sleep(45 if not SMALL else 30)
                t0 = time.time()
                act()
                time.sleep(20)
                note(f"round {i}, {what} after a minute of calm: {p.gap(t0)[0]} s without new connections {p.gap(t0)[1]}")
        sh("docker", "stop", "-t", "10", "awg-router", timeout=60)
        time.sleep(5)
        t0 = time.time()
        sh("kill", "-9", pid(), check=False)
        time.sleep(15)
        note(f"the panel is stopped, kill -9 of the program: {p.gap(t0)[0]} s without the proxy {p.gap(t0)[1]}")
        sh("docker", "start", "awg-router")
        time.sleep(15)
    finally:
        p.close()
        gdel(u)


def gbans():
    """5000 запретов по адресу в INPUT (fail2ban, чужой список) выше и ниже: место правила прокси, время прохода, вход; чужая таблица nft с запретом — подсказка и только."""
    gsink()
    u = guser("gbans", {"outbound": "direct"})
    say_in = lambda: gcon("de", [dict(host=NETV4, port=u.port, login=u.login, pw=u.pw, dst=SITE, dport=80)])[0]  # noqa: E731
    look = lambda: [(i, x[:70]) for i, x in enumerate(sh("iptables", "-S", "INPUT").stdout.splitlines()) if "awgr-socks" in x][:3]  # noqa: E731
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router").stdout.strip()

    def cpu():
        w = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(w[11]) + int(w[12]) + int(w[13]) + int(w[14])) / 100
    try:
        c0 = cpu()
        time.sleep(65)
        base = cpu() - c0
        rules = "*filter\n" + "".join(f"-I INPUT -s 100.{70 + i // 65536}.{i // 256 % 256}.{i % 256}/32 -j DROP\n" for i in range(5000)) + "COMMIT\n"
        t = time.time()
        sh("iptables-restore", "-n", input=rules, timeout=120)
        note(f"5000 bans put in {time.time() - t:.1f} s; before: {look()}")
        c0 = cpu()
        time.sleep(130)
        spot = look()
        res(bool(spot) and spot[0][0] > 5000 and say_in().startswith("OPEN"), "5000 bans above: the port's rule stays below them and the user gets in", f"{spot}; the panel's CPU a minute: {base:.1f} s before, {(cpu() - c0) / 2.17:.1f} s with them")
        t = time.time()
        api("PUT", "server", {"socks": {"accept": {"internet": True, "local": False}}, "confirm": True})
        api("PUT", "server", {"socks": {"accept": {"internet": True, "local": True}}, "confirm": True})
        note(f"«Accept connections» twice with 5000 bans: {time.time() - t:.1f} s; {look()}")
        sh("iptables", "-I", "INPUT", "-s", "198.51.101.2", "-j", "DROP")
        time.sleep(1)
        res(say_in() in ("SILENT", "TimeoutError"), "a ban of the client's own address works at once", say_in())
        sh("iptables", "-D", "INPUT", "-s", "198.51.101.2", "-j", "DROP")
    finally:
        sh("sh", "-c", "iptables-save | grep -v -- '-s 100\\.7[0-9]\\.' | iptables-restore", check=False, timeout=120)
        gdel(u)


def gro():
    """Файл пользователей прокси не пишется (диск полон, только чтение): отказ словами, прежние работают, полдела нет."""
    gsink()
    u = guser("gro", {"outbound": "direct"})
    f = f"{DIR}/awg-server/socks"
    p = Probe(u)
    time.sleep(3)
    h = lambda: sh("sh", "-c", f"cat {f}/socks.conf {f}/clientsTable | sha256sum").stdout[:16]  # noqa: E731
    h0, t0 = h(), time.time()

    def ask(m, path, body=None):
        try:
            api(m, path, body)
            return "taken"
        except RuntimeError as e:
            return mask(str(e))[-170:]
    try:
        sh("mount", "--bind", f, f)
        sh("mount", "-o", "remount,ro,bind", f)
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router").stdout.strip()
        ro = sh("nsenter", "-t", pid, "-m", "sh", "-c", f"touch {f}/x 2>&1; rm -f {f}/x", check=False).stdout.strip()[-60:]
        if not ro:
            sh("umount", f, check=False)
            sh("chattr", "+i", f"{f}/socks.conf", f"{f}/clientsTable")
        note(f"the panel sees: {ro or 'chattr +i'}")
        for what, a in (("a new user", ("POST", "users", {"name": "gro2", "proto": "socks"})), ("«New password»", ("POST", f"socks-password/{q(u.pk)}", {})), ("deletion", ("DELETE", f"users/{q(u.pk)}")), ("another port", ("PUT", "server", {"socks": {"port": 7599}, "confirm": True}))):
            note(f"{what}: {ask(*a)}")
        time.sleep(20)
        names = [c["name"] for c in state()["clients"] if c["name"].startswith("gro")]
        res(h() == h0 and names == ["gro"] and p.gap(t0)[0] < 1, "the proxy's file can't be written: nothing half done, the user goes on", f"file the same {h() == h0}, clients {names}, the longest break {p.gap(t0)}")
    finally:
        sh("chattr", "-i", f"{f}/socks.conf", f"{f}/clientsTable", check=False)
        sh("umount", f, check=False)
        p.close()
    time.sleep(8)
    note(f"writable again: «New password» — {ask('POST', f'socks-password/{q(u.pk)}', {})}")
    gdel(u)


def gmany():
    """1000 пользователей прокси, у трёхсот свои правила и выходы: сколько занимает правка, окно, проход; ходят ли своим путём; «Проверка маршрута» против дела."""
    gsink()
    old = json.loads(json.dumps(api("GET", "server")["socks"]))
    us, t0 = [], time.time()
    try:
        api("PUT", "server", {"socks": {"address": "10.66.0.0/22"}, "confirm": True})
        time.sleep(12)
        lock, left = threading.Lock(), list(range(1000))

        def work():
            a = Api()
            while True:
                with lock:
                    if not left:
                        return
                    i = left.pop()
                r = a("POST", "users", {"name": f"many{i}", "proto": "socks"}, tries=4)
                if i % 10 < 3:
                    a("PUT", f"clients/{q(r['public_key'])}", {"outbound": [T.up1, T.up2, "block"][i % 10], "rules_mode": "custom", "rules": [{"lists": [T.lip], "outbound": "direct", "enabled": True}]} if i % 10 < 2 else {"outbound": "block"}, tries=4)
                with lock:
                    us.append((i, r["public_key"]))
        ths = [threading.Thread(target=work) for _ in range(4)]
        [t.start() for t in ths]; [t.join() for t in ths]
        note(f"1000 users, 300 with rules of their own: {time.time() - t0:.0f} s")
        time.sleep(20)

        def took(f):
            t = time.time(); r = f(); return round(time.time() - t, 2), r
        d = dict(us)
        note(f"with 1000 users: the state {took(lambda: api('GET', 'state'))[0]} s, the server tab {took(lambda: api('GET', 'server'))[0]} s, one more user {took(lambda: us.append((1000, api('POST', 'users', {'name': 'many1000', 'proto': 'socks'})['public_key'])))[0]} s, «New password» {took(lambda: api('POST', f'socks-password/{q(d[5])}', {}))[0]} s")
        rows = []
        for i, want in ((0, "E1"), (1, "E2"), (2, None), (5, "D")):
            c = gcfg(d[i])
            dev_ = Dev(f"many{i}", "socks")
            t1 = time.time()
            dev_.start(d[i])
            time.sleep(8)
            ev = seen.of({f"many{i}"}, t1)
            got = collections.Counter((e[2], e[3]) for e in ev)
            tr = {k: (api("POST", "trace", {"client": d[i], "ip": x}, quiet=True) or {}) for k, x in (("t", SITE), ("l", RIP))}
            rows.append((i, want, {f"{k}→{s}": n for (k, s), n in got.items()}, {k: mask(json.dumps({x: y for x, y in v.items() if x not in ("steps", "ip")}, ensure_ascii=False))[:160] for k, v in tr.items()}))
            dev_.down()
            _ = c
        note(f"what the sites saw and what «Check the route» says: {rows}")
        rss = sh("sh", "-c", "docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}'").stdout.replace("\n", "; ")
        note(f"memory and CPU: {rss[:400]}")
        t = time.time()
        sh("docker", "restart", "-t", "10", "awg-router", timeout=120)
        while time.time() - t < 90 and not (api("GET", "server", tries=30)["socks"] or {}).get("listening"):
            time.sleep(0.5)
        note(f"the panel restarted with 1000 users: works again in {time.time() - t:.1f} s")
    finally:
        a = Api()
        t = time.time()
        for _, k in us:
            a("DELETE", f"users/{q(k)}", quiet=True)
        note(f"{len(us)} users deleted in {time.time() - t:.0f} s")
        api("PUT", "server", {"socks": {"address": old["address"]}, "confirm": True}, quiet=True)
