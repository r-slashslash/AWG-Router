# ВРЕМЕННЫЙ стенд проверки Я, часть 1а. Подключается в конце dv.py (exec) и видит всё его. Удалить с веткой audit-tmp-ya-1a.
# Главное отличие: слушаем не только сайт, но и саму внешнюю карту сервера — сайт не видит пакетов, которые до него не дошли, а провайдер видит.
import ipaddress
import struct

STREAM = r"""
import socket, struct, sys, time, threading
# сайт-поток: «секунд пакетов/с размер» → шлёт, не слушая никого (звонок, видео); сами размеры — без дробления (DF)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 5777)); s.setsockopt(0, 10, 3)
def go(a, secs, rate, size):
    end, n = time.time() + secs, 0
    while time.time() < end:
        try: s.sendto(struct.pack("!I", n) + b"s" * (size - 4), a)
        except OSError: pass
        n += 1; time.sleep(1 / rate)
seen = set()
while True:
    try: d, a = s.recvfrom(200)
    except OSError: continue
    if a in seen: continue
    seen.add(a); x = [int(v) for v in d.split()]
    threading.Thread(target=go, args=(a, *x), daemon=True).start()
"""
RECV = r"""
import socket, sys, time
ip, secs, rate, size = sys.argv[1], *map(int, sys.argv[2:5])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((ip, 5777)); s.settimeout(0.2)
end, last, got = time.time() + secs, 0, 0
while time.time() < end:
    if time.time() - last > 0.2: s.send(b"%d %d %d" % (secs, rate, size)); last = time.time()
    try: s.recv(3000); got += 1; print("%.3f" % time.time(), flush=True)
    except OSError: pass
"""
ECHO = r"""
import socket, sys, time
# один сокет на весь прогон: «звонок»; печатает время и адрес, который увидел сайт
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((sys.argv[1], 5353)); s.settimeout(0.5)
end, i = time.time() + int(sys.argv[2]), 0
while time.time() < end:
    i += 1; s.send(b"%s|q|%d" % (sys.argv[3].encode(), i))
    try: print("%.3f %s" % (time.time(), s.recv(100).decode()), flush=True)
    except OSError: print("%.3f -" % time.time(), flush=True)
    time.sleep(0.2)
"""


class Wire:
    """Что сервер отдал наружу: пакеты IPv4, ушедшие с карты (PACKET_OUTGOING), — [(время, карта, протокол, откуда, куда, порты, длина, ICMP)]."""

    def __init__(self, *devs):
        self.got, self.on = [], True
        for d in devs:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            s.bind((d, 3))
            s.settimeout(0.3)
            threading.Thread(target=self.run, args=(s, d), daemon=True).start()

    def run(self, s, d):
        while self.on:
            try:
                p, a = s.recvfrom(3000)
            except OSError:
                continue
            if a[2] != 4 or a[1] != 0x0800 or len(p) < 28:
                continue
            src, dst, pr, h = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]), p[9], (p[0] & 15) * 4
            if not re.match(r"198\.51\.100\.|10\.97\.|192\.0\.2\.|172\.30\.99\.", src) and not re.match(r"198\.51\.100\.|10\.97\.|192\.0\.2\.|172\.30\.99\.", dst):
                continue
            x = f"{p[h]}/{p[h + 1]}" if pr == 1 else ":".join(map(str, struct.unpack("!HH", p[h:h + 4])))
            self.got.append((time.time(), d, {1: "ICMP", 6: "TCP", 17: "UDP"}.get(pr, pr), src, dst, x, len(p)))

    def of(self, t0, fn=lambda e: True):
        return [e for e in list(self.got) if e[0] >= t0 and fn(e)]


def who(x):
    """Внутренний адрес — как есть, внешний чужой — SERVER (журнал видят все)."""
    if x.startswith(("198.51.", "10.97.", "192.0.2.")):
        return x
    n = ipaddress.ip_address(x)
    return ("private " + x) if n.is_private else "SERVER"


def wtally(evs):
    c = collections.Counter((e[1], e[2], who(e[3]), who(e[4]), e[5] if e[2] == "ICMP" else "") for e in evs)
    return "; ".join(f"{d}: {p} {s}→{t} {x} ×{n}" for (d, p, s, t, x), n in sorted(c.items(), key=lambda z: -z[1])[:8])


def wan_dev():
    return sh("ip", "-4", "route", "get", "1.1.1.1").stdout.split(" dev ")[1].split()[0]


def in_ns(d, code, *a):
    return subprocess.Popen(["ip", "netns", "exec", d.ns, sys.executable, "-I", "-c", code, *map(str, a)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)


def mtus():
    ns = ["docker", "exec", "awg-router-net"] if MODE == "container" else []
    a = sh(*ns, "ip", "-br", "link", check=False).stdout
    out = [ln.split()[0] for ln in a.splitlines()]
    d = sh(*ns, "sh", "-c", "for i in /sys/class/net/*; do echo $(basename $i) $(cat $i/mtu); done", check=False).stdout
    i = "" if MODE == "host" else sh("docker", "exec", "amnezia-awg2", "sh", "-c", "for i in /sys/class/net/*; do echo in:$(basename $i) $(cat $i/mtu); done", check=False).stdout
    note("MTU: " + ", ".join(x for x in (d + i).splitlines() if re.match(r"(in:)?(awg|awlink)", x)) + f" ({len(out)} links)")


def stray():
    """Г1–Г3: что уходит с карты сервера мимо выхода — ответы сайта без записи соединения, ошибки ICMP самого ядра, пакеты выходного сервера."""
    w0 = wan_dev()
    spawn("ds", sys.executable, "-I", "-c", STREAM, SITE)
    mtus()
    w = Wire(w0, "dsh")
    past = lambda e: e[1] == w0 or (e[2] == "ICMP" and e[4].startswith("198.51.100.") and not e[3].startswith("198.51.101."))  # noqa: E731
    cl = f"clients/{q(T.ivan)}"
    ph = T.iv[0]
    # контроль прибора: клиент «Напрямую» шлёт в 192.0.2.1 — с карты сервера это уходит, и прибор обязан видеть
    t0 = time.time()
    nx(T.pe[0].ns, "ip", "route", "replace", "192.0.2.0/24", "dev", T.pe[0].dev)
    in_ns(T.pe[0], "import socket; s=socket.socket(2,2); [s.sendto(b'x',('192.0.2.1',9)) for _ in range(5)]").wait()
    time.sleep(1)
    res(bool(w.of(t0, past)), "control: the listener sees a packet that leaves the server", wtally(w.of(t0, past)))
    t0 = time.time()
    time.sleep(6)
    note(f"6 s of ordinary life of every device: past {len(w.of(t0, past))} {wtally(w.of(t0, past))}")
    # а) сменили выход, сайт шлёт дальше
    for what, fn, back in (("the exit changed E1 → E2 while the site keeps sending (a call, 100 packets a second)", lambda: api("PUT", cl, {"outbound": T.up2}), T.up1),
                           ("the exit changed to Block while the site keeps sending", lambda: api("PUT", cl, {"outbound": "block"}), T.up1),
                           ("the device switched off while the site keeps sending", lambda: api("PUT", f"users/{q(ph.key)}", {"enabled": False}), None)):
        p = in_ns(ph, RECV, SITE, 14, 100, 1000)
        r = in_ns(T.iv[1], RECV, SITE, 14, 100, 1000)
        time.sleep(4)
        t0 = time.time()
        fn()
        n = len(p.communicate(timeout=60)[0].split()), len(r.communicate(timeout=60)[0].split())
        time.sleep(3)
        v = w.of(t0, past)
        ends = f", the last {round(v[-1][0] - t0, 1)}s after" if v else ""
        res(not v, f"{what}: nothing of it leaves the server past the exits", f"received {n}; past {len(v)} ({sum(e[6] for e in v) // 1000} KB){ends}: {wtally(v)}")
        if back:
            api("PUT", cl, {"outbound": back})
        else:
            api("PUT", f"users/{q(ph.key)}", {"enabled": True})
        settle(T.iv, E1, 60)
    # б) загрузка TCP и смена выхода: сайт повторяет
    p = subprocess.Popen(["ip", "netns", "exec", ph.ns, "curl", "-s", "-o", "/dev/null", "-m", "25", f"http://{SITE}/down"])
    time.sleep(4)
    t0 = time.time()
    api("PUT", cl, {"outbound": T.up2})
    time.sleep(20)
    p.kill()
    v = w.of(t0, past)
    res(not v, "a download runs, the exit changed: nothing of the site's answers leaves the server past the exits", f"past {len(v)}: {wtally(v)}")
    api("PUT", cl, {"outbound": T.up1})
    settle(T.iv, E1, 60)
    # в) ответ больше, чем туннель клиента: ошибка ICMP сайту
    for d in T.iv[:2]:
        for size in (1392, 1360):
            t0 = time.time()
            n = len(in_ns(d, RECV, SITE, 5, 20, size).communicate(timeout=60)[0].split())
            time.sleep(1)
            v = w.of(t0, past)
            res(not v, f"answers of {size + 28} bytes to {d.tag}: «too big» goes back by the exit, not past it", f"received {n} of ~100; past {len(v)}: {wtally(v)}")
    # г) выходной сервер шлёт сам
    c = T.e1.k["cp"]
    nx("de", f"{W}/awg", "set", "dx1", "peer", c, "allowed-ips", "0.0.0.0/0")
    sh("docker", "network", "create", "--subnet", "172.30.99.0/24", "ya-prey", check=False)
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", "awg-router").stdout.strip()
    sh("docker", "run", "-d", "--name", "ya-prey", "--network", "ya-prey", "--ip", "172.30.99.5", "--entrypoint", "python3", img, "-m", "http.server", "8099")
    br = "br-" + sh("docker", "network", "inspect", "-f", "{{.Id}}", "ya-prey").stdout.strip()[:12]
    w2 = Wire(br)
    ip = re.search(r"Address *= *([\d.]+)", ph.conf).group(1)
    for net in ("192.0.2.0/24", "172.30.99.0/24"):
        nx("de", "ip", "route", "replace", net, "dev", "dx1")
    raw = ("import socket,struct,sys\n"
           "def cs(b):\n s=sum(struct.unpack('!%dH'%(len(b)//2),b)); s=(s&65535)+(s>>16); return ~(s+(s>>16))&65535\n"
           "s=socket.socket(2,3,255)\n"
           "for src,dst,pr in [a.split(',') for a in sys.argv[1:]]:\n"
           " u=struct.pack('!HHHH',4444,8099,9,0)+b'x' if pr=='17' else struct.pack('!HHIIBBHHH',4444,8099,1,0,80,2,999,0,0)\n"
           " if pr=='6':\n  c=cs(socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack('!BBH',0,6,20)+u); u=u[:16]+struct.pack('!H',c)+u[18:]\n"
           " h=struct.pack('!BBHHHBBH4s4s',69,0,20+len(u),7,0,60,int(pr),0,socket.inet_aton(src),socket.inet_aton(dst)); s.sendto(h+u,(dst,0))\n")
    for what, src in (("its own address", "10.97.1.1"), ("the address of our client", ip)):
        t0 = time.time()
        for _ in range(5):
            nx("de", sys.executable, "-I", "-c", raw, f"{src},192.0.2.1,17", f"{src},172.30.99.5,6", check=False)
        time.sleep(1.5)
        v, v2 = w.of(t0, lambda e: e[1] == w0), w2.of(t0)
        res(not v, f"the exit server sends into the tunnel with {what} to the internet: nothing leaves our server", f"{len(v)}: {wtally(v)}")
        res(not v2, f"… and to a closed container of this server: nothing reaches it", f"{len(v2)}: {wtally(v2)}")
    nx("de", f"{W}/awg", "set", "dx1", "peer", c, "allowed-ips", "10.97.1.2/32")
    for net in ("192.0.2.0/24", "172.30.99.0/24"):
        nx("de", "ip", "route", "del", net, "dev", "dx1", check=False)
    sh("docker", "rm", "-f", "ya-prey", check=False)
    sh("docker", "network", "rm", "ya-prey", check=False)
    w.on = w2.on = False


def told(p):
    """Что сказал «звонок»: [(время, адрес | '-')]."""
    return [(float(a), b) for a, b in (x.split() for x in p.communicate(timeout=120)[0].splitlines())]


def rows(r, t0):
    c = collections.Counter(NAMES.get(b, b) for a, b in r if a >= t0)
    return dict(c)


def rquota():
    """Г14: лимит правила кончился (путь — E2), лимит подняли: открытый «звонок» (один сокет) идёт дальше или молчит."""
    p = T.pe[0]
    base = {"lists": [T.lip], "outbound": T.up1, "enabled": True, "comment": "dv-q"}
    put = lambda rule: api("PUT", "routing", {"default": "direct", "rules": [rule]})  # noqa: E731
    put({**base, "quota_gb": "0.02", "quota_action": T.up2})
    settle([p], W_("D", r=["E1"]), 30)
    subprocess.run(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", "/dev/null", "-m", "20", "--limit-rate", "4M", f"http://{RIP}/down"], check=False)
    for _ in range(40):
        rule = state()["routing"]["rules"][0]
        if rule.get("quota_hit"):
            break
        time.sleep(1)
    ok = settle([p], W_("D", r=["E2"]), 30)
    res(bool(rule.get("quota_hit")) and ok is not None, "the rule's limit is used up: its site goes by E2", f"{ok}s")
    for what, act, new in (("the limit raised (as at the start of a month): the open call goes on", {**rule, "quota_gb": "50"}, "E1"),
                           ("«When the limit is used up» changed E2 → E1 while it is used up: the open call goes on", {**rule, "quota_action": T.up1}, "E1")):
        put(rule)
        settle([p], W_("D", r=["E2"]), 30)
        c = in_ns(p, ECHO, RIP, 45, "petya")
        time.sleep(5)
        t0 = time.time()
        r = put(act)
        z = told(c)
        before, after = rows([x for x in z if x[0] < t0], 0), rows(z, t0 + 12)
        fresh = settle([p], W_("D", r=[new]), 5)
        res(set(after) == {new}, what, f"before {before}; 12–40 s after {after}; a new call by {new} in {fresh}s; the answer said reconnect: {r.get('reconnect', False)}")
    # то же — обычная правка выхода: контроль, соединение обязано ожить
    put({**base})
    settle([p], W_("D", r=["E1"]), 30)
    c = in_ns(p, ECHO, RIP, 25, "petya")
    time.sleep(5)
    t0 = time.time()
    put({**base, "outbound": T.up2})
    after = rows(told(c), t0 + 8)
    res(set(after) == {"E2"}, "control: the rule's exit changed by hand E1 → E2: the open call goes on by E2", after)
    api("PUT", "routing", {"default": "direct", "rules": []})


def adddom():
    """Г5: правило по сайту добавили, когда загрузка с него уже идёт."""
    p = T.pe[0]
    f = f"{W}/down.bin"
    c = subprocess.Popen(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", f, "-m", "30", "--limit-rate", "300k", "-H", "Host: rule.t.test", f"http://{RNAME}/down"])
    time.sleep(5)
    size = lambda: os.path.getsize(f) if os.path.exists(f) else 0  # noqa: E731
    r = api("PUT", "routing", {"default": "direct", "rules": [{"lists": [T.ldom], "outbound": T.up2, "enabled": True}]})
    ok = settle([p], W_("D", h=["E2"]), 30)
    a = size()
    time.sleep(8)
    b = size()
    alive = c.poll() is None and b > a
    res(not (alive and r.get("reconnect")), "a rule by site added: the panel says open connections drop — and they do", f"new connections by E2 in {ok}s; reconnect said {r.get('reconnect', False)}; the open download goes on: {alive}, +{(b - a) // 1000} KB in 8 s by the old way")
    c.kill()
    # и обратно: соединения посредника
    api("PUT", "routing", {"default": "direct", "rules": []})
    settle([p], W_("D"), 30)


def tracer():
    """Г9: «Проверка маршрута» против настоящего пути."""
    d = T.iv[0]
    say_ = lambda ip: api("POST", "trace", {"client": d.key, "ip": ip})  # noqa: E731
    srv = subprocess.Popen([sys.executable, "-I", "-c", "import socket\ns=socket.create_server(('198.51.100.1',8098))\nwhile 1:\n c,a=s.accept(); c.sendall(a[0].encode()); c.close()"])
    time.sleep(1)
    r = nx(d.ns, sys.executable, "-I", "-c", "import socket; s=socket.create_connection(('198.51.100.1',8098),5); print(s.recv(50).decode())", check=False).stdout.strip()
    srv.kill()
    t = say_("198.51.100.1")
    real = NAMES.get(r, "the server itself, without an exit" if r.startswith("10.") else r or "nothing")
    note(f"the server's own address: the check says {t['result']} / {t['effective']} {t['steps']}; in fact — {real}")
    sh("docker", "network", "create", "--subnet", "172.30.98.0/24", "ya-shut", check=False)
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", "awg-router").stdout.strip()
    sh("docker", "run", "-d", "--name", "ya-shut", "--network", "ya-shut", "--ip", "172.30.98.5", "--entrypoint", "python3", img, "-m", "http.server", "8099")
    api("POST", "reapply", {})
    time.sleep(65)
    nx(d.ns, "ip", "route", "replace", "172.30.98.0/24", "dev", d.dev)
    r = nx(d.ns, "curl", "-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "http://172.30.98.5:8099/", check=False)
    t = say_("172.30.98.5")
    note(f"a closed container of this server: the check says {t['result']} {t['steps']}; in fact curl {r.stdout or '-'} rc {r.returncode}")
    sh("docker", "rm", "-f", "ya-shut", check=False)
    sh("docker", "network", "rm", "ya-shut", check=False)


def stray2():
    """Г1, Г3 дальше: у туннеля клиента пакет меньше, чем у выхода (хостинг с MTU 1460 и меньше); пира нет (WireGuard ядра); маршрутизатор перезапущен."""
    w0 = wan_dev()
    if not sh("ip", "netns", "exec", "ds", "ss", "-Hlnu", "sport = :5777", check=False).stdout:
        spawn("ds", sys.executable, "-I", "-c", STREAM, SITE)
    w = Wire(w0, "dsh")
    past = lambda e: e[1] == w0 or (e[2] == "ICMP" and e[4].startswith("198.51.100.") and not e[3].startswith("198.51.101."))  # noqa: E731
    box = {"awg": ["docker", "exec", "amnezia-awg2"], "wg": ["docker", "exec", "awg-router-wg"]} if MODE == "container" else {"awg": [], "wg": []}
    for d, dev in zip(T.iv[:2], ("awg0", "awgw0")):
        devs = sh(*box[d.proto], "ls", "/sys/class/net").stdout.split()
        dev = dev if dev in devs else next((x for x in devs if x.startswith(("awg", "wg")) and "link" not in x), dev)
        was = sh(*box[d.proto], "cat", f"/sys/class/net/{dev}/mtu").stdout.strip()
        sh(*box[d.proto], "ip", "link", "set", dev, "mtu", "1280")
        time.sleep(1)
        t0 = time.time()
        n = len(in_ns(d, RECV, SITE, 6, 20, 1220 + 0).communicate(timeout=60)[0].split())
        big = len(in_ns(d, RECV, SITE, 6, 20, 1392).communicate(timeout=60)[0].split())
        time.sleep(1)
        v = w.of(t0, past)
        via = w.of(t0, lambda e: e[1] == "dsh" and e[2] == "ICMP" and e[3].startswith("198.51.101."))
        res(not v, f"{d.tag}: its tunnel takes 1280 ({dev}), the site answers with 1420: «too big» goes back by the exit", f"received {n} small, {big} big of 120; by the exit {len(via)}; past {len(v)}: {wtally(v)}")
        sh(*box[d.proto], "ip", "link", "set", dev, "mtu", was)
    r = T.iv[1]
    p = in_ns(r, RECV, SITE, 14, 50, 1000)
    time.sleep(4)
    t0 = time.time()
    api("PUT", f"users/{q(r.key)}", {"enabled": False})
    p.communicate(timeout=60)
    time.sleep(2)
    v = w.of(t0, past)
    res(not v, "the WireGuard device switched off while the site keeps sending: nothing leaves past the exits", f"past {len(v)}: {wtally(v)}")
    api("PUT", f"users/{q(r.key)}", {"enabled": True})
    settle(T.iv, E1, 60)
    if MODE == "container":
        for d in T.iv[:2]:
            d.kick()
        p = in_ns(T.iv[0], RECV, SITE, 25, 50, 1000)
        time.sleep(4)
        t0 = time.time()
        sh("docker", "restart", "-t", "3", "awg-router-net", timeout=60)
        n = len(p.communicate(timeout=60)[0].split())
        time.sleep(2)
        v = w.of(t0, past)
        res(not v, "the router restarted while the site keeps sending: nothing leaves past the exits", f"received {n}; past {len(v)}: {wtally(v)}")
        for d in T.iv[:2]:
            d.kick(False)
        settle(T.iv, E1, 90)
    w.on = False


def rspeed():
    """Ф1.10: предел правила на малых скоростях; двое делят его; Ф1.11: байты у правила, выхода и клиента против настоящих."""
    p = T.pe[0]
    g = Dev("sosed", "awg").start(api("POST", "users", {"name": "Sosed"})["public_key"])
    T.devs["sosed"] = g
    ls = api("POST", "lists", {"kind": "manual", "source": SITE, "name": "dv-site"})["id"]
    for mbit in (1, 5, 50):
        api("PUT", "routing", {"default": "direct", "rules": [{"lists": [ls], "outbound": T.up1, "enabled": True, "rate_down": mbit}]})
        time.sleep(4)
        out = {}
        pull(p.ns, 14, out, 4)
        both = {}
        th = [threading.Thread(target=pull, args=(d.ns, 14, both, 4)) for d in (p, g)]
        [x.start() for x in th], [x.join() for x in th]
        one, two = out[p.ns], sorted(both.values())
        res(0.75 * mbit <= one <= 1.15 * mbit and 0.7 * mbit <= sum(two) <= 1.15 * mbit, f"a rule's limit of {mbit} Mbit/s: one client and two together", f"one {one}, two {two} = {round(sum(two), 2)}")
    api("PUT", "routing", {"default": "direct", "rules": [{"lists": [ls], "outbound": T.up1, "enabled": True, "comment": "acct"}]})
    time.sleep(12)

    def look():
        s = state()
        rid = s["routing"]["rules"][0]["id"]
        u = next(x for x in s["upstreams"] if x["id"] == T.e1.uid)
        c = next(x for x in s["clients"] if x["public_key"] == p.key)
        return (s["rule_traffic"]["rules"].get(rid) or [0, 0])[1], json.dumps(u.get("traffic")), c["traffic"]["month_tx"], json.dumps(c["traffic"].get("by_out"))
    a = look()
    size = int(subprocess.run(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", "/dev/null", "-m", "15", "--limit-rate", "4M", "-w", "%{size_download}", f"http://{SITE}/down"], capture_output=True, text=True).stdout or 0)
    time.sleep(25)
    b = look()
    note(f"accounting: downloaded {size}; the rule +{b[0] - a[0]}, the client +{b[2] - a[2]}; the exit {a[1]} → {b[1]}; by exits {a[3]} → {b[3]}")
    res(0.97 * size <= b[0] - a[0] <= 1.12 * size and 0.97 * size <= b[2] - a[2] <= 1.15 * size, "the rule and the client count what was really downloaded")
    api("PUT", "routing", {"default": "direct", "rules": []})


def quick():
    """Ф1.16: десять правок подряд из двух вкладок — в ядре последняя; сколько ждать."""
    p = T.pe[0]
    a, b = Api(), Api()
    for n in range(3):
        for i in range(10):
            (a if i % 2 else b)("PUT", "routing", {"default": (T.up1, "block", T.up2)[i % 3] if i < 9 else (T.up1, T.up2)[n % 2], "rules": []})
        t0 = time.time()
        ok = settle([p], (E1, E2)[n % 2], 40, back=1.0)
        res(ok is not None, "ten edits in a row from two tabs: the last one is in force", f"{round(time.time() - t0, 1)}s with a look of 1 s")
    api("PUT", "routing", {"default": "direct", "rules": []})
    settle([p], D, 30)


def nftfail():
    """Г6: набор правил не встаёт (нет памяти): что работает, что видит человек, как быстро возвращается."""
    P = ["docker", "exec", "awg-router", "sh", "-c"]
    real = sh(*P, "command -v nft").stdout.strip()
    sh(*P, f"mv {real} {real}.ya; printf '#!/bin/sh\\ncase \"$*\" in *ruleset.nft*) echo \"Error: Could not process rule: Cannot allocate memory\" >&2; exit 1;; esac\\nexec {real}.ya \"$@\"\\n' > {real}; chmod +x {real}")
    note("nft for the panel is now " + sh(*P, f"head -c 60 {real}").stdout.replace("\n", " | "))
    t0 = time.time()
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up2})
    time.sleep(15)
    s = state()
    note(f"after a change of the exit: the header's error {s['engine'].get('last_error')}; phase {s['engine'].get('phase')}; {tally(seen.of({T.iv[0].tag}, time.time() - 3))[:200]}")
    say("the SOCKS5 input restarted while the rules do not load")
    sh(*(["docker", "restart", "-t", "2", "awg-router-socks"]), check=False, timeout=60)
    time.sleep(40)
    ev = seen.of({T.iv[2].tag}, time.time() - 5)
    res(bool(ev), "the rules do not load and the SOCKS5 input restarted: its clients come back", tally(ev)[:200])
    v = bad(T.iv, plus(E1, E2), t0) + bad(T.bo, NONE, t0)
    res(not v, "all that time nothing past", tally(v)[:300])
    sh(*P, f"mv {real}.ya {real}")
    t1 = time.time()
    ok = settle(T.iv, E2, 60)
    res(ok is not None, "the rules load again: the new exit is in force", f"{round(time.time() - t1, 1)}s; error now {state()['engine'].get('last_error')}")
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
    settle(T.iv, E1, 60)


def ctbig():
    """Ф1.15: 200 тысяч записей соединений — сколько идёт смена выхода."""
    p = T.pe[0]
    ns = ["docker", "exec", "awg-router-net"] if MODE == "container" else []
    cnt = lambda: int(sh(*ns, "cat", "/proc/sys/net/netfilter/nf_conntrack_count").stdout)  # noqa: E731
    top = sh(*ns, "cat", "/proc/sys/net/netfilter/nf_conntrack_max").stdout.strip()
    a = cnt()
    nx(p.ns, "ip", "route", "replace", "192.0.2.0/24", "dev", p.dev)
    in_ns(p, "import socket,time\nfor k in range(4):\n s=socket.socket(2,2); s.bind(('',20000+k))\n for i in range(1024,51024):\n  s.sendto(b'x',('192.0.2.%d'%(k+1),i))\n  if not i%200: time.sleep(0.004)").wait()
    b = cnt()
    t0 = time.time()
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up2})
    ok = settle(T.iv, E2, 90, back=1.0)
    t = round(time.time() - t0, 1)
    log = [x for x in (lambda r: r.stdout + r.stderr)(sh("docker", "logs", "--since", "2m", "awg-router", check=False)).splitlines() if "new path" in x][-1:]
    res(ok is not None and t < 15, "200 000 records in the table: the exit is changed in seconds", f"records {a} → {b} of {top}; {t}s; {mask(log[0])[-160:] if log else 'no line in the log'}")
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
    settle(T.iv, E1, 60)


def icmp():
    """Г1/Г3 — кому и с какого адреса уходит «пакет велик»: общая политика «Напрямую», общая — тот же выход; и на внешней карте сервера."""
    w0 = wan_dev()
    if not sh("ip", "netns", "exec", "ds", "ss", "-Hlnu", "sport = :5777", check=False).stdout:
        spawn("ds", sys.executable, "-I", "-c", STREAM, SITE)
    w = Wire(w0, "dsh")
    icmp_ = lambda e: e[2] == "ICMP" and e[4].startswith("198.51.100.")  # noqa: E731
    box = {"awg": ["docker", "exec", "amnezia-awg2"], "wg": ["docker", "exec", "awg-router-wg"]} if MODE == "container" else {"awg": [], "wg": []}
    d = T.iv[1]
    sh(*box["wg"], "ip", "link", "set", "awgw0", "mtu", "1280")
    # сайт на адресе, к которому у сервера нет своей дороги, как в жизни: только маршрут по умолчанию
    for what, dflt in (("Default is Direct, the client has an exit of its own", "direct"), ("Default is the same exit", T.up1)):
        api("PUT", "routing", {"default": dflt, "rules": []})
        time.sleep(4)
        t0 = time.time()
        big = len(in_ns(d, RECV, SITE, 6, 20, 1392).communicate(timeout=60)[0].split())
        time.sleep(1)
        v = w.of(t0, icmp_)
        past = [e for e in v if not e[3].startswith("198.51.101.")]
        res(not past, f"«too big» to the site, {what}: only by the exit", f"received {big} big of 120; {wtally(v)}")
    api("PUT", "routing", {"default": "direct", "rules": []})
    sh(*box["wg"], "ip", "link", "set", "awgw0", "mtu", "1420", check=False)
    p = in_ns(d, RECV, SITE, 25, 50, 1000)
    time.sleep(4)
    t0 = time.time()
    sh(*(["docker", "restart", "-t", "2", "awg-router-wg"] if MODE == "container" else ["systemctl", "restart", "awg-router-wg"]), timeout=90)
    p.communicate(timeout=60)
    time.sleep(1)
    v = [e for e in w.of(t0, icmp_) if not e[3].startswith("198.51.101.")]
    res(not v, "the WireGuard server restarted while the site keeps sending: no ICMP past the exits", wtally(v))
    if MODE == "container":
        ex = lambda n: sh("docker", "exec", n, "ip", "-4", "-br", "addr", check=False).stdout  # noqa: E731
        note("addresses: router " + " ".join(x for x in ex("awg-router-net").split() if re.match(r"(172|10\.25|192\.168)", x)) + "; the WireGuard input " + " ".join(x for x in ex("awg-router-wg").split() if re.match(r"(172|10\.|192\.168)", x)))
        note("host NAT: " + " | ".join(x for x in sh("iptables", "-w", "-t", "nat", "-S", "POSTROUTING").stdout.splitlines() if "MASQ" in x)[:600])
    w.on = False
    settle(T.iv, E1, 60)


def acct2():
    """Ф1.11: байты на тихом адресе: никто, кроме нас, туда почти не ходит."""
    p = T.pe[0]
    api("PUT", "routing", {"default": "direct", "rules": [{"lists": [T.lip], "outbound": T.up1, "enabled": True, "comment": "acct"}]})
    settle([p], W_("D", r=["E1"]), 30)
    time.sleep(12)

    def look():
        s = state()
        rid = s["routing"]["rules"][0]["id"]
        return (s["rule_traffic"]["rules"].get(rid) or [0, 0])[1], next(x for x in s["upstreams"] if x["id"] == T.e1.uid)["traffic"]["month_tx"]
    quiet0 = look()
    time.sleep(20)
    a = look()
    size = int(subprocess.run(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", "/dev/null", "-m", "15", "--limit-rate", "4M", "-w", "%{size_download}", f"http://{RIP}/down"], capture_output=True, text=True).stdout or 0)
    time.sleep(5)
    time.sleep(12)
    b = look()
    base = [y - x for x, y in zip(quiet0, a)]
    got = b[0] - a[0] - base[0] * 1.6
    res(0.99 * size <= got <= 1.09 * size, "accounting by rule: as much as was really downloaded (+ headers 3–4 %)", f"downloaded {size}, the rule +{b[0] - a[0]} (quiet 20 s: {base[0]}), ratio {round(got / max(1, size), 3)}; the exit +{b[1] - a[1]} (quiet {base[1]})")
    api("PUT", "routing", {"default": "direct", "rules": []})


def strictk():
    """Ф1.12: посредник убит и не даёт встать: с галочкой — ничего у клиентов с правилами по сайтам, без неё — только «правила по сайтам не действуют»."""
    P = ["docker", "exec", "awg-router", "sh", "-c"]
    for on in (True, False):
        api("PUT", "routing", {"default": "direct", "rules": [], "strict": on})
        time.sleep(3)
        stop = threading.Event()

        def kill():
            while not stop.wait(0.2):
                sh(*P, "for p in /proc/[0-9]*; do grep -qa sniproxy.py $p/cmdline 2>/dev/null && kill -9 ${p#/proc/}; done", check=False)
        th = threading.Thread(target=kill)
        t0 = time.time()
        th.start()
        time.sleep(30)
        s = state()
        ev = seen.of({d.tag for d in T.gl}, time.time() - 8)
        v = bad(T.gl, GL if on else W_("E1", r=["E2"], h=["E1", "E2"]), t0)
        stop.set()
        th.join()
        res(not v and (not on or not ev), f"the handler of site rules is dead, «block» {'on' if on else 'off'}", f"last 8 s: {tally(ev)[:300]}; past {tally(v)[:200]}; the tab: {json.dumps({k: s.get('sni', {}).get(k) for k in ('state', 'strict')})}; events {[e.get('text', e.get('msg')) for e in s['events'][:2]]}")
        ok = settle(T.gl, GL, 100)
        res(ok is not None, "the handler is back", f"{ok}s")
    api("PUT", "routing", {"default": "direct", "rules": [], "strict": False})


def balkeep():
    """Ф1.6: кто на каком выходе — через перезапуск панели; файл испорчен."""
    now = lambda: {e[3] for e in seen.of({d.tag for d in T.ve}, time.time() - 3)}  # noqa: E731
    for what, act in (("the panel restarted twice", None), ("balance.json is broken", lambda: open(f"{DIR}/data/balance.json", "w").write("{\"default\": [")), ("balance.json is a list", lambda: open(f"{DIR}/data/balance.json", "w").write("[1]"))):
        was = now()
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        if act:
            act()
        t0 = time.time()
        sh("docker", "start", "awg-router")
        if not act:
            time.sleep(6)
            sh("docker", "restart", "-t", "15", "awg-router", timeout=60)
        ok = settle(T.ve, W_("E1", "E2"), 90)
        time.sleep(5)
        v = bad(T.ve, W_("E1", "E2"), t0) + bad(T.bo, NONE, t0) + bad(T.iv, E1, t0)
        got = now()
        res(ok is not None and len(got) == 1 and not v and (act is not None or got == was), what + ": the client stays on one exit", f"{was} → {got}, {ok}s, past {len(v)}; error {state()['engine'].get('last_error')}")


def exq():
    """Ф1.9: лимит выхода: кончился — открытый звонок по «куда потом», подняли — обратно; ни разу не молчит."""
    p = T.pe[0]
    api("PUT", "routing", {"default": T.up1, "rules": []})
    settle([p], E1, 30)
    cur = next(u for u in state()["upstreams"] if u["id"] == T.e1.uid)
    used = sum(cur["traffic"][k] for k in ("month_rx", "month_tx"))
    c = in_ns(p, ECHO, SITE, 75, "petya")
    time.sleep(3)
    t0 = time.time()
    api("PUT", f"upstreams/{T.e1.uid}", {"quota_gb": round((used + 25e6) / 2 ** 30, 4), "quota_action": T.up2})
    subprocess.run(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", "/dev/null", "-m", "12", f"http://{SITE}/down"], check=False)
    ok = settle([p], E2, 40)
    t1 = time.time()
    time.sleep(8)
    t2 = time.time()
    api("PUT", f"upstreams/{T.e1.uid}", {"quota_gb": 900, "quota_action": "notify"})
    ok2 = settle([p], E1, 40)
    z = told(c)
    res(ok is not None and ok2 is not None and set(rows([x for x in z if t1 + 2 < x[0] < t2], 0)) == {"E2"} and set(rows(z, t2 + 10)) == {"E1"},
        "an exit's limit is used up and raised again: the open call follows", f"{ok}s, {ok2}s; while used up {rows([x for x in z if t1 + 2 < x[0] < t2], 0)}, after the raise {rows(z, t2 + 10)}; longest silence {round(max((b[0] - a[0] for a, b in zip([x for x in z if x[1] != '-'], [x for x in z if x[1] != '-'][1:])), default=0), 1)}s")
    api("PUT", "routing", {"default": "direct", "rules": []})


def retr():
    """Учёт в режиме хоста больше скачанного: повторы TCP или счётчик? Счётчики ядра на каждом шаге дороги."""
    p = T.pe[0]
    ns = ["docker", "exec", "awg-router-net"] if MODE == "container" else []
    inn = ["docker", "exec", "amnezia-awg2"] if MODE == "container" else []
    rd = lambda pre, dev, k: int(sh(*pre, "cat", f"/sys/class/net/{dev}/statistics/{k}").stdout)  # noqa: E731
    ret = lambda: int(re.search(r"^Tcp: .*\nTcp: (.*)$", nx("ds", "cat", "/proc/net/snmp").stdout, re.M)[1].split()[11])  # noqa: E731
    segs = lambda: int(re.search(r"^Tcp: .*\nTcp: (.*)$", nx("ds", "cat", "/proc/net/snmp").stdout, re.M)[1].split()[10])  # noqa: E731
    awgr = "awgr" + str(next(u["num"] for u in state()["upstreams"] if u["id"] == T.e1.uid))

    def look():
        c = sh(*ns, "nft", "list", "table", "ip", "awgr_racct", check=False).stdout if MODE == "host" else sh("docker", "exec", "awg-router-net", "nft", "list", "table", "ip", "awgr_racct", check=False).stdout
        r = sum(int(x) for x in re.findall(r"counter packets \d+ bytes (\d+)", c.split("set down")[1].split("}")[0] if "set down" in c else ""))
        return {"exit rx": rd(ns, awgr, "rx_bytes"), "client tx": rd(inn, "awg0", "tx_bytes"), "client tx pkts": rd(inn, "awg0", "tx_packets"), "client drop": rd(inn, "awg0", "tx_dropped"), "exit drop": rd(ns, awgr, "rx_dropped"),
                "dev rx": int(nx(p.ns, "cat", f"/sys/class/net/{p.dev}/statistics/rx_bytes").stdout), "site segs": segs(), "site retr": ret(), "rule": r}
    note("offloads: " + " ".join(x.strip() for x in sh(*inn, "sh", "-c", "ethtool -k awg0 2>/dev/null | grep -E 'generic-(seg|rec)|tcp-seg|tx-udp' ", check=False).stdout.splitlines()) + f"; txqueuelen {sh(*inn, 'cat', '/sys/class/net/awg0/tx_queue_len').stdout.strip()}, mtu {sh(*inn, 'cat', '/sys/class/net/awg0/mtu').stdout.strip()}")
    for way, rules in (("by E1", [{"lists": [T.lip], "outbound": T.up1, "enabled": True}]), ("Direct", [{"lists": [T.lip], "outbound": "direct", "enabled": True}])):
        api("PUT", "routing", {"default": "direct", "rules": rules})
        settle([p], W_("D", r=["E1"] if way == "by E1" else ["D"]), 30)
        time.sleep(3)
        for rate in ("1M", "4M", "1000M"):
            a = look()
            size = int(subprocess.run(["ip", "netns", "exec", p.ns, "curl", "-s", "-o", "/dev/null", "-m", "10", "--limit-rate", rate, "-w", "%{size_download}", f"http://{RIP}/down"], capture_output=True, text=True).stdout or 0)
            b = look()
            note(f"{way}, {rate}B/s: got {size / 1e6:.1f} MB; " + ", ".join(f"{k} +{(b[k] - a[k]) / 1e6:.1f}M" if "x" in k and "pkts" not in k or k == "rule" else f"{k} +{b[k] - a[k]}" for k in a) + f"; rule/got {(b['rule'] - a['rule']) / max(1, size):.3f}")
    api("PUT", "routing", {"default": "direct", "rules": []})


def flusht():
    """Ф1.4, Ф1.16: стёрли часть сделанного панелью: ip rule и таблицы выходов (netplan apply, перезапуск systemd-networkd), таблицу правил целиком, только её строки."""
    ns = ["docker", "exec", "awg-router-net"] if MODE == "container" else []
    mark = lambda x: 0x2000 + next(u["num"] for u in state()["upstreams"] if u["id"] == x.uid)  # noqa: E731
    n1 = mark(T.e1) - 0x2000
    who_ = T.iv + T.gl + T.bo
    for what, cmds in (("the ip rule of the exit is gone", [["ip", "rule", "del", "priority", str(20000 + n1)]]),
                       ("the exit's routing table is flushed", [["ip", "route", "flush", "table", str(2000 + n1)]]),
                       ("both", [["ip", "rule", "del", "priority", str(20000 + n1)], ["ip", "route", "flush", "table", str(2000 + n1)]]),
                       ("the panel's table deleted", [["nft", "delete", "table", "ip", "awgr"]]),
                       ("the rules of the panel's table flushed, the chains stay", [["nft", "flush", "table", "ip", "awgr"]])):
        time.sleep(6)
        t0 = time.time()
        for c in cmds:
            r = sh(*ns, *c, check=False)
            if r.returncode:
                note(f"{' '.join(c)}: {r.stderr.strip()[:120]}")
        time.sleep(1)
        ok = settle(T.iv, E1, 70)
        t1 = time.time()
        time.sleep(3)
        v = bad(T.iv, E1, t0) + bad(T.gl, GL, t0) + bad(T.bo, NONE, t0)
        good = res(ok is not None and not v, what + ": nothing past, back by itself", f"{round(t1 - t0, 1)}s; past {len(v)} over {round((max(e[0] for e in v) - t0) if v else 0, 1)}s: {tally(v)[:400]}")
        if not good:
            api("POST", "reapply", {})
            note(f"after «Apply the rules again»: {settle(who_[:3], E1, 40)}s")


def reuse():
    """Ф1.3: клиента удалили, а сайт ему ещё шлёт; новый клиент получил тот же адрес."""
    r = api("POST", "users", {"name": "Old"})
    api("PUT", f"clients/{q(r['public_key'])}", {"outbound": T.up1})
    a = Dev("oldc", "awg").start(r["public_key"])
    settle([a], E1, 40)
    ip = re.search(r"Address *= *([\d.]+)", a.conf).group(1)
    if not sh("ip", "netns", "exec", "ds", "ss", "-Hlnu", "sport = :5777", check=False).stdout:
        spawn("ds", sys.executable, "-I", "-c", STREAM, SITE)
    p = in_ns(a, RECV, SITE, 40, 50, 500)
    time.sleep(3)
    api("DELETE", f"users/{q(r['public_key'])}")
    r2 = api("POST", "users", {"name": "New"})
    api("PUT", f"clients/{q(r2['public_key'])}", {"outbound": "block"})
    b = Dev("newc", "awg")
    b.start(r2["public_key"])
    ip2 = re.search(r"Address *= *([\d.]+)", b.conf).group(1)
    t0 = time.time()
    s = nx(b.ns, "timeout", "8", sys.executable, "-I", "-c", "import socket\ns=socket.socket(17,3,socket.htons(3)); s.bind(('%s',3)); s.settimeout(1); n=0; import time; e=time.time()+6\ntry:\n while time.time()<e:\n  d=s.recv(2000); n+=d[9]==17 and d[12:16]==socket.inet_aton('%s') and d[20:22]==(5777).to_bytes(2,'big')\nexcept OSError: pass\nfinally: print(n)" % (b.dev, SITE), check=False).stdout.strip()
    v = bad([b], NONE, t0)
    res(ip == ip2 and s in ("", "0") and not v, "a client deleted, a new one (Block) got his address: neither his connections nor his exit", f"the same address {ip == ip2}; packets of the old client's stream seen by the new one: {s or 'timeout'}; past {tally(v)}")
    p.kill()
    a.down(), b.down()
    api("DELETE", f"users/{q(r2['public_key'])}")


def netd():
    """Режим хоста в жизни: обновление systemd или netplan перезапускает systemd-networkd — что с ip rule и маршрутами выходов; и `nft flush ruleset` (перезапуск службы nftables)."""
    if MODE != "host":
        return note("host mode only")
    rules = lambda: (len([x for x in sh("ip", "rule").stdout.splitlines() if re.match(r"20\d\d\d:", x)]), len(sh("ip", "route", "show", "table", str(2000 + next(u["num"] for u in state()["upstreams"] if u["id"] == T.e1.uid)), check=False).stdout.splitlines()))  # noqa: E731
    for what, cmd in (("systemd-networkd restarted", ["systemctl", "restart", "systemd-networkd"]), ("netplan apply", ["netplan", "apply"]), ("nft flush ruleset", ["nft", "flush", "ruleset"])):
        time.sleep(5)
        a = rules()
        t0 = time.time()
        r = sh(*cmd, check=False, timeout=90)
        b = rules()
        if "nft" in cmd:                        # строки стенда в FORWARD стёрты вместе со всем: его карты — снова
            sh("systemctl", "restart", "docker", timeout=120)
            for d in T.devs.values():
                accept(f"dch{d.n}")
            accept("dsh"), accept("deh")
        ok = settle(T.iv, E1, 120)
        time.sleep(3)
        v = bad(T.iv, E1, t0) + bad(T.gl, GL, t0) + bad(T.bo, NONE, t0)
        res(ok is not None and not v, what + ": nothing past, back by itself", f"rc {r.returncode} {r.stderr.strip()[:100]}; ip rules and routes {a} → {b}; {ok}s; past {len(v)} over {round((max(e[0] for e in v) - t0) if v else 0, 1)}s: {tally(v)[:300]}")


def adddom2():
    """Я1а.04 после исправления: у приложения маленький запас (64 КБ), поэтому видно, когда оборвано соединение, а не когда кончился запас. Контроль — та же
    правка без строки исправления в ctflush.py."""
    code = ("import socket,sys,time\ns=socket.socket(); s.setsockopt(1,8,65536); s.settimeout(6); s.connect((sys.argv[1],80))\n"
            "s.sendall(b'GET /down HTTP/1.1\\r\\nHost: rule.t.test\\r\\n\\r\\n'); n=0; t0=time.time(); how='alive'\n"
            "try:\n while time.time()-t0<22:\n  d=s.recv(30000)\n  if not d: how='end'; break\n  n+=len(d); time.sleep(0.1)\n"
            "except OSError as e: how=type(e).__name__\nprint(how, time.time(), n)\n")
    P = ["docker", "exec", "awg-router", "sh", "-c"]
    path = sh(*P, "find / -name ctflush.py -not -path '/proc/*' 2>/dev/null | head -1").stdout.strip()
    rule = lambda out: api("PUT", "routing", {"default": "direct", "rules": [{"lists": [T.ldom], "outbound": out, "enabled": True}] if out else []})  # noqa: E731
    for p in (T.pe[0], T.iv[0]):
        for old in (True, False):
            if old:
                sh(*P, f"cp {path} /tmp/ct.py && sed -i 's/for x in c\\[\"new\"\\].get(\"names\") or ()/for x in ()/' {path} && ! cmp -s {path} /tmp/ct.py")
            else:
                sh(*P, f"cat /tmp/ct.py > {path}")
            c = in_ns(p, code, RNAME)
            time.sleep(4)
            if p is T.pe[0] and not old:
                rule("direct")                              # туда же, куда и шло: не рвётся
                time.sleep(4)
            t0 = time.time()
            r = rule(T.up2 if p is T.pe[0] else T.up1)      # Иван и так идёт через E1: правило ведёт туда же
            time.sleep(1)
            how, at, n = c.communicate(timeout=60)[0].split()
            took = round(float(at) - t0, 1)
            same = p is not T.pe[0]
            good = how == "alive" if old or same else how != "alive" and 0 < took < 8
            res(good, f"a rule by site added while a download from it runs, {p.tag}{', the way is the same' if same else ''}{', without the fix (control)' if old else ''}",
                f"{how} {took}s after, {int(n) // 1000} KB; reconnect {r.get('reconnect', False)}")
            rule(None)
            time.sleep(4)
