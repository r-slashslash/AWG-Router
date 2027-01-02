"""Прибор части 7: настоящая программа входа app/socksinput.py в своей сети ядра, без панели.
unshare -n python3 lab7.py <папка кода> <сценарий>…
Клиент 10.9.0.2 (своя сеть) — сервер (здесь; 10.9.0.1, пользователи 10.77.0.0/24) — сайт 198.51.100.2 (своя сеть), DNS 198.51.100.53.
Линия клиента: line(задержка мс, потери %) — netem через netlink."""
import contextlib, hashlib, json, os, random, socket, struct, subprocess, sys, tempfile, threading, time
CODE = os.path.abspath(sys.argv[1]); HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [CODE, os.path.join(CODE, "tests")]
import sox_net as N
from app import socksinput as si
SRV, CLI, SITE, DNS, PORT = "10.9.0.1", "10.9.0.2", "198.51.100.2", "198.51.100.53", 1080
A = {"anna": "10.77.0.2", "bot": "10.77.0.3", "eva": "10.77.0.4"}
PW = "pw-1234567890abcdefgh"
T0 = time.monotonic()
def say(*a): print(f"  [{time.monotonic()-T0:6.1f}]", *a, flush=True)
def netem(dev, ms=0, loss=0.0, limit=20000):
    opt = struct.pack("IIIIII", int(ms * 1000 * 15.625), limit, int(loss / 100 * 0xFFFFFFFF), 0, 0, 0)
    N.ask(36, N.CREATE | N.REPLACE, struct.pack("BxxxiIII", 0, socket.if_nametoindex(dev), 0x10000, 0xFFFFFFFF, 0) + N.attr(1, b"netem\0") + N.attr(2, opt))
def offline(L, on):
    """связи с клиентом нет в обе стороны: пропадает на его стороне. (Отбросить на самом сервере нельзя: ядро видит отказ отправки и
    такую пробу keepalive пропавшей не считает — первая прикидка из-за этого соврала.)"""
    t = 'table inet off {\n chain i { type filter hook prerouting priority -400; iifname "c1" drop; }\n}\n' if on else ""
    L.cli.run(lambda: subprocess.run(["nft", "-f", "-"], input="table inet off {\n}\ndelete table inet off\n" + t, text=True, check=True))
class Lab:
    def __init__(self, users=("anna", "bot"), names=None, mtu=0):
        self.cli, self.site = N.Space(), N.Space()
        N.link_up("lo"); N.sysctl("net.ipv4.ip_forward", 1)
        self.cli.wire("c0", "c1"); self.site.wire("s0", "s1")
        N.addr("c0", SRV + "/24"); N.link_up("c0"); N.addr("s0", "198.51.100.1/24"); N.link_up("s0")
        self.cli.run(lambda: (N.link_up("lo"), N.addr("c1", CLI + "/24"), N.link_up("c1"), N.route(via=SRV, dev="c1")))
        self.site.run(lambda: (N.link_up("lo"), N.addr("s1", SITE + "/24"), N.addr("s1", DNS + "/24"), N.link_up("s1"), N.route(via="198.51.100.1", dev="s1")))
        N.route("10.77.0.0/24", dev="lo", table=255, kind=2)
        self.d = tempfile.mkdtemp(); self.conf, self.ctl = self.d + "/input.json", self.d + "/ctl.sock"
        self.users = list(users); self.write()
        self.names = names or {}; self.asked = []; self.site.run(self._dns)
        self.p = None
    def write(self, **kw):
        old = json.load(open(self.conf)) if os.path.exists(self.conf) else None
        us = [{"login": u, "password": PW, "addr": A[u]} for u in self.users]
        si.write_config(self.conf, si.build_config(us, "10.77.0.0/24", [DNS], old=old, own=[SRV], **kw))
    def start(self, code=CODE):
        self.p = subprocess.Popen([sys.executable, *([os.path.join(HERE, "spy.py")] if os.environ.get("SPY") or os.environ.get("SPYASSOC") or os.environ.get("LOWB") else ["-m", "app.socksinput"]), "--conf", self.conf, "--ctl", self.ctl, "--listen", f"[::]:{PORT}", "--log", self.d + "/log"], cwd=code)
        for _ in range(100):
            with contextlib.suppress(OSError, ValueError):
                if self.stats().get("tcp"): return self
            time.sleep(0.1)
        raise SystemExit("программа не запустилась: " + open(self.d + "/log").read())
    def stats(self): return si.control(self.ctl, {"op": "stats"})
    def fds(self): return len(os.listdir(f"/proc/{self.p.pid}/fd"))
    def cpu(self):
        w = open(f"/proc/{self.p.pid}/stat").read().rsplit(")", 1)[1].split(); return (int(w[11]) + int(w[12])) / os.sysconf("SC_CLK_TCK")
    def rss(self): return int([l for l in open(f"/proc/{self.p.pid}/status") if l.startswith("VmRSS")][0].split()[1]) // 1024
    def close(self):
        if self.p: self.p.terminate(); self.p.wait()
        self.cli.close(); self.site.close()
    def _dns(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((DNS, 53))
        def loop():
            while True:
                q, a = u.recvfrom(4096); i, labs = 12, []
                while q[i]: labs.append(q[i+1:i+1+q[i]].decode()); i += q[i] + 1
                t = struct.unpack("!H", q[i+1:i+3])[0]; n = ".".join(labs); self.asked.append((a[0], n, t))
                v = self.names.get(n)
                if v == "silent": continue
                rr = [x for x in (v or []) if (":" in x) == (t == 28)]
                rc = 0 if v is not None else 3
                b = q[:2] + struct.pack("!HHHHH", 0x8180 | rc, 1, len(rr), 0, 0) + q[12:i+5]
                for x in rr: b += b"\xc0\x0c" + struct.pack("!HHIH", t, 1, 60, 16 if t == 28 else 4) + socket.inet_pton(socket.AF_INET6 if t == 28 else socket.AF_INET, x)
                u.sendto(b, a)
        threading.Thread(target=loop, daemon=True).start()
    def serve(self, port, fn, ip=SITE, cc=None):
        "сайт: на каждое соединение — fn(c, адрес) в своём потоке"
        def srv():
            s = socket.create_server((ip, port), backlog=512)
            if cc: s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, cc)
            def loop():
                while True:
                    c, a = s.accept(); threading.Thread(target=fn, args=(c, a), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.site.run(srv)
    def dial(self, login="anna", pw=PW, host=SITE, port=80, cmd=1, atyp=None, timeout=15, src=None, rcv=0):
        "→ (сокет, код ответа, (адрес, порт) ответа)"
        def go():
            s = socket.socket(); s.settimeout(timeout)
            if rcv: s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcv)
            if src: s.bind((src, 0))
            s.connect((SRV, PORT)); return s
        s = self.cli.run(go); s.sendall(b"\5\1\2")
        if rx(s, 2) != b"\5\2": return s, "метод", None
        s.sendall(bytes([1, len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode())
        if rx(s, 2) != b"\1\0": return s, "отказ входа", None
        try: ab = b"\1" + socket.inet_aton(host) if atyp in (None, 1) else None
        except OSError: ab = None
        if ab is None: ab = b"\4" + socket.inet_pton(socket.AF_INET6, host) if ":" in host and atyp != 3 else b"\3" + bytes([len(host.encode())]) + host.encode()
        s.sendall(bytes([5, cmd, 0]) + ab + struct.pack("!H", port))
        r = rx(s, 4)
        if len(r) < 4: return s, "закрыто", None
        b = rx(s, 6 if r[3] == 1 else 18)
        return s, r[1], (socket.inet_ntop(socket.AF_INET if r[3] == 1 else socket.AF_INET6, b[:-2]), struct.unpack("!H", b[-2:])[0])
def rx(s, n):
    b = b""
    while len(b) < n:
        try: p = s.recv(n - len(b))
        except OSError: break
        if not p: break
        b += p
    return b
def echo(c, a):
    with contextlib.suppress(OSError):
        while d := c.recv(65536): c.sendall(d)
        c.shutdown(socket.SHUT_WR)

# ------------------------------------------------------------------ сценарии (прикидки плана)
def half():
    "Г1 (Я2а.21 у входа): клиент закрыл, сайт свою сторону нет — сколько живёт у программы"
    L = Lab().start(); keep = []
    L.serve(80, lambda c, a: (keep.append(c), c.recv(100)))
    say("до:", L.stats()["sessions"], "соединений,", L.fds(), "дескрипторов")
    cs = [L.dial()[0] for _ in range(10)]
    for c in cs: c.sendall(b"hi")
    time.sleep(1); [c.close() for c in cs]; t = time.monotonic()
    for at in map(int, os.environ.get("AT", "2,70,200,320").split(",")):
        time.sleep(max(0, t + at - time.monotonic())); say(f"через {at} с после закрытия:", L.stats()["sessions"], "соединений,", L.fds(), "дескрипторов")
    L.close()
def cc():
    """Г2: загрузка у клиента с потерями. «Сейчас» — сервер как у людей (cubic); «проба» — код с правкой fix7 bbr (FIXED=папка); рядом то же мимо
    прокси: так видит эту дорогу клиент VPN — сайт с cubic и сайт с bbr (YouTube, Cloudflare)"""
    B = os.environ.get("BIN", "/tmp"); fixed = os.environ.get("FIXED", ""); secs, n = int(os.environ.get("SECS", "10")), os.environ.get("CONNS", "1")
    L = Lab(); N.sysctl("net.ipv4.tcp_congestion_control", "cubic"); L.start(); sinks = {}
    for cc_, ip in (("cubic", SITE), ("bbr", "198.51.100.3")):
        def up():
            N.sysctl("net.ipv4.tcp_congestion_control", cc_); sinks[cc_] = subprocess.Popen(["unshare", "-m", B + "/nt", "sink"], stdout=subprocess.DEVNULL)
        if cc_ == "bbr":        # второй сайт — в своей сети: управление скоростью — свойство сети
            L.site2 = N.Space(); L.site2.wire("s2", "s3"); N.addr("s2", "198.51.101.1/24"); N.link_up("s2"); L.site2.run(lambda: (N.link_up("lo"), N.addr("s3", "198.51.101.2/24"), N.link_up("s3"), N.route(via="198.51.101.1", dev="s3"))); L.site2.run(up)
        else: L.site.run(up)
    time.sleep(0.5); base = {**os.environ, "LOGIN": "anna", "PW": PW}
    def go(env): return L.cli.run(lambda: subprocess.run([B + "/s5", "down", n, str(secs), "2"], env={**base, **env}, capture_output=True, text=True).stdout.split(",")[0] or "—")
    for ms in map(float, os.environ.get("MS", "20,60").split(",")):
        for loss in map(float, os.environ.get("LOSS", "0,0.1,0.5,1,2").split(",")):
            netem("c0", ms, loss); L.cli.run(netem, "c1", ms, 0); out = []
            for title, code in (("прокси сейчас", CODE), ("прокси с пробой bbr", fixed)):
                if not code: continue
                L.p.terminate(); L.p.wait(); L.start(code); out.append(f"{title} {go({'SITE': SITE, 'PROXY': f'{SRV}:{PORT}'})}")
            out += ["мимо, сайт cubic " + go({"SITE": SITE}), "мимо, сайт bbr " + go({"SITE": "198.51.101.2"})]
            say(f"дорога туда-обратно {2 * ms:.0f} мс, потери {loss} %:", " | ".join(out))
    [x.kill() for x in sinks.values()]; L.site2.close(); L.close()
def crowd():
    """Много загрузок разом на сервере с 1 ГБ: у ядра на все соединения TCP 45–90 МБ (tcp_mem — ставит задание, LOWB — то же число программе). Дорога до клиента
    80 мс, сайт рядом и держит у себя мало (SBUF): его память — не память сервера. Рядом — sing-box, простой прокси на C (nt proxy) и мимо прокси"""
    B, AP = os.environ.get("BIN", "/tmp"), os.environ.get("APPS", "/tmp/apps"); L = Lab(); L.start(); sb = L.d + "/sb.json"
    json.dump({"log": {"level": "error"}, "inbounds": [{"type": "socks", "listen": SRV, "listen_port": 1081, "users": [{"username": "anna", "password": PW}]}], "outbounds": [{"type": "direct"}]}, open(sb, "w"))
    procs = [subprocess.Popen(["unshare", "-m", B + "/nt", "proxy", SRV, "1082", "anna", PW], stdout=subprocess.DEVNULL)]
    if os.path.exists(AP + "/sing-box"): procs.append(subprocess.Popen([AP + "/sing-box", "run", "-c", sb], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    mem = lambda: int(open("/proc/net/sockstat").read().split("TCP:")[1].split("mem ")[1].split()[0]) * 4 // 1024
    press = lambda: sum(int(L_.run(lambda: dict(zip(*[x.split()[1:] for x in open("/proc/net/netstat").read().splitlines()[:2]])).get("TCPMemoryPressures", 0))) for L_ in (L.cli, L.site)) + int(dict(zip(*[x.split()[1:] for x in open("/proc/net/netstat").read().splitlines()[:2]])).get("TCPMemoryPressures", 0))
    base = {**os.environ, "LOGIN": "anna", "PW": PW, "SITE": SITE}
    for sbuf in os.environ.get("SBUFS", "131072,0").split(","):
        env = {k: v for k, v in os.environ.items() if k != "SBUF"}; env.update({"SBUF": sbuf} if sbuf != "0" else {})
        L.site.run(lambda: setattr(L, "sink", subprocess.Popen(["unshare", "-m", B + "/nt", "sink"], env=env, stdout=subprocess.DEVNULL))); time.sleep(0.5)
        for ms in map(float, os.environ.get("MS", "40").split(",")):
            netem("c0", ms, 0); L.cli.run(netem, "c1", ms, 0)
            for n in os.environ.get("CONNS", "1,8,16,32,64,128,250x0.1,1000x0.1,250x1").split(","):
                out = []; n, _, rate = n.partition("x")
                for title, port in (("наш прокси", PORT), ("sing-box", 1081), ("простой на C", 1082), ("мимо", 0)):
                    if port == 1081 and len(procs) < 2: continue
                    end = time.time() + 20
                    while mem() > 8 and time.time() < end: time.sleep(0.3)
                    m0 = mem()
                    e = {**base, **({"PROXY": f"{SRV}:{port}"} if port else {}), **({"RBUF": os.environ["RBUF"]} if rate and os.environ.get("RBUF") else {})}; p0, top, stop = press(), [0], threading.Event()
                    def watch():
                        while not stop.is_set(): top[0] = max(top[0], mem()); time.sleep(0.05)
                    threading.Thread(target=watch, daemon=True).start()
                    r = L.cli.run(lambda: subprocess.run([B + "/s5", "down", n, os.environ.get("SECS", "10"), "2", *([rate] if rate else [])], env=e, capture_output=True, text=True)); stop.set()
                    w = (r.stdout.split(",") + ["", "", ""])[:3]; out.append(f"{title}: {w[0].strip()} ({w[1].strip()}; память TCP {m0} → до {top[0]} МБ, ядро сжимало {press() - p0})")
                say(f"дорога {2 * ms:.0f} мс, сайт держит {'мало' if sbuf != '0' else 'сколько хочет'}, загрузок {n}{' по ' + rate + ' Мбит/с' if rate else ''}:", " | ".join(out))
        L.sink.kill(); L.sink.wait()
    [p.kill() for p in procs]; L.close()
def paused():
    """Сколько памяти TCP сервера держат загрузки, которые человек не дочитывает (видео на паузе, телефон в кармане) или берёт медленно, и что тогда у остальных:
    сосед по прокси качает один файл; сам сервер (панель, SSH) отдаёт один файл мимо прокси. Дорога до клиентов MS×2; память клиентов и сайта — мала (они не на сервере)"""
    B, AP = os.environ.get("BIN", "/tmp"), os.environ.get("APPS", "/tmp/apps"); ms = float(os.environ.get("MS", "40")); L = Lab(); L.start(); sb = L.d + "/sb.json"; code = os.environ.get("FIXED2", "")
    json.dump({"log": {"level": "error"}, "inbounds": [{"type": "socks", "listen": SRV, "listen_port": 1081, "users": [{"username": u, "password": PW} for u in ("anna", "bot")]}], "outbounds": [{"type": "direct"}]}, open(sb, "w")); procs = []
    if os.path.exists(AP + "/sing-box"): procs.append(subprocess.Popen([AP + "/sing-box", "run", "-c", sb], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    if ms: netem("c0", ms, 0); L.cli.run(netem, "c1", ms, 0)
    L.site.run(lambda: setattr(L, "sink", subprocess.Popen(["unshare", "-m", B + "/nt", "sink"], env={**os.environ, "SBUF": "16384"}, stdout=subprocess.DEVNULL)))
    own = subprocess.Popen(["unshare", "-m", B + "/nt", "sink"], stdout=subprocess.DEVNULL); time.sleep(0.5)
    mem = lambda: int(open("/proc/net/sockstat").read().split("TCP:")[1].split("mem ")[1].split()[0]) * 4 / 1024
    def q():
        r = t = 0
        for l in open("/proc/net/tcp").read().splitlines()[1:] + (open("/proc/net/tcp6").read().splitlines()[1:] if os.path.exists("/proc/net/tcp6") else []):
            w = l.split()
            if w[3] == "01": x, y = w[4].split(":"); t += int(x, 16); r += int(y, 16)
        return r / 1048576, t / 1048576
    base = {**os.environ, "PW": PW, "SITE": SITE}
    def one(env): return L.cli.run(lambda: subprocess.run([B + "/s5", "down", "1", "6", "2"], env=env, capture_output=True, text=True)).stdout.split(",")[0].replace(" Мбит/с", "")
    for title, port in (("наш прокси", PORT), ("наш прокси с пробой", PORT), ("sing-box", 1081)):
        if port == 1081 and not procs or "проб" in title and not code: continue
        if "проб" in title: L.p.terminate(); L.p.wait(); L.start(code)
        for spec in os.environ.get("CONNS", "0x0,20x0.001,40x0.001,60x0.001,100x0.001,250x0.001,250x0.5,1000x0.1").split(","):
            n, _, rate = spec.partition("x"); end = time.time() + 25
            while mem() > 5 and time.time() < end: time.sleep(0.5)
            m0 = mem(); crowd = None
            if n != "0":
                crowd = L.cli.run(lambda: subprocess.Popen([B + "/s5", "down", n, "40", "20", rate], env={**base, "LOGIN": "anna", "PROXY": f"{SRV}:{port}", "RBUF": os.environ.get("RBUF", "8192")}, stdout=subprocess.PIPE, text=True)); time.sleep(12)
            m1, (r, t) = mem(), q(); a = "/".join(one({**base, "LOGIN": "bot", "PROXY": f"{SRV}:{port}"}) for _ in range(3)); b = one({**base, "SITE": SRV}); m2 = mem()
            c = crowd.communicate()[0].split(",") if crowd else ["—", ""]
            say(f"{title}, {n} загрузок по {rate} Мбит/с: память TCP {m0:.0f} → {m1:.0f} МБ (на сервере принято и не отдано {r:.0f}, послано {t:.0f}), потом {m2:.0f}; сосед по прокси {a} Мбит/с, сам сервер {b} Мбит/с; сама толпа {c[0].strip()}, {c[1].strip()}")
    [p.kill() for p in procs]; own.kill(); L.sink.kill(); L.close()
def far():
    """Не дорого ли обходится проба window: сайт далеко (дорога до него SMS×2), клиент — MS×2; сейчас и с пробой, одна загрузка и восемь; клиент быстрый и на 20 Мбит/с"""
    B = os.environ.get("BIN", "/tmp"); code = os.environ["FIXED2"]; L = Lab(); L.start()
    L.site.run(lambda: setattr(L, "sink", subprocess.Popen(["unshare", "-m", B + "/nt", "sink"], stdout=subprocess.DEVNULL))); time.sleep(0.5)
    env = {**os.environ, "LOGIN": "anna", "PW": PW, "SITE": SITE, "PROXY": f"{SRV}:{PORT}"}
    def go(n, rate=""): return L.cli.run(lambda: subprocess.run([B + "/s5", "down", str(n), "14", "4", *([rate] if rate else [])], env=env, capture_output=True, text=True)).stdout.split(",")[0].replace(" Мбит/с", "")
    for sms, ms in ((2, 20), (20, 5), (20, 40), (75, 20)):
        netem("c0", ms, 0); L.cli.run(netem, "c1", ms, 0); netem("s0", sms, 0); L.site.run(netem, "s1", sms, 0); out = []
        for title, c in (("сейчас", CODE), ("с пробой", code)):
            L.p.terminate(); L.p.wait(); L.start(c); out.append(f"{title}: одна {go(1)}, восемь {go(8)}, десять по 20 Мбит/с {go(10, '20')}")
        say(f"до сайта {2 * sms} мс, до клиента {2 * ms} мс, Мбит/с —", " | ".join(out))
    L.sink.kill(); L.close()
def cport():
    "Г3: программа называет в запросе UDP свой порт, а роутер дома его меняет"
    L = Lab().start()
    def usrv():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((SITE, 53000))
        def loop():
            while True: d, a = u.recvfrom(4096); u.sendto(d, a)
        threading.Thread(target=loop, daemon=True).start()
    L.site.run(usrv)
    for title, off in (("порт в запросе = порт датаграмм", 0), ("порт в запросе другой (роутер подменил)", 1), ("в запросе 0", None)):
        us = L.cli.run(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)); us.bind((CLI, 0)) if False else L.cli.run(lambda: us.bind((CLI, 0)))
        p = us.getsockname()[1]
        s, r, bnd = L.dial(cmd=3, host="0.0.0.0", port=0 if off is None else p + off)
        us.settimeout(2); us.sendto(b"\0\0\0\1" + socket.inet_aton(SITE) + struct.pack("!H", 53000) + b"ping", (SRV, bnd[1]))
        try: a = us.recv(100)[10:]
        except OSError as e: a = type(e).__name__
        say(title, "→ ответ на запрос", r, bnd, "датаграмма:", a); s.close(); us.close()
    L.close()
def curl():
    "Г4: «одной строкой» socks5:// в curl, когда у компьютера есть IPv6, а у сайта — оба адреса"
    L = Lab(names={"both.test": [SITE, "2001:db8::2"]}).start()
    L.serve(80, lambda c, a: (c.recv(1000), c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nok\n"), c.close()))
    L.cli.run(lambda: N.sysctl("net.ipv6.conf.all.disable_ipv6", 0))
    h = tempfile.NamedTemporaryFile("w", delete=False); h.write(f"2001:db8::2 both.test\n{SITE} both.test\n"); h.close()
    for sch in ("socks5", "socks5h"):
        for hint in (["--resolve", f"both.test:80:[2001:db8::2],{SITE}"], ["--resolve", f"both.test:80:{SITE},[2001:db8::2]"], []):
            r = L.cli.run(lambda: subprocess.run(["curl", "-sS", "-m", "8", "--noproxy", "none.invalid", *hint, "-x", f"{sch}://anna:{PW}@{SRV}:{PORT}", "http://both.test/"], capture_output=True, text=True, env={"PATH": os.environ["PATH"]}))
            say(sch, hint[1:] or "адрес не известен компьютеру", "→", r.returncode, (r.stdout or r.stderr).strip()[:150])
    L.close()
def idle():
    "Г5: соединение молчит, устройства нет в сети N с (телефон, ноутбук закрыт); рядом — то же мимо прокси"
    L = Lab().start(); L.serve(80, echo); ends = []
    secs = int(os.environ.get("AT", "300"))
    s, r, _ = L.dial(); d = L.cli.run(lambda: socket.create_connection((SITE, 80), 5))
    for x in (s, d): x.sendall(b"a"); rx(x, 1)
    offline(L, True); say("связи нет")
    for t in range(30, secs + 1, 30):
        time.sleep(30); n = L.stats()["sessions"]
        if not n: say(f"программа закрыла соединение между {t-30} и {t} с"); break
    time.sleep(max(0, secs - (time.monotonic() - T0)))
    offline(L, False); say(f"связь вернулась через {secs} с; соединений у программы:", L.stats()["sessions"])
    for k, x in (("SOCKS5", s), ("мимо", d)):
        x.settimeout(30)
        try: x.sendall(b"b"); v = x.recv(1)
        except OSError as e: v = type(e).__name__
        say(k, "→", v)
    L.close()
def full():
    "Г1, дальше: таких соединений у логина 2048 — что с новыми"
    import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
    L = Lab().start(); keep = []; L.serve(80, lambda c, a: (keep.append(c), c.recv(100))); L.serve(81, echo)
    for i in range(2060):
        s, r, _ = L.dial()
        if r != 0: say("соединение", i + 1, "→ ответ", r); break
        s.sendall(b"hi"); s.close()
    time.sleep(1); say("все клиенты закрыли свои; у программы:", {k: v for k, v in L.stats().items() if k in ("sessions", "user_full", "online")}, "дескрипторов", L.fds(), "память", L.rss(), "МБ")
    for who in ("anna", "bot"): say("новое соединение", who, "→ ответ", L.dial(who, port=81)[1])
    L.close()
def lock():
    "Г6: 8 разных неверных паролей — потом верный; что об этом знает stats"
    L = Lab().start(); L.serve(80, echo)
    say("ответы:", [L.dial(pw=f"wrong-{i}-pass")[1] for i in range(9)], "| верный:", L.dial()[1], "| сосед за тем же адресом:", L.dial("bot")[1])
    st = L.stats(); say({k: st[k] for k in ("auth_fail", "auth_blocked", "auth_ok", "fails_day", "fail_addrs_day")}); L.close()
def gone():
    "Г14: клиент ушёл, пока сайт не отвечает, — сколько программа держит место"
    L = Lab().start()
    L.site.run(lambda: subprocess.run(["nft", "-f", "-"], input="table inet d { chain i { type filter hook input priority 0; tcp dport 9 drop; }\n}\n", text=True, check=True))
    s = L.cli.run(lambda: socket.create_connection((SRV, PORT), 5)); s.sendall(b"\5\1\2"); rx(s, 2); s.sendall(b"\1\4anna" + bytes([len(PW)]) + PW.encode()); rx(s, 2)
    s.sendall(b"\5\1\0\1" + socket.inet_aton(SITE) + b"\0\11"); time.sleep(0.3); s.close(); t = time.monotonic()
    while L.stats()["sessions"]: time.sleep(0.2)
    say(f"клиент ушёл через 0,3 с, программа держала ещё {time.monotonic() - t:.1f} с"); L.close()
# ------------------------------------------------------------------ после трёх файлов
def _udp(L, login="anna", src=None):
    "→ (управляющее соединение, сокет UDP клиента, адрес прокси для датаграмм)"
    us = L.cli.run(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)); L.cli.run(lambda: us.bind((src or CLI, 0)))
    s, r, bnd = L.dial(login, cmd=3, host="0.0.0.0", port=0, src=src); us.settimeout(2); return s, us, (SRV, bnd[1])
def dg(ip, port, data): return b"\0\0\0\1" + socket.inet_aton(ip) + struct.pack("!H", port) + data
def udp_echo(L, port=53000):
    def srv():
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((SITE, port)); u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        def loop():
            while True:
                with contextlib.suppress(OSError): d, a = u.recvfrom(65535); u.sendto(d, a)
        threading.Thread(target=loop, daemon=True).start()
    L.site.run(srv)
def fuzz():
    "Ф7.4–Ф7.5, странный ввод: обрыв на каждом байте рукопожатия, мусор, чужие протоколы, датаграммы — программа жива, места до логина возвращаются"
    L = Lab(names={"a.test": [SITE], "lo.test": ["127.0.0.1"], "me.test": ["10.77.0.3"], "mix.test": ["127.0.0.1", SITE], "v6.test": ["2001:db8::1"], "x" * 63 + ".test": [SITE]}).start(); L.serve(80, echo); udp_echo(L)
    full = b"\5\1\2" + b"\1\4anna" + bytes([len(PW)]) + PW.encode() + b"\5\1\0\1" + socket.inet_aton(SITE) + b"\0\x50"
    def raw(b, linger=False):
        s = L.cli.run(lambda: socket.create_connection((SRV, PORT), 5)); s.settimeout(3)
        with contextlib.suppress(OSError): s.sendall(b)
        return s
    for n in range(len(full) + 1): raw(full[:n]).close()
    r = random.Random(7)
    for _ in range(300): raw(bytes(r.randrange(256) for _ in range(r.randrange(1, 600)))).close()
    kinds = {"SOCKS4": b"\4\1\0\x50" + socket.inet_aton(SITE) + b"u\0", "HTTP CONNECT": b"CONNECT a.test:80 HTTP/1.1\r\n\r\n", "TLS": b"\x16\3\1\2\0" + bytes(517), "без метода 2": b"\5\1\0", "0 методов": b"\5\0",
             "255 методов и наш": b"\5\xff" + bytes(254) + b"\2", "версия логина 5": b"\5\1\2\5\4anna\1x", "логин и пароль по 255": b"\5\1\2\1\xff" + b"a" * 255 + b"\xff" + b"b" * 255, "пустые": b"\5\1\2\1\0\0", "не UTF-8": b"\5\1\2\1\2\xff\xfe\1x"}
    for k, b in kinds.items():
        s = raw(b); a = rx(s, 4); say(f"{k:24} → {a.hex() or 'закрыто молча'}"); s.close()
    s = raw(full + b"hello"); say("всё одной отправкой, данные следом:", rx(s, 2 + 2 + 10 + 5)[-5:]); s.close()
    for h, at in (("a.test", 3), ("A.TEST.", 3), ("нет.рф", 3), ("_dmarc.test", 3), ("a..b", 3), ("", 3), ("x" * 63 + ".test", 3), ("x" * 64 + ".test", 3), ("y" * 255, 3), (SITE, 3), ("[" + SITE + "]", 3), ("::1", 3), ("2001:db8::1", 4), ("::ffff:" + SITE, 4), ("::ffff:" + SITE, 3), ("127.0.0.1", 1), ("127.1", 3), ("0x7f.1", 3), ("2130706433", 3), ("0", 3), ("0.0.0.0", 1), ("10.77.0.3", 1), ("10.77.0.1", 1),
                  ("224.0.0.1", 1), ("255.255.255.255", 1), ("lo.test", 3), ("me.test", 3), ("mix.test", 3), ("v6.test", 3), ("localhost", 3), (SITE, 1)):
        s, a, _ = L.dial(host=h, port=80, atyp=at); say(f"CONNECT {h[:40]!r:44} вид {at} → ответ", a); s.close()
    for cmd in (0, 2, 4, 255): s, a, _ = L.dial(cmd=cmd); say("команда", cmd, "→", a); s.close()
    s, a, _ = L.dial(port=0); say("порт 0 →", a); s.close()
    c, u, to = _udp(L); ok = dg(SITE, 53000, b"x")
    for b in [b"", b"\0", ok[:9], b"\0\0\1" + ok[3:], b"\1\0\0" + ok[3:], b"\0\0\0\4" + bytes(18), b"\0\0\0\3\0\0\1x", b"\0\0\0\3\xffabc", dg("127.0.0.1", 53000, b"x"), dg("10.77.0.3", 53000, b"x"), dg("224.0.0.251", 5353, b"x"), b"\0\0\0\3\1a\0"] + [bytes(r.randrange(256) for _ in range(r.randrange(0, 80))) for _ in range(500)]: u.sendto(b, to)
    u.sendto(dg(SITE, 53000, b"alive"), to); say("датаграмма после мусора:", u.recv(100)[10:])
    for n in (1000, 1400, 1463, 1473, 4000, 20000, 65497):
        try: u.sendto(dg(SITE, 53000, bytes(n)), to); a = len(u.recv(65535)) - 10
        except OSError as e: a = type(e).__name__
        say(f"датаграмма {n} байт туда и обратно →", a)
    c.close(); u.close(); time.sleep(11); st = L.stats(); say("в конце:", {k: st[k] for k in ("sessions", "assocs", "binds", "auth_fail", "udp_drop", "no_auth")}, "дескрипторов", L.fds())
    say("журнал программы:", [x[24:] for x in open(L.d + "/log").read().splitlines() if "WARN" in x or "ERR" in x][:5]); L.close()
def timing():
    "Ф7.4: по времени ответа не узнать, есть ли такой логин"
    L = Lab().start(); import statistics as S
    def one(login, pw):
        s = L.cli.run(lambda: socket.create_connection((SRV, PORT), 5)); s.sendall(b"\5\1\2"); rx(s, 2); t = time.perf_counter()
        s.sendall(b"\1" + bytes([len(login)]) + login.encode() + bytes([len(pw)]) + pw.encode()); rx(s, 2); t = time.perf_counter() - t; s.close(); return t * 1e6
    d = {"anna": [], "nobody": []}
    for i in range(1500):
        for k in d: d[k].append(one(k, "same-wrong-pw"))
    for k, v in d.items(): say(k, "медиана", round(S.median(v), 1), "мкс, 90-я", round(sorted(v)[1350], 1))
    L.close()
def ctlslow():
    "Г10: панель спросила о соединениях и замерла, не читая ответ, — что у чужой загрузки"
    L = Lab(users=("anna", "bot")); L.start(); keep = []
    def flood(c, a):
        with contextlib.suppress(OSError):
            c.recv(1)
            while True: c.sendall(bytes(1 << 16))
    L.serve(80, flood); L.serve(81, lambda c, a: (keep.append(c), c.recv(1)))
    def gap(s, secs):
        g, last, end = 0, time.monotonic(), time.monotonic() + secs
        while time.monotonic() < end:
            s.recv(1 << 20); t = time.monotonic(); g = max(g, t - last); last = t
        return g
    s, _, _ = L.dial("bot"); s.sendall(b"x"); say(f"обычная жизнь: самый долгий перерыв загрузки {gap(s, 2):.3f} с")
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048); c.connect(L.ctl)
    c.sendall(json.dumps({"op": "sites", "users": [A["anna"]] }).encode() + b"\n"); say(f"маленький ответ не прочитан: перерыв {gap(s, 3):.3f} с")
    # большой ответ: у программы много соединений к разным адресам сайта
    n = int(os.environ.get("N", "6000"))
    L.site.run(lambda: [N.addr("s1", f"198.18.{i >> 8}.{i & 255}/32") for i in range(n)]); N.route("198.18.0.0/16", via=SITE, dev="s0")
    L.users = ["anna", "bot"] ; ok = 0
    for i in range(min(n, 2040)):
        x, r, _ = L.dial(host=f"198.18.{i >> 8}.{i & 255}", port=81) if i < 0 else (None, 1, None)
    L.site.run(lambda: threading.Thread(target=_many, args=(keep,), daemon=True).start())
    time.sleep(0.3)
    for i in range(2040):
        x, r, _ = L.dial(host=f"198.18.{i >> 8}.{i & 255}", port=82); ok += r == 0; keep.append(x)
    c2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c2.connect(L.ctl); c2.sendall(json.dumps({"op": "sites", "users": [A["anna"]]}).encode() + b"\n")
    say(f"соединений {ok}; ответ на 2040 адресов не прочитан: перерыв {gap(s, 8):.3f} с"); L.close()
def _many(keep):
    s = socket.create_server(("0.0.0.0", 82), backlog=1024)
    while True: keep.append(s.accept()[0])
def flood():
    "Ф7.4, объёмы: наплыв пустых соединений с тысячи адресов — входит ли пользователь; 100 000 адресов в счётчике"
    import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
    L = Lab().start(); L.serve(80, echo); ips = [f"10.9.{1 + i // 250}.{1 + i % 250}" for i in range(1000)]
    N.route("10.9.0.0/16", dev="c0"); L.cli.run(lambda: [N.addr("c1", x + "/16") for x in ips]); stop = [False]; cnt = [0]
    def run(rate, k):
        held = []
        while not stop[0]:
            t = time.monotonic()
            for _ in range(max(1, rate // 40)):
                x = socket.socket(); x.setblocking(False)
                with contextlib.suppress(OSError): x.bind((random.choice(ips[:k]), 0)); x.connect((SRV, PORT))
                held.append(x); cnt[0] += 1
            while len(held) > 6000: held.pop(0).close()
            time.sleep(max(0, 0.025 - (time.monotonic() - t)))
        for x in held: x.close()
    for rate, k in ((400, 1), (400, 1000), (2000, 1000), (4000, 1000)):
        stop[0] = False; t = threading.Thread(target=lambda: L.cli.run(run, rate, k)); t.start(); time.sleep(3); got = []; c0 = L.cpu(); t0 = time.monotonic()
        for _ in range(40):
            a = time.monotonic()
            try: s, r, _ = L.dial(timeout=5); got.append((r == 0, time.monotonic() - a)); s.close()
            except OSError: got.append((False, 5))
            time.sleep(0.05)
        cpu = (L.cpu() - c0) / (time.monotonic() - t0); stop[0] = True; t.join(); st = L.stats()
        say(f"{rate} пустых/с с {k} адр.: вошёл {sum(x for x, _ in got)} из 40, медиана {sorted(y for _, y in got)[20] * 1000:.0f} мс; вытеснено {st['evicted']}, отказано {st['limited']}, процессор программы {cpu * 100:.0f} %"); time.sleep(11)
    L.close()
def reloads():
    "Ф7.9 и Ф7.3, объёмы: 4000 пользователей, правят одного — на сколько стоят соединения остальных"
    L = Lab(); us = [{"login": f"u{i}", "password": PW, "addr": f"10.77.{i >> 8}.{i & 255}"} for i in range(2, 4002)]
    N.route("10.77.0.0/16", dev="lo", table=255, kind=2); L.site.run(lambda: N.route("10.77.0.0/16", via="198.51.100.1", dev="s1"))
    t = time.monotonic(); cfg = si.build_config(us, "10.77.0.0/16", [DNS]); say(f"панель собрала файл впервые за {time.monotonic() - t:.2f} с"); si.write_config(L.conf, cfg); L.start()
    L.serve(80, echo); s, r, _ = L.dial("u7"); say("вход:", r, "память", L.rss(), "МБ")
    lat = []; stop = [False]
    def ping():
        while not stop[0]:
            a = time.monotonic(); s.sendall(b"p"); s.recv(1); lat.append(time.monotonic() - a); time.sleep(0.002)
    th = threading.Thread(target=ping); th.start(); time.sleep(1); calm = max(lat); lat.clear()
    for i in range(5):
        us[100]["password"] = PW + str(i); t = time.monotonic(); cfg = si.build_config(us, "10.77.0.0/16", [DNS], old=cfg); a = time.monotonic(); si.write_config(L.conf, cfg); b = time.monotonic(); r = si.control(L.ctl, {"op": "reload"}, timeout=20); say(f"панель: собрать {a - t:.3f} с; программа: перечитать {time.monotonic() - b:.3f} с", r)
    time.sleep(0.3); stop[0] = True; th.join(); say(f"самый долгий ответ соседу: в покое {calm * 1000:.0f} мс, при правках {max(lat) * 1000:.0f} мс"); L.close()
def names():
    "Ф7.7: серверы DNS молчат, один из двух, ошибка; 256 имён разом; сколько ждёт человек"
    for title, dns in (("оба отвечают", [DNS, DNS]), ("первый молчит", ["198.51.100.54", DNS]), ("оба молчат", ["198.51.100.54", "198.51.100.55"])):
        L = Lab(names={"a.test": [SITE], "b.test": [SITE], "dead.test": ["198.51.100.77", SITE]}); L.site.run(lambda: [N.addr("s1", x + "/24") for x in ("198.51.100.54", "198.51.100.55")])
        cfg = json.load(open(L.conf)); cfg["dns"] = dns; si.write_config(L.conf, cfg); L.start(); L.serve(80, echo)
        for h in ("a.test", "a.test", "b.test", "no.test", "dead.test"):
            t = time.monotonic(); s, r, _ = L.dial(host=h, atyp=3); say(f"{title}: {h} → ответ {r} за {time.monotonic() - t:.2f} с"); s.close()
        L.close(); return_to_clean()
def silent():
    "Ф7.7: сервер DNS молчит по-настоящему (пакеты пропадают): сколько ждёт каждое новое имя; «DNS на сервере» выключен"
    L = Lab(names={f"n{i}.test": [SITE] for i in range(40)}); L.site.run(lambda: N.addr("s1", "198.51.100.54/24"))
    L.site.run(lambda: subprocess.run(["nft", "-f", "-"], input="table inet d { chain i { type filter hook input priority 0; ip daddr 198.51.100.54 drop; }\n}\n", text=True, check=True))
    for title, dns in (("первый из двух молчит", ["198.51.100.54", DNS]), ("оба молчат", ["198.51.100.54", "198.51.100.54"])):
        cfg = json.load(open(L.conf)); cfg["dns"] = dns; si.write_config(L.conf, cfg)
        if L.p: si.control(L.ctl, {"op": "reload"})
        else: L.start(); L.serve(80, echo)
        w = []
        for i in range(5):
            t = time.monotonic(); s, r, _ = L.dial(host=f"n{i}.test", atyp=3); w.append(f"{r} за {time.monotonic() - t:.2f} с"); s.close()
        say(title + ", пять новых имён подряд:", w)
    L.close()
def call():
    """Г9: звонок (UDP туда и обратно 50 раз в секунду, 160 байт) рядом с загрузками через ту же программу; прокси — на одном ядре (CPU0), сайт и
    клиент — на другом. ONE=1 — все на одном"""
    L = Lab().start(); udp_echo(L); one = os.environ.get("ONE") == "1"
    os.sched_setaffinity(0, {0} if one else {1}); os.sched_setaffinity(L.p.pid, {0})
    def fl(c, a):
        with contextlib.suppress(OSError):
            c.recv(1)
            while True: c.sendall(bytes(1 << 17))
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1)"]); p.wait(); L.serve(80, fl)
    def pings(secs, direct=False):
        c, u, to = (None, L.cli.run(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)), (SITE, 53000)) if direct else _udp(L)
        u.settimeout(0.5); lat, lost, end = [], 0, time.monotonic() + secs; k = 0
        while time.monotonic() < end:
            k += 1; m = struct.pack("!I", k) + bytes(156); t = time.monotonic()
            u.sendto(m if direct else dg(SITE, 53000, m), to)
            try:
                while struct.unpack("!I", u.recv(400)[0 if direct else 10:][:4])[0] != k: pass
                lat.append((time.monotonic() - t) * 1000)
            except OSError: lost += 1
            time.sleep(max(0, 0.02 - (time.monotonic() - t)))
        lat.sort(); return f"медиана {lat[len(lat) // 2]:.2f} мс, 99-я {lat[int(len(lat) * .99)]:.1f}, худший {lat[-1]:.1f}, пропало {lost} из {k}"
    say("покой:", pings(5), "| мимо прокси:", pings(5, True))
    for n in (1, 8, 32):
        ss, tot, stop = [], [0] * n, [False]
        for _ in range(n): x, r, _ = L.dial(); x.sendall(b"x"); ss.append(x)
        def rd(x, i):                    # счётчик — у каждого потока свой: общий терял девять десятых и показал «0,4 Гбит/с при занятом ядре»
            with contextlib.suppress(OSError):
                while not stop[0]: tot[i] += len(x.recv(1 << 18))
        ts = [threading.Thread(target=rd, args=(x, i), daemon=True) for i, x in enumerate(ss)]; [t.start() for t in ts]; time.sleep(1); c0, b0, t0 = L.cpu(), sum(tot), time.monotonic(); r = pings(8); dt = time.monotonic() - t0
        say(f"рядом {n} загрузок ({(sum(tot) - b0) * 8 / dt / 1e9:.1f} Гбит/с, программа {100 * (L.cpu() - c0) / dt:.0f} % ядра):", r); stop[0] = True; [x.close() for x in ss]; time.sleep(0.5)
    L.close()
def limits():
    "Ф7.5, объёмы: 16 384 соединений (8 логинов по 2047), следующее; память, дескрипторы, новое соединение рядом, всё закрыть — вернулось ли"
    import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
    L = Lab(); us = [{"login": f"u{i}", "password": PW, "addr": f"10.77.0.{i}"} for i in range(2, 12)]; si.write_config(L.conf, si.build_config(us, "10.77.0.0/24", [DNS])); L.start(); L.serve(80, echo)
    N.route("10.9.0.0/16", dev="c0"); L.cli.run(lambda: [N.addr("c1", f"10.9.{i}.1/16") for i in range(1, 9)]); keep = []; say("пустая программа:", L.rss(), "МБ,", L.fds(), "дескрипторов"); t = time.monotonic(); bad = 0
    for i in range(8 * 2047 + 40):
        k = 2 + min(i // 2047, 9)
        try: x, r, _ = L.dial(f"u{k}", src=f"10.9.{1 + i % 8}.1", timeout=5)
        except OSError as e: say("соединение", i + 1, "не принято:", type(e).__name__); bad += 1; r = 1
        if r != 0:
            bad += 1
            if bad == 1: say("соединение", i + 1, "→", r)
            if bad > 3: break
        else: keep.append(x)
    say(f"открыто {len(keep)} за {time.monotonic() - t:.0f} с; память {L.rss()} МБ, дескрипторов {L.fds()}", {k: v for k, v in L.stats().items() if k in ("limited", "user_full", "sessions", "fd_full")})
    a = time.monotonic(); keep[5].sendall(b"z"); keep[5].recv(1); say(f"старое соединение отвечает за {(time.monotonic() - a) * 1000:.1f} мс"); c0 = L.cpu(); time.sleep(10); say(f"покой с ними: {(L.cpu() - c0) * 10:.1f} % ядра")
    t = time.monotonic(); [x.close() for x in keep]
    while L.stats()["sessions"]: time.sleep(0.2)
    say(f"закрыты все за {time.monotonic() - t:.1f} с; память {L.rss()} МБ, дескрипторов {L.fds()}"); L.close()
def uflows():
    "Ф7.5, объёмы: 1000 потоков UDP у одного логина (торрент, «всё через прокси»), каждый — своя связка; задержка, потери, память"
    import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
    L = Lab().start(); udp_echo(L); fl = []; t = time.monotonic()
    for _ in range(1000): fl.append(_udp(L))
    say(f"1000 связок открыты за {time.monotonic() - t:.1f} с; память {L.rss()} МБ"); [u.setblocking(False) for _, u, _ in fl]
    for rate in (1, 5, 10):
        sent = got = 0; c0, t0 = L.cpu(), time.monotonic(); import select; ep = select.epoll(); [ep.register(u.fileno(), 1) for _, u, _ in fl]; by = {u.fileno(): u for _, u, _ in fl}; end = t0 + 6; nxt = t0
        while time.monotonic() < end + 1:
            if time.monotonic() >= nxt and nxt < end:
                nxt += 1 / rate
                for c, u, to in fl:
                    with contextlib.suppress(OSError): u.sendto(dg(SITE, 53000, bytes(200)), to); sent += 1
            for f, _ in ep.poll(0.01, 256):
                with contextlib.suppress(OSError): by[f].recv(1000); got += 1
        say(f"{rate * 1000} датаграмм/с: вернулось {got} из {sent} ({100 * got / sent:.1f} %), процессор программы {100 * (L.cpu() - c0) / 7:.0f} %")
    [x[0].close() for x in fl]; time.sleep(1); st = L.stats(); say("закрыты:", {k: st[k] for k in ("assocs", "binds", "udp_drop", "udp_ambiguous")}, "дескрипторов", L.fds()); L.close()
def burst():
    "Г8: всплеск 300 датаграмм по 1200 байт, пока процессор занят другим (1 vCPU); буфер порта — как сейчас и 4 МБ от панели (SO_RCVBUFFORCE)"
    for big in (False, True):
        L = Lab(); L.start(); udp_echo(L)
        if big:
            socks = si.listen_sockets(PORT + 100, "::" if os.path.exists("/proc/net/if_inet6") else "0.0.0.0")
            [x.setsockopt(socket.SOL_SOCKET, 33, 4 << 20) for x in socks if x.type == socket.SOCK_DGRAM]
            real = socks[1].getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF); si.control(L.ctl, {"op": "listen"}, [x.fileno() for x in socks]); globals()["PORT"] = PORT + 100
        os.sched_setaffinity(L.p.pid, {0}); hog = subprocess.Popen(["taskset", "-c", "0", sys.executable, "-c", "while True: pass"]); c, u, to = _udp(L); u.setsockopt(socket.SOL_SOCKET, 33, 8 << 20); u.sendto(dg(SITE, 53000, b"x"), to); u.recv(100); o0 = L.stats()["udp_out"]; n = 0
        for _ in range(20):
            for _ in range(300): u.sendto(dg(SITE, 53000, bytes(1200)), to); n += 1
            time.sleep(0.3)
        say("буфер порта", real if big else "как сейчас", f"→ дошло до сайта {L.stats()['udp_out'] - o0} из {n}"); hog.kill(); L.close(); return_to_clean()
def many():
    """Много загрузок разом: сайт и клиент на C (nt sink, s5), прокси — на одном ядре CPU0, остальное — на другом; ONE=1 — всё на одном (как VPS).
    RATE — Мбит/с на соединение у клиента (медленные телефоны); рядом — мимо прокси"""
    B = os.environ.get("BIN", "/tmp"); one = os.environ.get("ONE") == "1"; rate = os.environ.get("RATE", ""); L = Lab().start()
    os.sched_setaffinity(0, {0} if one else {1}); os.sched_setaffinity(L.p.pid, {0})
    L.site.run(lambda: setattr(L, "sink", subprocess.Popen([B + "/nt", "sink"], stdout=subprocess.DEVNULL))); time.sleep(0.5)
    env = {**os.environ, "SITE": SITE, "LOGIN": "anna", "PW": PW}; px = {**env, "PROXY": f"{SRV}:{PORT}"}
    def go(e, *a): return L.cli.run(lambda: subprocess.run([B + "/s5", *map(str, a)], env=e, capture_output=True, text=True).stdout.strip())
    for d in os.environ.get("DIRS", "down,up").split(","):
        for n in map(int, os.environ.get("NS", "1,8,32,128,512").split(",")):
            c0 = L.cpu(); r = go(px, d, n, 8, 2, *([rate] if rate else [])); c = (L.cpu() - c0) / 8; st = L.stats()
            say(f"{d} ×{n}: прокси {r}; программа {c * 100:.0f} % ядра, каналов {st['pipes']}" + ("" if rate else f" | мимо: {go(env, d, n, 5, 1)}"))
    say("новые соединения:", go(px, "cps", 16, 5))
    for pps, size in ((50, 160), (2000, 1200), (10000, 1200), (30000, 1200)): c0 = L.cpu(); r = go(px, "udp", pps, size, 5); say(r, f"программа {(L.cpu() - c0) / 5 * 100:.0f} % | мимо:", go(env, "udp", pps, size, 3))
    say(go(px, "hold", 1500, 3)); L.sink.kill(); L.close()
def return_to_clean():
    for d in ("c0", "s0"):
        with contextlib.suppress(OSError): N.ask(17, 0, struct.pack("BxHiII", 0, 0, socket.if_nametoindex(d), 0, 0))
if __name__ == "__main__":
    for n in sys.argv[2:]:
        print(n, "—", (globals()[n].__doc__ or "").strip(), flush=True); globals()[n]()
