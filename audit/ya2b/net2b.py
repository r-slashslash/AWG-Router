"""Часть 2б на машине GitHub, настоящий интернет (root): python3 net2b.py <папка кода> cold|blink|resolved|ech|firefox …   Своих адресов не печатает."""
import asyncio, collections, json, os, random, re, signal, socket, struct, subprocess, sys, tempfile, threading, time, functools
print = functools.partial(print, flush=True)
CODE = os.path.abspath(sys.argv[1]); sys.path.insert(0, CODE + "/app"); HERE = os.path.dirname(os.path.abspath(__file__))
import dnsproxy as D
TMP = tempfile.mkdtemp()
def sh(*c, check=False, **kw): return subprocess.run([str(x) for x in c], capture_output=True, text=True, check=check, **kw)
def q(name, typ=1, rid=None): return struct.pack("!6H", random.randrange(65536) if rid is None else rid, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0" + struct.pack("!HH", typ, 1)
def cfg(path=None, **kw):
    c = {"listen": "127.0.0.1", "port": 5300, "clients": "0.0.0.0/0", "upstreams": ["1.1.1.1"], "encrypt": "doh", "default": {"mark": 0, "tcp": False}, "routes": {}, "dom": {}, "stats": TMP + "/st", "beat": TMP + "/beat", **kw}
    path = path or TMP + "/dns.json"; json.dump(c, open(path + ".n", "w")); os.replace(path + ".n", path); return path
def names(n):
    d = TMP + "/dlc"
    if not os.path.isdir(d): sh("git", "clone", "-q", "--depth", "1", "https://github.com/v2fly/domain-list-community", d, check=True)
    out = []
    for f in ("category-ru", "geolocation-cn", "category-media", "category-finance", "category-companies", "category-games"):
        p = f"{d}/data/{f}"
        if not os.path.exists(p): continue
        todo, seen = [f], set()
        while todo:
            g = todo.pop()
            if g in seen or not os.path.exists(f"{d}/data/{g}"): continue
            seen.add(g)
            for x in open(f"{d}/data/{g}"):
                x = x.split("#")[0].split("@")[0].strip()
                if x.startswith("include:"): todo.append(x[8:].split()[0])
                elif x and ":" not in x and x.isascii() and "." in x: out.append(x)
    random.Random(7).shuffle(out); return out[:n]

# ---------------------------------------------------------------- холодные имена
async def cold():
    """Г8 и 39: сколько настоящих редких имён серверы DNS разбирают дольше 2 с (без шифрования) и 5 с; и как часто после этого панель сказала бы «Серверы DNS не отвечают»"""
    ns = names(900)
    for ups, enc in ((["1.1.1.1"], "plain"), (["8.8.8.8"], "plain"), (["77.88.8.8"], "plain"), (["1.1.1.1"], "doh"), (["77.88.8.8"], "doh"), (["1.1.1.1", "8.8.8.8"], "plain")):
        p = D.Proxy(cfg(upstreams=ups, encrypt=enc, default={"mark": 0x2001, "tcp": False})); c, took, says, k = collections.Counter(), [], 0, 0
        async def one(n):
            nonlocal says, k
            t = time.monotonic(); r = await p.resolve(q(n), D.parse_query(q(n)), "10.8.1.2"); took.append(time.monotonic() - t); c[r[3] & 15] += 1; k += 1; says += p.last_error_at > p.last_ok
        ts = []
        for i, n in enumerate(random.sample(ns, 300)):
            ts.append(asyncio.ensure_future(one(("" if i % 2 else f"x{i}.") + n))); await asyncio.sleep(.1)
        await asyncio.gather(*ts); took.sort()
        print(f"RESULT cold {ups} {enc}: коды {dict(c)}; ожидание, с: середина {took[150]:.2f}, 99-я сотая {took[297]:.2f}, худшее {took[-1]:.2f}; дольше 2 с — {sum(x > 1.95 for x in took)} из 300; сразу после такого имени панель сказала бы «не отвечают»: {says} раз; последняя ошибка: {p.last_error}")

# ---------------------------------------------------------------- выход моргнул
def lab():
    for c in ("ip netns add cr", "ip link add crh type veth peer name crc", "ip link set crc netns cr", "ip addr add 10.99.0.1/24 dev crh", "ip link set crh up", "ip netns exec cr ip addr add 10.99.0.2/24 dev crc", "ip netns exec cr ip link set crc up",
              "ip netns exec cr ip link set lo up", "ip netns exec cr ip route add default via 10.99.0.1", "ip netns exec cr ip addr add 10.8.1.1/32 dev lo", "sysctl -qw net.ipv4.ip_forward=1", "iptables -I FORWARD 1 -s 10.99.0.0/24 -j ACCEPT", "iptables -I FORWARD 1 -d 10.99.0.0/24 -j ACCEPT",
              "iptables -t nat -A POSTROUTING -s 10.99.0.0/24 ! -d 10.99.0.0/24 -j MASQUERADE"): sh(*c.split())
ASK = r"""
import socket, struct, sys, time, threading, random
rep = [float(x) for x in sys.argv[2].split(",")]; out = []
def one(n):
    m = struct.pack("!6H", random.randrange(65536), 256, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0\0\1\0\1"; t = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("127.0.0.1", 5300)); r = None
    for a, b in zip(rep, rep[1:] + [20]):
        s.settimeout(0.01) if False else None
        s.send(m)
        try: s.settimeout(max(.01, t + b - time.time())); r = s.recv(4000); break
        except OSError: pass
    out.append((round(time.time() - t, 2), "-" if r is None else r[3] & 15))
ts = [threading.Thread(target=one, args=(n,)) for n in sys.argv[1].split(",")]
[t.start() for t in ts]; [t.join() for t in ts]; print(sorted(out))
"""
def ask(ns, rep): return sh("ip", "netns", "exec", "cr", sys.executable, "-I", "-c", ASK, ",".join(ns), rep).stdout.strip()
def blink():
    """Г2: соединения к настоящим серверам DNS простаивали, а путь моргнул"""
    lab(); cnt = [0]
    def fresh(k=12): cnt[0] += 1; return [f"b{cnt[0]}x{i}-{os.getpid()}.wikipedia.org" for i in range(k)]
    def summ(x):
        try: v = eval(x); return f"{sum(r[0] < 1 for r in v)} из {len(v)} быстрее 1 с, худшее {v[-1][0]} с, коды {sorted(set(r[1] for r in v), key=str)}"
        except Exception: return x[:200]
    for ups, enc in ((["1.1.1.1"], "doh"), (["8.8.8.8"], "doh"), (["9.9.9.9"], "dot"), (["77.88.8.8"], "doh"), (["1.1.1.1", "8.8.8.8"], "doh")):
        p = subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, CODE + "/app/dnsproxy.py", cfg(upstreams=ups, encrypt=enc)], stdout=subprocess.DEVNULL); time.sleep(1.5); rows = []
        try:
            ask(fresh(), "0"); rows.append("контроль: " + summ(ask(fresh(), "0,1,2,4")))
            for secs in (5, 20, 45):
                ask(fresh(), "0"); sh("iptables", "-I", "FORWARD", "1", "-s", "10.99.0.0/24", "-j", "DROP"); sh("iptables", "-I", "FORWARD", "1", "-d", "10.99.0.0/24", "-j", "DROP"); time.sleep(secs)
                sh("iptables", "-D", "FORWARD", "-s", "10.99.0.0/24", "-j", "DROP"); sh("iptables", "-D", "FORWARD", "-d", "10.99.0.0/24", "-j", "DROP"); rows.append(f"пути не было {secs} с, никто не спрашивал: " + summ(ask(fresh(), "0,1,2,4")))
            ask(fresh(), "0"); sh("iptables", "-I", "FORWARD", "1", "-s", "10.99.0.0/24", "-j", "DROP"); x = threading.Thread(target=lambda: ask(fresh(), "0,1,2,4")); x.start(); time.sleep(10); sh("iptables", "-D", "FORWARD", "-s", "10.99.0.0/24", "-j", "DROP"); rows.append("пути не было 10 с, имена спрашивали: " + summ(ask(fresh(), "0,1,2,4"))); x.join()
            for what, act in (("сервер выхода перезагружен (забыл соединения)", lambda: sh("conntrack", "-D", "-s", "10.99.0.2")),
                              ("…и вышел с другого порта", lambda: (sh("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-s", "10.99.0.0/24", "!", "-d", "10.99.0.0/24", "-j", "MASQUERADE", "--random-fully"), sh("conntrack", "-D", "-s", "10.99.0.2")))):
                ask(fresh(), "0"); act(); rows.append(what + ": " + summ(ask(fresh(), "0,1,2,4")))
            sh("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", "10.99.0.0/24", "!", "-d", "10.99.0.0/24", "-j", "MASQUERADE", "--random-fully")
            for rep in ("0", "0,1,2,4", "0,5"):
                ask(fresh(), "0"); ports = re.findall(r"10\.99\.0\.2:(\d+)", sh("ip", "netns", "exec", "cr", "ss", "-Htn").stdout)
                for x in ports: sh("iptables", "-I", "FORWARD", "1", "-p", "tcp", "-s", "10.99.0.2", "--sport", x, "-j", "DROP"); sh("iptables", "-I", "FORWARD", "1", "-p", "tcp", "-d", "10.99.0.2", "--dport", x, "-j", "DROP")
                rows.append(f"соединения замёрзли ({len(ports)}), новые проходят, повтор через {rep}: " + summ(ask(fresh(), rep)))
                for x in ports: sh("iptables", "-D", "FORWARD", "-p", "tcp", "-s", "10.99.0.2", "--sport", x, "-j", "DROP"); sh("iptables", "-D", "FORWARD", "-p", "tcp", "-d", "10.99.0.2", "--dport", x, "-j", "DROP")
        finally: p.kill(); p.wait()
        print(f"RESULT blink {ups} {enc}:"); [print("RESULT    ", r) for r in rows]

# ---------------------------------------------------------------- systemd-resolved
def resolved():
    """Г11: настоящий systemd-resolved, DNSSEC выключен, «если умеет», включён; сервер — программа панели и, для сравнения, 1.1.1.1 и 9.9.9.9"""
    print("RESULT", sh("systemctl", "--version").stdout.split("\n")[0]); sh("ip", "addr", "add", "10.8.1.1/32", "dev", "lo")
    lst = TMP + "/l"; open(lst, "w").write("ietf.org\n"); os.chmod(TMP, 0o755)
    dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}]]}, "clients": {}}
    p = subprocess.Popen([sys.executable, CODE + "/app/dnsproxy.py", cfg(listen="10.8.1.1", port=53, upstreams=["1.1.1.1"], dom=dom)]); time.sleep(1.5)
    os.makedirs("/etc/systemd/resolved.conf.d", exist_ok=True)
    try:
        for sec in ("no", "allow-downgrade", "yes"):
            for srv in ("10.8.1.1", "1.1.1.1"):
                open("/etc/systemd/resolved.conf.d/zz.conf", "w").write(f"[Resolve]\nDNS={srv}\nFallbackDNS=\nDomains=~.\nDNSSEC={sec}\nCache=no\n"); sh("systemctl", "restart", "systemd-resolved")
                for l in re.findall(r"Link \d+ \((\S+)\)", sh("resolvectl", "status").stdout): sh("resolvectl", "revert", l); sh("resolvectl", "dns", l, "")
                t0 = time.strftime("%H:%M:%S"); rows = []
                for n, extra in (("cloudflare.com", []), ("ietf.org", []), ("www.ietf.org", ["-4"]), ("nlnetlabs.nl", []), ("google.com", []), ("wikipedia.org", ["-4"]), ("no-such-name-ya2b.com", []), ("dnssec-failed.org", [])):
                    t = time.time(); r = sh("timeout", "25", "resolvectl", "query", *extra, n); o = (r.stdout + r.stderr).strip(); rows.append(f"{n}{'/4' if extra else ''}: {'ok' if r.returncode == 0 else re.sub(r'.*?(failed:|resolve call failed:|:)', '', o.split(chr(10))[0]).strip()[:70]} {time.time() - t:.1f}с{' ' + 'подписан' if 'authenticated: yes' in o else ''}")
                g = sh("timeout", "20", "getent", "ahosts", "nlnetlabs.nl"); j = sh("journalctl", "-u", "systemd-resolved", "--since", t0, "-o", "cat").stdout
                print(f"RESULT resolved DNSSEC={sec} сервер {'панели' if srv.startswith('10.') else srv}: " + "; ".join(rows) + f"; getent nlnetlabs.nl {'ok' if g.returncode == 0 else 'НЕТ'}; журнал: " + str(sorted(set(re.sub(r"\d+\.\d+\.\d+\.\d+", "сервер", x)[:150] for x in j.split("\n") if re.search("degrad|DNSSEC|feature", x))))[:600])
    finally:
        p.kill(); os.unlink("/etc/systemd/resolved.conf.d/zz.conf"); sh("systemctl", "restart", "systemd-resolved")

# ---------------------------------------------------------------- браузеры
def fwd(zone=()):
    log = TMP + f"/names{random.random()}"; open(log, "w").close(); sh("ip", "netns", "exec", "cr", "ip", "addr", "add", "10.8.9.9/32", "dev", "lo")
    return log, subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, "-I", HERE + "/../chrome24d/dnsfwd.py", "10.8.9.9", log, *zone])
def heard(log, pat=""): return collections.Counter(x.strip() for x in open(log) if re.search(pat, x))
CH = r"""
import asyncio, json, os, sys, tempfile, time
from playwright.async_api import async_playwright
J = json.loads(sys.argv[1])
async def main():
    async with async_playwright() as p:
        c = await p.chromium.launch_persistent_context(tempfile.mkdtemp(), channel="chrome", headless=True, args=["--no-sandbox", "--no-proxy-server", *J.get("args", [])]); await asyncio.sleep(3); out = []
        async def look(tag):
            for h in J["hosts"]:
                pg = await c.new_page()
                try:
                    await pg.goto(f"https://{h}/cdn-cgi/trace?{time.time()}", timeout=25000); t = await pg.inner_text("body"); d = dict(x.split("=", 1) for x in t.split("\n") if "=" in x); out.append([tag, h, d.get("sni"), d.get("http")])
                except Exception as e: out.append([tag, h, "ERR", str(e)[:80]])
                await pg.close()
        for k in range(J.get("first", 1)):
            if k: os.system(J["cut"]); await asyncio.sleep(1)
            await look("сразу" if not k else f"сразу, соединение {k + 1}")
        if J.get("then"):
            os.system(J["then"]); await asyncio.sleep(2); await look("правило добавлено, то же соединение")
            t0 = time.time()
            for w in J["wait"] if isinstance(J["wait"], list) else [J["wait"]]:
                await asyncio.sleep(max(0, t0 + w - time.time()))
                if J.get("cut"): os.system(J["cut"]); await asyncio.sleep(1)
                await look(f"через {w} с" + (", соединения оборваны" if J.get("cut") else ""))
        print(json.dumps(out, ensure_ascii=False)); await c.close()
asyncio.run(main())
"""
def ech():
    """Ф2.9: ECH — имя сайта спрятано; с правилом по сайту записи HTTPS нет, и имя видно. Правило, добавленное, когда браузер запись уже взял."""
    lab(); log, f = fwd(); os.makedirs("/etc/netns/cr", exist_ok=True); open("/etc/netns/cr/resolv.conf", "w").write("nameserver 10.8.1.1\n"); print("RESULT", sh("google-chrome", "--version").stdout.strip())
    lst = TMP + "/l"; open(lst, "w").write("cloudflare.com\ndefo.ie\ncloudflare-ech.com\n"); dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}]]}, "clients": {}}
    base = dict(listen="10.8.1.1", port=53, upstreams=["10.8.9.9"], encrypt="plain"); path = cfg(**base); p = subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, CODE + "/app/dnsproxy.py", path]); time.sleep(1.5); hosts = ["crypto.cloudflare.com", "www.cloudflare.com", "blog.cloudflare.com"]
    run = lambda **j: sh("ip", "netns", "exec", "cr", sys.executable, "-c", CH, json.dumps({"hosts": hosts, **j}))  # noqa: E731
    try:
        r = run(); print("RESULT ech без правила:", r.stdout.strip() or r.stderr[-400:]); print("RESULT   записи HTTPS (65) спрошены у сервера:", dict(heard(log, r" 65$")))
        cfg(**base, dom=dom); p.send_signal(signal.SIGHUP); time.sleep(1); r = run(); print("RESULT ech с правилом:", r.stdout.strip() or r.stderr[-400:])
        cfg(**base); p.send_signal(signal.SIGHUP); time.sleep(1); new = TMP + "/new.json"; cfg(new, **base, dom=dom)
        r = run(then=f"cp {new} {path}; kill -HUP {p.pid}", wait=70); print("RESULT ech правило добавлено при открытом браузере:", r.stdout.strip() or r.stderr[-400:])
        print("RESULT   служебные имена, которые спросил Chrome:", dict(heard(log, r"arpa|canary|application-dns")))
    finally: p.kill(); f.kill()
def firefox():
    """«Не проверено»: Firefox, у которого DoH включён по умолчанию (США), — выключает ли его ответ программы на use-application-dns.net"""
    lab(); os.makedirs("/etc/netns/cr", exist_ok=True); open("/etc/netns/cr/resolv.conf", "w").write("nameserver 10.8.1.1\n"); ff = sh("sh", "-c", "command -v firefox").stdout.strip(); print("RESULT", sh(ff, "--version").stdout.strip())
    for what, canary in (("DNS панели", True), ("обычный DNS (контроль)", False)):
        log, f = fwd(); p = None
        if canary: p = subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, CODE + "/app/dnsproxy.py", cfg(listen="10.8.1.1", port=53, upstreams=["10.8.9.9"], encrypt="plain")])
        else: p = subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, "-I", HERE + "/../chrome24d/dnsfwd.py", "10.8.1.1", log, "use-application-dns.net=44.235.246.155"])
        time.sleep(1.5); prof = tempfile.mkdtemp(); open(prof + "/user.js", "w").write('user_pref("doh-rollout.home-region", "US");\nuser_pref("browser.search.region", "US");\nuser_pref("doh-rollout.enabled", true);\nuser_pref("datareporting.policy.dataSubmissionEnabled", false);\n')
        env = {k: v for k, v in os.environ.items() if k != "XDG_RUNTIME_DIR"}; b = subprocess.Popen(["ip", "netns", "exec", "cr", ff, "--headless", "--no-remote", "--profile", prof, "https://example.com/"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(100)
        conns = collections.Counter(re.findall(r"(\d+\.\d+\.\d+\.\d+):443", sh("ip", "netns", "exec", "cr", "ss", "-Htn").stdout)); sh("ip", "netns", "exec", "cr", "sh", "-c", ":"); b.terminate(); time.sleep(4); b.kill(); st = json.load(open(TMP + "/st")) if canary and os.path.exists(TMP + "/st") else {}
        pref = {k: v for k, v in re.findall(r'user_pref\("((?:doh-rollout|network\.trr)[^"]*)", ([^)]*)\)', open(prof + "/prefs.js").read() if os.path.exists(prof + "/prefs.js") else "")}
        print(f"RESULT firefox, {what}: сигнал спрошен {st.get('canary') if canary else heard(log, 'application-dns')}; настройки {pref}; спрошено имён {sum(heard(log).values())}, служебные {dict(heard(log, 'trr|doh|dns.*mozilla|cloudflare-dns|application'))}; соединения с 104.16/172.64 {sum(v for k, v in conns.items() if k.startswith(('104.16.', '172.64.', '162.159.')))}")
        p.kill(); f.kill(); time.sleep(1)
def echcut():
    """Правило по сайту добавлено, когда браузер запись HTTPS уже взял; соединения оборваны (как это делает панель) — когда сайт пойдёт по правилу"""
    lab(); log, f = fwd(); os.makedirs("/etc/netns/cr", exist_ok=True); open("/etc/netns/cr/resolv.conf", "w").write("nameserver 10.8.1.1\n")
    lst = TMP + "/l"; open(lst, "w").write("crypto.cloudflare.com\ndefo.ie\n"); dom = {"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}]]}, "clients": {}}
    base = dict(listen="10.8.1.1", port=53, upstreams=["10.8.9.9"], encrypt="plain"); path = cfg(**base); p = subprocess.Popen(["ip", "netns", "exec", "cr", sys.executable, CODE + "/app/dnsproxy.py", path]); time.sleep(1.5)
    new = TMP + "/new.json"; cfg(new, **base, dom=dom)
    for n in ("crypto.cloudflare.com", "defo.ie"):
        r = sh("dig", "+short", "@8.8.8.8", n, "HTTPS"); r2 = sh("dig", "+noall", "+answer", "@8.8.8.8", n, "HTTPS"); print("RESULT   запись HTTPS", n, "срок, с:", re.findall(r"\s(\d+)\s+IN\s+HTTPS", r2.stdout), "ech есть:", "ech=" in r.stdout)
    try:
        r = sh("ip", "netns", "exec", "cr", sys.executable, "-c", CH, json.dumps({"hosts": ["crypto.cloudflare.com"], "args": ["--disable-quic"], "then": f"cp {new} {path}; kill -HUP {p.pid}", "cut": "ss -K state established '( dport = :443 )' >/dev/null 2>&1", "wait": [int(x) for x in os.environ.get("ECHWAIT", "5,30,60,120,200,290,320,400").split(",")], "first": 3})); print("RESULT echcut:", r.stdout.strip() or r.stderr[-400:])
    finally: p.kill(); f.kill()
def popular():
    """У скольких сайтов есть ключи ECH: 400 популярных имён из списков v2fly"""
    ns = names(3000); n = ech_ = 0; ex = []
    async def go():
        nonlocal n, ech_
        p = D.Proxy(cfg(upstreams=["8.8.8.8", "1.1.1.1"], encrypt="doh")); sem = asyncio.Semaphore(12)
        async def one(x):
            nonlocal n, ech_
            async with sem: r = await p.resolve(q(x, 65), D.parse_query(q(x, 65)), "10.8.1.2")
            if r[3] & 15 == 0: n += 1; i = b"\x00\x05" in r[12 + len(q(x)) - 12:] and struct.unpack("!H", r[6:8])[0] and b"cloudflare-ech.com" in r; ech_ += bool(i); ex.append(x) if i and len(ex) < 12 else None
        await asyncio.gather(*(one(x) for x in ns[:1500]))
    asyncio.run(go()); print(f"RESULT popular: имён с ответом {n}, с ключами ECH {ech_} ({100 * ech_ / max(n, 1):.0f} %), например {ex}")
async def readme():
    """Ф2.6, Ф2.7: каждый сервер из README цифрами и записи h3:// — тем же кодом, в образе панели (OpenSSL с QUIC)"""
    print("RESULT OpenSSL с QUIC:", D.dohttp.h3_supported())
    ns = names(200) if os.path.isdir(TMP + "/dlc") else [f"{x}" for x in "google.com wikipedia.org github.com debian.org ya.ru vk.com habr.com baidu.com qq.com bbc.co.uk mozilla.org python.org kernel.org ubuntu.com gnu.org reddit.com nginx.org docker.com pypi.org openstreetmap.org".split()]
    DIG = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 77.88.8.8 77.88.8.1 94.140.14.14 208.67.222.222 1.12.12.12 223.5.5.5 223.6.6.6 185.222.222.222 178.22.122.100 185.51.200.2".split()
    H3 = ["h3://1.1.1.1/dns-query", "h3://8.8.8.8/dns-query", "h3://dns.google/dns-query#8.8.8.8", "h3://cloudflare-dns.com/dns-query#1.1.1.1", "h3://dns.alidns.com/dns-query#223.5.5.5", "h3://dns.adguard-dns.com/dns-query#94.140.14.14", "h3://dns.quad9.net/dns-query#9.9.9.9", "h3://common.dot.dns.yandex.net/dns-query#77.88.8.8"]
    async def go(p, n):
        t = time.monotonic(); r = await p.resolve(q(n), D.parse_query(q(n)), "10.8.1.2"); return r[3] & 15, time.monotonic() - t
    for s in DIG:
        row = []
        for enc in ("doh", "dot", "plain"):
            p = D.Proxy(cfg(upstreams=[s], encrypt=enc)); v = [await go(p, n) for n in ns[:8]] + await asyncio.gather(*(go(p, n) for n in ns[8:20])); ok = sum(x[0] in (0, 3) for x in v); w = sorted(x[1] for x in v)
            row.append(f"{enc} {ok}/20 {w[10] * 1000:.0f} мс" + ("" if ok == 20 else f" ({p.last_error})"))
        print(f"RESULT readme {s}: " + " | ".join(row))
    lst = TMP + "/all"; open(lst, "w").write("\n".join({n.rsplit(".", 1)[-1] for n in ns}) + "\n")
    for e in H3:
        p = D.Proxy(cfg(upstreams=["192.0.2.1"], encrypt="plain", dom={"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}, [e]]]}, "clients": {}})); v = [await go(p, n) for n in ns[:8]] + await asyncio.gather(*(go(p, n) for n in ns[8:20])); w = sorted(x[1] for x in v); ok = sum(x[0] in (0, 3) for x in v)
        print(f"RESULT readme {e}: {ok}/20 {w[10] * 1000:.0f} мс" + ("" if ok == 20 else f" ({p.last_error})"))
    for e in ("h3://192.0.2.7/dns-query", "tls://192.0.2.7", "https://192.0.2.7/dns-query"):      # мёртвая первая, живая вторая
        p = D.Proxy(cfg(upstreams=["192.0.2.1"], encrypt="plain", dom={"lists": {"l": lst}, "policies": {"p_global": [[["l"], {"mark": 0, "tcp": False}, [e, "https://dns.google/dns-query#8.8.8.8"]]]}, "clients": {}})); v = []
        for n in ns[:12]: v.append(await go(p, n)); await asyncio.sleep(.5)
        print(f"RESULT readme первая запись {e.split('/')[0]} молчит, вторая отвечает: ждали, с {[round(x[1], 1) for x in v]}, коды {sorted({x[0] for x in v})}")
for w in sys.argv[2:]:
    f = globals()[w]; print("=====", w, "—", f.__doc__)
    try: r = f(); asyncio.run(r) if asyncio.iscoroutine(r) else None
    except Exception as e:
        import traceback; traceback.print_exc(); print("RESULT ОШИБКА ПРИБОРА", w, type(e).__name__, e)
os._exit(0)
