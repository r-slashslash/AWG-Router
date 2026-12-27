"""Прибор части 2а: настоящий движок, настоящие правила nft, sniproxy.py и socksout.py в своей сети ядра (основа — HandRoad выпуска).
unshare -n python3 lab2a.py <папка кода> <сценарий>…   — печатает, что увидел клиент и каким путём (подпись сайта: DIRECT, PROXY — выход 1, TWO — выход 2)."""
import contextlib, json, os, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time
ROOT = sys.argv[1]
os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x", AWGR_S31F_INNER="1", AWGR_S31G_INNER="1")
os.environ.setdefault("RUN_DIR", tempfile.mkdtemp())
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]
import test_v127_s31g as g, test_v127_s31f as f
from app import config, domains, lists, nftgen, system
from app.engine import sni, common
NAME, HELLO, OTHER, SITE, SITE2 = g.NAME, g.HELLO, g.OTHER, f.SITE, f.SITE2
Base = g.real_case()

def tls(name):
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    c = ssl.create_default_context().wrap_bio(i, o, server_hostname=name)
    with contextlib.suppress(ssl.SSLWantReadError): c.do_handshake()
    return o.read()

def way(b):
    return b.split(b" ")[0].decode() if b else "пусто"

LAST = threading.local(); ASK = []; DUMP = os.environ.get("DUMP", "/tmp/dump2a.txt")

class Lab(Base):
    def runTest(self): pass
    def go(self, s, data, wait=5):
        s.settimeout(wait); t = time.monotonic()
        try:
            if data: s.sendall(data)
            r = s.recv(65536); LAST.raw = (data[:90], r[:110]); r = way(r) if r else "КОНЕЦ"
        except TimeoutError: r = "молчит"
        except OSError as e: r = "ОБРЫВ " + type(e).__name__
        return f"{r} ({time.monotonic()-t:.2f} с)"
    def one(self, data, ip=SITE, port=443, wait=5, pause=0):
        try: s = self.dial(ip, port, timeout=5)
        except OSError as e: return "НЕ ОТКРЫЛОСЬ " + type(e).__name__
        time.sleep(pause)
        try: return self.go(s, data, wait)
        finally: s.close()

    # ---- сценарии
    def silent(self):
        "Г1/П19: соединение открыто заранее, имя названо позже"
        st = self.st(default="direct"); self.ready(st)
        print("  контроль, сразу:            ", self.one(HELLO), "| чужой сайт:", self.one(OTHER))
        for p in (1, 2.5, 3.3, 5):
            print(f"  имя через {p} с:              HTTP {self.one(HELLO, pause=p)} | HTTPS {self.one(tls(NAME), pause=p)}")
    def port80(self):
        "Г2/П37: на порту 80 не HTTP"
        self.net.run(lambda: [self.serve("DIRECT", (a, 80)) for a in (SITE, SITE2)])
        kinds = {"случайные байты (Telegram)": os.urandom(64).replace(b"\r", b"x"), "SSH": b"SSH-2.0-OpenSSH_9.6\r\n",
                 "TURN": bytes.fromhex("000100002112a442") + bytes(12), "OpenVPN": bytes.fromhex("000e38") + bytes(13), "TLS с чужим именем": tls("x.example")}
        for title, rule in (("правила по сайту нет", {"enabled": False}), ("правило по сайту есть", {})):
            st = self.st(default="direct", rule=rule); self.ready(st)
            print(" ", title)
            for k, d in kinds.items(): print(f"    {k:28} порт 80: {self.one(d, port=80):32} порт 443: {self.one(d)}")
    def fakesni(self):
        "Г3: имя сайта из списка, а адрес свой (MTProxy fake TLS, Reality): SITE2 — «прокси клиента»"
        for to in ("up:u2", "direct"):
            st = self.st(default="direct", to=to); st["routing"]["rules"].pop(); self.ready(st); self.two.asked.clear()
            print(f"  сайт из списка → {to}: ответил {self.one(tls(NAME), ip=SITE2)}; выход 2 просили открыть {[a[1:] for a in self.two.asked if a[0]==1 and a[2]==443]}")
    def own(self):
        "Г5: сайт на самом сервере — кого он видит"
        def srv():
            s = socket.create_server((f.PUB, 443)); self.stack.callback(s.close)
            def loop():
                with contextlib.suppress(OSError):
                    while True:
                        c, a = s.accept(); c.settimeout(5)
                        with contextlib.suppress(OSError): c.recv(65536); c.sendall(a[0].encode() + b" ")
                        c.close()
            threading.Thread(target=loop, daemon=True).start()
        srv()
        for title, rule in (("без правила по сайту", {"enabled": False}), ("с правилом", {})):
            st = self.st(default="direct", rule=rule); self.ready(st)
            print(f"  {title}: сервер видит клиента с адреса", self.one(OTHER, ip=f.PUB))
    def crash(self):
        "Г11: посредник падает сразу после запуска"
        for strict in (False, True):
            st = self.st(default="direct"); st["routing"]["strict"] = strict; self.ready(st)
            print(f"  строго={strict}: до:", self.one(HELLO))
            for n in range(2):
                if self.e.sni is None: print("    посредника нет, ждёт паузу"); break
                self.e.sni.proc.kill(); self.e.sni.proc.wait()
                a = self.one(HELLO)
                self.e._pol_memo = None
                sn = self.e._sync_sni(self.e.target, st); 
                strictnow = self.e.strict_blocked(st, sn)
                self.e._put_rules(self.e.target, st, os.path.join(common.RUN_DIR, "ruleset.nft"), self.e.build_ruleset(self.e.target, st, sn, sni_wait=self.e._sni_wait))
                print(f"    упал {n+1}-й раз: до прохода {a}; после прохода {self.one(HELLO)}; состояние {self.e.sni_state.get('state')} {getattr(self.e.sni_state.get('error'),'key','')} блок «строго»: {strictnow}")
            self.e._sni_retry = 0.0; self.e._stop_sni()
    def flood(self):
        "Г15: один клиент открывает тысячи пустых соединений — что у другого запроса"
        st = self.st(default="direct"); self.ready(st)
        def lat(n=20):
            v = []
            for _ in range(n):
                t = time.monotonic(); r = self.one(OTHER); v.append(((time.monotonic() - t) * 1000, r.split()[0]))
            v.sort(); return f"медиана {v[len(v)//2][0]:.0f} мс, худшее {v[-1][0]:.0f} мс, пути {sorted({x[1] for x in v})}"
        print("  покой:", lat()); socks = []
        def many(n):
            for _ in range(n):
                s = socket.socket(); s.setblocking(False)
                with contextlib.suppress(OSError): s.connect((SITE, 443))
                socks.append(s)
        import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
        for n in (1000, 5000):
            t = time.monotonic(); self.cli.run(lambda: many(n)); print(f"  +{n} пустых за {time.monotonic()-t:.1f} с:", lat())
            time.sleep(3.5); print("    через 3,5 с (все пошли «по адресам»):", lat())
            rss = [l for l in open(f"/proc/{self.e.sni.proc.pid}/status") if "VmRSS" in l][0].split()[1]
            print("    память посредника, МБ:", int(rss)//1024, " дескрипторов:", len(os.listdir(f"/proc/{self.e.sni.proc.pid}/fd")), json.dumps({k: v for k, v in (self.e.sni_stats() or {}).items() if k in ("conns","active","errors","no_name")}))
        for s in socks: s.close()
        time.sleep(1); print("  закрыл все:", lat())
    def loss(self):
        "Г1: обычный HTTPS на плохой связи — ClientHello теряется, а не «клиент молчал»"
        import asyncio, collections
        N = int(os.environ.get("N", 1500)); data = tls(NAME)
        st = self.st(default="direct"); self.ready(st)
        async def one(sem, res):
            async with sem:
                loop = asyncio.get_running_loop(); s = socket.socket(); s.setblocking(False)
                try:
                    await asyncio.wait_for(loop.sock_connect(s, (SITE, 443)), 30); await loop.sock_sendall(s, data)
                    r = await asyncio.wait_for(loop.sock_recv(s, 65536), 60); res[way(r)] += 1
                except (OSError, asyncio.TimeoutError) as e: res["ошибка " + type(e).__name__] += 1
                finally: s.close()
        async def many(res):
            sem = asyncio.Semaphore(100); await asyncio.gather(*(one(sem, res) for _ in range(N)))
        import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
        for p in map(int, os.environ.get('P', '0,10,20,30').split(',')):
            r = subprocess.run(["nft", "-f", "-"], input=f"table ip loss {{\n}}\ndelete table ip loss\ntable ip loss {{\nchain c {{\n type filter hook prerouting priority -400;\n iifname \"awg0\" numgen random mod 100 < {p} drop\n}}\n}}\n" if p else "table ip loss {\n}\n", text=True, capture_output=True); assert not r.returncode, r.stderr
            res = collections.Counter(); self.cli.run(lambda: asyncio.run(many(res)))
            print(f"  потери от клиента {p} %: {dict(res)}", flush=True)
    def http_site(self, label, log):
        "HTTP/1.1 с keep-alive: пишет, каким путём пришёл запрос и сколько соединение молчало до него"
        def run(c, to=None):
            t0 = time.monotonic(); buf = b""; first = True
            with c, contextlib.suppress(OSError):
                c.settimeout(60)
                while True:
                    while b"\r\n\r\n" not in buf:
                        d = c.recv(65536)
                        if not d: return
                        buf += d
                    head, _, buf = buf.partition(b"\r\n\r\n"); lines = head.decode("latin1").split("\r\n")
                    host = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("host:")), "?")
                    path = lines[0].split(" ")[1]
                    log.append((label, host, path, round(time.monotonic() - t0, 2), first)); first = False
                    if path.startswith("/p"):
                        body = b"<html><body>" + label.encode() + b"<img src=/i1.png><img src=/i2.png><script src=/s.js></script></body></html>"; typ = b"text/html"
                    else: body = b"var a=1;"; typ = b"text/javascript"
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + typ + b"\r\nCache-Control: no-store\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        return run
    def chrome(self):
        "Г1: настоящий Chrome и сайт по HTTP из списка: открывает ли он соединения впрок и что по ним уходит"
        log = []
        def listen(ip):
            s = socket.create_server((ip, 80), backlog=64); self.stack.callback(s.close); h = self.http_site("DIRECT", log)
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=h, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(lambda: [listen(a) for a in (SITE, SITE2)])
        h2, old = self.http_site("TWO", log), self.two.site
        self.two.site = lambda c, to: (g.e31.Proxy.hello(c), h2(c)) if to[1] == 80 else old(c, to)
        st = self.st(default="direct"); st["routing"]["rules"].pop(); self.ready(st)
        # задержка до сайта: 60 мс туда — как у людей; у посредника она не видна (соединение принимает он)
        prof = tempfile.mkdtemp(); script = os.path.join(prof, "go.js")
        gaps = [float(x) for x in os.environ.get("GAPS", "1,4,6,8,4,9,5,7,4,6").split(",")]
        open(script, "w").write("""
const {chromium}=require('/opt/node22/lib/node_modules/playwright');
(async()=>{const c=await chromium.launchPersistentContext(process.argv[2]+'/u',{executablePath:'/usr/bin/google-chrome',headless:true,args:['--no-sandbox','--host-resolver-rules=MAP * %s','--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstBalancedModeAutoEnable','--no-proxy-server']});
const p=await c.newPage(); let n=0;
for(const g of %s){ try{await p.goto('http://%s/p'+(n++),{timeout:15000});}catch(e){console.log('ERR '+e.message.split('\\n')[0]);} await p.waitForTimeout(g*1000);}
await c.close();})();""" % (SITE, json.dumps(gaps), NAME))
        r = subprocess.run(["nsenter", f"--net=/proc/{self.cli.p.pid}/ns/net", "node", script, prof], capture_output=True, text=True, timeout=300)
        print("  Chrome:", (r.stdout + r.stderr[-400:]).strip() or "без ошибок")
        import collections
        print("  запросов к", NAME, "по путям:", dict(collections.Counter(x[0] for x in log if x[1] == NAME)))
        for x in log:
            if x[0] == "DIRECT" and x[1] == NAME: print("   МИМО ПРАВИЛА:", x)
        print("  соединения, молчавшие дольше 1 с до первого запроса:", [x for x in log if x[4] and x[3] > 1][:12])
        time.sleep(1); print("  посредник:", {k: v for k, v in json.load(open(sni.SNI_STATS)).items() if k in ("conns", "no_name", "matched", "partial", "errors")})
    def idle(self):
        "Г4: соединение молчит 17 минут (SSH, уведомления, долгий опрос на 443)"
        st = self.st(default="direct"); self.ready(st)
        with_ = self.dial(SITE, 443, timeout=5); print("  открыто через посредника:", self.go(with_, OTHER), flush=True)
        st2 = self.st(default="direct", rule={"enabled": False})
        t0 = time.monotonic(); state = None
        while time.monotonic() - t0 < 1050:
            time.sleep(10)
            i = struct.unpack("B", with_.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1))[0]
            if i != 1 and state is None: state = time.monotonic() - t0; print(f"  через посредника: соединение кончилось на {state:.0f}-й секунде", flush=True); break
        print("  жив:", state is None, flush=True)
    def idle0(self):
        "то же без правила по сайту"
        st = self.st(default="direct", rule={"enabled": False}); self.ready(st)
        s = self.dial(SITE, 443, timeout=5); print("  открыто мимо посредника:", self.go(s, OTHER), flush=True)
        time.sleep(1050); print("  через 17,5 минут:", self.go(s, OTHER))
    def edits(self):
        "Правила меняют под нагрузкой: новые соединения — только прежним или новым путём, открытые — закрыты ровно те, чей путь стал другим"
        import random
        rnd = random.Random(int(os.environ.get("SEED", 1))); N = int(os.environ.get("N", 60))
        names = [f"s{i}.example" for i in range(6)]; ips = [SITE, SITE2]
        ld = os.path.dirname(domains.path_for("x")); 
        import itertools; uniq = itertools.count()
        def mk():
            rules, ls = [], []
            for k in (next(uniq) for _ in range(rnd.randint(0, 4))):
                if rnd.random() < .7:
                    lid = f"d{k}"; ls.append({"id": lid, "kind": "domains"}); open(domains.path_for(lid), "w").write("\n".join(rnd.sample(names, rnd.randint(1, 3))) + "\n")
                    doms = True
                else:
                    lid = f"c{k}"; ls.append({"id": lid, "kind": "cidrs"}); open(lists.path_for(lid), "w").write(rnd.choice(ips) + "/32\n")
                rules.append({"id": f"r{k}", "lists": [lid], "outbound": rnd.choice(["up:u1", "up:u2", "direct", "block"]), "enabled": rnd.random() < .85})
            return rules, ls, rnd.choice(["up:u1", "up:u2", "direct", "block"])
        def apply(cur):
            rules, ls, dflt = cur
            st = f.state([f.up(1, self.proxy.port), f.up(2, self.two.port)], dflt, rules); st["lists"] = ls + [{"id": "n1", "kind": "cidrs"}]; self.last = st; return st
        def files(cur):
            return {l["id"]: open((domains if l["kind"] == "domains" else lists).path_for(l["id"])).read().split() for l in cur[1]}
        def want(cur, fl, name, ip):
            kinds = {l["id"]: l["kind"] for l in cur[1]}
            for kind, val in (("domains", name), ("cidrs", ip + "/32")):
                for r in cur[0]:
                    if r["enabled"] and kinds[r["lists"][0]] == kind and val in fl[r["lists"][0]]: return r["outbound"]
            return cur[2]
        lab = {"direct": "DIRECT", "up:u1": "PROXY", "up:u2": "TWO", "block": "-"}
        import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
        def cid(lid):
            with contextlib.suppress(OSError): return open(lists.path_for(lid)).read().split()
            return [SITE2 + "/32"] if lid == "n1" else []
        self.e._cidrs = cid
        cur = mk(); fl = files(cur); st = apply(cur); self.ready(st)
        stop, seen = [False], []; phase = [("st", cur, fl)]; plog = phase[:]
        def load(i):
            r = random.Random(i)
            while not stop[0]:
                n, ip = r.choice(names), r.choice(ips); a = list(phase); 
                t = time.monotonic(); w = self.one(tls(n) if r.random() < .5 else b"GET / HTTP/1.1\r\nHost: " + n.encode() + b"\r\n\r\n", ip=ip, wait=4).split()[0]
                b = list(phase); ok = {lab[want(c, l, n, ip)] for _, c, l in plog[next(i for i, x in enumerate(plog) if x is a[0]):max(i for i, x in enumerate(plog) if x is b[-1]) + 1]}       # SYN повторяется секунды: и промежуточные правки
                if w in ("DIRECT", "PROXY", "TWO"):
                    if w not in ok: ASK.append((round(time.time(), 3), n, ip, w, sorted(ok), "TWO просили:", list(self.two.asked)[-6:], "PROXY просили:", list(self.proxy.asked)[-6:]))
                    if w not in ok and not os.path.exists(DUMP):
                        with open(DUMP, "w") as fd:
                            fd.write(f"{time.time():.3f} k={kk[0]} {n} {ip} {w} {sorted(ok)}\n== sni.json\n{open(sni.SNI_CONF).read()}\n== log\n{open(os.path.join(common.LOG_DIR, 'sniproxy.log')).read()[-900:]}\n== nft\n")
                            fd.write(self.e.target.ns(["nft", "list", "table", "ip", "awgr"], check=False).stdout + "\n== conntrack\n" + (open("/proc/net/nf_conntrack").read() if os.path.exists("/proc/net/nf_conntrack") else "нет"))
                            fd.write("\n== ip rule\n" + str(self.e._ip_rules(self.e.target)))
                    if w not in ok: seen.append(("ЧУЖОЙ ПУТЬ", n, ip, w, sorted(ok), f"k={kk[0]} фаз до/после {len(a)}/{len(b)} +{time.monotonic()-kk[1]:.2f} с от начала правки, шло {time.monotonic()-t:.2f} с", getattr(LAST, 'raw', None)))
                elif len(a) == len(b) == 1 and a[0] is b[0] and ok != {"-"}: seen.append(("не открылось в покое", n, ip, w, sorted(ok)))
                cnt[w] = cnt.get(w, 0) + 1; time.sleep(.02)
        cnt = {}; kk = [-1, time.monotonic()]; hist = []; ths = [threading.Thread(target=load, args=(i,), daemon=True) for i in range(int(os.environ.get('LOAD', 4)))]
        for t in ths: t.start()
        wrong = {"закрыто зря": 0, "не закрыто": 0}; closed = kept = 0; det = []; zz = {}
        for k in range(N):
            time.sleep(.3)
            opened = []
            for n in names:
                for ip in ips:
                    try: s = self.dial(ip, 443, timeout=4); s.sendall(b"GET / HTTP/1.1\r\nHost: " + n.encode() + b"\r\n\r\n"); w = way(s.recv(65536))
                    except OSError: continue
                    opened.append((n, ip, w, s))
            old, ofl, ost = cur, fl, st; kk[:] = [k, time.monotonic()]
            if rnd.random() < .3:                                   # только содержимое списка (автообновление)
                cur = (old[0], old[1], old[2])
                for l in cur[1]:
                    if l["kind"] == "domains" and rnd.random() < .6: open(domains.path_for(l["id"]), "w").write("\n".join(rnd.sample(names, rnd.randint(1, 3))) + "\n")
                fl = files(cur); phase.append(("new", cur, fl)); plog.append(phase[-1]); st = ost
            else:
                keep = {p: open(p).read() for l in old[1] for p in [(domains if l["kind"] == "domains" else lists).path_for(l["id"])]}
                cur = mk(); fl = files(cur); phase.append(("new", cur, fl)); plog.append(phase[-1]); st = apply(cur)
                self.e.note_change(ost, st)
            med0 = self.e.sni
            self.step(st); time.sleep(.5); self.step(st); time.sleep(.6)
            med1 = self.e.sni; phase.pop(0); hist.append((old, ofl, cur, fl, bool(med0), bool(med1)))
            for n, ip, w, s in opened:
                a, b = want(old, ofl, n, ip), want(cur, fl, n, ip)
                stt = struct.unpack("B", s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1))[0]; alive = stt == 1; why = f"состояние {stt}"
                if alive:
                    s.settimeout(3)
                    try: s.sendall(b"x"); alive = bool(s.recv(100)); why = "конец"
                    except OSError as e: alive = False; why = repr(e)
                closed += not alive; kept += alive
                if a != b and alive and not med0 and med1: wrong["Я1а.04"] = wrong.get("Я1а.04", 0) + 1; continue
                if a != b and alive: wrong["не закрыто"] += 1; det.append(("не закрыто", n, ip, a, b, w, k, f"посредник {bool(med0)}→{bool(med1)}")); zz.setdefault(k, (old, ofl, cur, fl))
                byaddr = lambda c, l: want(c, {k: ([] if k[0] == "d" else v) for k, v in l.items()}, n, ip)
                if w == "пусто": continue
                if a == b and not alive and med0 and med1 is None: wrong["посредник ушёл"] = wrong.get("посредник ушёл", 0) + 1; continue
                if a == b and not alive and med0 is None and byaddr(old, ofl) != byaddr(cur, fl): wrong["по адресу путь другой"] = wrong.get("по адресу путь другой", 0) + 1; continue
                if a == b and not alive: wrong["закрыто зря"] += 1; det.append(("закрыто зря", n, ip, a, b, w, k, why)); zz.setdefault(k, (old, ofl, cur, fl))
                s.close()
        stop[0] = True; time.sleep(4.5)
        for x in ASK[:8]: print('    СПРОСИЛИ', x)
        print(f"  правок {N}, соединений под нагрузкой {sum(cnt.values())} {cnt}; открытых: закрыто {closed}, живо {kept}; ошибок {wrong}")
        import collections
        print("  нарушения:", dict(collections.Counter(x[0] for x in seen))); [print("   ", x) for x in seen[:8]]
        sh = lambda c, l: [(r['lists'][0], r['outbound'], r['enabled'], l[r['lists'][0]]) for r in c[0]] + ['иначе ' + c[2]]
        if os.environ.get('HIST'):
            for j, h in enumerate(hist): print(f'    [{j}] → {sh(*h[2:4])}')
        for k in sorted({int(x[5].split('=')[1].split()[0]) for x in seen if len(x) > 5})[:4]:
            for j in range(k - 3, k + 2):
                if 0 <= j < len(hist): print(f'    правка {j}: {sh(*hist[j][:2])} → {sh(*hist[j][2:4])}, посредник {hist[j][4:]}')
        [print("   ", x) for x in det[:14]]
        for k, (o, ofl, c, cfl) in list(zz.items())[:6]: print(f"    [{k}] было {[(r['lists'][0], r['outbound'], r['enabled'], ofl[r['lists'][0]]) for r in o[0]]} иначе {o[2]}\n        стало {[(r['lists'][0], r['outbound'], r['enabled'], cfl[r['lists'][0]]) for r in c[0]]} иначе {c[2]}")
    def quiet(self):
        "Почему закрыто зря: те же настройки, проход за проходом"
        for title, dom in (("правила по сайту нет", False), ("правило по сайту есть", True)):
            rules = [{"id": "r0", "lists": ["n1"], "outbound": "up:u1", "enabled": True}, {"id": "r1", "lists": ["yt"], "outbound": "up:u2", "enabled": dom}]
            st = f.state([f.up(1, self.proxy.port), f.up(2, self.two.port)], "up:u1", rules); st["lists"].append({"id": "yt", "kind": "domains"}); self.last = st; self.ready(st)
            ss = [(ip, self.dial(ip, 443, timeout=4)) for ip in (SITE, SITE2)]
            print(" ", title, [self.go(s, OTHER) for _, s in ss])
            for k in range(4):
                self.step(st); time.sleep(.4)
                print("    проход", k, [(ip, struct.unpack("B", s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1))[0], self.go(s, b"x")) for ip, s in ss])
            st2 = f.state([f.up(1, self.proxy.port), f.up(2, self.two.port)], "up:u1", [rules[0], {**rules[1], "enabled": dom}]); st2["lists"] = st["lists"]; self.last = st2
            print("    note_change:", self.e.note_change(st, st2)); self.step(st2); time.sleep(.4); print("    после пустой правки", [self.go(s, b"x") for _, s in ss])
        print("  события:", [c.args[1].key for c in self.e.event.call_args_list][:10])
    def zrya(self):
        "Случай [1] из edits без нагрузки"
        import logging; logging.basicConfig(level=logging.INFO, format="      журнал: %(message).200s")
        self.e._cidrs = lambda lid: open(lists.path_for(lid)).read().split() if lid != "n1" else [SITE2 + "/32"]
        for lid, ip in (("c0", SITE), ("c1", SITE2)): open(lists.path_for(lid), "w").write(ip + "/32\n")
        open(domains.path_for("d2"), "w").write("s4.example\n")
        R = [("c0", "block", True), ("c1", "up:u1", True), ("d2", "up:u1", False)]
        def mk(R, dflt="up:u1"):
            st = f.state([f.up(1, self.proxy.port), f.up(2, self.two.port)], dflt, [{"id": f"r{i}", "lists": [l], "outbound": o, "enabled": en} for i, (l, o, en) in enumerate(R)])
            st["lists"] = [{"id": l, "kind": "domains" if l[0] == "d" else "cidrs"} for l in ("c0", "c1", "d2", "n1")]; self.last = st; return st
        st = mk(R); self.ready(st)
        for title, edit in (("ничего", lambda: st), ("сменился список выключенного правила", lambda: (open(domains.path_for("d2"), "w").write("s1.example\n"), st)[1]),
                            ("по умолчанию direct, у SITE2 правило то же", lambda: mk(R, "direct")), ("правило SITE2 убрали, по умолчанию up:u1", lambda: mk(R[:1]))):
            s = self.dial(SITE2, 443, timeout=4); a = self.go(s, b"GET / HTTP/1.1\r\nHost: s0.example\r\n\r\n")
            new = edit(); ch = self.e.note_change(st, new) if new is not st else None
            self.step(new); time.sleep(.5); b = self.go(s, b"x"); self.step(new); time.sleep(.6); print(f"  {title}: {a} → {b} → {self.go(s, b'x')} (note_change {ch})", flush=True); st = new
    def blink(self):
        "Выход правила лёг и вернулся (резерв «Напрямую», «По умолчанию» — «Напрямую»): что с соединениями ДРУГИХ сайтов"
        for fb in ("direct", "block", "up:u2"):
            st = f.state([f.up(1, self.proxy.port, fallback=fb), f.up(2, self.two.port)], "direct", [{"id": "r1", "lists": ["yt"], "outbound": "up:u1", "enabled": True}])
            st["lists"].append({"id": "yt", "kind": "domains"}); self.last = st; self.ready(st)
            o = self.dial(SITE2, 443, timeout=4); y = self.dial(SITE, 443, timeout=4)
            print(f"  резерв {fb}: чужой сайт {self.go(o, OTHER)}, сайт правила {self.go(y, HELLO)}, посредник {'есть' if self.e.sni else 'нет'}")
            old, self.e._down = getattr(self.e, "_down", None), None
            import unittest.mock as m
            real = self.e._update_health
            def dead(t, st):
                real(t, st); h = self.e.health.get("u1") or {}; h.update(healthy=False, state="down"); self.e.health["u1"] = h
            self.e._update_health = dead
            for _ in range(2): self.step(st); time.sleep(.4)
            print(f"    выход лёг:     чужой сайт, открытое — {self.go(o, b'x')}, новое — {self.one(OTHER, SITE2)}; сайт правила, новое — {self.one(HELLO)}; посредник {'есть' if self.e.sni else 'НЕТ'}")
            o2 = self.dial(SITE2, 443, timeout=4); self.go(o2, OTHER)
            self.e._update_health = real
            for _ in range(2): self.step(st); time.sleep(.4)
            print(f"    выход вернулся: чужой сайт, открытое — {self.go(o2, b'x')}; сайт правила, новое — {self.one(HELLO)}; посредник {'есть' if self.e.sni else 'НЕТ'}")
    def blink2(self):
        "Обычный каскад: «По умолчанию» — выход 1 (резерв «Напрямую»), сайты страны — «Напрямую»; выход моргает — что у сайтов страны"
        st = f.state([f.up(1, self.proxy.port, fallback="direct")], "up:u1", [{"id": "r1", "lists": ["yt"], "outbound": "direct", "enabled": True}])
        st["lists"].append({"id": "yt", "kind": "domains"}); self.last = st; self.ready(st); real = self.e._update_health
        def dead(t, s): real(t, s); self.e.health["u1"] = {**(self.e.health.get("u1") or {}), "healthy": False, "state": "down"}
        o = self.dial(SITE, 443, timeout=4); print("  сайт страны (правило «Напрямую»):", self.go(o, HELLO), "| иностранный:", self.one(OTHER))
        self.e._update_health = dead; self.step(st); time.sleep(.4)
        print("  выход лёг: открытое соединение с сайтом страны —", self.go(o, b"x"), "| новое —", self.one(HELLO), "| посредник", "есть" if self.e.sni else "НЕТ")
    def zrya2(self):
        "Правка: сайт шёл выходом 1 по правилу, теперь — тем же выходом 1 «По умолчанию»: рвётся ли"
        import logging; logging.basicConfig(level=logging.INFO, format="      журнал: %(message).200s")
        def mk(names, out, dflt):
            open(domains.path_for("d0"), "w").write("\n".join(names) + "\n")
            st = f.state([f.up(1, self.proxy.port), f.up(2, self.two.port)], dflt, [{"id": "r0", "lists": ["d0"], "outbound": out, "enabled": True}])
            st["lists"].append({"id": "d0", "kind": "domains"}); self.last = st; return st
        H = lambda n: b"GET / HTTP/1.1\r\nHost: " + n + b"\r\n\r\n"
        for title, a, b in (("список и выход правила и «По умолчанию» разом", (["s3.example"], "up:u1", "block"), (["s5.example"], "block", "up:u1")),
                            ("только «По умолчанию»: блок → выход 1, сайт в правиле", (["s3.example"], "up:u1", "block"), (["s3.example"], "up:u1", "up:u2")),
                            ("сайт не из правила: «По умолчанию» то же, правило другое", (["s5.example"], "up:u2", "up:u1"), (["s5.example"], "direct", "up:u1")),
                            ("сайт не из правила: добавлен в правило с тем же выходом", (["s5.example"], "up:u1", "up:u1"), (["s3.example", "s5.example"], "up:u1", "direct"))):
            st = mk(*a); self.ready(st); s = self.dial(SITE2, 443, timeout=4); r0 = self.go(s, H(b"s3.example")); m0 = bool(self.e.sni)
            new = mk(*b); ch = self.e.note_change(st, new); self.step(new); time.sleep(.6); r1 = self.go(s, b"x"); self.step(new); time.sleep(.4)
            print(f"  {title}: {r0} → {r1}; посредник был {m0}, стал {bool(self.e.sni)}, note_change {ch}", flush=True)
        try: print(open(os.path.join(common.LOG_DIR, "sniproxy.log")).read()[-700:])
        except OSError as e: print(e)
    def empty(self):
        "Г17: у правила пустой, пропавший или нечитаемый список"
        p = domains.path_for("yt"); self.e.strict_on = False; self.e._quic_nft = False
        for title, act in (("полный", lambda: None), ("пустой файл", lambda: open(p, "w").close()), ("файла нет", lambda: os.unlink(p)), ("не UTF-8", lambda: open(p, "wb").write(b"\xff\xfe\x00video\n"))):
            act(); st = self.st(default="direct"); 
            try: self.ready(st); r = self.one(HELLO)
            except BaseException as e: r = "ПРОХОД УПАЛ " + repr(e)[:200]
            print(f"  список {title}: сайт из правила — {r}; чужой {self.one(OTHER)}; посредник: {(self.e.sni_view() or {}).get('state')} {(self.e.sni_view() or {}).get('error')}")
        print("  журнал:", open(os.path.join(common.LOG_DIR, "sniproxy.log")).read()[-500:])
    def ownacct(self):
        "Г14: клиент качает с самого сервера — на чей счёт пишется"
        def srv():
            s = socket.create_server((f.PUB, 443)); self.stack.callback(s.close)
            def loop():
                with contextlib.suppress(OSError):
                    while True:
                        c, a = s.accept(); c.recv(65536); c.sendall(b"y" * 5_000_000); c.close()
            threading.Thread(target=loop, daemon=True).start()
        srv(); st = self.st(default="up:u1"); self.ready(st)
        s = self.dial(f.PUB, 443, timeout=5); s.sendall(OTHER); n = 0
        while d := s.recv(1 << 20): n += len(d)
        time.sleep(1); self.e.sni.proc.terminate(); self.e.sni.proc.wait(5); self.e._sni_account(); self.step(st)
        print(f"  скачано с самого сервера {n/1e6:.1f} МБ; записано выходам:", {k: [round(x/1e6, 2) for x in v["total"]] for k, v in self.e.traffic.outs.items()})
    def limchg(self):
        "Предел скорости правила по сайту: поставили, подняли и сняли посреди загрузки; сколько на самом деле"
        self.e._rlim_ok = None
        def srv():
            s = socket.create_server((SITE, 80)); self.stack.callback(s.close)
            def run(c):
                with c, contextlib.suppress(OSError):
                    c.recv(65536)
                    while True: c.sendall(bytes(65536))
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=run, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(srv); old_site = self.two.site
        self.two.site = lambda c, to: self.stream(c, to) if to[1] == 80 else old_site(c, to)
        def speed(s, t=2.0):
            n, a = 0, time.monotonic(); s.settimeout(3)
            try:
                while time.monotonic() - a < t: 
                    d = s.recv(1 << 18); n += len(d)
                    if not d: return "конец"
            except OSError as e: return type(e).__name__
            return f"{n * 8 / t / 1e6:.0f}"
        for to in ("direct", "up:u2"):
            row = []
            def mk(rate): st = self.st(default="direct", to=to, rule={"rate_down": rate} if rate else None); return st
            st = mk(None); self.ready(st); s = self.dial(SITE, 80, timeout=4); s.sendall(HELLO); row.append(("без предела", speed(s)))
            for rate in (8.0, 40.0, None):
                new = mk(rate); ch = self.e.note_change(st, new); 
                for _ in range(3): self.step(new); time.sleep(.3)
                st = new; o = speed(s); s2 = self.dial(SITE, 80, timeout=4); s2.sendall(HELLO); speed(s2, 1.2); row.append((f"предел {rate} Мбит/с (сменился путь: {ch})", "начатая", o, "новая", speed(s2))); s.close(); s = s2
            s.close(); print(f"  сайт → {to}, Мбит/с:"); [print("    ", *r) for r in row]
    def limaddr(self):
        "Предел правила по адресам поставили посреди загрузки: без посредника и с ним"
        self.e._rlim_ok = None
        def srv():
            s = socket.create_server((SITE2, 80)); self.stack.callback(s.close)
            def run(c):
                with c, contextlib.suppress(OSError):
                    c.recv(65536)
                    while True: c.sendall(bytes(65536))
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=run, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(srv)
        def speed(s, t=2.0):
            n, a = 0, time.monotonic(); s.settimeout(3)
            while time.monotonic() - a < t: n += len(s.recv(1 << 18))
            return f"{n * 8 / t / 1e6:.0f}"
        for title, dom in (("посредника нет", False), ("посредник есть (у клиента есть правило по сайтам)", True)):
            def mk(rate):
                st = self.st(default="direct", rule={"enabled": dom}); 
                if rate: st["routing"]["rules"][1]["rate_down"] = rate
                return st
            st = mk(None); self.ready(st); s = self.dial(SITE2, 80, timeout=4); s.sendall(OTHER); a = speed(s)
            st = mk(8.0)
            for _ in range(3): self.step(st); time.sleep(.3)
            speed(s, 1.5); b = speed(s); s2 = self.dial(SITE2, 80, timeout=4); s2.sendall(OTHER); speed(s2, 1.2); print(f"  {title}: до {a}, поставили 8 Мбит/с — начатая {b}, новая {speed(s2)}"); s.close(); s2.close()
    def reuse(self):
        "Порт соединения посредника занят записью прежнего (10 с после сброса со стороны сайта или программы выходов): новое соединение едет прежней дорогой"
        fix = os.environ.get("FIX")
        real = nftgen.generate
        if fix:                                                         # проба исправления: SYN дорогу не наследует — выбирается заново
            import app.engine.routes as R
            def gen(*a, **k): return real(*a, **k).replace("0xe0ff ct state established ct mark", "0xe0ff tcp flags & (syn | ack) != syn ct state established ct mark")
            nftgen.generate = gen
        rst = [False]
        def site(ip):
            s = socket.create_server((ip, 80)); self.stack.callback(s.close)
            def run(c):
                with contextlib.suppress(OSError):
                    d = c.recv(65536); c.sendall(b"DIRECT " + d); time.sleep(.05)
                    if rst[0]: c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    else: c.recv(100)
                c.close()
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=run, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(lambda: [site(a) for a in (SITE, SITE2)])
        lab = {"direct": "DIRECT", "up:u1": "PROXY", "up:u2": "TWO"}
        for title, rng in (("диапазон портов как у всех", None), ("четыре порта (совпадение наверняка)", "40000 40007")):
            if rng: open("/proc/sys/net/ipv4/ip_local_port_range", "w").write(rng)
            for a, b, r in (("up:u1", "direct", False), ("up:u1", "up:u2", False), ("direct", "up:u1", True), ("direct", "up:u1", False)):
                rst[0] = r; st = self.st(default=a, to="up:u2"); st["routing"]["rules"].pop(); self.ready(st)
                def wait_end():
                    s = self.dial(SITE, 80, timeout=5); w = self.go(s, OTHER).split()[0]
                    with contextlib.suppress(OSError):                      # сайт оборвал первым
                        while s.recv(100): pass
                    s.close(); return w
                before = [wait_end() if r else self.one(OTHER, SITE, 80).split()[0] for _ in range(4)]
                new = self.st(default=b, to="up:u2"); new["routing"]["rules"].pop(); self.e.note_change(st, new); self.step(new); time.sleep(.2)
                got = [self.one(OTHER, SITE, 80, wait=3).split()[0] for _ in range(4)]; time.sleep(11 if rng else 0)
                late = self.one(OTHER, SITE, 80, wait=3).split()[0]
                print(f"  {title}; «По умолчанию» {a} → {b}{', сайт рвёт сбросом' if r else ''}: было {before}, стало {got} (надо {lab[b]}), через 11 с {late}", flush=True)
    def rejrate(self):
        "«Блокировать»: отказ приходит сразу или соединение висит (предел ICMP у ядра)"
        for title, dom in (("правил по сайтам нет", False), ("есть правило по сайту (посредник)", True)):
            st = self.st(default="block", rule={"enabled": dom}); self.ready(st); out = {}
            for port in (443, 5228):
                v = []
                for k in range(20):
                    t = time.monotonic()
                    try: s = self.dial(SITE, port, timeout=6); r = self.go(s, OTHER, 6).split()[0]; s.close()
                    except OSError as e: r = type(e).__name__
                    v.append((round(time.monotonic() - t, 2), r))
                out[port] = v
            for p, v in out.items(): print(f"  {title}, порт {p}: сразу (до 0,2 с) {sum(x[0] < .2 for x in v)} из 20, худшее {max(v)}; виды {sorted({x[1] for x in v})}")
            t = time.monotonic(); res = []
            def one():
                a = time.monotonic()
                try: self.dial(SITE, 5228, timeout=8).close(); res.append(("открылось", 0))
                except OSError as e: res.append((type(e).__name__, round(time.monotonic() - a, 1)))
            ths = [threading.Thread(target=one) for _ in range(12)]; [x.start() for x in ths]; [x.join() for x in ths]
            print("    двенадцать разом (как браузер), порт 5228:", sorted(res, key=lambda x: x[1]))
        print("  пределы ядра:", {k: open("/proc/sys/net/ipv4/" + k).read().strip() for k in ("icmp_ratelimit", "icmp_ratemask", "icmp_msgs_per_sec")})
    def rejpage(self):
        "Страница в настоящем Chrome, где 12 закрытых счётчиков (правило по адресам «Блокировать»): за сколько грузится"
        ads = int(os.environ.get("ADS", 12)); page = ("<html><head>" + "".join(f"<script src='http://ad{i}.example/x.js'></script>" for i in range(ads)) + "</head><body>ok</body></html>").encode()
        def listen(ip, body):
            s = socket.create_server((ip, 80), backlog=64); self.stack.callback(s.close)
            def run(c):
                with contextlib.suppress(OSError):
                    while c.recv(65536): c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            def loop():
                with contextlib.suppress(OSError):
                    while True: threading.Thread(target=run, args=(s.accept()[0],), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        self.net.run(lambda: [listen(SITE, page), listen(SITE2, b"var x=1")])
        for title, out in (("счётчики открыты", "direct"), ("счётчики закрыты правилом по адресам", "block")):
            st = self.st(default="direct", rule={"enabled": False}); st["routing"]["rules"][1]["outbound"] = out; self.ready(st)
            prof = tempfile.mkdtemp(); script = os.path.join(prof, "go.js")
            open(script, "w").write("""
const {chromium}=require('/opt/node22/lib/node_modules/playwright');
(async()=>{const out=[];for(let i=0;i<5;i++){const c=await chromium.launchPersistentContext(process.argv[2]+'/u'+i,{executablePath:'/usr/bin/google-chrome',headless:true,args:['--no-sandbox','--host-resolver-rules=MAP ad* %s, MAP * %s','--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstModeV2']});
const p=await c.newPage(); const t=Date.now(); try{await p.goto('http://page.example/',{timeout:60000});out.push(((Date.now()-t)/1000).toFixed(1));}catch(e){out.push('ERR '+e.message.split('\\n')[0]);} await c.close(); await new Promise(r=>setTimeout(r,8000));}
console.log(out.join(' '));})();""" % (SITE2, SITE))
            r = subprocess.run(["nsenter", f"--net=/proc/{self.cli.p.pid}/ns/net", "node", script, prof], capture_output=True, text=True, timeout=400)
            print(f"  {title}: страница целиком, с, пять раз: {(r.stdout + r.stderr[-300:]).strip()}", flush=True)
    def ttlfake(self):
        "Программа обхода на устройстве клиента: подделка для TCP с TTL 1 — чьё приветствие получит сайт"
        real, fake = tls("s0.example"), tls("s9.example")
        def ask(ttl):
            r = subprocess.run(["nsenter", f"--net=/proc/{self.cli.p.pid}/ns/net", sys.executable, "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ttlfake.py"), SITE, fake.hex(), real.hex(), str(ttl)], capture_output=True, text=True, timeout=30)
            return (r.stdout + r.stderr[-200:]).strip()
        for title, on in (("правил по сайтам нет", False), ("есть правило по другому сайту (посредник)", True)):
            st = self.st(default="direct", rule={"enabled": on}); self.ready(st)
            for ttl in (0, 1): print(f"  {title}; {'подделка с TTL 1' if ttl else 'без подделки'}:", [ask(ttl) for _ in range(3)])
    def otherport(self):
        "Г6: сайт из правила на другом порту: https://сайт:8443"
        st = self.st(default="direct"); self.ready(st)
        for port in (443, 8443, 2053, 8080):
            def srv(port=port):
                s = socket.create_server((SITE, port)); self.stack.callback(s.close)
                def loop():
                    with contextlib.suppress(OSError):
                        while True:
                            c, _ = s.accept(); d = c.recv(65536); c.sendall(b"DIRECT " + d); c.close()
                threading.Thread(target=loop, daemon=True).start()
            if port != 443: self.net.run(srv)
            print(f"  {NAME}:{port} →", self.one(HELLO, port=port))
    def early(self):
        "Г18: SIGHUP посреднику через 0…1000 мс после запуска, процессор занят: доживает ли он и с какими списками"
        import collections
        st = self.st(default="direct"); self.ready(st); cfg = sni.SNI_CONF if hasattr(sni, "SNI_CONF") else None
        argv = [x for x in open(f"/proc/{self.e.sni.proc.pid}/cmdline").read().split("\0") if x]; print("  запуск:", argv[-3:])
        busy = [subprocess.Popen([sys.executable, "-c", "while 1: pass"]) for _ in range(6)]
        self.e._stop_sni(); res = collections.defaultdict(list)
        try:
            for ms in (0, 5, 10, 20, 40, 80, 120, 200, 300, 500, 800):
                for _ in range(6):
                    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(ms / 1000); p.send_signal(signal.SIGHUP); time.sleep(1.5)
                    res[ms].append("жив" if p.poll() is None else f"умер {p.returncode}"); p.kill(); p.wait()
        finally: [b.kill() for b in busy]
        for ms, v in res.items(): print(f"  SIGHUP через {ms} мс:", dict(collections.Counter(v)))
    def exitskill(self):
        "Г13: программу выходов SOCKS5 убивают, пока ей отдают соединения: потерянные, зависшие, счётчик открытых"
        import collections
        import resource; h = resource.getrlimit(resource.RLIMIT_NOFILE)[1]; resource.setrlimit(resource.RLIMIT_NOFILE, (h, h))
        st = self.st(default="up:u1"); self.ready(st); stop = [False]; res = collections.Counter(); slow = []
        def load():
            while not stop[0]:
                t = time.monotonic(); r = self.one(HELLO, wait=8).split()[0]; res[r] += 1; dt = time.monotonic() - t; time.sleep(.2)     # чаще — упор в 4096 соединений одного клиента: тестовый прокси держит закрытое 10 с
                if dt > 3: slow.append((r, round(dt, 1)))
        ths = [threading.Thread(target=load) for _ in range(24)]; [t.start() for t in ths]
        for k in range(int(os.environ.get("KILLS", 12))):
            time.sleep(1.0); p = getattr(self.e.sox, "proc", None); p and p.kill(); p and p.wait(); time.sleep(.3)
            self.e._sox_retry = 0.0
            with contextlib.suppress(Exception): self.ready(st)
        time.sleep(3); mid = dict(res); time.sleep(3); stop[0] = True; [t.join() for t in ths]
        for _ in range(int(os.environ.get("WATCH", 5))):
            time.sleep(8); st_ = self.e.sni_stats() or {}; print("    через 8 с: активных у посредника", st_.get("active"), "| у программы выходов", {k: v for k, v in self.e.sox_ask({"op": "stats"}).items() if k in ("taken", "links", "active", "count")}, flush=True)
        print("  ответы:", dict(res), "| дольше 3 с:", len(slow), slow[:6]); print("  последние 3 с без убийств:", {k: res[k] - mid.get(k, 0) for k in res}); print("  счётчики после:", {k: v for k, v in (self.e.sni_stats() or {}).items() if k in ("conns", "active", "errors")}, "дескрипторов", len(os.listdir(f"/proc/{self.e.sni.proc.pid}/fd")))
    def halfgone(self):
        "Клиент закрыл соединение, а сайт свою сторону нет: сколько оно живёт на сервере — у программы выходов SOCKS5 и у посредника"
        def srv():
            s = socket.create_server((SITE2, 443)); self.stack.callback(s.close); self.kept = []
            def run(c):
                with contextlib.suppress(OSError):
                    while d := c.recv(65536): c.sendall(b"DIRECT " + d)
            def loop():
                with contextlib.suppress(OSError):
                    while True: c, _ = s.accept(); self.kept.append(c); threading.Thread(target=run, args=(c,), daemon=True).start()
            threading.Thread(target=loop, daemon=True).start()
        with contextlib.suppress(OSError): self.net.run(srv)
        def look(p):
            n = len(os.listdir(f"/proc/{p}/fd")); st = [l.split()[3] for l in open(f"/proc/{p}/net/tcp").read().split("\n")[1:] if l.strip() and l.split()[1].endswith(":01BB") or "0A08" in l[:40]]
            return f"дескрипторов {n}, полузакрытых (CLOSE_WAIT) у ядра {st.count('08')}"
        T = [int(x) for x in os.environ.get("AT", "5,100,200,320").split(",")]
        for title, dflt, ip in (("через SOCKS5", "up:u1", SITE), ("«Напрямую» (ведёт посредник)", "direct", SITE2)):
            st = self.st(default=dflt); self.ready(st); base = (look(self.e.sox.proc.pid), look(self.e.sni.proc.pid))
            got = [self.one(OTHER, ip=ip) for _ in range(10)]; t0 = time.monotonic(); print(f"  {title}: {got[0]} ×{len(got)}; до них: программа выходов — {base[0]}; посредник — {base[1]}", flush=True)
            for t in T:
                time.sleep(max(0, t - (time.monotonic() - t0))); print(f"    через {t} с после закрытия: программа выходов — {look(self.e.sox.proc.pid)}; посредник — {look(self.e.sni.proc.pid)}", flush=True)
    def fds(self):
        "У посредника кончились дескрипторы (предел 64), потом соединения закрыли; и переполнен диск, где его счётчики"
        import resource
        st = self.st(default="direct"); self.ready(st); p = self.e.sni.proc.pid; resource.prlimit(p, resource.RLIMIT_NOFILE, (64, 64)); held = []
        for i in range(24):
            try: s = self.dial(SITE, 443, timeout=2); held.append((s, self.go(s, OTHER, 2).split()[0]))
            except OSError as e: held.append((None, type(e).__name__))
        import collections; print("  24 соединения разом, предел 64:", dict(collections.Counter(x[1] for x in held)), "| жив:", self.e.sni.proc.poll() is None)
        t = time.monotonic(); c0 = sum(map(int, open(f"/proc/{p}/stat").read().split()[13:15])); time.sleep(3); print("  процессор за 3 с покоя:", sum(map(int, open(f"/proc/{p}/stat").read().split()[13:15])) - c0, "тиков")
        print("  новый сайт из правила:", self.one(HELLO, wait=4), "| чужой:", self.one(OTHER, wait=4)); [x[0].close() for x in held if x[0]]
        for _ in range(4): time.sleep(1); print("  закрыл все:", self.one(HELLO, wait=4), self.one(OTHER, wait=4))
        print("  журнал:", open(os.path.join(common.LOG_DIR, "sniproxy.log")).read()[-300:].replace("\n", " / "))
        self.e._stop_sni(); self.e._sni_retry = 0.0; self.ready(st); d = common.RUN_DIR
        with contextlib.suppress(OSError):                                       # запуск: TMPDIR — маленький tmpfs (size=4m)
            f = open(d + "/fill", "wb", 0)
            while True: f.write(b"x" * 4096)
        time.sleep(20); print("  диск полон 20 с, свободно", os.statvfs(d).f_bavail, "| жив", self.e.sni.proc.poll() is None, "| завис по мнению панели:", self.e._sni_hung(), "| сайт из правила", self.one(HELLO), "| чужой", self.one(OTHER))
        os.unlink(d + "/fill"); time.sleep(17); print("  место есть: счётчики", {k: v for k, v in (self.e.sni_stats() or {}).items() if k in ("conns", "active")})

if __name__ == "__main__":
    if os.environ.get("FIXPIN"):                                            # проба исправления Я2а.13 — в любом сценарии
        real_gen = nftgen.generate
        def gen(*a, **k):
            t = real_gen(*a, **k); assert "c_pin" not in t or "0xe0ff ct state established ct mark" in t
            return t.replace("0xe0ff ct state established ct mark", "0xe0ff tcp flags & (syn | ack) != syn ct state established ct mark")
        nftgen.generate = gen
    for name in sys.argv[2:]:
        t = Lab(name); t.setUp()
        print(f"== {name}: {getattr(Lab, name).__doc__}", flush=True)
        try: getattr(t, name)()
        finally: t.doCleanups()
    sys.stdout.flush(); os._exit(0)
